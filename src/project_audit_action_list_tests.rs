//! Project-token audit catalog fixtures use synthetic loopback peers only.
use crate::{AuditActionList, Error, ProjectReadClient, ProjectTokenAuth};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const JWT: &str = "synthetic-audit-jwt";
const PROJECT: &str = "synthetic-audit-project";
const TOKEN: &str = "synthetic-audit-token";
const SECRET: &str = "synthetic-audit-response-secret";
const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);

struct Request {
    line: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn capture(stream: &mut TcpStream) -> Request {
    timeout(WATCHDOG, async {
        let mut bytes = Vec::new();
        let end = loop {
            let mut buf = [0; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
            assert!(bytes.len() <= 131_072);
            if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let mut lines = std::str::from_utf8(&bytes[..end]).unwrap().split("\r\n");
        let line = lines.next().unwrap().to_owned();
        let mut headers = BTreeMap::new();
        for header in lines.filter(|s| !s.is_empty()) {
            let (key, value) = header.split_once(':').unwrap();
            assert!(headers
                .insert(key.to_ascii_lowercase(), value.trim().to_owned())
                .is_none());
        }
        let length = headers
            .get("content-length")
            .map_or(0, |s| s.parse::<usize>().unwrap());
        while bytes.len() < end + length {
            let mut buf = [0; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
        }
        assert_eq!(bytes.len(), end + length);
        Request {
            line,
            headers,
            body: bytes[end..].to_vec(),
        }
    })
    .await
    .expect("request watchdog")
}

async fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let wire = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WATCHDOG, stream.write_all(wire.as_bytes()))
        .await
        .expect("response watchdog")
        .unwrap();
}

fn common(request: &Request, bearer: &str) {
    for (key, value) in [
        ("authorization", format!("Bearer {bearer}")),
        ("accept", "application/json".to_owned()),
        ("accept-encoding", "identity".to_owned()),
        ("x-daytona-source", "sdk-rust".to_owned()),
        (
            "x-daytona-sdk-version",
            env!("CARGO_PKG_VERSION").to_owned(),
        ),
        (
            "user-agent",
            format!("sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(request.headers.get(key), Some(&value), "{key}");
    }
    assert!(!request
        .headers
        .keys()
        .any(|key| key.contains("api-key") || key.contains("api_key")));
}

struct Peer {
    listener: TcpListener,
    client: ProjectReadClient,
}
impl Peer {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/proxy/v2///", listener.local_addr().unwrap());
        let client = ProjectReadClient::new(ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap());
        Self { listener, client }
    }
    async fn next(&self) -> (Request, TcpStream) {
        let (mut stream, _) = timeout(WATCHDOG, self.listener.accept())
            .await
            .expect("accept watchdog")
            .unwrap();
        let request = capture(&mut stream).await;
        (request, stream)
    }
    async fn token(&self) {
        let (request, mut stream) = self.next().await;
        assert_eq!(request.line, "POST /proxy/v2/auth/token HTTP/1.1");
        common(&request, JWT);
        assert_eq!(
            request.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            json!({"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange", "subject_token":JWT, "subject_token_type":"urn:ietf:params:oauth:token-type:jwt", "project_id":PROJECT})
        );
        respond(
            &mut stream,
            "200 OK",
            "application/json",
            &format!(r#"{{"access_token":"{TOKEN}","expires_in":3600}}"#),
        )
        .await;
    }
    async fn resource(&self, status: &str, content_type: &str, body: &str) {
        let (request, mut stream) = self.next().await;
        assert_eq!(request.line, "GET /proxy/v2/audit/actions HTTP/1.1");
        common(&request, TOKEN);
        assert!(!request.headers.contains_key("content-type"));
        assert!(request.body.is_empty());
        assert!(
            !format!("{} {:?} {:?}", request.line, request.headers, request.body).contains(JWT)
        );
        respond(&mut stream, status, content_type, body).await;
    }
    fn start(&self) -> JoinHandle<Result<AuditActionList, Error>> {
        let client = self.client.clone();
        tokio::spawn(async move { client.list_audit_actions().await })
    }
    async fn finish<T>(&self, operation: JoinHandle<T>) -> T {
        tokio::select! {
            result = operation => result.unwrap(),
            result = self.listener.accept() => panic!("unexpected follow-up: {:?}", result.map(|(_, address)| address)),
            _ = tokio::time::sleep(WATCHDOG) => panic!("completion watchdog"),
        }
    }
    async fn quiet(&self) {
        assert!(
            timeout(QUIET, self.listener.accept()).await.is_err(),
            "unexpected follow-up"
        );
    }
}

async fn call(status: &str, content_type: &str, body: &str) -> Result<AuditActionList, Error> {
    assert!(body.len() <= 65_536);
    let peer = Peer::new().await;
    let operation = peer.start();
    peer.token().await;
    peer.resource(status, content_type, body).await;
    let result = peer.finish(operation).await;
    peer.quiet().await;
    result
}

fn assert_redacted(error: &Error) {
    for text in [format!("{error:?}"), format!("{error}")] {
        for secret in [JWT, PROJECT, TOKEN, SECRET, "127.0.0.1", "/audit/actions"] {
            assert!(!text.contains(secret), "error exposed sentinel");
        }
    }
}

#[tokio::test]
async fn ordered_duplicates_and_redacted_projection_over_prefixed_get() {
    let body = json!({"targets":[
        {"target_type":"z-secret", "actions":["write-secret","read-secret","write-secret"], "ignored":SECRET},
        {"target_type":"", "actions":[]},
        {"target_type":"z-secret", "actions":["", "unknown-secret", "read-secret"]}
    ], "ignored_root": SECRET}).to_string();
    let list = call("200 OK", "application/json", &body).await.unwrap();
    let groups = list.expose_targets();
    assert_eq!(
        groups
            .iter()
            .map(|g| g.expose_target_type())
            .collect::<Vec<_>>(),
        ["z-secret", "", "z-secret"]
    );
    assert_eq!(
        groups
            .iter()
            .map(|g| g
                .expose_actions()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        [
            vec!["write-secret", "read-secret", "write-secret"],
            vec![],
            vec!["", "unknown-secret", "read-secret"]
        ]
    );
    for debug in [format!("{list:?}"), format!("{:?}", groups[0])] {
        for secret in [
            SECRET,
            "z-secret",
            "write-secret",
            "read-secret",
            "unknown-secret",
            "3",
        ] {
            assert!(!debug.contains(secret));
        }
    }
}

#[tokio::test]
async fn inclusive_count_limits_and_container_precedence_are_all_or_error() {
    let group = json!({"target_type": SECRET, "actions": []});
    for n in [200, 201] {
        let body = json!({"targets": vec![group.clone(); n]}).to_string();
        let result = call("200 OK", "application/json", &body).await;
        if n == 200 {
            assert_eq!(result.unwrap().expose_targets().len(), 200);
        } else {
            let error = result.unwrap_err();
            assert_eq!(error, Error::ResponseTooLarge);
            assert_redacted(&error);
        }
    }
    for n in [1024, 1025] {
        // Split across groups so the limit is demonstrably aggregate.
        let body = json!({"targets":[
            {"target_type": SECRET, "actions": vec!["x"; 512]},
            {"target_type": SECRET, "actions": vec!["x"; n - 512]}
        ]})
        .to_string();
        let result = call("200 OK", "application/json", &body).await;
        if n == 1024 {
            let list = result.unwrap();
            assert_eq!(
                list.expose_targets()
                    .iter()
                    .map(|g| g.expose_actions().len())
                    .sum::<usize>(),
                1024
            );
        } else {
            let error = result.unwrap_err();
            assert_eq!(error, Error::ResponseTooLarge);
            assert_redacted(&error);
        }
    }
    for bad in [json!(null), json!({"target_type": SECRET, "actions": null})] {
        let body = json!({"targets":[{"target_type": SECRET, "actions":vec!["x"; 1025]}, bad]})
            .to_string();
        let error = call("200 OK", "application/json", &body).await.unwrap_err();
        assert_eq!(error, Error::InvalidResponse);
        assert_redacted(&error);
    }
    // Raw invalid action slots count before individual elements or target types.
    let body =
        json!({"targets":[{"target_type": null, "actions":vec![Value::Null; 1025]}]}).to_string();
    let error = call("200 OK", "application/json", &body).await.unwrap_err();
    assert_eq!(error, Error::ResponseTooLarge);
    assert_redacted(&error);
}

#[tokio::test]
async fn forbidden_is_status_first_without_refresh_or_followup() {
    let error = call("403 Forbidden", "text/plain", SECRET)
        .await
        .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 403 });
    assert_redacted(&error);
}

#[tokio::test]
async fn duplicate_keys_in_discarded_content_are_rejected() {
    let body = format!(r#"{{"targets":[],"ignored":{{"{SECRET}":1,"{SECRET}":2}}}}"#);
    let error = call("200 OK", "application/json", &body).await.unwrap_err();
    assert_eq!(error, Error::InvalidResponse);
    assert_redacted(&error);
}
