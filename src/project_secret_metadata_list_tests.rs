//! Scoped project-token secret-page tests with synthetic loopback peers only.
use crate::{Error, ListSecretsOptions, ProjectReadClient, ProjectTokenAuth, SecretMetadataPage};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const JWT: &str = "synthetic-secret-page-jwt";
const PROJECT: &str = "synthetic-secret-page-project";
const BEARER: &str = "synthetic-secret-page-access";
const ITEM: &str = r#"{"name":"duplicate","allowed_domains":["b","a","b"],"description":null,"created_at":"2024-02-29T23:59:59Z","updated_at":"2020-01-02T03:04:05Z","value":"synthetic-discarded-value"}"#;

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
        for header in lines.filter(|line| !line.is_empty()) {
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
            assert!(bytes.len() <= 131_072);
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

async fn respond(stream: &mut TcpStream, media: &str, body: &str) {
    let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WATCHDOG, stream.write_all(wire.as_bytes()))
        .await
        .expect("write watchdog")
        .unwrap();
}

fn common(request: &Request, bearer: &str) {
    for (name, value) in [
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
        assert_eq!(request.headers.get(name), Some(&value), "{name}");
    }
    assert!(!request
        .headers
        .keys()
        .any(|k| k.contains("api-key") || k.contains("api_key")));
}

struct Peer {
    listener: TcpListener,
    client: ProjectReadClient,
}
impl Peer {
    async fn new() -> Self {
        let listener = timeout(WATCHDOG, TcpListener::bind("127.0.0.1:0"))
            .await
            .unwrap()
            .unwrap();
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
            serde_json::from_slice::<serde_json::Value>(&request.body).unwrap(),
            serde_json::json!({"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange", "subject_token":JWT, "subject_token_type":"urn:ietf:params:oauth:token-type:jwt", "project_id":PROJECT})
        );
        respond(
            &mut stream,
            "application/json",
            &format!(r#"{{"access_token":"{BEARER}","expires_in":3600}}"#),
        )
        .await;
    }
    async fn get(&self, route: &str, media: &str, body: &str) {
        let (request, mut stream) = self.next().await;
        assert_eq!(request.line, format!("GET {route} HTTP/1.1"));
        common(&request, BEARER);
        assert!(!request.headers.contains_key("content-type"));
        assert!(request.body.is_empty());
        assert!(
            !format!("{} {:?} {:?}", request.line, request.headers, request.body).contains(JWT)
        );
        respond(&mut stream, media, body).await;
    }
    fn start(
        &self,
        cursor: Option<&'static str>,
        limit: Option<u16>,
    ) -> JoinHandle<Result<SecretMetadataPage, Error>> {
        let client = self.client.clone();
        tokio::spawn(async move {
            client
                .list_secrets(ListSecretsOptions { cursor, limit })
                .await
        })
    }
    async fn finish(
        &self,
        operation: JoinHandle<Result<SecretMetadataPage, Error>>,
    ) -> Result<SecretMetadataPage, Error> {
        tokio::select! {
            result = operation => result.unwrap(),
            result = self.listener.accept() => panic!("unexpected additional connection: {:?}", result.map(|(_, address)| address)),
            _ = tokio::time::sleep(WATCHDOG) => panic!("completion watchdog"),
        }
    }
    async fn quiet(&self) {
        assert!(
            timeout(QUIET, self.listener.accept()).await.is_err(),
            "unexpected additional connection"
        );
    }
}

#[tokio::test]
async fn query_encoding_order_projection_and_no_cursor_follow() {
    let peer = Peer::new().await;
    let operation = peer.start(Some(" a+/雪?"), Some(17));
    peer.token().await;
    let second = ITEM.replace("\"name\":\"duplicate\"", "\"name\":\"distinct\"");
    let body = format!(r#"{{"secrets":[{ITEM},{second},{ITEM}],"next_cursor":" next +/雪 "}}"#);
    peer.get(
        "/proxy/v2/secrets?cursor=+a%2B%2F%E9%9B%AA%3F&limit=17",
        "application/json",
        &body,
    )
    .await;
    let page = peer.finish(operation).await.unwrap();
    assert_eq!(page.expose_next_cursor(), Some(" next +/雪 "));
    assert_eq!(
        page.expose_items()
            .iter()
            .map(|item| item.expose_name())
            .collect::<Vec<_>>(),
        ["duplicate", "distinct", "duplicate"]
    );
    for item in page.expose_items() {
        assert_eq!(item.expose_allowed_domains(), &["b", "a", "b"]);
        assert_eq!(item.expose_description(), None);
        assert_eq!(item.expose_created_at(), "2024-02-29T23:59:59Z");
        assert_eq!(item.expose_updated_at(), "2020-01-02T03:04:05Z");
        assert!(!format!("{item:?}").contains("synthetic-discarded-value"));
    }
    assert!(!format!("{page:?}").contains(" next +/雪 "));
    peer.quiet().await;
}

#[tokio::test]
async fn explicit_empty_and_absent_options_have_distinct_wire_queries() {
    for (cursor, route, body, expected) in [
        (
            Some(""),
            "/proxy/v2/secrets?cursor=",
            r#"{"secrets":[],"next_cursor":""}"#,
            Some(""),
        ),
        (
            None,
            "/proxy/v2/secrets",
            r#"{"secrets":[],"next_cursor":null}"#,
            None,
        ),
        (None, "/proxy/v2/secrets", r#"{"secrets":[]}"#, None),
    ] {
        let peer = Peer::new().await;
        let operation = peer.start(cursor, None);
        peer.token().await;
        peer.get(route, "application/json", body).await;
        let page = peer.finish(operation).await.unwrap();
        assert!(page.expose_items().is_empty());
        assert_eq!(page.expose_next_cursor(), expected);
        peer.quiet().await;
    }
}

#[tokio::test]
async fn invalid_limits_fail_before_exchange() {
    let peer = Peer::new().await;
    for limit in [0, 201, u16::MAX] {
        let error = timeout(
            WATCHDOG,
            peer.client.list_secrets(ListSecretsOptions {
                cursor: Some("synthetic-cursor"),
                limit: Some(limit),
            }),
        )
        .await
        .expect("preflight watchdog")
        .unwrap_err();
        assert_eq!(error, Error::InvalidListLimit);
    }
    peer.quiet().await;
}

#[tokio::test]
async fn page_item_count_is_bounded_even_with_a_small_body() {
    for count in [200, 201] {
        let peer = Peer::new().await;
        let operation = peer.start(None, Some(200));
        peer.token().await;
        let body = format!(
            r#"{{"secrets":[{}],"next_cursor":"later"}}"#,
            vec![ITEM; count].join(",")
        );
        assert!(body.len() <= 65_536);
        peer.get("/proxy/v2/secrets?limit=200", "application/json", &body)
            .await;
        let result = peer.finish(operation).await;
        if count == 200 {
            let page = result.unwrap();
            assert_eq!(page.expose_items().len(), 200);
            assert_eq!(page.expose_next_cursor(), Some("later"));
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
        peer.quiet().await;
    }
}

#[tokio::test]
async fn malformed_item_discards_page_and_strict_wire_rejects_unknown_duplicates() {
    let malformed =
        format!(r#"{{"secrets":[{ITEM},{{"name":"bad"}},{ITEM}],"next_cursor":"later"}}"#);
    let duplicate = format!(r#"{{"secrets":[{ITEM}],"ignored":{{"x":1,"x":2}}}}"#);
    for (media, body) in [
        ("application/json", malformed),
        ("application/json", duplicate),
        ("text/plain", format!(r#"{{"secrets":[{ITEM}]}}"#)),
    ] {
        let peer = Peer::new().await;
        let operation = peer.start(None, None);
        peer.token().await;
        peer.get("/proxy/v2/secrets", media, &body).await;
        assert_eq!(
            peer.finish(operation).await.unwrap_err(),
            Error::InvalidResponse
        );
        peer.quiet().await;
    }
}
