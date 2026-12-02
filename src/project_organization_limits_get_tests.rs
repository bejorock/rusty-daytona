//! Explicit project-token organization limits, using synthetic loopback only.
use crate::{Error, OrganizationLimits, ProjectReadClient, ProjectTokenAuth};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const JWT: &str = "synthetic-limits-jwt";
const PROJECT: &str = "synthetic-limits-project";
const TOKEN: &str = "synthetic-limits-token";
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

async fn respond(stream: &mut TcpStream, body: &str) {
    let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WATCHDOG, stream.write_all(wire.as_bytes()))
        .await
        .expect("write watchdog")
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
        .any(|k| k.contains("api-key") || k.contains("api_key")));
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
            &format!(r#"{{"access_token":"{TOKEN}","expires_in":3600}}"#),
        )
        .await;
    }
    async fn get(&self, route: &str) -> TcpStream {
        let (request, stream) = self.next().await;
        assert_eq!(request.line, format!("GET {route} HTTP/1.1"));
        common(&request, TOKEN);
        assert!(!request.headers.contains_key("content-type"));
        assert!(request.body.is_empty());
        assert!(
            !format!("{} {:?} {:?}", request.line, request.headers, request.body).contains(JWT)
        );
        stream
    }
    fn start(&self, id: &'static str) -> JoinHandle<Result<OrganizationLimits, Error>> {
        let client = self.client.clone();
        tokio::spawn(async move { client.get_organization_limits(id).await })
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

fn full() -> Value {
    json!({"sandboxes":{"concurrent":{"limit":-1,"usage":11},"total":{"limit":-2,"usage":12}},
        "image_builds":{"concurrent":{"limit":-3,"usage":13}},
        "storage":{"volumes":{"limit":-4,"usage":14},"images":{"limit":-5,"usage":15},"snapshots":{"limit":-6,"usage":16}},
        "secrets_per_project":{"limit":-7,"usage":17},"api_keys_per_project":{"limit":-8,"usage":18},"api_keys_per_organization":{"limit":-9,"usage":19},
        "sandbox_timeout":{"ceiling_seconds":-51,"max_seconds":52}})
}

async fn call(body: &str) -> Result<OrganizationLimits, Error> {
    let peer = Peer::new().await;
    let operation = peer.start("org");
    peer.token().await;
    let mut stream = peer.get("/proxy/v2/orgs/org/limits").await;
    respond(&mut stream, body).await;
    let result = peer.finish(operation).await;
    peer.quiet().await;
    result
}

fn raw_token(path: &str, token: &str) -> String {
    let mut body = full();
    *body.pointer_mut(path).unwrap() = json!("synthetic-raw-token");
    body.to_string().replace("\"synthetic-raw-token\"", token)
}

#[tokio::test]
async fn explicit_id_route_preflight_and_no_lookup() {
    let peer = Peer::new().await;
    for id in ["", " \t\n", "\u{0085}\u{001c}\u{3000}", ".", ".."] {
        assert_eq!(
            timeout(WATCHDOG, peer.client.get_organization_limits(id))
                .await
                .unwrap()
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    peer.quiet().await;
    for (index, (id, route)) in [
        (
            " x/%雪?#-._~ ",
            "/proxy/v2/orgs/%20x%2F%25%E9%9B%AA%3F%23-._~%20/limits",
        ),
        ("a..b", "/proxy/v2/orgs/a..b/limits"),
    ]
    .into_iter()
    .enumerate()
    {
        let operation = peer.start(id);
        if index == 0 {
            peer.token().await;
        }
        let mut stream = peer.get(route).await;
        respond(&mut stream, &full().to_string()).await;
        assert_eq!(
            peer.finish(operation)
                .await
                .unwrap()
                .sandboxes()
                .concurrent()
                .usage(),
            11
        );
        peer.quiet().await;
    }
}

#[tokio::test]
async fn nullable_limit_and_selected_integer_lexemes() {
    for (token, expected) in [
        ("null", None),
        ("0", Some(0)),
        ("-0", Some(0)),
        ("9223372036854775807", Some(i64::MAX)),
        ("-9223372036854775808", Some(i64::MIN)),
    ] {
        let result = call(&raw_token("/sandboxes/concurrent/limit", token))
            .await
            .unwrap();
        assert_eq!(result.sandboxes().concurrent().limit(), expected, "{token}");
    }
    let mut missing = full();
    missing["sandboxes"]["concurrent"]
        .as_object_mut()
        .unwrap()
        .remove("limit");
    assert_eq!(
        call(&missing.to_string()).await.unwrap_err(),
        Error::InvalidResponse
    );
    for (token, expected) in [
        ("-0", 0),
        ("9223372036854775807", i64::MAX),
        ("-9223372036854775808", i64::MIN),
    ] {
        assert_eq!(
            call(&raw_token("/sandboxes/concurrent/usage", token))
                .await
                .unwrap()
                .sandboxes()
                .concurrent()
                .usage(),
            expected,
            "{token}"
        );
    }
    for path in ["/sandboxes/concurrent/limit", "/sandboxes/concurrent/usage"] {
        for token in ["9223372036854775808", "-9223372036854775809", "1.0", "1e0"] {
            assert_eq!(
                call(&raw_token(path, token)).await.unwrap_err(),
                Error::InvalidResponse,
                "{path} {token}"
            );
        }
    }
}

#[tokio::test]
async fn timeout_required_validated_discarded_and_optional_groups() {
    let baseline = full();
    for timeout_value in [
        json!({"ceiling_seconds":-51,"max_seconds":52}),
        json!({"ceiling_seconds":i64::MAX,"max_seconds":i64::MIN}),
    ] {
        let mut body = baseline.clone();
        body["sandbox_timeout"] = timeout_value;
        let limits = call(&body.to_string()).await.unwrap();
        assert_eq!(limits.sandboxes().concurrent().limit(), Some(-1));
        assert_eq!(limits.sandboxes().concurrent().usage(), 11);
        assert!(limits.mac_reservations().is_none());
        assert!(limits.sandbox_resources().is_none());
        assert!(limits.members().is_none());
        assert!(!format!("{limits:?}").contains("-51"));
    }
    let mut no_timeout = baseline.clone();
    no_timeout
        .as_object_mut()
        .unwrap()
        .remove("sandbox_timeout");
    assert_eq!(
        call(&no_timeout.to_string()).await.unwrap_err(),
        Error::InvalidResponse
    );
    for value in [
        json!(null),
        json!({}),
        json!({"ceiling_seconds":1}),
        json!({"max_seconds":1}),
        json!({"ceiling_seconds":1.0,"max_seconds":1}),
        json!({"ceiling_seconds":1,"max_seconds":"1"}),
    ] {
        let mut body = baseline.clone();
        body["sandbox_timeout"] = value;
        assert_eq!(
            call(&body.to_string()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut body = baseline.clone();
    for key in ["mac_reservations", "sandbox_resources", "members"] {
        body[key] = Value::Null;
    }
    let limits = call(&body.to_string()).await.unwrap();
    assert!(
        limits.mac_reservations().is_none()
            && limits.sandbox_resources().is_none()
            && limits.members().is_none()
    );
    body["mac_reservations"] = json!({"limit":null,"usage":20});
    body["sandbox_resources"] = json!({"max_cores":-2.5,"max_memory_mib":-21});
    body["members"] = json!({"limit":-22,"usage":23,"pending_invitations":-24});
    let limits = call(&body.to_string()).await.unwrap();
    let mac = limits.mac_reservations().unwrap();
    assert_eq!((mac.limit(), mac.usage()), (None, 20));
    let resources = limits.sandbox_resources().unwrap();
    assert_eq!(
        (resources.max_cores(), resources.max_memory_mib()),
        (-2.5, -21)
    );
    let members = limits.members().unwrap();
    assert_eq!(
        (
            members.limit(),
            members.usage(),
            members.pending_invitations()
        ),
        (Some(-22), 23, -24)
    );
    body["members"]
        .as_object_mut()
        .unwrap()
        .remove("pending_invitations");
    assert_eq!(
        call(&body.to_string()).await.unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn status_first_even_with_stalled_invalid_body_no_fallback() {
    let peer = Peer::new().await;
    let operation = peer.start("org");
    peer.token().await;
    let mut stream = peer.get("/proxy/v2/orgs/org/limits").await;
    timeout(WATCHDOG, stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\nnot-json")).await.unwrap().unwrap();
    assert_eq!(
        peer.finish(operation).await.unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
    peer.quiet().await;
    drop(stream);
}

// Real-time watchdog prevents a stalled paused-clock socket from hanging the suite.
async fn paused_guard<T>(future: impl std::future::Future<Output = T>) -> T {
    let (stop, stopped) = std::sync::mpsc::channel();
    let (fired, alarm) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        if stopped.recv_timeout(WATCHDOG).is_err() {
            let _ = fired.send(());
        }
    });
    let runnable = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let result = tokio::select! { value = future => Some(value), _ = alarm => None };
    runnable.abort();
    let _ = runnable.await;
    let _ = stop.send(());
    thread.join().unwrap();
    result.expect("organization limits fixture watchdog expired")
}

#[tokio::test(start_paused = true)]
async fn projection_ready_exactly_at_outer_deadline_times_out() {
    paused_guard(async {
        let mut peer = Peer::new().await;
        let url = format!("http://{}/proxy/v2///", peer.listener.local_addr().unwrap());
        peer.client = ProjectReadClient::new_with_timeout_for_test(
            ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap(),
            Duration::from_secs(60),
        );
        let (observed, completed) = tokio::sync::oneshot::channel();
        crate::project_read_client::PROJECTION_COMPLETE_OBSERVER.with(|slot| {
            *slot.borrow_mut() = Some((observed, Duration::from_secs(60)));
        });
        let operation = peer.start("org");
        peer.token().await;
        let mut stream = peer.get("/proxy/v2/orgs/org/limits").await;
        respond(&mut stream, &full().to_string()).await;
        completed.await.unwrap();
        assert_eq!(peer.finish(operation).await.unwrap_err(), Error::Timeout);
        let (_, ()) = tokio::join!(peer.quiet(), async {
            tokio::task::yield_now().await;
            tokio::time::advance(QUIET).await;
        });
    })
    .await;
}
