//! Public snapshot-detail calls over synthetic loopback only.
use crate::{Error, ProjectReadClient, ProjectTokenAuth, SnapshotSummary};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const JWT: &str = "synthetic-snapshot-jwt";
const PROJECT: &str = "synthetic-snapshot-project";
const ONE: &str = "synthetic-snapshot-token-one";
const TWO: &str = "synthetic-snapshot-token-two";
const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const REFERENCE: &str = " alias +/?雪 ";
const ROUTE: &str = "/proxy/v2/snapshots/%20alias%20%2B%2F%3F%E9%9B%AA%20";
const SNAPSHOT: &str = r#"{"id":"different-id","name":"snapshot-name","status":"future-status","region_id":"home","kind":"future-kind","class":"future-class","region_ids":["b","a","b"],"created_at":"2024-02-29t23:59:59.123456789+23:59","updated_at":"2020-01-02T03:04:05.001Z","extra":{"valid":true}}"#;

struct Request {
    line: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn capture(stream: &mut TcpStream) -> Request {
    timeout(WAIT, async {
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

async fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    stream.write_all(wire.as_bytes()).await.unwrap();
}

fn common(request: &Request, bearer: &str) {
    for (key, value) in [
        ("authorization", format!("Bearer {bearer}")),
        ("accept", "application/json".into()),
        ("accept-encoding", "identity".into()),
        ("x-daytona-source", "sdk-rust".into()),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION").into()),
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

fn exchange(request: &Request) {
    assert_eq!(request.line, "POST /proxy/v2/auth/token HTTP/1.1");
    common(request, JWT);
    assert_eq!(
        request.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange", "subject_token":JWT, "subject_token_type":"urn:ietf:params:oauth:token-type:jwt", "project_id":PROJECT})
    );
}

fn resource(request: &Request, route: &str, bearer: &str) {
    assert_eq!(request.line, format!("GET {route} HTTP/1.1"));
    common(request, bearer);
    assert!(!request.headers.contains_key("content-type"));
    assert!(request.body.is_empty());
    assert!(!format!("{} {:?} {:?}", request.line, request.headers, request.body).contains(JWT));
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
        let (mut stream, _) = timeout(WAIT, self.listener.accept())
            .await
            .expect("accept watchdog")
            .unwrap();
        let request = capture(&mut stream).await;
        (request, stream)
    }
    async fn token(&self, bearer: &str) {
        let (request, mut stream) = self.next().await;
        exchange(&request);
        respond(
            &mut stream,
            200,
            &format!(r#"{{"access_token":"{bearer}","expires_in":3600}}"#),
        )
        .await;
    }
    async fn get(&self, route: &str, bearer: &str) -> (Request, TcpStream) {
        let (request, stream) = self.next().await;
        resource(&request, route, bearer);
        (request, stream)
    }
    async fn finish<T>(&self, operation: JoinHandle<T>) -> T {
        tokio::select! {
            result = operation => result.unwrap(),
            result = self.listener.accept() => panic!("unexpected additional connection: {:?}", result.map(|(_, address)| address)),
            _ = tokio::time::sleep(WAIT) => panic!("completion watchdog"),
        }
    }
    async fn quiet(&self) {
        assert!(
            timeout(QUIET, self.listener.accept()).await.is_err(),
            "unexpected additional connection"
        );
    }
    fn start(&self, reference: &'static str) -> JoinHandle<Result<SnapshotSummary, Error>> {
        let client = self.client.clone();
        tokio::spawn(async move { client.get_snapshot(reference).await })
    }
}

fn assert_projection(snapshot: &SnapshotSummary) {
    assert_eq!(snapshot.expose_id(), "different-id");
    assert_eq!(snapshot.expose_name(), "snapshot-name");
    assert_eq!(snapshot.expose_status(), "future-status");
    assert_eq!(snapshot.expose_region_id(), "home");
    assert_eq!(snapshot.expose_kind(), "future-kind");
    assert_eq!(snapshot.expose_sandbox_class(), "future-class");
    assert_eq!(snapshot.expose_region_ids(), &["b", "a", "b"]);
    assert_eq!(
        snapshot.expose_created_at(),
        "2024-02-29t23:59:59.123456789+23:59"
    );
    assert_eq!(snapshot.expose_updated_at(), "2020-01-02T03:04:05.001Z");
    assert!(!format!("{snapshot:?}").contains("snapshot-name"));
}

#[tokio::test]
async fn preflight_precedes_exchange_and_case_sensitive_search_is_valid() {
    let peer = Peer::new().await;
    for reference in [
        "search",
        "",
        " \t\n",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{a0}",
        ".",
        "..",
    ] {
        assert_eq!(
            timeout(WAIT, peer.client.get_snapshot(reference))
                .await
                .expect("preflight watchdog")
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    peer.quiet().await; // No token acquisition for any rejected value.
    let operation = peer.start("Search");
    peer.token(ONE).await;
    let (_, mut stream) = peer.get("/proxy/v2/snapshots/Search", ONE).await;
    respond(&mut stream, 200, SNAPSHOT).await;
    assert_projection(&peer.finish(operation).await.unwrap());
    peer.quiet().await;
}

#[tokio::test]
async fn opaque_alias_is_one_exact_segment_and_all_fields_are_projected() {
    let peer = Peer::new().await;
    let operation = peer.start(REFERENCE);
    peer.token(ONE).await;
    let (_, mut stream) = peer.get(ROUTE, ONE).await;
    respond(&mut stream, 200, SNAPSHOT).await;
    assert_projection(&peer.finish(operation).await.unwrap());
    peer.quiet().await;
}

#[tokio::test]
async fn malformed_discarded_field_fails_whole_response() {
    let peer = Peer::new().await;
    let operation = peer.start(REFERENCE);
    peer.token(ONE).await;
    let (_, mut stream) = peer.get(ROUTE, ONE).await;
    // All projected fields are valid; duplicate keys in a discarded object are not.
    let body = SNAPSHOT.replace(r#"{"valid":true}"#, r#"{"valid":true,"valid":false}"#);
    respond(&mut stream, 200, &body).await;
    assert_eq!(
        peer.finish(operation).await.unwrap_err(),
        Error::InvalidResponse
    );
    peer.quiet().await;
}

#[tokio::test]
async fn changed_bearer_replays_identical_opaque_route_once() {
    let peer = Peer::new().await;
    let operation = peer.start(REFERENCE);
    peer.token(ONE).await;
    let (first, mut first_stream) = peer.get(ROUTE, ONE).await;
    // A complete body is deliberately unnecessary for the initial 401.
    first_stream
        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9999\r\n\r\nx")
        .await
        .unwrap();
    peer.token(TWO).await;
    let (replay, mut replay_stream) = peer.get(ROUTE, TWO).await;
    let mut first_headers = first.headers.clone();
    let mut replay_headers = replay.headers.clone();
    first_headers.remove("authorization");
    replay_headers.remove("authorization");
    assert_eq!(first.line, replay.line);
    assert_eq!(first_headers, replay_headers);
    respond(&mut replay_stream, 200, SNAPSHOT).await;
    assert_projection(&peer.finish(operation).await.unwrap());
    peer.quiet().await;
}

#[tokio::test]
async fn non_success_never_waits_or_infers_readiness_or_absence() {
    for status in [404, 409, 500] {
        let peer = Peer::new().await;
        let operation = peer.start(REFERENCE);
        peer.token(ONE).await;
        let (_, mut stream) = peer.get(ROUTE, ONE).await;
        respond(&mut stream, status, SNAPSHOT).await;
        assert_eq!(
            peer.finish(operation).await.unwrap_err(),
            Error::HttpStatus { status }
        );
        peer.quiet().await;
    }
}
