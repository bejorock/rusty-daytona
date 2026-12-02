//! Actual loopback traffic for project snapshot auth, fallback and deadline flows.
//! Fixtures use synthetic credentials and retain the listener for no-extra checks.
use crate::{
    DaytonaClient, DaytonaConfig, Error, ListImagesOptions, ListSnapshotsOptions,
    ProjectReadClient, ProjectTokenAuth,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant as WallInstant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};

const JWT: &str = "synthetic-snapshot-jwt";
const PROJECT: &str = "synthetic-snapshot-project";
const ONE: &str = "synthetic-snapshot-one";
const TWO: &str = "synthetic-snapshot-two";
const THREE: &str = "synthetic-snapshot-three";
const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const PAGE: &str = r#"{"snapshots":[],"next_cursor":""}"#;
const SEARCH: &str =
    "/proxy/v2/snapshots/search?cursor=%E5%90%8D+%2F%3F&limit=2&name=n%2B&sandbox_id=";
const LIST: &str = "/proxy/v2/snapshots?cursor=%E5%90%8D+%2F%3F&limit=2&name=n%2B&sandbox_id=";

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
            if let Some(i) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let mut lines = std::str::from_utf8(&bytes[..end]).unwrap().split("\r\n");
        let line = lines.next().unwrap().to_owned();
        let mut headers = BTreeMap::new();
        for h in lines.filter(|v| !v.is_empty()) {
            let (name, value) = h.split_once(':').unwrap();
            assert!(headers
                .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                .is_none());
        }
        let len = headers
            .get("content-length")
            .map_or(0, |s| s.parse::<usize>().unwrap());
        while bytes.len() < end + len {
            let mut buf = [0; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
        }
        assert_eq!(bytes.len(), end + len);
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
    let _ = stream.write_all(wire.as_bytes()).await;
}
async fn token(stream: &mut TcpStream, text: &str) {
    respond(
        stream,
        200,
        &format!(r#"{{"access_token":"{text}","expires_in":3600}}"#),
    )
    .await;
}
fn options() -> ListSnapshotsOptions<'static> {
    ListSnapshotsOptions {
        cursor: Some("名 /?"),
        limit: Some(2),
        name: Some("n+"),
        sandbox_id: Some(""),
    }
}
fn verify_common(req: &Request, auth: &str) {
    for (key, value) in [
        ("authorization", format!("Bearer {auth}")),
        ("accept", "application/json".into()),
        ("accept-encoding", "identity".into()),
        ("x-daytona-source", "sdk-rust".into()),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION").into()),
        (
            "user-agent",
            format!("sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(req.headers.get(key), Some(&value), "{key}");
    }
    assert!(!req
        .headers
        .keys()
        .any(|key| key.contains("api-key") || key.contains("api_key")));
}
fn verify_exchange(req: &Request) {
    verify_exchange_for(req, "/proxy/v2", JWT, PROJECT);
}
fn verify_exchange_for(req: &Request, prefix: &str, jwt: &str, project: &str) {
    assert_eq!(req.line, format!("POST {prefix}/auth/token HTTP/1.1"));
    verify_common(req, jwt);
    assert_eq!(
        req.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange", "subject_token":jwt, "subject_token_type":"urn:ietf:params:oauth:token-type:jwt", "project_id":project})
    );
}
fn verify_get(req: &Request, route: &str, bearer: &str) {
    assert_eq!(req.line, format!("GET {route} HTTP/1.1"));
    verify_common(req, bearer);
    assert!(!req.headers.contains_key("content-type"));
    assert!(req.body.is_empty());
}

// A retained listener surfaces each actual request and its socket. In paused
// time, a runnable task prevents Tokio from jumping the clock automatically.
struct Peer {
    url: String,
    requests: mpsc::UnboundedReceiver<(Request, TcpStream)>,
    server: JoinHandle<()>,
    runnable: Option<JoinHandle<()>>,
}
impl Peer {
    async fn new(paused: bool) -> Self {
        Self::with_prefix(paused, "/proxy/v2///").await
    }
    async fn with_prefix(paused: bool, prefix: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}{prefix}", listener.local_addr().unwrap());
        let (tx, requests) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let request = capture(&mut stream).await;
                    let _ = tx.send((request, stream));
                });
            }
        });
        let runnable = paused.then(|| {
            tokio::spawn(async {
                loop {
                    tokio::task::yield_now().await;
                }
            })
        });
        Self {
            url,
            requests,
            server,
            runnable,
        }
    }
    fn auth(&self) -> ProjectTokenAuth {
        ProjectTokenAuth::new(&self.url, JWT, PROJECT).unwrap()
    }
    async fn next(&mut self) -> (Request, TcpStream) {
        let start = WallInstant::now();
        loop {
            if let Ok(item) = self.requests.try_recv() {
                return item;
            }
            assert!(start.elapsed() < WAIT, "accept watchdog");
            tokio::task::yield_now().await;
        }
    }
    async fn exchange(&mut self, bearer: &str) {
        let (request, mut stream) = self.next().await;
        verify_exchange(&request);
        token(&mut stream, bearer).await;
    }
    async fn get(&mut self, route: &str, bearer: &str) -> TcpStream {
        let (request, stream) = self.next().await;
        verify_get(&request, route, bearer);
        stream
    }
    async fn finish<T>(&mut self, task: JoinHandle<T>) -> T {
        let start = WallInstant::now();
        loop {
            assert!(
                self.requests.try_recv().is_err(),
                "unexpected request before completion"
            );
            if task.is_finished() {
                return task.await.unwrap();
            }
            assert!(start.elapsed() < WAIT, "completion watchdog");
            tokio::task::yield_now().await;
        }
    }
    async fn quiet(&mut self, paused: bool) {
        if paused {
            // Real wall clock bounds this check without advancing the operation's clock.
            let start = WallInstant::now();
            while start.elapsed() < QUIET {
                assert!(
                    self.requests.try_recv().is_err(),
                    "unexpected extra request"
                );
                tokio::task::yield_now().await;
            }
        } else {
            assert!(
                timeout(QUIET, self.requests.recv()).await.is_err(),
                "unexpected extra request"
            );
        }
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.server.abort();
        if let Some(task) = &self.runnable {
            task.abort();
        }
    }
}
fn start(c: &ProjectReadClient) -> JoinHandle<Result<crate::SnapshotSearchPage, Error>> {
    let c = c.clone();
    tokio::spawn(async move { c.list_snapshots(options()).await })
}

async fn guarded<T>(future: impl std::future::Future<Output = T>) -> T {
    let (stop, stopped) = std::sync::mpsc::channel();
    let (fired, alarm) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        if stopped.recv_timeout(WAIT).is_err() {
            let _ = fired.send(());
        }
    });
    let result = tokio::select! { value = future => Some(value), _ = alarm => None };
    let _ = stop.send(());
    thread.join().unwrap();
    result.expect("fixture watchdog expired")
}

#[tokio::test]
async fn search_evidence_falls_back_and_retired_list_recovers_without_ping_pong() {
    for typed in [false, true] {
        let mut peer = Peer::new(false).await;
        let client = ProjectReadClient::new(peer.auth());
        let operation = start(&client);
        peer.exchange(ONE).await;
        let mut search = peer.get(SEARCH, ONE).await;
        if typed {
            respond(&mut search, 501, r#"{"code":"SEARCH_NOT_CONFIGURED"}"#).await;
        } else {
            // The advertised body is never completed: 404 must be dropped unread.
            search
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9999\r\n\r\nx")
                .await
                .unwrap();
        }
        let mut list = peer.get(LIST, ONE).await;
        respond(&mut list, 200, PAGE).await;
        let page = peer.finish(operation).await.unwrap();
        assert!(page.expose_items().is_empty());
        assert_eq!(page.expose_next_cursor(), Some(""));
        peer.quiet(false).await;

        let recovery = start(&client);
        let mut list = peer.get(LIST, ONE).await;
        respond(&mut list, 410, r#"{"code":"GONE"}"#).await;
        let mut search = peer.get(SEARCH, ONE).await;
        // A qualifying alternative is final, not another transition.
        respond(&mut search, 404, "unread").await;
        assert_eq!(
            peer.finish(recovery).await.unwrap_err(),
            Error::HttpStatus { status: 404 }
        );
        peer.quiet(false).await;
        let reuse = start(&client);
        let mut search = peer.get(SEARCH, ONE).await;
        respond(&mut search, 200, PAGE).await;
        assert!(peer.finish(reuse).await.is_ok());
        peer.quiet(false).await;
    }
}

#[tokio::test]
async fn nonqualifying_evidence_and_final_unauthorized_never_fallback() {
    for body in [
        r#"{"code":"WRONG"}"#,
        r#"{"nested":{"code":"SEARCH_NOT_CONFIGURED"}}"#,
        r#"{"code":"SEARCH_NOT_CONFIGURED""#,
    ] {
        let mut peer = Peer::new(false).await;
        let client = ProjectReadClient::new(peer.auth());
        let operation = start(&client);
        peer.exchange(ONE).await;
        let mut search = peer.get(SEARCH, ONE).await;
        respond(&mut search, 501, body).await;
        assert_eq!(
            peer.finish(operation).await.unwrap_err(),
            Error::HttpStatus { status: 501 }
        );
        peer.quiet(false).await;
        let reuse = start(&client);
        let mut search = peer.get(SEARCH, ONE).await;
        respond(&mut search, 200, PAGE).await;
        assert!(peer.finish(reuse).await.is_ok());
        peer.quiet(false).await;
    }
    let mut peer = Peer::new(false).await;
    let client = ProjectReadClient::new(peer.auth());
    let operation = start(&client);
    peer.exchange(ONE).await;
    let mut search = peer.get(SEARCH, ONE).await;
    respond(&mut search, 401, "unread").await;
    peer.exchange(TWO).await;
    let mut replay = peer.get(SEARCH, TWO).await;
    respond(&mut replay, 401, r#"{"code":"SEARCH_NOT_CONFIGURED"}"#).await;
    assert_eq!(
        peer.finish(operation).await.unwrap_err(),
        Error::HttpStatus { status: 401 }
    );
    peer.quiet(false).await;
}

#[tokio::test]
async fn transition_survives_failed_alternative_and_is_clone_shared_but_isolated() {
    const IMAGE: &str = "/proxy/v2/images/search?anonymous=false";
    let mut peer = Peer::new(false).await;
    let auth = peer.auth();
    let client = ProjectReadClient::new(auth.clone());
    let fresh = ProjectReadClient::new(auth);
    let api = DaytonaClient::new(DaytonaConfig {
        api_key: Some("synthetic-api-key".into()),
        api_url: Some(peer.url.clone()),
    })
    .unwrap();
    let operation = start(&client);
    peer.exchange(ONE).await;
    let mut search = peer.get(SEARCH, ONE).await;
    respond(&mut search, 404, "unread").await;
    let mut list = peer.get(LIST, ONE).await;
    respond(&mut list, 410, r#"{"code":"GONE"}"#).await;
    assert_eq!(
        peer.finish(operation).await.unwrap_err(),
        Error::HttpStatus { status: 410 }
    );
    peer.quiet(false).await;

    let clone = start(&client.clone());
    let mut list = peer.get(LIST, ONE).await;
    respond(&mut list, 200, PAGE).await;
    assert!(peer.finish(clone).await.is_ok());
    let separate = start(&fresh);
    let mut search = peer.get(SEARCH, ONE).await;
    respond(&mut search, 200, PAGE).await;
    assert!(peer.finish(separate).await.is_ok());

    let image_client = client.clone();
    let image =
        tokio::spawn(async move { image_client.list_images(ListImagesOptions::default()).await });
    let mut image_search = peer.get(IMAGE, ONE).await;
    respond(&mut image_search, 200, r#"{"images":[]}"#).await;
    assert!(peer.finish(image).await.is_ok());

    let api_call = tokio::spawn(async move { api.list_snapshots(options()).await });
    let mut api_search = peer.get(SEARCH, "synthetic-api-key").await;
    respond(&mut api_search, 200, PAGE).await;
    assert!(peer.finish(api_call).await.is_ok());
    peer.quiet(false).await;
}

#[tokio::test]
async fn each_snapshot_route_independently_refreshes_once_with_changed_token() {
    let mut peer = Peer::new(false).await;
    let client = ProjectReadClient::new(peer.auth());
    let operation = start(&client);
    peer.exchange(ONE).await;
    let mut search = peer.get(SEARCH, ONE).await;
    search
        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9999\r\n\r\nx")
        .await
        .unwrap();
    peer.exchange(TWO).await;
    let mut replay = peer.get(SEARCH, TWO).await;
    respond(&mut replay, 501, r#"{"code":"SEARCH_NOT_CONFIGURED"}"#).await;
    let mut list = peer.get(LIST, TWO).await;
    list.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9999\r\n\r\nx")
        .await
        .unwrap();
    peer.exchange(THREE).await;
    let mut replay = peer.get(LIST, THREE).await;
    respond(&mut replay, 200, PAGE).await;
    assert_eq!(
        peer.finish(operation).await.unwrap().expose_next_cursor(),
        Some("")
    );
    peer.quiet(false).await;
}

#[tokio::test(start_paused = true)]
async fn shared_deadline_spans_both_routes_refresh_and_observed_success_body() {
    let mut peer = Peer::new(true).await;
    let client = ProjectReadClient::new_with_timeout_for_test(peer.auth(), Duration::from_secs(10));
    let operation = start(&client);
    peer.exchange(ONE).await;
    let mut search = peer.get(SEARCH, ONE).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    respond(&mut search, 404, "unread").await;
    let mut list = peer.get(LIST, ONE).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    respond(&mut list, 401, "unread").await;
    let (request, mut refresh) = peer.next().await;
    verify_exchange(&request);
    tokio::time::advance(Duration::from_secs(2)).await;
    token(&mut refresh, TWO).await;
    let mut replay = peer.get(LIST, TWO).await;
    let (tx, observed) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(tx));
    replay.write_all(format!("HTTP/1.1 200 Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{{", PAGE.len()).as_bytes()).await.unwrap();
    guarded(observed).await.unwrap();
    tokio::time::advance(Duration::from_secs(4)).await;
    assert_eq!(peer.finish(operation).await.unwrap_err(), Error::Timeout);
    let _ = replay.write_all(&PAGE.as_bytes()[1..]).await;
    peer.quiet(true).await;
    let reuse = start(&client);
    let mut list = peer.get(LIST, TWO).await;
    respond(&mut list, 200, PAGE).await;
    assert!(peer.finish(reuse).await.is_ok());
    peer.quiet(true).await;
}

#[tokio::test]
async fn rejected_retired_list_evidence_keeps_list_mode() {
    for body in [r#"{"code":"NOT_GONE"}"#, r#"{"code":false}"#, "{"] {
        let mut peer = Peer::new(false).await;
        let client = ProjectReadClient::new(peer.auth());
        let initial = start(&client);
        peer.exchange(ONE).await;
        let mut search = peer.get(SEARCH, ONE).await;
        respond(&mut search, 404, "unread").await;
        let mut list = peer.get(LIST, ONE).await;
        respond(&mut list, 200, PAGE).await;
        assert!(peer.finish(initial).await.is_ok());
        let operation = start(&client);
        let mut list = peer.get(LIST, ONE).await;
        respond(&mut list, 410, body).await;
        assert_eq!(
            peer.finish(operation).await.unwrap_err(),
            Error::HttpStatus { status: 410 }
        );
        peer.quiet(false).await;
        let reuse = start(&client);
        let mut list = peer.get(LIST, ONE).await;
        respond(&mut list, 200, PAGE).await;
        assert!(peer.finish(reuse).await.is_ok());
        peer.quiet(false).await;
    }
}
