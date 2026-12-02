//! Loopback-only coverage of project-token volume lookup.
//! Fixtures use synthetic credentials and retain the listener for no-extra checks.
use crate::{Error, ProjectReadClient, ProjectTokenAuth, VolumeSummary};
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

const JWT: &str = "synthetic-catalog-jwt";
const PROJECT: &str = "synthetic-catalog-project";
const ONE: &str = "synthetic-catalog-one";
const TWO: &str = "synthetic-catalog-two";
const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);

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
const VOLUME: &str = r#"{"id":"returned-id","name":"alias-result","status":"future-status","type":"future-type","created_at":"2024-02-29T12:00:00Z","updated_at":"2020-01-02T03:04:05.123Z","extra":{"discarded":true}}"#;

fn start(
    c: &ProjectReadClient,
    reference: &'static str,
    id_only: bool,
) -> JoinHandle<Result<VolumeSummary, Error>> {
    let c = c.clone();
    tokio::spawn(async move {
        if id_only {
            c.get_volume_by_id(reference).await
        } else {
            c.get_volume(reference).await
        }
    })
}

#[tokio::test]
async fn exact_routes_headers_and_partial_projection() {
    let mut peer = Peer::new(false).await;
    let c = ProjectReadClient::new(peer.auth());
    let first = start(&c, " 名 /+% ", false);
    peer.exchange(ONE).await;
    let mut get = peer
        .get("/proxy/v2/volumes/%20%E5%90%8D%20%2F%2B%25%20", ONE)
        .await;
    respond(&mut get, 200, VOLUME).await;
    let volume = peer.finish(first).await.unwrap();
    assert_eq!(volume.expose_id(), "returned-id");
    assert_eq!(volume.expose_name(), "alias-result");
    assert_eq!(volume.expose_status(), "future-status");
    assert_eq!(volume.expose_volume_type(), "future-type");
    assert_eq!(volume.expose_created_at(), "2024-02-29T12:00:00Z");
    assert_eq!(volume.expose_updated_at(), "2020-01-02T03:04:05.123Z");
    assert!(!format!("{volume:?}").contains("returned-id"));

    let second = start(&c, "名/+%", true);
    let mut get = peer
        .get("/proxy/v2/volumes/%E5%90%8D%2F%2B%25?id_only=true", ONE)
        .await;
    respond(&mut get, 200, VOLUME).await;
    assert_eq!(
        peer.finish(second).await.unwrap().expose_id(),
        "returned-id"
    );

    let search = start(&c, "search", false);
    let mut get = peer.get("/proxy/v2/volumes/search", ONE).await;
    respond(&mut get, 200, VOLUME).await;
    assert!(peer.finish(search).await.is_ok());
    peer.quiet(false).await;
}

#[tokio::test]
async fn invalid_references_precede_exchange_and_statuses_do_not_create() {
    let mut peer = Peer::new(false).await;
    let c = ProjectReadClient::new(peer.auth());
    for reference in ["", " \t\n", "\u{2003}", ".", ".."] {
        assert_eq!(
            c.get_volume(reference).await.unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(
            c.get_volume_by_id(reference).await.unwrap_err(),
            Error::InvalidConfig
        );
    }
    peer.quiet(false).await;
    for status in [404, 409] {
        let operation = start(&c, "missing-alias", false);
        if status == 404 {
            peer.exchange(ONE).await;
        }
        let mut get = peer.get("/proxy/v2/volumes/missing-alias", ONE).await;
        // An incomplete body verifies the status is returned without consuming it.
        get.write_all(
            format!("HTTP/1.1 {status} Test\r\nContent-Length: 9999\r\n\r\nx").as_bytes(),
        )
        .await
        .unwrap();
        assert_eq!(
            peer.finish(operation).await.unwrap_err(),
            Error::HttpStatus { status }
        );
        peer.quiet(false).await;
    }
}

#[tokio::test]
async fn id_only_refresh_replays_identical_get_once_then_second_401_is_terminal() {
    let mut peer = Peer::new(false).await;
    let c = ProjectReadClient::new(peer.auth());
    let operation = start(&c, "name/id", true);
    peer.exchange(ONE).await;
    let route = "/proxy/v2/volumes/name%2Fid?id_only=true";
    let (first, mut socket) = peer.next().await;
    verify_get(&first, route, ONE);
    socket
        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9999\r\n\r\nx")
        .await
        .unwrap();
    peer.exchange(TWO).await;
    let (replay, mut socket) = peer.next().await;
    verify_get(&replay, route, TWO);
    assert_eq!(first.line, replay.line);
    let mut first_headers = first.headers.clone();
    let mut replay_headers = replay.headers.clone();
    first_headers.remove("authorization");
    replay_headers.remove("authorization");
    assert_eq!(first_headers, replay_headers);
    respond(&mut socket, 401, "unread").await;
    let error = peer.finish(operation).await.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 401 });
    for secret in [JWT, PROJECT, ONE, TWO, peer.url.as_str(), "name/id"] {
        assert!(!format!("{error:?} {error} {c:?}").contains(secret));
    }
    peer.quiet(false).await;
}

#[tokio::test]
async fn malformed_success_is_rejected_through_public_method() {
    let mut peer = Peer::new(false).await;
    let c = ProjectReadClient::new(peer.auth());
    let operation = start(&c, "alias", false);
    peer.exchange(ONE).await;
    let mut get = peer.get("/proxy/v2/volumes/alias", ONE).await;
    respond(&mut get, 200, r#"{"id":"x","id":"y"}"#).await;
    assert_eq!(
        peer.finish(operation).await.unwrap_err(),
        Error::InvalidResponse
    );
    peer.quiet(false).await;
}

#[tokio::test(start_paused = true)]
async fn projection_at_deadline_is_timeout() {
    let mut peer = Peer::new(true).await;
    let c = ProjectReadClient::new_with_timeout_for_test(peer.auth(), Duration::from_secs(10));
    let (tx, projected) = tokio::sync::oneshot::channel();
    crate::project_read_client::PROJECTION_COMPLETE_OBSERVER.with(|slot| {
        *slot.borrow_mut() = Some((tx, Duration::from_secs(10)));
    });
    let operation = start(&c, "alias", false);
    peer.exchange(ONE).await;
    let mut get = peer.get("/proxy/v2/volumes/alias", ONE).await;
    respond(&mut get, 200, VOLUME).await;
    guarded(projected).await.unwrap();
    assert_eq!(peer.finish(operation).await.unwrap_err(), Error::Timeout);
    peer.quiet(true).await;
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
