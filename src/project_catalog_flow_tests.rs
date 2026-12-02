//! Actual loopback traffic for project catalog auth, fallback and deadline flows.
//! Fixtures use synthetic credentials and retain the listener for no-extra checks.
use crate::{Error, ListImagesOptions, ProjectReadClient, ProjectTokenAuth};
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
const THREE: &str = "synthetic-catalog-three";
const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const PAGE: &str = r#"{"images":[],"next_cursor":""}"#;
const SEARCH: &str = "/proxy/v2/images/search?cursor=%E5%90%8D+%2F%3F&limit=2&anonymous=false";
const LIST: &str = "/proxy/v2/images?cursor=%E5%90%8D+%2F%3F&limit=2&anonymous=false";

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
fn options() -> ListImagesOptions<'static> {
    ListImagesOptions {
        cursor: Some("名 /?"),
        limit: Some(2),
        ..Default::default()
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
fn start(c: &ProjectReadClient) -> JoinHandle<Result<crate::ImageSearchPage, Error>> {
    let c = c.clone();
    tokio::spawn(async move { c.list_images(options()).await })
}

#[tokio::test]
async fn each_route_gets_one_refresh_and_qualifying_replay_changes_route() {
    let mut peer = Peer::new(false).await;
    let c = ProjectReadClient::new(peer.auth());
    let operation = start(&c);
    peer.exchange(ONE).await;
    let mut first = peer.get(SEARCH, ONE).await;
    // Retain an incomplete 401 body; the refresh must not wait for it.
    first
        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9999\r\n\r\nx")
        .await
        .unwrap();
    peer.exchange(TWO).await;
    let mut replay = peer.get(SEARCH, TWO).await;
    respond(&mut replay, 501, r#"{"code":"SEARCH_NOT_CONFIGURED"}"#).await;
    let mut fallback = peer.get(LIST, TWO).await;
    fallback
        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9999\r\n\r\nx")
        .await
        .unwrap();
    peer.exchange(THREE).await;
    let mut final_get = peer.get(LIST, THREE).await;
    respond(&mut final_get, 200, PAGE).await;
    let page = peer.finish(operation).await.unwrap();
    assert_eq!(page.expose_items().len(), 0);
    assert_eq!(page.expose_next_cursor(), Some(""));
    peer.quiet(false).await;
}

#[tokio::test]
async fn final_401_same_token_and_exchange_failure_never_fallback() {
    for case in 0..3 {
        let mut peer = Peer::new(false).await;
        let c = ProjectReadClient::new(peer.auth());
        let operation = start(&c);
        peer.exchange(ONE).await;
        let mut first = peer.get(SEARCH, ONE).await;
        respond(&mut first, 401, "unread").await;
        let (request, mut refresh) = peer.next().await;
        verify_exchange(&request);
        match case {
            0 => token(&mut refresh, ONE).await,
            1 => {
                token(&mut refresh, TWO).await;
                let mut retry = peer.get(SEARCH, TWO).await;
                respond(&mut retry, 401, r#"{"code":"SEARCH_NOT_CONFIGURED"}"#).await;
            }
            _ => respond(&mut refresh, 501, r#"{"code":"SEARCH_NOT_CONFIGURED"}"#).await,
        }
        let error = peer.finish(operation).await.unwrap_err();
        assert_eq!(
            error,
            Error::HttpStatus {
                status: if case == 2 { 501 } else { 401 }
            }
        );
        for secret in [
            JWT,
            PROJECT,
            ONE,
            TWO,
            peer.url.as_str(),
            "SEARCH_NOT_CONFIGURED",
        ] {
            assert!(!format!("{error:?} {error} {c:?}").contains(secret));
        }
        peer.quiet(false).await;
    }
}

#[tokio::test]
async fn competing_refresh_cached_token_replays_without_extra_exchange() {
    let mut peer = Peer::new(false).await;
    let auth = peer.auth();
    let c = ProjectReadClient::new(auth.clone());
    let operation = start(&c);
    peer.exchange(ONE).await;
    let mut first = peer.get(SEARCH, ONE).await;
    let original = auth.get_token().await.unwrap();
    let refresh_auth = auth.clone();
    let refresh =
        tokio::spawn(async move { refresh_auth.refresh_after_unauthorized(&original).await });
    peer.exchange(TWO).await;
    assert_eq!(
        peer.finish(refresh)
            .await
            .unwrap()
            .unwrap()
            .expose_access_token(),
        TWO
    );
    respond(&mut first, 401, "unread").await;
    let mut replay = peer.get(SEARCH, TWO).await;
    respond(&mut replay, 200, PAGE).await;
    assert!(peer.finish(operation).await.is_ok());
    peer.quiet(false).await;
}

#[tokio::test(start_paused = true)]
async fn code_body_collection_spends_same_deadline_and_no_fallback_after_timeout() {
    let mut peer = Peer::new(true).await;
    let c = ProjectReadClient::new_with_timeout_for_test(peer.auth(), Duration::from_secs(10));
    let operation = start(&c);
    let (request, mut exchange) = peer.next().await;
    verify_exchange(&request);
    tokio::time::advance(Duration::from_secs(3)).await;
    token(&mut exchange, ONE).await;
    let mut search = peer.get(SEARCH, ONE).await;
    tokio::time::advance(Duration::from_secs(3)).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(tx));
    search
        .write_all(
            b"HTTP/1.1 501 Test\r\nContent-Type: application/json\r\nContent-Length: 32\r\n\r\n{",
        )
        .await
        .unwrap();
    guarded(rx).await.unwrap(); // The actual code response body entered the shared collector.
    tokio::time::advance(Duration::from_secs(4)).await;
    assert_eq!(peer.finish(operation).await.unwrap_err(), Error::Timeout);
    let _ = search
        .write_all(b"\"code\":\"SEARCH_NOT_CONFIGURED\"}")
        .await;
    peer.quiet(true).await;
    // Timeout before qualifying evidence leaves search mode intact and cached token usable.
    let reuse = start(&c);
    let mut search = peer.get(SEARCH, ONE).await;
    respond(&mut search, 200, PAGE).await;
    assert!(peer.finish(reuse).await.is_ok());
    peer.quiet(true).await;
}

#[tokio::test(start_paused = true)]
async fn fallback_refresh_and_success_body_spend_original_deadline() {
    let mut peer = Peer::new(true).await;
    let c = ProjectReadClient::new_with_timeout_for_test(peer.auth(), Duration::from_secs(10));
    let operation = start(&c);
    peer.exchange(ONE).await;
    let mut search = peer.get(SEARCH, ONE).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    respond(&mut search, 404, "unread").await;
    let mut fallback = peer.get(LIST, ONE).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    respond(&mut fallback, 401, "unread").await;
    let (request, mut refresh) = peer.next().await;
    verify_exchange(&request);
    tokio::time::advance(Duration::from_secs(2)).await;
    token(&mut refresh, TWO).await;
    let mut replay = peer.get(LIST, TWO).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(tx));
    replay.write_all(format!("HTTP/1.1 200 Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{{", PAGE.len()).as_bytes()).await.unwrap();
    guarded(rx).await.unwrap();
    tokio::time::advance(Duration::from_secs(4)).await;
    assert_eq!(peer.finish(operation).await.unwrap_err(), Error::Timeout);
    let _ = replay.write_all(&PAGE.as_bytes()[1..]).await;
    peer.quiet(true).await;
    let reuse = start(&c);
    let mut remembered = peer.get(LIST, TWO).await;
    respond(&mut remembered, 200, PAGE).await;
    assert!(peer.finish(reuse).await.is_ok());
    peer.quiet(true).await;
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_fallback_refresh_stops_replay_but_keeps_mode() {
    let mut peer = Peer::new(true).await;
    let auth = peer.auth();
    let c = ProjectReadClient::new_with_timeout_for_test(auth.clone(), Duration::from_secs(10));
    let operation = start(&c);
    peer.exchange(ONE).await;
    let mut search = peer.get(SEARCH, ONE).await;
    respond(&mut search, 404, "unread").await;
    let mut fallback = peer.get(LIST, ONE).await;
    let (observed, release) = auth.observe_body_for_test();
    respond(&mut fallback, 401, "unread").await;
    let (request, mut refresh) = peer.next().await;
    verify_exchange(&request);
    token(&mut refresh, TWO).await;
    guarded(observed).await.unwrap(); // Actual refresh response chunk under provider lock.
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    let _ = release.send(());
    peer.quiet(true).await;
    let reuse = start(&c);
    let mut list = peer.get(LIST, ONE).await;
    respond(&mut list, 200, PAGE).await;
    assert!(peer.finish(reuse).await.is_ok());
    peer.quiet(true).await;
}

#[tokio::test]
async fn fallback_second_401_is_final_and_transition_persists() {
    let mut peer = Peer::new(false).await;
    let c = ProjectReadClient::new(peer.auth());
    let operation = start(&c);
    peer.exchange(ONE).await;
    let mut search = peer.get(SEARCH, ONE).await;
    respond(&mut search, 404, "unread").await;
    let mut list = peer.get(LIST, ONE).await;
    respond(&mut list, 401, "unread").await;
    peer.exchange(TWO).await;
    let mut replay = peer.get(LIST, TWO).await;
    respond(&mut replay, 401, r#"{"code":"GONE"}"#).await;
    assert_eq!(
        peer.finish(operation).await.unwrap_err(),
        Error::HttpStatus { status: 401 }
    );
    peer.quiet(false).await;
    let reuse = start(&c.clone());
    let mut list = peer.get(LIST, TWO).await;
    respond(&mut list, 200, PAGE).await;
    assert!(peer.finish(reuse).await.is_ok());
    peer.quiet(false).await;
}

#[tokio::test(start_paused = true)]
async fn remembered_list_code_body_timeout_does_not_flip_and_projection_tie_times_out() {
    let mut peer = Peer::new(true).await;
    let c = ProjectReadClient::new_with_timeout_for_test(peer.auth(), Duration::from_secs(10));
    let initial = start(&c);
    peer.exchange(ONE).await;
    let mut search = peer.get(SEARCH, ONE).await;
    respond(&mut search, 404, "unread").await;
    let mut list = peer.get(LIST, ONE).await;
    respond(&mut list, 200, PAGE).await;
    assert!(peer.finish(initial).await.is_ok());

    let operation = start(&c);
    let mut list = peer.get(LIST, ONE).await;
    tokio::time::advance(Duration::from_secs(6)).await;
    let (tx, observed) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(tx));
    list.write_all(
        b"HTTP/1.1 410 Test\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{",
    )
    .await
    .unwrap();
    guarded(observed).await.unwrap();
    tokio::time::advance(Duration::from_secs(4)).await;
    assert_eq!(peer.finish(operation).await.unwrap_err(), Error::Timeout);
    let _ = list.write_all(b"\"code\":\"GONE\"}").await;
    peer.quiet(true).await;

    let (tx, projected) = tokio::sync::oneshot::channel();
    crate::project_read_client::PROJECTION_COMPLETE_OBSERVER.with(|slot| {
        *slot.borrow_mut() = Some((tx, Duration::from_secs(10)));
    });
    let reuse = start(&c);
    let mut list = peer.get(LIST, ONE).await;
    respond(&mut list, 200, PAGE).await;
    guarded(projected).await.unwrap();
    assert_eq!(peer.finish(reuse).await.unwrap_err(), Error::Timeout);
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

#[tokio::test(start_paused = true)]
async fn cancel_observed_code_body_never_starts_fallback_and_clone_reuses_token() {
    let mut peer = Peer::new(true).await;
    let c = ProjectReadClient::new_with_timeout_for_test(peer.auth(), Duration::from_secs(10));
    let operation = start(&c);
    peer.exchange(ONE).await;
    let mut search = peer.get(SEARCH, ONE).await;
    let (tx, observed) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(tx));
    search
        .write_all(
            b"HTTP/1.1 501 Test\r\nContent-Type: application/json\r\nContent-Length: 32\r\n\r\n{",
        )
        .await
        .unwrap();
    guarded(observed).await.unwrap();
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    let _ = search
        .write_all(b"\"code\":\"SEARCH_NOT_CONFIGURED\"}")
        .await;
    peer.quiet(true).await;
    let reuse = start(&c.clone());
    let mut search = peer.get(SEARCH, ONE).await;
    respond(&mut search, 200, PAGE).await;
    assert!(peer.finish(reuse).await.is_ok());
    peer.quiet(true).await;
}

#[tokio::test(start_paused = true)]
async fn queued_provider_lock_counts_against_catalog_deadline() {
    use std::{
        future::{poll_fn, Future},
        task::Poll,
    };
    let mut peer = Peer::new(true).await;
    let auth = peer.auth();
    let (observed, release) = auth.observe_body_for_test();
    let other = auth.clone();
    let holder = tokio::spawn(async move { other.get_token().await });
    peer.exchange(ONE).await;
    guarded(observed).await.unwrap();
    let c = ProjectReadClient::new_with_timeout_for_test(auth, Duration::from_secs(10));
    let mut operation = Box::pin(c.list_images(options()));
    let pending = poll_fn(|cx| Poll::Ready(operation.as_mut().poll(cx))).await;
    assert!(
        pending.is_pending(),
        "catalog request must queue behind the actual provider lock"
    );
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(operation.await.unwrap_err(), Error::Timeout);
    peer.quiet(true).await;
    release.send(()).unwrap();
    assert!(peer.finish(holder).await.is_ok());
    let reuse = start(&c);
    let mut search = peer.get(SEARCH, ONE).await;
    respond(&mut search, 200, PAGE).await;
    assert!(peer.finish(reuse).await.is_ok());
    peer.quiet(true).await;
}

#[tokio::test]
async fn independent_providers_concurrently_isolate_prefixes_credentials_and_caches() {
    const JWT_A: &str = "synthetic-isolation-jwt-alpha";
    const JWT_B: &str = "synthetic-isolation-jwt-beta";
    const PROJECT_A: &str = "synthetic-isolation-project-alpha";
    const PROJECT_B: &str = "synthetic-isolation-project-beta";
    const TOKEN_A: &str = "synthetic-isolation-token-alpha";
    const TOKEN_B: &str = "synthetic-isolation-token-beta";
    const SEARCH_A: &str =
        "/alpha/v2/images/search?cursor=%E5%90%8D+%2F%3F&limit=2&anonymous=false";
    const SEARCH_B: &str = "/beta/v2/images/search?cursor=%E5%90%8D+%2F%3F&limit=2&anonymous=false";
    const LIST_A: &str = "/alpha/v2/images?cursor=%E5%90%8D+%2F%3F&limit=2&anonymous=false";

    let mut a = Peer::with_prefix(false, "/alpha/v2///").await;
    let mut b = Peer::with_prefix(false, "/beta/v2///").await;
    let auth_a = ProjectTokenAuth::new(&a.url, JWT_A, PROJECT_A).unwrap();
    let auth_b = ProjectTokenAuth::new(&b.url, JWT_B, PROJECT_B).unwrap();
    let client_a = ProjectReadClient::new(auth_a);
    let client_b = ProjectReadClient::new(auth_b);
    // Constructors do not perform I/O; both actual exchanges are then held
    // simultaneously before either provider receives its own token.
    a.quiet(false).await;
    b.quiet(false).await;
    let operation_a = start(&client_a);
    let operation_b = start(&client_b);
    let (exchange_a, mut socket_a) = a.next().await;
    let (exchange_b, mut socket_b) = b.next().await;
    verify_exchange_for(&exchange_a, "/alpha/v2", JWT_A, PROJECT_A);
    verify_exchange_for(&exchange_b, "/beta/v2", JWT_B, PROJECT_B);
    token(&mut socket_b, TOKEN_B).await;
    token(&mut socket_a, TOKEN_A).await;
    let mut search_a = a.get(SEARCH_A, TOKEN_A).await;
    let mut search_b = b.get(SEARCH_B, TOKEN_B).await;
    // A's search transition must not affect B, including subsequent requests.
    respond(&mut search_a, 404, "unread").await;
    respond(&mut search_b, 200, PAGE).await;
    let mut fallback_a = a.get(LIST_A, TOKEN_A).await;
    respond(&mut fallback_a, 200, PAGE).await;
    assert!(a.finish(operation_a).await.is_ok());
    assert!(b.finish(operation_b).await.is_ok());
    a.quiet(false).await;
    b.quiet(false).await;

    // Both cached tokens are reused, and independently remembered image modes
    // produce different routes even with both calls in flight together.
    let reuse_a = start(&client_a);
    let reuse_b = start(&client_b);
    let mut list_a = a.get(LIST_A, TOKEN_A).await;
    let mut search_b = b.get(SEARCH_B, TOKEN_B).await;
    respond(&mut search_b, 200, PAGE).await;
    respond(&mut list_a, 200, PAGE).await;
    assert!(a.finish(reuse_a).await.is_ok());
    assert!(b.finish(reuse_b).await.is_ok());
    a.quiet(false).await;
    b.quiet(false).await;
}
