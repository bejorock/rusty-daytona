//! Offline cache-state tests; only inert credentials and loopback HTTP are used.
use crate::{Error, ProjectAccessToken, ProjectTokenAuth};
use std::time::{Duration, Instant as WallInstant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
};

const JWT: &str = "synthetic-cache-jwt";
const PROJECT: &str = "synthetic-cache-project";
const WALL_WATCHDOG: Duration = Duration::from_secs(5);

// Keep the paused runtime runnable while sockets are pending. Without this,
// Tokio may jump to the HTTP deadline instead of waiting for loopback I/O.
struct Fixture {
    url: String,
    requests: mpsc::UnboundedReceiver<(Vec<u8>, TcpStream)>,
    server: JoinHandle<()>,
    runnable: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
        self.runnable.abort();
    }
}

impl Fixture {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/cache-prefix", listener.local_addr().unwrap());
        let (tx, requests) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    loop {
                        let mut buf = [0; 4096];
                        let n = socket.read(&mut buf).await.unwrap();
                        assert_ne!(n, 0, "client closed before request");
                        request.extend_from_slice(&buf[..n]);
                        if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = std::str::from_utf8(&request[..end]).unwrap();
                            let length = headers
                                .lines()
                                .filter_map(|line| line.split_once(':'))
                                .find_map(|(name, value)| {
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().unwrap())
                                })
                                .unwrap();
                            if request.len() >= end + 4 + length {
                                let _ = tx.send((request, socket));
                                return;
                            }
                        }
                    }
                });
            }
        });
        let runnable = tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        Self {
            url,
            requests,
            server,
            runnable,
        }
    }

    fn provider(&self) -> ProjectTokenAuth {
        ProjectTokenAuth::new(&self.url, JWT, PROJECT).unwrap()
    }

    async fn next_request(&mut self) -> TcpStream {
        let start = WallInstant::now();
        loop {
            if let Ok((request, socket)) = self.requests.try_recv() {
                assert!(request.starts_with(b"POST /cache-prefix/auth/token HTTP/1.1\r\n"));
                return socket;
            }
            assert!(start.elapsed() < WALL_WATCHDOG, "request watchdog");
            tokio::task::yield_now().await;
        }
    }

    async fn finish<T>(&mut self, task: JoinHandle<T>) -> T {
        let start = WallInstant::now();
        loop {
            assert!(self.requests.try_recv().is_err(), "unexpected exchange");
            if task.is_finished() {
                return task.await.unwrap();
            }
            assert!(start.elapsed() < WALL_WATCHDOG, "completion watchdog");
            tokio::task::yield_now().await;
        }
    }

    async fn quiet(&mut self) {
        for _ in 0..100 {
            tokio::task::yield_now().await;
            assert!(self.requests.try_recv().is_err(), "unexpected exchange");
        }
    }
}

fn get(provider: &ProjectTokenAuth) -> JoinHandle<Result<ProjectAccessToken, Error>> {
    let provider = provider.clone();
    tokio::spawn(async move { provider.get_token().await })
}

fn body(token: &str, ttl: u64) -> String {
    format!(r#"{{"access_token":"{token}","expires_in":{ttl}}}"#)
}

async fn headers(socket: &mut TcpStream, status: u16, length: usize) {
    socket.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
}

async fn respond(socket: &mut TcpStream, status: u16, payload: &str) {
    headers(socket, status, payload.len()).await;
    socket.write_all(payload.as_bytes()).await.unwrap();
}

async fn exchange(
    f: &mut Fixture,
    provider: &ProjectTokenAuth,
    token: &str,
    ttl: u64,
) -> ProjectAccessToken {
    let task = get(provider);
    let mut socket = f.next_request().await;
    respond(&mut socket, 200, &body(token, ttl)).await;
    f.finish(task).await.unwrap()
}

fn assert_token(token: &ProjectAccessToken, expected: &str, url: &str) {
    assert_eq!(token.expose_access_token(), expected);
    let debug = format!("{token:?}");
    for secret in [expected, JWT, PROJECT, url] {
        assert!(!debug.contains(secret));
    }
}

#[tokio::test]
async fn exact_skew_boundary_and_fractional_half_skew() {
    for (ttl, reusable) in [
        (120, Duration::from_secs(90)),
        (3, Duration::from_millis(1500)),
    ] {
        let mut f = Fixture::new().await;
        let provider = f.provider();
        tokio::time::pause();
        let first = exchange(&mut f, &provider, "cache-first", ttl).await;
        tokio::time::advance(reusable).await;
        let task = get(&provider);
        let hit = f.finish(task).await.unwrap();
        assert_token(&hit, first.expose_access_token(), &f.url);
        tokio::time::advance(Duration::from_nanos(1)).await;
        let renewed = exchange(&mut f, &provider, "cache-second", ttl).await;
        assert_token(&renewed, "cache-second", &f.url);
        f.quiet().await;
        tokio::time::resume();
    }
}

#[tokio::test]
async fn ttl_begins_after_complete_body_not_headers() {
    let mut f = Fixture::new().await;
    let provider = f.provider();
    tokio::time::pause();
    let (mut observed, release) = provider.observe_body_for_test();
    let task = get(&provider);
    let mut socket = f.next_request().await;
    let payload = body("body-held-token", 3);
    let split = payload.len() - 1;
    headers(&mut socket, 200, payload.len()).await;
    socket
        .write_all(&payload.as_bytes()[..split])
        .await
        .unwrap();
    let start = WallInstant::now();
    loop {
        match observed.try_recv() {
            Ok(()) => break,
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            Err(err) => panic!("body observation failed: {err}"),
        }
        assert!(start.elapsed() < WALL_WATCHDOG, "body observation watchdog");
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished(), "incomplete response must not commit");
    tokio::time::advance(Duration::from_secs(10)).await;
    release.send(()).unwrap();
    socket
        .write_all(&payload.as_bytes()[split..])
        .await
        .unwrap();
    let initial = f.finish(task).await.unwrap();
    tokio::time::advance(Duration::from_millis(1500)).await;
    let task = get(&provider);
    let hit = f.finish(task).await.unwrap();
    assert_token(&hit, initial.expose_access_token(), &f.url);
    tokio::time::advance(Duration::from_nanos(1)).await;
    let refreshed = exchange(&mut f, &provider, "body-next-token", 3).await;
    assert_token(&refreshed, "body-next-token", &f.url);
    tokio::time::resume();
}

#[tokio::test]
async fn maximum_safe_ttl_cache_hit_does_not_overflow_clock() {
    let mut f = Fixture::new().await;
    let provider = f.provider();
    tokio::time::pause();
    exchange(
        &mut f,
        &provider,
        "maximum-ttl-token",
        9_007_199_254_740_991,
    )
    .await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let task = get(&provider);
    let hit = f.finish(task).await.unwrap();
    assert_token(&hit, "maximum-ttl-token", &f.url);
    f.quiet().await;
    tokio::time::resume();
}

#[tokio::test]
async fn clones_share_single_inflight_exchange_and_cache() {
    let mut f = Fixture::new().await;
    let provider = f.provider();
    let mut tasks = Vec::new();
    for _ in 0..12 {
        tasks.push(get(&provider.clone()));
    }
    let mut socket = f.next_request().await;
    f.quiet().await;
    assert!(tasks.iter().all(|task| !task.is_finished()));
    respond(&mut socket, 200, &body("shared-token", 120)).await;
    for task in tasks {
        let token = f.finish(task).await.unwrap();
        assert_token(&token, "shared-token", &f.url);
    }
    let task = get(&provider);
    let hit = f.finish(task).await.unwrap();
    assert_token(&hit, "shared-token", &f.url);
    let debug = format!("{provider:?}");
    for secret in [JWT, PROJECT, &f.url, "shared-token"] {
        assert!(!debug.contains(secret));
    }
    f.quiet().await;
}

#[tokio::test]
async fn independent_same_input_providers_do_not_share_cache_or_lock() {
    let mut f = Fixture::new().await;
    let first = f.provider();
    let second = f.provider();
    let a = get(&first);
    let mut first_socket = f.next_request().await;
    let b = get(&second);
    let mut second_socket = f.next_request().await;
    assert!(!a.is_finished());
    assert!(!b.is_finished());
    respond(&mut first_socket, 200, &body("provider-a", 120)).await;
    respond(&mut second_socket, 200, &body("provider-b", 120)).await;
    assert_token(&f.finish(a).await.unwrap(), "provider-a", &f.url);
    assert_token(&f.finish(b).await.unwrap(), "provider-b", &f.url);
    let task_a = get(&first);
    let task_b = get(&second);
    assert_token(&f.finish(task_a).await.unwrap(), "provider-a", &f.url);
    assert_token(&f.finish(task_b).await.unwrap(), "provider-b", &f.url);
    f.quiet().await;
}

#[tokio::test]
async fn failed_exchange_never_falls_back_and_next_call_retries() {
    let mut f = Fixture::new().await;
    let provider = f.provider();
    tokio::time::pause();
    exchange(&mut f, &provider, "old-stale-token", 2).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    let task = get(&provider);
    let mut socket = f.next_request().await;
    respond(
        &mut socket,
        200,
        r#"{"access_token":"bad-body-secret","expires_in":0}"#,
    )
    .await;
    let error = f.finish(task).await.unwrap_err();
    assert_eq!(error, Error::InvalidResponse);
    let text = format!("{error:?} {error}");
    for secret in [JWT, PROJECT, &f.url, "old-stale-token", "bad-body-secret"] {
        assert!(!text.contains(secret));
    }
    let token = exchange(&mut f, &provider, "after-error-token", 2).await;
    assert_token(&token, "after-error-token", &f.url);
    f.quiet().await;
    tokio::time::resume();
}

#[tokio::test]
async fn cancellation_after_wire_progress_releases_lock_and_allows_retry() {
    let mut f = Fixture::new().await;
    let provider = f.provider();
    tokio::time::pause();
    exchange(&mut f, &provider, "before-cancel", 2).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    let task = get(&provider);
    let mut held = f.next_request().await;
    let payload = body("cancelled-token", 120);
    headers(&mut held, 200, payload.len()).await;
    held.write_all(&payload.as_bytes()[..1]).await.unwrap();
    f.quiet().await;
    assert!(!task.is_finished());
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let token = exchange(&mut f, &provider, "after-cancel", 120).await;
    assert_token(&token, "after-cancel", &f.url);
    f.quiet().await;
    tokio::time::resume();
}

#[tokio::test]
async fn queued_caller_gets_its_own_network_timeout() {
    use std::future::Future;

    let mut f = Fixture::new().await;
    let provider =
        ProjectTokenAuth::new_with_timeout_for_test(&f.url, JWT, PROJECT, Duration::from_secs(5))
            .unwrap();
    tokio::time::pause();
    let (mut observed, release) = provider.observe_body_for_test();
    let first = get(&provider);
    let mut held = f.next_request().await;
    let payload = body("held-token", 120);
    headers(&mut held, 200, payload.len()).await;
    held.write_all(&payload.as_bytes()[..1]).await.unwrap();
    let start = WallInstant::now();
    loop {
        match observed.try_recv() {
            Ok(()) => break,
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            Err(err) => panic!("body observation failed: {err}"),
        }
        assert!(start.elapsed() < WALL_WATCHDOG, "body observation watchdog");
        tokio::task::yield_now().await;
    }
    // Explicitly poll the second future once while the first holds the mutex.
    let (queued_tx, mut queued_rx) = tokio::sync::oneshot::channel();
    let cloned = provider.clone();
    let second = tokio::spawn(async move {
        let mut future = Box::pin(cloned.get_token());
        let mut queued_tx = Some(queued_tx);
        std::future::poll_fn(|cx| {
            let result = future.as_mut().poll(cx);
            if result.is_pending() {
                if let Some(tx) = queued_tx.take() {
                    let _ = tx.send(());
                }
            }
            result
        })
        .await
    });
    let start = WallInstant::now();
    loop {
        match queued_rx.try_recv() {
            Ok(()) => break,
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            Err(err) => panic!("queue observation failed: {err}"),
        }
        assert!(
            start.elapsed() < WALL_WATCHDOG,
            "queue observation watchdog"
        );
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(6)).await;
    assert!(!second.is_finished());
    release.send(()).unwrap();
    // First request's network deadline elapsed; releasing the barrier lets it fail.
    let mut next = f.next_request().await;
    assert!(matches!(first.await.unwrap(), Err(Error::Timeout)));
    let second_payload = body("queue-success", 120);
    headers(&mut next, 200, second_payload.len()).await;
    // The waiting exchange has almost a full fresh budget despite six seconds queued.
    tokio::time::advance(Duration::from_secs(4)).await;
    next.write_all(second_payload.as_bytes()).await.unwrap();
    assert_token(&f.finish(second).await.unwrap(), "queue-success", &f.url);
    f.quiet().await;
    tokio::time::resume();
}

// Forced refresh can fail while a valid old entry is still fresh. A plain get
// after the failure proves the old entry was retained, without stale fallback
// being returned from the failed refresh itself.
#[tokio::test]
async fn failed_refresh_preserves_fresh_old_cache_without_fallback() {
    let mut f = Fixture::new().await;
    let provider = f.provider();
    let old = exchange(&mut f, &provider, "old-refresh-token", 120).await;
    let clone = provider.clone();
    let failed = old.clone();
    let task = tokio::spawn(async move { clone.refresh_after_unauthorized(&failed).await });
    let mut socket = f.next_request().await;
    respond(&mut socket, 503, "synthetic-server-secret").await;
    let error = f.finish(task).await.unwrap_err();
    assert!(matches!(error, Error::HttpStatus { status: 503 }));
    let text = format!("{error:?} {error}");
    for secret in [
        JWT,
        PROJECT,
        &f.url,
        "old-refresh-token",
        "synthetic-server-secret",
    ] {
        assert!(!text.contains(secret));
    }
    let task = get(&provider);
    let hit = f.finish(task).await.unwrap();
    assert_token(&hit, "old-refresh-token", &f.url);
    let clone = provider.clone();
    let task = tokio::spawn(async move { clone.refresh_after_unauthorized(&old).await });
    let mut socket = f.next_request().await;
    respond(&mut socket, 200, &body("refresh-retry-token", 120)).await;
    let fresh = f.finish(task).await.unwrap().unwrap();
    assert_token(&fresh, "refresh-retry-token", &f.url);
    f.quiet().await;
}

#[tokio::test]
async fn cancelled_refresh_keeps_old_cache_and_later_refresh_retries() {
    let mut f = Fixture::new().await;
    let provider = f.provider();
    let old = exchange(&mut f, &provider, "prior-refresh-token", 120).await;
    let clone = provider.clone();
    let failed = old.clone();
    let task = tokio::spawn(async move { clone.refresh_after_unauthorized(&failed).await });
    let mut socket = f.next_request().await;
    let payload = body("cancelled-refresh-token", 120);
    headers(&mut socket, 200, payload.len()).await;
    socket.write_all(&payload.as_bytes()[..1]).await.unwrap();
    f.quiet().await;
    assert!(!task.is_finished());
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let task = get(&provider);
    assert_token(
        &f.finish(task).await.unwrap(),
        "prior-refresh-token",
        &f.url,
    );
    let clone = provider.clone();
    let task = tokio::spawn(async move { clone.refresh_after_unauthorized(&old).await });
    let mut socket = f.next_request().await;
    respond(&mut socket, 200, &body("post-cancel-refresh", 120)).await;
    let fresh = f.finish(task).await.unwrap().unwrap();
    assert_token(&fresh, "post-cancel-refresh", &f.url);
    f.quiet().await;
}

#[tokio::test]
async fn waiting_clone_can_exchange_after_first_exchange_fails() {
    let mut f = Fixture::new().await;
    let provider = f.provider();
    let first = get(&provider);
    let mut held = f.next_request().await;
    let second = get(&provider);
    f.quiet().await;
    assert!(!second.is_finished());
    respond(&mut held, 200, "not-json").await;
    // A waiter may acquire the lock immediately after the first fails, so
    // observe its request before joining either operation.
    let mut next = f.next_request().await;
    respond(&mut next, 200, &body("waiter-success", 120)).await;
    assert_eq!(f.finish(first).await.unwrap_err(), Error::InvalidResponse);
    assert_token(&f.finish(second).await.unwrap(), "waiter-success", &f.url);
    f.quiet().await;
}
