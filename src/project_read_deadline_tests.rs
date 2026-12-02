//! Cumulative deadlines and cancellation, using inert loopback traffic only.
//! The runnable task suppresses Tokio's idle auto-advance; every advance below
//! follows an observed real network/lock phase, not a guessed scheduling delay.
use crate::{Error, ProjectReadClient, ProjectTokenAuth};
use std::{
    future::{poll_fn, Future},
    task::Poll,
    time::{Duration, Instant as WallInstant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const JWT: &str = "inert-deadline-jwt";
const BUDGET: &str =
    r#"{"created_at":null,"updated_at":null,"monthly_limit_cents":null,"period_start_date":null}"#;

async fn guarded<T>(future: impl Future<Output = T>) -> T {
    let (stop, stopped) = std::sync::mpsc::channel();
    let (fired, alarm) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        if stopped.recv_timeout(WATCHDOG).is_err() {
            let _ = fired.send(());
        }
    });
    let result = tokio::select! { value = future => Some(value), _ = alarm => None };
    let _ = stop.send(());
    thread.join().unwrap();
    result.expect("fixture watchdog expired")
}

struct Fixture {
    url: String,
    requests: mpsc::UnboundedReceiver<(String, TcpStream)>,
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
        let url = format!("http://{}/deadline-prefix", listener.local_addr().unwrap());
        let (tx, requests) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut bytes = Vec::new();
                    loop {
                        let mut chunk = [0; 4096];
                        let n = stream.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        bytes.extend_from_slice(&chunk[..n]);
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = std::str::from_utf8(&bytes[..end]).unwrap();
                            let length = head
                                .lines()
                                .filter_map(|l| l.split_once(':'))
                                .find_map(|(n, v)| {
                                    n.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            if bytes.len() >= end + 4 + length {
                                let _ = tx.send((String::from_utf8(bytes).unwrap(), stream));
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
    fn auth(&self) -> ProjectTokenAuth {
        ProjectTokenAuth::new(&self.url, JWT, "inert-project").unwrap()
    }
    async fn next(&mut self, route: &str, bearer: &str) -> TcpStream {
        let start = WallInstant::now();
        loop {
            if let Ok((request, stream)) = self.requests.try_recv() {
                assert_eq!(request.lines().next().unwrap(), route);
                assert!(request
                    .to_ascii_lowercase()
                    .contains(&format!("authorization: bearer {bearer}\r\n")));
                return stream;
            }
            assert!(start.elapsed() < WATCHDOG, "request watchdog: {route}");
            tokio::task::yield_now().await;
        }
    }
    async fn finish<T>(&mut self, task: JoinHandle<T>) -> T {
        let start = WallInstant::now();
        loop {
            assert!(
                self.requests.try_recv().is_err(),
                "unexpected follow-up request"
            );
            if task.is_finished() {
                return task.await.unwrap();
            }
            assert!(start.elapsed() < WATCHDOG, "completion watchdog");
            tokio::task::yield_now().await;
        }
    }
    async fn quiet(&mut self) {
        for _ in 0..200 {
            tokio::task::yield_now().await;
            assert!(
                self.requests.try_recv().is_err(),
                "unexpected follow-up request"
            );
        }
    }
}
async fn reply(stream: &mut TcpStream, status: u16, body: &str) {
    let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let _ = stream.write_all(response.as_bytes()).await;
}
fn token(text: &str) -> String {
    format!(r#"{{"access_token":"{text}","expires_in":3600}}"#)
}
fn client(auth: &ProjectTokenAuth) -> ProjectReadClient {
    ProjectReadClient::new_with_timeout_for_test(auth.clone(), Duration::from_secs(10))
}
fn read(client: &ProjectReadClient) -> JoinHandle<Result<crate::ProjectBudget, Error>> {
    let client = client.clone();
    tokio::spawn(async move { client.get_project_budget().await })
}
async fn initial(
    f: &mut Fixture,
    c: &ProjectReadClient,
) -> JoinHandle<Result<crate::ProjectBudget, Error>> {
    let task = read(c);
    let mut exchange = f
        .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
        .await;
    reply(&mut exchange, 200, &token("project-one")).await;
    task
}
async fn successful_reuse(f: &mut Fixture, c: &ProjectReadClient, expected: &str) {
    let task = read(c);
    let mut get = f
        .next("GET /deadline-prefix/usage/budget HTTP/1.1", expected)
        .await;
    reply(&mut get, 200, BUDGET).await;
    assert!(f.finish(task).await.is_ok());
    f.quiet().await;
}

#[tokio::test(start_paused = true)]
async fn queued_provider_lock_is_in_budget_and_clone_survives_timeout() {
    let mut f = Fixture::new().await;
    let auth = f.auth();
    let (observed, release) = auth.observe_body_for_test();
    let other = auth.clone();
    let holder = tokio::spawn(async move { other.get_token().await });
    let mut exchange = f
        .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
        .await;
    reply(&mut exchange, 200, &token("project-one")).await;
    guarded(observed).await.unwrap(); // Actual body read while holding the provider mutex.
    let c = client(&auth);
    let mut operation = Box::pin(c.get_project_budget());
    let pending = poll_fn(|cx| Poll::Ready(operation.as_mut().poll(cx))).await;
    assert!(
        pending.is_pending(),
        "operation must first queue behind the lock"
    );
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(matches!(operation.await, Err(Error::Timeout)));
    f.quiet().await;
    release.send(()).unwrap();
    assert!(f.finish(holder).await.is_ok());
    successful_reuse(&mut f, &c.clone(), "project-one").await;
}

#[tokio::test(start_paused = true)]
async fn exchange_get_and_refresh_share_deadline() {
    let mut f = Fixture::new().await;
    let auth = f.auth();
    let c = client(&auth);
    let task = read(&c);
    let mut exchange = f
        .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
        .await;
    tokio::time::advance(Duration::from_secs(3)).await;
    reply(&mut exchange, 200, &token("project-one")).await;
    let mut get = f
        .next("GET /deadline-prefix/usage/budget HTTP/1.1", "project-one")
        .await;
    tokio::time::advance(Duration::from_secs(3)).await;
    reply(&mut get, 401, "unread").await;
    let mut refresh = f
        .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
        .await;
    tokio::time::advance(Duration::from_secs(4)).await;
    reply(&mut refresh, 200, &token("project-two")).await;
    assert!(matches!(f.finish(task).await, Err(Error::Timeout)));
    f.quiet().await; // In particular no retry GET.
    successful_reuse(&mut f, &c.clone(), "project-one").await;
}

#[tokio::test(start_paused = true)]
async fn ready_refresh_at_deadline_cannot_start_retry() {
    let mut f = Fixture::new().await;
    let auth = f.auth();
    let c = client(&auth);
    let (observed, ready) = tokio::sync::oneshot::channel();
    let (release, barrier) = tokio::sync::oneshot::channel();
    crate::project_read_client::REFRESH_READY_BARRIER
        .with(|slot| *slot.borrow_mut() = Some((observed, barrier)));

    // The operation is manually polled, so neither advancing the clock nor
    // releasing the barrier can schedule it before both conditions hold.
    let mut operation = Box::pin(c.get_project_budget());
    let pending = poll_fn(|cx| Poll::Ready(operation.as_mut().poll(cx))).await;
    assert!(pending.is_pending());
    let exchange_request = poll_fn(|cx| {
        let result = operation.as_mut().poll(cx);
        assert!(result.is_pending(), "operation finished before exchange");
        match f.requests.try_recv() {
            Ok(request) => Poll::Ready(request),
            Err(_) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    });
    let (request, mut exchange) = guarded(exchange_request).await;
    assert_eq!(
        request.lines().next().unwrap(),
        "POST /deadline-prefix/auth/token HTTP/1.1"
    );
    assert!(request
        .to_ascii_lowercase()
        .contains(&format!("authorization: bearer {JWT}\r\n")));
    reply(&mut exchange, 200, &token("project-one")).await;
    let get = poll_fn(|cx| {
        let result = operation.as_mut().poll(cx);
        assert!(result.is_pending(), "operation finished before GET1");
        match f.requests.try_recv() {
            Ok(request) => Poll::Ready(request),
            Err(_) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    });
    let (request, mut first) = guarded(get).await;
    assert_eq!(
        request.lines().next().unwrap(),
        "GET /deadline-prefix/usage/budget HTTP/1.1"
    );
    reply(&mut first, 401, "unread").await;
    let refresh_request = poll_fn(|cx| {
        let result = operation.as_mut().poll(cx);
        assert!(result.is_pending(), "operation finished before refresh");
        match f.requests.try_recv() {
            Ok(request) => Poll::Ready(request),
            Err(_) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    });
    let (request, mut refresh) = guarded(refresh_request).await;
    assert_eq!(
        request.lines().next().unwrap(),
        "POST /deadline-prefix/auth/token HTTP/1.1"
    );
    reply(&mut refresh, 200, &token("project-two")).await;
    let mut ready = Box::pin(ready);
    guarded(poll_fn(|cx| {
        let result = operation.as_mut().poll(cx);
        assert!(
            result.is_pending(),
            "refresh barrier must suspend the operation"
        );
        match ready.as_mut().poll(cx) {
            Poll::Ready(value) => {
                value.unwrap();
                Poll::Ready(())
            }
            Poll::Pending => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }))
    .await;
    // Release a completed refresh. Its test-only boundary advances the paused
    // clock within the same poll that returns the completed phase, exercising
    // the post-poll check rather than just the initial expired-deadline check.
    release.send(Duration::from_secs(10)).unwrap();
    assert!(matches!(operation.await, Err(Error::Timeout)));
    f.quiet().await;
    successful_reuse(&mut f, &c.clone(), "project-two").await;
}

#[tokio::test(start_paused = true)]
async fn successful_projection_at_deadline_is_timeout() {
    let mut f = Fixture::new().await;
    let auth = f.auth();
    let c = client(&auth);
    let (observed, completed) = tokio::sync::oneshot::channel();
    crate::project_read_client::PROJECTION_COMPLETE_OBSERVER.with(|slot| {
        *slot.borrow_mut() = Some((observed, Duration::from_secs(10)));
    });
    let task = initial(&mut f, &c).await;
    let mut get = f
        .next("GET /deadline-prefix/usage/budget HTTP/1.1", "project-one")
        .await;
    reply(&mut get, 200, BUDGET).await;
    // The observer runs only after the real parser and projector succeeded, and
    // advances the paused clock to equality in the same poll as completion.
    guarded(completed).await.unwrap();
    assert!(matches!(f.finish(task).await, Err(Error::Timeout)));
    f.quiet().await;
}

#[tokio::test(start_paused = true)]
async fn retry_body_is_inside_original_deadline_after_prior_phases() {
    let mut f = Fixture::new().await;
    let auth = f.auth();
    let c = client(&auth);
    let task = read(&c);
    let mut exchange = f
        .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
        .await;
    tokio::time::advance(Duration::from_secs(2)).await;
    reply(&mut exchange, 200, &token("project-one")).await;
    let mut first = f
        .next("GET /deadline-prefix/usage/budget HTTP/1.1", "project-one")
        .await;
    tokio::time::advance(Duration::from_secs(2)).await;
    reply(&mut first, 401, "unread").await;
    let mut refresh = f
        .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
        .await;
    tokio::time::advance(Duration::from_secs(2)).await;
    reply(&mut refresh, 200, &token("project-two")).await;
    let mut retry = f
        .next("GET /deadline-prefix/usage/budget HTTP/1.1", "project-two")
        .await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(tx));
    retry.write_all(format!("HTTP/1.1 200 Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", BUDGET.len()).as_bytes()).await.unwrap();
    retry.write_all(&BUDGET.as_bytes()[..1]).await.unwrap();
    guarded(rx).await.unwrap(); // Actual retry body chunk was consumed.
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(matches!(f.finish(task).await, Err(Error::Timeout)));
    let _ = retry.write_all(&BUDGET.as_bytes()[1..]).await;
    f.quiet().await;
    successful_reuse(&mut f, &c.clone(), "project-two").await;
}

#[tokio::test(start_paused = true)]
async fn cancel_observed_first_get_before_401_does_not_refresh() {
    let mut f = Fixture::new().await;
    let auth = f.auth();
    let c = client(&auth);
    let task = initial(&mut f, &c).await;
    let mut first = f
        .next("GET /deadline-prefix/usage/budget HTTP/1.1", "project-one")
        .await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    reply(&mut first, 401, "unread").await;
    f.quiet().await;
    successful_reuse(&mut f, &c.clone(), "project-one").await;
}

#[tokio::test(start_paused = true)]
async fn cancel_during_observed_refresh_releases_lock_and_does_not_retry() {
    let mut f = Fixture::new().await;
    let auth = f.auth();
    let c = client(&auth);
    let task = initial(&mut f, &c).await;
    let mut first = f
        .next("GET /deadline-prefix/usage/budget HTTP/1.1", "project-one")
        .await;
    let (observed, release) = auth.observe_body_for_test();
    reply(&mut first, 401, "unread").await;
    let mut refresh = f
        .next("POST /deadline-prefix/auth/token HTTP/1.1", JWT)
        .await;
    reply(&mut refresh, 200, &token("project-two")).await;
    guarded(observed).await.unwrap(); // Refresh has read an actual body chunk under the lock.
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let _ = release.send(());
    f.quiet().await;
    successful_reuse(&mut f, &c.clone(), "project-one").await;
}
