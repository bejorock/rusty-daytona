use super::checked_start_deadline;
use crate::{
    before_deadline, DaytonaClient, DaytonaConfig, Error, SandboxState, WaitSandboxOptions,
    MAX_BODY,
};
use std::{cell::Cell, future::Future, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::{timeout, Instant},
};

const WATCHDOG: Duration = Duration::from_secs(6);
const QUIET: Duration = Duration::from_millis(250);

fn options(total: Duration, interval: Duration) -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: total,
        poll_interval: interval,
    }
}

async fn setup() -> (TcpListener, DaytonaClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("synthetic-timing-key".into()),
        api_url: Some(format!("http://{}", listener.local_addr().unwrap())),
    })
    .unwrap();
    (listener, client)
}

async fn accept(listener: &TcpListener, expected: &str) -> TcpStream {
    let (mut stream, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
    let bytes = timeout(WATCHDOG, async {
        let mut bytes = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let count = stream.read(&mut buf).await.unwrap();
            assert_ne!(count, 0);
            bytes.extend_from_slice(&buf[..count]);
            if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        bytes
    })
    .await
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&bytes).lines().next().unwrap(),
        expected
    );
    stream
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
}

async fn join<T>(task: tokio::task::JoinHandle<T>) -> T {
    timeout(WATCHDOG, task).await.unwrap().unwrap()
}

fn detail(state: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&serde_json::json!({"id":"id", "name":"n", "status":state, "class":"c", "region_id":"", "cpu":1, "cores_max":2, "memory_mib":3, "disk_mib":4, "port_map":[]})).unwrap();
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    response.extend_from_slice(&body);
    response
}

const ACK: &[u8] = b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const PARTIAL: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{";

#[tokio::test]
async fn validation_is_on_first_poll_id_first_and_never_connects() {
    let (listener, client) = setup().await;
    let bad = options(Duration::ZERO, Duration::ZERO);
    let future = client.start_sandbox("", bad);
    drop(future);
    for id in ["", " \t\n\u{2003}", ".", ".."] {
        assert_eq!(
            client.start_sandbox(id, bad).await.unwrap_err(),
            Error::InvalidSandboxId
        );
    }
    let ns = Duration::from_nanos(1);
    for opts in [
        bad,
        options(Duration::from_millis(1) - ns, Duration::from_millis(200)),
        options(Duration::from_secs(86400) + ns, Duration::from_millis(200)),
        options(Duration::from_secs(1), Duration::from_millis(200) - ns),
        options(Duration::from_secs(1), Duration::from_secs(60) + ns),
        options(Duration::MAX, Duration::from_millis(200)),
        options(Duration::from_secs(1), Duration::MAX),
    ] {
        assert_eq!(
            client.start_sandbox("id", opts).await.unwrap_err(),
            Error::InvalidWaitOptions
        );
    }
    quiet(&listener).await;
}

#[tokio::test(start_paused = true)]
async fn inclusive_bounds_are_accepted_and_budget_starts_on_poll() {
    assert_eq!(
        WaitSandboxOptions::default(),
        options(Duration::from_secs(60), Duration::from_secs(1))
    );
    let (listener, client) = setup().await;
    for opts in [
        options(Duration::from_millis(1), Duration::from_millis(200)),
        options(Duration::from_secs(86400), Duration::from_secs(60)),
    ] {
        let future = client.start_sandbox("id", opts);
        tokio::pin!(future);
        tokio::time::advance(Duration::from_secs(86401)).await;
        let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        assert!(
            matches!(first, Poll::Pending),
            "valid bounds must start a request"
        );
    }
    drop(listener);
}

#[test]
fn checked_deadline_reports_overflow_and_forwards_duration() {
    let now = Instant::now();
    let duration = Duration::from_secs(7);
    let called = Cell::new(false);
    assert_eq!(
        checked_start_deadline(duration, |step| {
            called.set(true);
            assert_eq!(step, duration);
            None
        })
        .unwrap_err(),
        Error::InvalidWaitOptions
    );
    assert!(called.get());
    assert_eq!(
        checked_start_deadline(duration, |step| now.checked_add(step)).unwrap(),
        now + duration
    );
}

// The inherited deadline wrapper is used by the new operation. Advancing inside
// the future models a completed synchronous parse that cannot be preempted.
#[tokio::test(start_paused = true)]
async fn deadline_priority_for_completed_success_and_errors() {
    for outcome in [
        Ok(()),
        Err(Error::InvalidResponse),
        Err(Error::SandboxTerminalState {
            state: SandboxState::Error,
        }),
        Err(Error::HttpStatus { status: 404 }),
        Err(Error::HttpStatus { status: 409 }),
        Err(Error::Transport),
        Err(Error::Timeout),
    ] {
        for elapsed in [
            Duration::from_millis(999),
            Duration::from_secs(1),
            Duration::from_millis(1001),
        ] {
            let deadline = Instant::now() + Duration::from_secs(1);
            let result = before_deadline(deadline, async {
                tokio::time::advance(elapsed).await;
                outcome.clone()
            })
            .await
            .and_then(|value| value);
            assert_eq!(
                result,
                if elapsed < Duration::from_secs(1) {
                    outcome.clone()
                } else {
                    Err(Error::WaitTimeout)
                }
            );
        }
    }
    let polled = Cell::new(false);
    let result = before_deadline(Instant::now(), async {
        polled.set(true);
    })
    .await;
    assert_eq!(result, Err(Error::WaitTimeout));
    assert!(!polled.get());
}

// Each phase stalls with a partially received response. The listener stays live
// until the deadline is observed, so a retry or later phase cannot hide.
#[tokio::test]
async fn one_budget_covers_bodies_in_all_phases() {
    for phase in 0..4 {
        let (listener, mut client) = setup().await;
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut first = accept(&listener, "GET /sandboxes/id HTTP/1.1").await;
            if phase == 0 {
                first.write_all(PARTIAL).await.unwrap();
            } else {
                first
                    .write_all(&detail(if phase == 1 { "stopping" } else { "stopped" }))
                    .await
                    .unwrap();
                let mut next = accept(
                    &listener,
                    if phase == 1 {
                        "GET /sandboxes/id HTTP/1.1"
                    } else {
                        "POST /sandboxes/id/start HTTP/1.1"
                    },
                )
                .await;
                if phase == 1 || phase == 2 {
                    next.write_all(PARTIAL).await.unwrap();
                    timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
                    quiet(&listener).await;
                    return;
                } else {
                    next.write_all(ACK).await.unwrap();
                    let mut last = accept(&listener, "GET /sandboxes/id HTTP/1.1").await;
                    last.write_all(PARTIAL).await.unwrap();
                    timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
                    quiet(&listener).await;
                    return;
                }
            }
            timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
            quiet(&listener).await;
        });
        let (body_tx, mut body_rx) = mpsc::unbounded_channel();
        client.test_body_chunk_observer = Some(body_tx);
        let task = tokio::spawn(async move {
            client
                .start_sandbox(
                    "id",
                    options(Duration::from_millis(650), Duration::from_millis(200)),
                )
                .await
        });
        // A complete initial detail also emits a chunk in phases 1–3.
        if phase != 0 {
            timeout(WATCHDOG, body_rx.recv()).await.unwrap().unwrap();
        }
        timeout(WATCHDOG, body_rx.recv()).await.unwrap().unwrap();
        assert_eq!(join(task).await.unwrap_err(), Error::WaitTimeout);
        release_tx.send(()).unwrap();
        join(server).await;
    }
}

#[tokio::test]
async fn independent_network_timeout_precedes_overall_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("synthetic-key".into()),
            api_url: Some(format!("http://{}", listener.local_addr().unwrap())),
        },
        Duration::from_millis(250),
        MAX_BODY,
    )
    .unwrap();
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut stream = accept(&listener, "GET /sandboxes/id HTTP/1.1").await;
        stream.write_all(PARTIAL).await.unwrap();
        timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
        quiet(&listener).await;
    });
    let (tx, mut rx) = mpsc::unbounded_channel();
    client.test_body_chunk_observer = Some(tx);
    let task = tokio::spawn(async move {
        client
            .start_sandbox(
                "id",
                options(Duration::from_secs(3), Duration::from_millis(200)),
            )
            .await
    });
    timeout(WATCHDOG, rx.recv()).await.unwrap().unwrap();
    assert_eq!(join(task).await.unwrap_err(), Error::Timeout);
    release_tx.send(()).unwrap();
    join(server).await;
}

#[tokio::test]
async fn completion_spaced_sleep_has_no_overlapping_request() {
    let (listener, mut client) = setup().await;
    let (release_tx, release_rx) = oneshot::channel();
    let (times_tx, times_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut first = accept(&listener, "GET /sandboxes/id HTTP/1.1").await;
        let response = detail("queued");
        first
            .write_all(&response[..response.len() - 1])
            .await
            .unwrap();
        tokio::select! {
            result = listener.accept() => panic!("overlapping request: {}", result.is_ok()),
            result = timeout(WATCHDOG, release_rx) => result.unwrap().unwrap(),
        }
        first
            .write_all(&response[response.len() - 1..])
            .await
            .unwrap();
        let completed = Instant::now();
        let mut second = accept(&listener, "GET /sandboxes/id HTTP/1.1").await;
        let second_at = Instant::now();
        times_tx.send((completed, second_at)).unwrap();
        second.write_all(&detail("running")).await.unwrap();
        quiet(&listener).await;
    });
    let (body_tx, mut body_rx) = mpsc::unbounded_channel();
    let (sleep_tx, mut sleep_rx) = mpsc::unbounded_channel();
    client.test_body_chunk_observer = Some(body_tx);
    client.wait_sleep_observer = Some(sleep_tx);
    let task = tokio::spawn(async move {
        client
            .start_sandbox(
                "id",
                options(Duration::from_secs(4), Duration::from_millis(500)),
            )
            .await
    });
    timeout(WATCHDOG, body_rx.recv()).await.unwrap().unwrap();
    assert!(timeout(Duration::from_millis(250), sleep_rx.recv())
        .await
        .is_err());
    release_tx.send(()).unwrap();
    let sleep_at = timeout(WATCHDOG, sleep_rx.recv()).await.unwrap().unwrap();
    let (completed, second_at) = timeout(WATCHDOG, times_rx).await.unwrap().unwrap();
    assert!(second_at.duration_since(completed) >= Duration::from_millis(480));
    assert!(second_at.duration_since(sleep_at) >= Duration::from_millis(480));
    assert_eq!(join(task).await.unwrap().state, SandboxState::Started);
    join(server).await;
}

#[tokio::test]
async fn post_ack_is_followed_immediately_by_read() {
    let (listener, client) = setup().await;
    let server = tokio::spawn(async move {
        let mut first = accept(&listener, "GET /sandboxes/id HTTP/1.1").await;
        first.write_all(&detail("stopped")).await.unwrap();
        let mut post = accept(&listener, "POST /sandboxes/id/start HTTP/1.1").await;
        post.write_all(ACK).await.unwrap();
        let started = Instant::now();
        let mut next = accept(&listener, "GET /sandboxes/id HTTP/1.1").await;
        assert!(Instant::now().duration_since(started) < Duration::from_secs(1));
        next.write_all(&detail("running")).await.unwrap();
        quiet(&listener).await;
    });
    assert_eq!(
        timeout(
            WATCHDOG,
            client.start_sandbox(
                "id",
                options(Duration::from_secs(5), Duration::from_secs(2))
            )
        )
        .await
        .unwrap()
        .unwrap()
        .state,
        SandboxState::Started
    );
    join(server).await;
}

#[tokio::test]
async fn deadline_caps_sleep_without_final_probe() {
    let (listener, mut client) = setup().await;
    let (done_tx, done_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut stream = accept(&listener, "GET /sandboxes/id HTTP/1.1").await;
        stream.write_all(&detail("queued")).await.unwrap();
        tokio::select! {
            result = listener.accept() => panic!("unexpected probe: {}", result.is_ok()),
            result = timeout(WATCHDOG, done_rx) => result.unwrap().unwrap(),
        }
        quiet(&listener).await;
    });
    let (tx, mut rx) = mpsc::unbounded_channel();
    client.wait_sleep_observer = Some(tx);
    let task = tokio::spawn(async move {
        client
            .start_sandbox(
                "id",
                options(Duration::from_millis(400), Duration::from_secs(3)),
            )
            .await
    });
    timeout(WATCHDOG, rx.recv()).await.unwrap().unwrap();
    assert_eq!(join(task).await.unwrap_err(), Error::WaitTimeout);
    done_tx.send(()).unwrap();
    join(server).await;
}

#[tokio::test]
async fn cancellation_after_observed_get_body_post_body_or_sleep_stops_local_work() {
    for phase in 0..3 {
        let (listener, mut client) = setup().await;
        let (done_tx, done_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut first = accept(&listener, "GET /sandboxes/id HTTP/1.1").await;
            if phase == 0 {
                first.write_all(PARTIAL).await.unwrap();
            } else if phase == 1 {
                first.write_all(&detail("stopped")).await.unwrap();
                let mut post = accept(&listener, "POST /sandboxes/id/start HTTP/1.1").await;
                post.write_all(PARTIAL).await.unwrap();
                tokio::select! {
                    result = listener.accept() => panic!("unexpected request: {}", result.is_ok()),
                    result = timeout(WATCHDOG, done_rx) => result.unwrap().unwrap(),
                }
                quiet(&listener).await;
                return;
            } else {
                first.write_all(&detail("queued")).await.unwrap();
            }
            tokio::select! {
                result = listener.accept() => panic!("unexpected request: {}", result.is_ok()),
                result = timeout(WATCHDOG, done_rx) => result.unwrap().unwrap(),
            }
            quiet(&listener).await;
        });
        let (body_tx, mut body_rx) = mpsc::unbounded_channel();
        let (sleep_tx, mut sleep_rx) = mpsc::unbounded_channel();
        client.test_body_chunk_observer = Some(body_tx);
        client.wait_sleep_observer = Some(sleep_tx);
        let task = tokio::spawn(async move {
            client
                .start_sandbox(
                    "id",
                    options(Duration::from_secs(5), Duration::from_secs(2)),
                )
                .await
        });
        timeout(WATCHDOG, body_rx.recv()).await.unwrap().unwrap();
        if phase == 1 {
            timeout(WATCHDOG, body_rx.recv()).await.unwrap().unwrap();
        }
        if phase == 2 {
            timeout(WATCHDOG, sleep_rx.recv()).await.unwrap().unwrap();
        }
        task.abort();
        assert!(timeout(WATCHDOG, task)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled());
        done_tx.send(()).unwrap();
        join(server).await;
    }
}

#[tokio::test]
async fn time_spent_before_mutation_reduces_body_budget() {
    let (listener, mut client) = setup().await;
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut first = accept(&listener, "GET /sandboxes/id HTTP/1.1").await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        first.write_all(&detail("stopped")).await.unwrap();
        let mut post = accept(&listener, "POST /sandboxes/id/start HTTP/1.1").await;
        post.write_all(PARTIAL).await.unwrap();
        timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
        quiet(&listener).await;
    });
    let (tx, mut rx) = mpsc::unbounded_channel();
    client.test_body_chunk_observer = Some(tx);
    let task = tokio::spawn(async move {
        client
            .start_sandbox(
                "id",
                options(Duration::from_millis(1200), Duration::from_millis(200)),
            )
            .await
    });
    timeout(WATCHDOG, rx.recv()).await.unwrap().unwrap();
    timeout(WATCHDOG, rx.recv()).await.unwrap().unwrap();
    let result = timeout(Duration::from_millis(950), task)
        .await
        .expect("deadline must not restart at POST")
        .unwrap();
    assert_eq!(result.unwrap_err(), Error::WaitTimeout);
    release_tx.send(()).unwrap();
    join(server).await;
}
