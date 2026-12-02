//! Synthetic loopback tests for the isolated execution deadline. The clock is
//! paused before the first poll and advanced only after the initial setup
//! request actually reaches the peer. Bounded yield loops keep work runnable instead of letting Tokio
//! auto-advance to a timer unrelated to the phase being observed.

use crate::{
    interpreter_isolated::{
        IsolatedInterpreterOptions, IsolatedRunCheckpoint, IsolatedRunObservation,
    },
    Error, ExecuteProcessOptions, PreparedToolbox, ProcessExecutionError, ProcessExecutionPhase,
};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

const ID: &str = "server /%?#☃";
const ID_PATH: &str = "/prefix/sessions/server%20%2F%25%3F%23%E2%98%83";
const CHILD: &str = "child-secret";
const WATCHDOG: Duration = Duration::from_secs(5);

// A wall-clock guard does not advance the paused execution clock. Join every
// watchdog before returning; it is not a detached cleanup task.
async fn guarded<T>(future: impl std::future::Future<Output = T>) -> T {
    let (stop, stopped) = std::sync::mpsc::channel();
    let (fired, alarm) = oneshot::channel();
    let thread = std::thread::spawn(move || {
        if stopped.recv_timeout(WATCHDOG).is_err() {
            let _ = fired.send(());
        }
    });
    let result = tokio::select! {
        value = future => Some(value),
        _ = alarm => None,
    };
    let _ = stop.send(());
    thread.join().unwrap();
    result.expect("fixture watchdog expired")
}

fn keep_clock_paused() -> JoinHandle<()> {
    tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    })
}

struct Request {
    bytes: Vec<u8>,
    reply: oneshot::Sender<(u16, String)>,
}
impl Request {
    fn assert_route(&self, expected: &str) {
        let text = std::str::from_utf8(&self.bytes).unwrap();
        assert_eq!(text.lines().next().unwrap(), expected);
        assert!(text
            .to_ascii_lowercase()
            .contains("authorization: bearer token-secret\r\n"));
    }
    fn respond(self, status: u16, body: Value) {
        self.reply.send((status, body.to_string())).unwrap();
    }
    fn empty(self, status: u16) {
        self.reply.send((status, String::new())).unwrap();
    }
}

async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0, "request ended before its body");
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|p| p == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let len = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if bytes.len() >= end + 4 + len {
                return bytes;
            }
        }
    }
}

// Every accepted connection is independent, including one whose response is
// withheld. A forbidden follow-up cannot hide behind that pending response.
async fn fixture() -> (
    PreparedToolbox,
    mpsc::UnboundedReceiver<Request>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let bytes = read_request(&mut socket).await;
                let (reply, receive) = oneshot::channel();
                if tx.send(Request { bytes, reply }).is_err() {
                    return;
                }
                if let Ok((status, body)) = receive.await {
                    let response = format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = socket.write_all(response.as_bytes()).await;
                }
            });
        }
    });
    (
        PreparedToolbox {
            endpoint,
            token: "token-secret".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        },
        rx,
        server,
    )
}

async fn next(rx: &mut mpsc::UnboundedReceiver<Request>) -> Request {
    guarded(rx.recv()).await.expect("fixture disconnected")
}

async fn settled<T>(task: JoinHandle<T>) -> T {
    guarded(task).await.expect("run task panicked")
}

async fn quiet(rx: &mut mpsc::UnboundedReceiver<Request>) {
    for _ in 0..1024 {
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "unexpected request or closed listener"
        );
        tokio::task::yield_now().await;
    }
}

fn options() -> IsolatedInterpreterOptions<'static> {
    IsolatedInterpreterOptions {
        execution: ExecuteProcessOptions {
            timeout: Duration::from_secs(10),
            ..Default::default()
        },
        ..Default::default()
    }
}
fn start(
    p: PreparedToolbox,
    code: String,
) -> JoinHandle<Result<crate::interpreter_isolated::IsolatedInterpreterRun, Error>> {
    tokio::spawn(async move { p.run_isolated_interpreter(&code, "python", options()).await })
}
fn session() -> Value {
    json!({"id":ID,"kernel":"python"})
}
fn child(state: &str) -> Value {
    json!({"id":CHILD,"kind":"code","cwd":"","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false,"exitCode":7})
}
fn page() -> Value {
    json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true})
}
fn phase(
    error: &ProcessExecutionError,
    expected: ProcessExecutionPhase,
    underlying: Error,
    id: Option<&str>,
    terminal: bool,
) {
    assert_eq!(error.phase(), expected);
    assert_eq!(error.error(), &underlying);
    assert_eq!(error.process_id(), id);
    assert_eq!(error.status().is_some(), terminal);
    if let Some(status) = error.status() {
        assert_eq!(status.process_id(), CHILD);
    }
    let rendered = format!("{error:?} {error}");
    for secret in [ID, CHILD, "token-secret", "code-secret"] {
        assert!(!rendered.contains(secret));
    }
}
fn setup(req: Request) {
    req.assert_route("POST /prefix/sessions HTTP/1.1");
    req.respond(201, session());
}
fn code(req: &Request) {
    req.assert_route("POST /prefix/processes HTTP/1.1");
}
fn delete(req: &Request) {
    req.assert_route(&format!("DELETE {ID_PATH} HTTP/1.1"));
}
fn status(req: &Request) {
    req.assert_route("GET /prefix/processes/child-secret HTTP/1.1");
}
fn logs(req: &Request) {
    req.assert_route("GET /prefix/processes/child-secret/logs?encoding=base64&limit=128 HTTP/1.1");
}

// The observer substitutes only the synchronous checkpoint reading, while the
// setup response and cleanup both traverse the real loopback transport. The
// actual monotonic deadline remains the one created by execution preflight.
#[tokio::test]
async fn acknowledged_setup_and_exact_body_deadline_ties_skip_code_and_delete_once() {
    for tie in [
        IsolatedRunCheckpoint::AfterSetup,
        IsolatedRunCheckpoint::AfterSerialization,
    ] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_clock_paused();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let trace = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&trace);
        let task = tokio::spawn(async move {
            let checkpoint = |point, now| {
                observed.lock().unwrap().push(point);
                if point == tie {
                    deadline
                } else {
                    now
                }
            };
            p.run_isolated_interpreter_observed(
                "code-secret",
                "python",
                options(),
                IsolatedRunObservation {
                    checkpoint: Some(&checkpoint),
                    ..Default::default()
                },
            )
            .await
        });
        setup(next(&mut rx).await);
        // A code POST instead of the required sole DELETE fails this route check.
        let cleanup = next(&mut rx).await;
        delete(&cleanup);
        cleanup.empty(204);
        let result = settled(task).await.unwrap();
        phase(
            result.execution().unwrap_err(),
            ProcessExecutionPhase::Start,
            Error::ProcessExecutionTimeout,
            None,
            false,
        );
        assert!(result.cleanup().is_ok());
        let expected = if tie == IsolatedRunCheckpoint::AfterSetup {
            vec![IsolatedRunCheckpoint::AfterSetup]
        } else {
            vec![
                IsolatedRunCheckpoint::AfterSetup,
                IsolatedRunCheckpoint::BeforeSerialization,
                IsolatedRunCheckpoint::AfterSerialization,
            ]
        };
        assert_eq!(*trace.lock().unwrap(), expected);
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

// A held start acknowledgement cannot borrow a fresh ten seconds after setup.
// The companion case uses the same phased wire fixture and completes before the
// original deadline, proving the fixture is capable of success.
#[tokio::test]
async fn setup_and_start_share_one_deadline_with_success_control() {
    for success in [false, true] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_clock_paused();
        let task = start(p, "code-secret".into());
        let create = next(&mut rx).await;
        create.assert_route("POST /prefix/sessions HTTP/1.1");
        tokio::time::advance(Duration::from_secs(7)).await;
        create.respond(201, session());
        let launch = next(&mut rx).await;
        code(&launch);
        if success {
            tokio::time::advance(Duration::from_secs(2)).await;
            launch.respond(201, child("running"));
            let get = next(&mut rx).await;
            status(&get);
            get.respond(200, child("terminal"));
            let output = next(&mut rx).await;
            logs(&output);
            output.respond(200, page());
        } else {
            tokio::time::advance(Duration::from_millis(3_001)).await;
            // Held through the original deadline but strictly before a hypothetical
            // reset deadline (17s). Seeing DELETE establishes that the real driver
            // progressed, rather than merely assuming the timer fired.
            let cleanup = next(&mut rx).await;
            delete(&cleanup);
            cleanup.empty(204);
            let result = settled(task).await.unwrap();
            phase(
                result.execution().unwrap_err(),
                ProcessExecutionPhase::Start,
                Error::ProcessExecutionTimeout,
                None,
                false,
            );
            assert!(result.cleanup().is_ok());
            drop(launch);
            quiet(&mut rx).await;
            runnable.abort();
            tokio::time::resume();
            server.abort();
            continue;
        }
        let cleanup = next(&mut rx).await;
        delete(&cleanup);
        cleanup.empty(204);
        let result = settled(task).await.unwrap();
        assert_eq!(
            result
                .execution()
                .unwrap()
                .status()
                .completion()
                .unwrap()
                .exit_code,
            Some(7)
        );
        assert!(result.cleanup().is_ok());
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

#[tokio::test]
async fn setup_timeout_no_ack_and_submillisecond_remaining_are_distinct() {
    for small_remainder in [false, true] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_clock_paused();
        let task = start(p, "inert".into());
        let create = next(&mut rx).await;
        create.assert_route("POST /prefix/sessions HTTP/1.1");
        if small_remainder {
            tokio::time::advance(Duration::from_micros(9_999_500)).await;
            create.respond(201, session());
            let launch = next(&mut rx).await;
            code(&launch);
            launch.respond(201, child("running"));
            let get = next(&mut rx).await;
            status(&get);
            get.respond(200, child("terminal"));
            let output = next(&mut rx).await;
            logs(&output);
            output.respond(200, page());
            let cleanup = next(&mut rx).await;
            delete(&cleanup);
            cleanup.empty(204);
            let result = settled(task).await.unwrap();
            assert!(
                result.execution().is_ok(),
                "positive remainder must not be revalidated"
            );
            assert!(result.cleanup().is_ok());
        } else {
            tokio::time::advance(Duration::from_millis(10_001)).await;
            assert!(matches!(settled(task).await, Err(Error::Timeout)));
            drop(create);
        }
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

#[tokio::test]
async fn setup_failure_is_outer_error_and_never_deletes() {
    let (p, mut rx, server) = fixture().await;
    let task = start(p, "inert".into());
    let create = next(&mut rx).await;
    create.assert_route("POST /prefix/sessions HTTP/1.1");
    create.respond(500, json!({"message":"sensitive"}));
    assert!(matches!(
        settled(task).await,
        Err(Error::HttpStatus { status: 500 })
    ));
    quiet(&mut rx).await;
    server.abort();
}

#[tokio::test]
async fn inherited_deadline_reports_wait_and_logs_metadata() {
    for timeout_logs in [false, true] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_clock_paused();
        let task = start(p, "inert".into());
        let create = next(&mut rx).await;
        tokio::time::advance(Duration::from_secs(6)).await;
        setup(create);
        let launch = next(&mut rx).await;
        code(&launch);
        launch.respond(201, child("running"));
        let get = next(&mut rx).await;
        status(&get);
        let held = if timeout_logs {
            get.respond(200, child("terminal"));
            let output = next(&mut rx).await;
            logs(&output);
            output
        } else {
            get
        };
        tokio::time::advance(Duration::from_millis(4_001)).await;
        let cleanup = next(&mut rx).await;
        delete(&cleanup);
        cleanup.empty(204);
        let result = settled(task).await.unwrap();
        phase(
            result.execution().unwrap_err(),
            if timeout_logs {
                ProcessExecutionPhase::Logs
            } else {
                ProcessExecutionPhase::Wait
            },
            Error::ProcessExecutionTimeout,
            Some(CHILD),
            timeout_logs,
        );
        assert!(result.cleanup().is_ok());
        drop(held);
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

#[tokio::test]
async fn cleanup_uses_independent_five_second_budget_and_preserves_primary() {
    for cleanup_expires in [false, true] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_clock_paused();
        let task = start(p, "inert".into());
        let create = next(&mut rx).await;
        setup(create);
        let launch = next(&mut rx).await;
        code(&launch);
        tokio::time::advance(Duration::from_millis(10_001)).await;
        let cleanup = next(&mut rx).await;
        delete(&cleanup);
        if cleanup_expires {
            tokio::time::advance(Duration::from_millis(5_001)).await;
            let result = settled(task).await.unwrap();
            phase(
                result.execution().unwrap_err(),
                ProcessExecutionPhase::Start,
                Error::ProcessExecutionTimeout,
                None,
                false,
            );
            assert_eq!(result.cleanup().unwrap_err(), &Error::Timeout);
            drop(cleanup);
        } else {
            tokio::time::advance(Duration::from_secs(4)).await;
            cleanup.empty(204);
            let result = settled(task).await.unwrap();
            phase(
                result.execution().unwrap_err(),
                ProcessExecutionPhase::Start,
                Error::ProcessExecutionTimeout,
                None,
                false,
            );
            assert!(result.cleanup().is_ok());
        }
        drop(launch);
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

#[tokio::test]
async fn primary_start_error_survives_cleanup_failure() {
    let (p, mut rx, server) = fixture().await;
    let task = start(p, "inert".into());
    setup(next(&mut rx).await);
    let launch = next(&mut rx).await;
    code(&launch);
    launch.respond(500, json!({"message":"secret"}));
    let cleanup = next(&mut rx).await;
    delete(&cleanup);
    cleanup.respond(503, json!({"message":"secret"}));
    let result = settled(task).await.unwrap();
    phase(
        result.execution().unwrap_err(),
        ProcessExecutionPhase::Start,
        Error::HttpStatus { status: 500 },
        None,
        false,
    );
    assert_eq!(
        result.cleanup().unwrap_err(),
        &Error::HttpStatus { status: 503 }
    );
    quiet(&mut rx).await;
    server.abort();
}

#[tokio::test]
async fn body_cap_lower_bound_and_server_id_growth() {
    // ASCII code gives exact byte counts without relying on implementation internals.
    let empty_body = r#"{"kind":"code","code":"","language":"python","sessionId":"","stdin":"closed","keepLogs":"on_exit_ttl"}"#;
    let at_lower_cap = "x".repeat(65_536 - empty_body.len());
    let (p, mut rx, server) = fixture().await;
    let task = start(p, format!("{at_lower_cap}x"));
    assert!(matches!(settled(task).await, Err(Error::InvalidConfig)));
    quiet(&mut rx).await;
    server.abort();

    // Exactly 65,536 with the empty lower-bound identity passes setup, but the
    // acknowledged nonempty ID makes the exact body exceed the cap.
    let (p, mut rx, server) = fixture().await;
    let task = start(p, at_lower_cap);
    setup(next(&mut rx).await);
    let cleanup = next(&mut rx).await;
    delete(&cleanup);
    cleanup.empty(204);
    let result = settled(task).await.unwrap();
    phase(
        result.execution().unwrap_err(),
        ProcessExecutionPhase::Preflight,
        Error::InvalidConfig,
        None,
        false,
    );
    assert!(result.cleanup().is_ok());
    quiet(&mut rx).await;
    server.abort();

    // Exact body of 65,536 bytes is permitted through to the actual code POST.
    let (p, mut rx, server) = fixture().await;
    let task = start(p, "x".repeat(65_536 - empty_body.len() - ID.len()));
    setup(next(&mut rx).await);
    let launch = next(&mut rx).await;
    code(&launch);
    let body = launch
        .bytes
        .windows(4)
        .position(|p| p == b"\r\n\r\n")
        .unwrap()
        + 4;
    assert_eq!(launch.bytes.len() - body, 65_536);
    launch.respond(500, json!({}));
    let cleanup = next(&mut rx).await;
    delete(&cleanup);
    cleanup.empty(204);
    let result = settled(task).await.unwrap();
    phase(
        result.execution().unwrap_err(),
        ProcessExecutionPhase::Start,
        Error::HttpStatus { status: 500 },
        None,
        false,
    );
    assert!(result.cleanup().is_ok());
    quiet(&mut rx).await;
    server.abort();
}

#[tokio::test]
async fn dropping_after_observed_delete_does_not_spawn_more_work() {
    let (p, mut rx, server) = fixture().await;
    let task = start(p, "inert".into());
    setup(next(&mut rx).await);
    let launch = next(&mut rx).await;
    code(&launch);
    launch.respond(500, json!({}));
    let cleanup = next(&mut rx).await;
    delete(&cleanup);
    // Abort only after the listener has observed the request. This does not
    // assert anything about whether the remote side performed the deletion.
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    drop(cleanup);
    quiet(&mut rx).await;
    server.abort();
}

// The seam advances the real clock within the timeout_at inner poll, after the
// real HTTP decoder has returned. Thus both the inner result and timer are
// ready on that same poll, unlike a fabricated post-setup clock reading.
#[tokio::test]
async fn decoded_setup_result_competes_at_real_deadline() {
    for (valid, tie) in [(true, true), (false, true), (false, false)] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_clock_paused();
        let task = tokio::spawn(async move {
            p.run_isolated_interpreter_observed(
                "inert",
                "python",
                options(),
                IsolatedRunObservation {
                    after_setup_result: Some(if tie {
                        Duration::from_secs(10)
                    } else {
                        Duration::from_secs(9)
                    }),
                    ..Default::default()
                },
            )
            .await
        });
        let req = next(&mut rx).await;
        if valid {
            setup(req);
        } else {
            req.respond(500, json!({}));
        }
        if valid {
            let cleanup = next(&mut rx).await;
            delete(&cleanup);
            cleanup.empty(204);
            let result = settled(task).await.unwrap();
            phase(
                result.execution().unwrap_err(),
                ProcessExecutionPhase::Start,
                Error::ProcessExecutionTimeout,
                None,
                false,
            );
            assert!(result.cleanup().is_ok());
        } else {
            let error = settled(task).await.unwrap_err();
            assert_eq!(
                error,
                if tie {
                    Error::Timeout
                } else {
                    Error::HttpStatus { status: 500 }
                }
            );
        }
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

#[tokio::test]
async fn lower_bound_serialization_expiry_prevents_setup_with_before_control() {
    for tie in [true, false] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_clock_paused();
        let task = tokio::spawn(async move {
            p.run_isolated_interpreter_observed(
                "inert",
                "python",
                options(),
                IsolatedRunObservation {
                    after_lower_body: Some(if tie {
                        Duration::from_secs(10)
                    } else {
                        Duration::from_secs(9)
                    }),
                    ..Default::default()
                },
            )
            .await
        });
        if tie {
            assert_eq!(settled(task).await.unwrap_err(), Error::Timeout);
        } else {
            let create = next(&mut rx).await;
            create.assert_route("POST /prefix/sessions HTTP/1.1");
            create.respond(500, json!({}));
            assert_eq!(
                settled(task).await.unwrap_err(),
                Error::HttpStatus { status: 500 }
            );
        }
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

#[tokio::test]
async fn exact_body_tie_beats_oversize_and_just_before_setup_continues() {
    for cap_tie in [true, false] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_clock_paused();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let task = tokio::spawn(async move {
            let observer = |point, now| {
                if cap_tie && point == IsolatedRunCheckpoint::AfterSerialization {
                    deadline
                } else if !cap_tie && point == IsolatedRunCheckpoint::AfterSetup {
                    deadline - Duration::from_nanos(1)
                } else {
                    now
                }
            };
            let body = if cap_tie {
                let base = r#"{"kind":"code","code":"","language":"python","sessionId":"","stdin":"closed","keepLogs":"on_exit_ttl"}"#;
                "x".repeat(65_536 - base.len())
            } else {
                "inert".to_owned()
            };
            p.run_isolated_interpreter_observed(
                &body,
                "python",
                options(),
                IsolatedRunObservation {
                    checkpoint: Some(&observer),
                    ..Default::default()
                },
            )
            .await
        });
        setup(next(&mut rx).await);
        if !cap_tie {
            let launch = next(&mut rx).await;
            code(&launch);
            launch.respond(500, json!({}));
        }
        let cleanup = next(&mut rx).await;
        delete(&cleanup);
        cleanup.empty(204);
        let result = settled(task).await.unwrap();
        phase(
            result.execution().unwrap_err(),
            ProcessExecutionPhase::Start,
            if cap_tie {
                Error::ProcessExecutionTimeout
            } else {
                Error::HttpStatus { status: 500 }
            },
            None,
            false,
        );
        assert!(result.cleanup().is_ok());
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

#[tokio::test]
async fn completed_delete_ack_competes_at_real_cleanup_deadline() {
    for tie in [false, true] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_clock_paused();
        let task = tokio::spawn(async move {
            p.run_isolated_interpreter_observed(
                "inert",
                "python",
                options(),
                IsolatedRunObservation {
                    after_cleanup_result: Some(if tie {
                        Duration::from_secs(5)
                    } else {
                        Duration::from_secs(4)
                    }),
                    ..Default::default()
                },
            )
            .await
        });
        setup(next(&mut rx).await);
        let launch = next(&mut rx).await;
        code(&launch);
        launch.respond(500, json!({}));
        let cleanup = next(&mut rx).await;
        delete(&cleanup);
        cleanup.empty(204);
        let result = settled(task).await.unwrap();
        phase(
            result.execution().unwrap_err(),
            ProcessExecutionPhase::Start,
            Error::HttpStatus { status: 500 },
            None,
            false,
        );
        assert_eq!(
            result.cleanup(),
            if tie { Err(&Error::Timeout) } else { Ok(()) }
        );
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}
