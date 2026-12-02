use crate::{
    Error, ExecuteProcessOptions, PreparedToolbox, ProcessCompletion, ProcessExecutionError,
    ProcessExecutionPhase, ProcessStartState, ProcessTerminalReason, WaitProcessOptions,
};
use serde_json::{json, Value};
use std::{future::Future, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::timeout,
};

const CONTEXT: &str = "context-secret";
const CHILD: &str = "child /☃?#%";
const CHILD_PATH: &str = "/prefix%2Fsecret/processes/child%20%2F%E2%98%83%3F%23%25";
const CODE: &str = "code-secret";

fn dto(id: &str, state: &str) -> Value {
    json!({"id":id,"kind":"code","cwd":"cwd-secret","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
fn page() -> Value {
    json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true})
}
fn options() -> ExecuteProcessOptions {
    ExecuteProcessOptions {
        wait: WaitProcessOptions {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_millis(200),
        },
        ..Default::default()
    }
}

struct Request {
    bytes: Vec<u8>,
    reply: oneshot::Sender<(u16, String)>,
    closed: oneshot::Receiver<()>,
}
impl Request {
    fn respond(self, status: u16, body: Value) {
        self.reply.send((status, body.to_string())).unwrap();
    }
}

async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0, "request ended early");
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&bytes[..end]).unwrap();
            let len = headers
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

// Accept independently of held requests so a forbidden follow-up cannot hide
// behind a socket whose response is intentionally withheld.
async fn fixture() -> (
    PreparedToolbox,
    mpsc::UnboundedReceiver<Request>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix%2Fsecret", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let bytes = timeout(Duration::from_secs(5), read_request(&mut socket))
                    .await
                    .unwrap();
                let (reply, response) = oneshot::channel();
                let (closed_tx, closed) = oneshot::channel();
                if tx
                    .send(Request {
                        bytes,
                        reply,
                        closed,
                    })
                    .is_err()
                {
                    return;
                }
                let mut buf = [0; 1];
                tokio::select! {
                    result = response => {
                        if let Ok((status, body)) = result {
                            let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                            let _ = socket.write_all(wire.as_bytes()).await;
                        }
                    }
                    result = socket.read(&mut buf) => {
                        if matches!(result, Ok(0) | Err(_)) { let _ = closed_tx.send(()); }
                    }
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
        task,
    )
}
async fn next_request<F: Future>(
    rx: &mut mpsc::UnboundedReceiver<Request>,
    mut run: Pin<&mut F>,
) -> Request {
    timeout(Duration::from_secs(5), async {
        tokio::select! {
            req = rx.recv() => req.expect("fixture ended"),
            _ = &mut run => panic!("run finished before expected request"),
        }
    })
    .await
    .expect("request watchdog")
}
async fn quiet(rx: &mut mpsc::UnboundedReceiver<Request>) {
    assert!(
        timeout(Duration::from_millis(400), rx.recv())
            .await
            .is_err(),
        "unexpected follow-up request"
    );
}
fn split(req: &Request) -> (&str, &[u8]) {
    let end = req.bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        std::str::from_utf8(&req.bytes[..end]).unwrap(),
        &req.bytes[end + 4..],
    )
}
fn check_get(req: &Request, logs: bool) {
    let (head, body) = split(req);
    let target = if logs {
        format!("{CHILD_PATH}/logs?encoding=base64&limit=128")
    } else {
        CHILD_PATH.to_owned()
    };
    assert!(
        head.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
        "{head}"
    );
    assert!(body.is_empty());
    let lower = head.to_ascii_lowercase();
    for expected in [
        "authorization: bearer token-secret".to_owned(),
        "accept: application/json".to_owned(),
        "accept-encoding: identity".to_owned(),
        "x-daytona-source: sdk-rust".to_owned(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.contains(&expected), "missing {expected}");
    }
    assert!(!lower.contains("content-length:"));
}
fn check_error(
    err: &ProcessExecutionError,
    phase: ProcessExecutionPhase,
    underlying: Error,
    id: Option<&str>,
) {
    assert_eq!(err.phase(), phase);
    assert_eq!(err.error(), &underlying);
    assert_eq!(err.process_id(), id);
    let source = std::error::Error::source(err).unwrap();
    let text = format!("{err:?} {err} {source:?} {source}");
    for secret in [
        CONTEXT,
        CHILD,
        CODE,
        "token-secret",
        "cwd-secret",
        "different-secret",
        "sensitive-error",
        "prefix%2Fsecret",
    ] {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn terminal_ack_is_reread_with_exact_escaped_child_and_headers() {
    let (p, mut rx, server) = fixture().await;
    let context = p.connect_interpreter_context(CONTEXT, "python").unwrap();
    let mut run = Box::pin(context.run(CODE, None, options()));
    let req = next_request(&mut rx, run.as_mut()).await;
    assert!(split(&req)
        .0
        .starts_with("POST /prefix%2Fsecret/processes HTTP/1.1\r\n"));
    req.respond(201, dto(CHILD, "terminal"));
    let req = next_request(&mut rx, run.as_mut()).await;
    check_get(&req, false);
    req.respond(200, dto(CHILD, "terminal"));
    let req = next_request(&mut rx, run.as_mut()).await;
    check_get(&req, true);
    req.respond(200, page());
    let result = timeout(Duration::from_secs(5), run).await.unwrap().unwrap();
    assert_eq!(result.status().process_id(), CHILD);
    assert_eq!(result.status().state(), ProcessStartState::Terminal);
    quiet(&mut rx).await;
    server.abort();
}

#[tokio::test]
async fn unknown_and_running_poll_to_terminal_remote_failure_is_data() {
    for (exit, reason, expected) in [
        (7, "exited", ProcessTerminalReason::Exited),
        (19, "timed_out", ProcessTerminalReason::TimedOut),
    ] {
        let (p, mut rx, server) = fixture().await;
        let context = p.connect_interpreter_context(CONTEXT, "python").unwrap();
        let mut run = Box::pin(context.run(CODE, None, options()));
        next_request(&mut rx, run.as_mut())
            .await
            .respond(201, dto(CHILD, "running"));
        for state in ["future-state", "running", "terminal"] {
            let req = next_request(&mut rx, run.as_mut()).await;
            check_get(&req, false);
            let mut status = dto(CHILD, state);
            status["exitCode"] = json!(exit);
            status["reason"] = json!(reason);
            req.respond(200, status);
        }
        let req = next_request(&mut rx, run.as_mut()).await;
        check_get(&req, true);
        req.respond(200, page());
        let result = timeout(Duration::from_secs(5), run).await.unwrap().unwrap();
        assert_eq!(
            result.status().completion(),
            Some(ProcessCompletion {
                exit_code: Some(exit),
                reason: Some(expected)
            })
        );
        quiet(&mut rx).await;
        server.abort();
    }
}

#[tokio::test]
async fn bad_first_or_later_status_stops_before_logs() {
    for later in [false, true] {
        for case in 0..7 {
            let (p, mut rx, server) = fixture().await;
            let context = p.connect_interpreter_context(CONTEXT, "python").unwrap();
            let mut run = Box::pin(context.run(CODE, None, options()));
            next_request(&mut rx, run.as_mut())
                .await
                .respond(201, dto(CHILD, "running"));
            if later {
                let req = next_request(&mut rx, run.as_mut()).await;
                check_get(&req, false);
                req.respond(200, dto(CHILD, "running"));
            }
            let req = next_request(&mut rx, run.as_mut()).await;
            check_get(&req, false);
            let mut body = dto(CHILD, "terminal");
            let expected = match case {
                0 => {
                    body["kind"] = json!("exec");
                    Error::InvalidResponse
                }
                1 => {
                    body.as_object_mut().unwrap().remove("kind");
                    Error::InvalidResponse
                }
                2 => {
                    body["id"] = json!("different-secret");
                    Error::InvalidResponse
                }
                3 => {
                    body["createdAt"] = json!("invalid");
                    Error::InvalidResponse
                }
                4 => Error::HttpStatus { status: 404 },
                5 => Error::HttpStatus { status: 500 },
                _ => Error::Transport,
            };
            if case == 6 {
                drop(req);
            } else {
                req.respond(
                    if case == 4 {
                        404
                    } else if case == 5 {
                        500
                    } else {
                        200
                    },
                    body,
                );
            }
            let err = timeout(Duration::from_secs(5), run)
                .await
                .unwrap()
                .unwrap_err();
            check_error(&err, ProcessExecutionPhase::Wait, expected, Some(CHILD));
            assert!(err.status().is_none());
            quiet(&mut rx).await;
            server.abort();
        }
    }
}

#[tokio::test]
async fn held_wait_observes_independent_wait_and_overall_deadlines() {
    for overall_wins in [false, true] {
        let (p, mut rx, server) = fixture().await;
        let context = p.connect_interpreter_context(CONTEXT, "python").unwrap();
        let mut opts = options();
        opts.timeout = Duration::from_secs(if overall_wins { 30 } else { 90 });
        opts.wait.timeout = Duration::from_secs(if overall_wins { 60 } else { 30 });
        let mut run = Box::pin(context.run(CODE, None, opts));
        next_request(&mut rx, run.as_mut())
            .await
            .respond(201, dto(CHILD, "running"));
        let held = next_request(&mut rx, run.as_mut()).await;
        check_get(&held, false);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        let err = timeout(Duration::from_secs(5), run)
            .await
            .expect("deadline watchdog")
            .unwrap_err();
        tokio::time::resume();
        check_error(
            &err,
            ProcessExecutionPhase::Wait,
            if overall_wins {
                Error::ProcessExecutionTimeout
            } else {
                Error::ProcessWaitTimeout
            },
            Some(CHILD),
        );
        assert!(err.status().is_none());
        timeout(Duration::from_secs(5), held.closed)
            .await
            .expect("peer closure watchdog")
            .expect("peer closure notification");
        quiet(&mut rx).await;
        server.abort();
    }
}

#[tokio::test]
async fn held_logs_overall_deadline_preserves_terminal_status() {
    let (p, mut rx, server) = fixture().await;
    let context = p.connect_interpreter_context(CONTEXT, "python").unwrap();
    let mut opts = options();
    opts.timeout = Duration::from_secs(30);
    let mut run = Box::pin(context.run(CODE, None, opts));
    next_request(&mut rx, run.as_mut())
        .await
        .respond(201, dto(CHILD, "running"));
    next_request(&mut rx, run.as_mut())
        .await
        .respond(200, dto(CHILD, "terminal"));
    let held = next_request(&mut rx, run.as_mut()).await;
    check_get(&held, true);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    let err = timeout(Duration::from_secs(5), run)
        .await
        .expect("deadline watchdog")
        .unwrap_err();
    tokio::time::resume();
    check_error(
        &err,
        ProcessExecutionPhase::Logs,
        Error::ProcessExecutionTimeout,
        Some(CHILD),
    );
    let status = err.status().expect("terminal status retained");
    assert_eq!(status.process_id(), CHILD);
    assert_eq!(status.state(), ProcessStartState::Terminal);
    timeout(Duration::from_secs(5), held.closed)
        .await
        .expect("peer closure watchdog")
        .expect("peer closure notification");
    quiet(&mut rx).await;
    server.abort();
}

#[tokio::test]
async fn cancellation_after_observed_start_wait_and_logs_is_local_only() {
    for phase in 0..3 {
        let (p, mut rx, server) = fixture().await;
        let context = p.connect_interpreter_context(CONTEXT, "python").unwrap();
        let mut run = Box::pin(context.run(CODE, None, options()));
        let mut held = next_request(&mut rx, run.as_mut()).await;
        if phase >= 1 {
            held.respond(201, dto(CHILD, "running"));
            held = next_request(&mut rx, run.as_mut()).await;
            check_get(&held, false);
        }
        if phase >= 2 {
            held.respond(200, dto(CHILD, "terminal"));
            held = next_request(&mut rx, run.as_mut()).await;
            check_get(&held, true);
        }
        drop(run);
        timeout(Duration::from_secs(5), held.closed)
            .await
            .expect("peer closure watchdog")
            .expect("peer closure notification");
        quiet(&mut rx).await;
        server.abort();
    }
}

#[tokio::test]
async fn invalid_acknowledgements_stop_without_status_requests() {
    for case in 0..5 {
        let (p, mut rx, server) = fixture().await;
        let context = p.connect_interpreter_context(CONTEXT, "python").unwrap();
        let mut run = Box::pin(context.run(CODE, None, options()));
        let req = next_request(&mut rx, run.as_mut()).await;
        let mut body = dto(CHILD, "running");
        match case {
            0 => body["id"] = json!(CONTEXT),
            1 => body["id"] = json!(".."),
            2 => body["kind"] = json!("exec"),
            3 => {
                body.as_object_mut().unwrap().remove("kind");
            }
            _ => (),
        }
        req.respond(if case == 4 { 403 } else { 201 }, body);
        let err = timeout(Duration::from_secs(5), run)
            .await
            .unwrap()
            .unwrap_err();
        check_error(
            &err,
            ProcessExecutionPhase::Start,
            if case == 4 {
                Error::HttpStatus { status: 403 }
            } else {
                Error::InvalidResponse
            },
            None,
        );
        assert!(err.status().is_none());
        quiet(&mut rx).await;
        server.abort();
    }
}

#[tokio::test]
async fn public_code_run_spaces_polls_after_complete_response() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = PreparedToolbox {
        endpoint: format!("http://{}/prefix%2Fsecret", listener.local_addr().unwrap()),
        token: "token-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    };
    let server = tokio::spawn(async move {
        let (mut start, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        read_request(&mut start).await;
        let send = |status: u16, body: Value| {
            let body = body.to_string();
            format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
        };
        start
            .write_all(&send(201, dto(CHILD, "running")))
            .await
            .unwrap();
        drop(start);
        let (mut first, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let first_request = read_request(&mut first).await;
        assert!(String::from_utf8_lossy(&first_request)
            .starts_with(&format!("GET {CHILD_PATH} HTTP/1.1\r\n")));
        let response = send(200, dto(CHILD, "running"));
        first
            .write_all(&response[..response.len() - 1])
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(300), listener.accept())
                .await
                .is_err(),
            "poll overlapped incomplete response"
        );
        let completed_at = tokio::time::Instant::now();
        first
            .write_all(&response[response.len() - 1..])
            .await
            .unwrap();
        drop(first);
        let (mut second, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(
            completed_at.elapsed() >= Duration::from_millis(200),
            "poll was not completion-spaced"
        );
        let second_request = read_request(&mut second).await;
        assert!(String::from_utf8_lossy(&second_request)
            .starts_with(&format!("GET {CHILD_PATH} HTTP/1.1\r\n")));
        second
            .write_all(&send(200, dto(CHILD, "terminal")))
            .await
            .unwrap();
        drop(second);
        let (mut logs, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let logs_request = read_request(&mut logs).await;
        assert!(
            String::from_utf8_lossy(&logs_request).starts_with(&format!("GET {CHILD_PATH}/logs?"))
        );
        logs.write_all(&send(200, page())).await.unwrap();
        assert!(
            timeout(Duration::from_millis(300), listener.accept())
                .await
                .is_err(),
            "unexpected follow-up"
        );
    });
    let context = p.connect_interpreter_context(CONTEXT, "python").unwrap();
    timeout(Duration::from_secs(5), context.run(CODE, None, options()))
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}
