use crate::{
    Error, ExecuteProcessOptions, PreparedToolbox, ProcessCompletion, ProcessExecutionError,
    ProcessExecutionPhase, ProcessLogCollectStop, ProcessStartState, ProcessTerminalReason,
    ShellSessionCommandOptions, WaitProcessOptions,
};
use serde_json::{json, Value};
use std::{future::Future, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::timeout,
};

const SESSION: &str = "session /?%\"\\☃";
const CHILD: &str = "child /☃?#%";
const CHILD_PATH: &str = "/prefix%2Fsecret/processes/child%20%2F%E2%98%83%3F%23%25";
const COMMAND: &str = "command-secret";

fn dto(id: &str, state: &str) -> Value {
    json!({"id":id,"kind":"exec","cwd":"cwd-secret","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
fn page() -> Value {
    json!({"frames":[{"cursor":"cursor-secret","channel":"stdout","timestamp":0,"data":"AP8="}],"nextCursor":"","truncatedHead":true,"eof":true})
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

// The listener stays alive until the fixture is dropped, including after errors.
// Every response is released only by the test after observing the full request.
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
            let bytes = timeout(Duration::from_secs(5), read_request(&mut socket))
                .await
                .unwrap();
            let (reply, response) = oneshot::channel();
            if tx.send(Request { bytes, reply }).is_err() {
                break;
            }
            if let Ok((status, body)) = response.await {
                let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = socket.write_all(wire.as_bytes()).await;
            }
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
    mut run: std::pin::Pin<&mut F>,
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
fn check_start(req: &Request) {
    let (head, body) = split(req);
    assert!(head.starts_with("POST /prefix%2Fsecret/processes HTTP/1.1\r\n"));
    let body: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(
        body,
        json!({"kind":"exec","shellCommand":COMMAND,"sessionId":SESSION,"stdin":"closed","keepLogs":"on_exit_ttl"})
    );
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
    assert!(err.status().is_none());
    let source = std::error::Error::source(err).unwrap();
    let text = format!("{err:?} {err} {source:?} {source}");
    for secret in [
        SESSION,
        CHILD,
        COMMAND,
        "token-secret",
        "cwd-secret",
        "different-secret",
        "sensitive-error",
    ] {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn polls_exact_child_through_terminal_before_collecting_binary_logs() {
    let (p, mut rx, server) = fixture().await;
    let session = p.connect_shell_session(SESSION).unwrap();
    let mut run = Box::pin(session.run(COMMAND, ShellSessionCommandOptions::default(), options()));
    let req = next_request(&mut rx, run.as_mut()).await;
    check_start(&req);
    let mut ack = dto(CHILD, "starting");
    ack["sessionId"] = json!("different-session-secret");
    req.respond(201, ack);
    for state in [
        "starting",
        "future-state",
        "provisioning",
        "running",
        "terminal",
    ] {
        let req = next_request(&mut rx, run.as_mut()).await;
        check_get(&req, false);
        let mut status = dto(CHILD, state);
        if state == "terminal" {
            status["exitCode"] = json!(7);
            status["reason"] = json!("exited");
        }
        req.respond(200, status);
    }
    let req = next_request(&mut rx, run.as_mut()).await;
    check_get(&req, true);
    req.respond(200, page());
    let result = timeout(Duration::from_secs(5), run).await.unwrap().unwrap();
    assert_eq!(result.status().process_id(), CHILD);
    assert_eq!(result.status().state(), ProcessStartState::Terminal);
    assert_eq!(
        result.status().completion(),
        Some(ProcessCompletion {
            exit_code: Some(7),
            reason: Some(ProcessTerminalReason::Exited)
        })
    );
    assert_eq!(result.logs().stop(), ProcessLogCollectStop::Eof);
    assert_eq!(result.logs().pages()[0].frames()[0].data(), &[0, 255]);
    assert!(result.logs().pages()[0].truncated_head());
    quiet(&mut rx).await;
    server.abort();
}

#[tokio::test]
async fn terminal_and_unknown_ack_are_reread_and_remote_timeout_is_data() {
    for state in ["terminal", "future-state"] {
        let (p, mut rx, server) = fixture().await;
        let session = p.connect_shell_session(SESSION).unwrap();
        let mut run = Box::pin(session.run(COMMAND, Default::default(), options()));
        let req = next_request(&mut rx, run.as_mut()).await;
        let mut ack = dto(CHILD, state);
        ack["exitCode"] = json!(1);
        ack["reason"] = json!("exited");
        req.respond(201, ack);
        let req = next_request(&mut rx, run.as_mut()).await;
        check_get(&req, false);
        let mut status = dto(CHILD, "terminal");
        status["exitCode"] = json!(19);
        status["reason"] = json!("timed_out");
        req.respond(200, status);
        let req = next_request(&mut rx, run.as_mut()).await;
        check_get(&req, true);
        req.respond(200, page());
        let result = timeout(Duration::from_secs(5), run).await.unwrap().unwrap();
        assert_eq!(
            result.status().completion(),
            Some(ProcessCompletion {
                exit_code: Some(19),
                reason: Some(ProcessTerminalReason::TimedOut)
            })
        );
        quiet(&mut rx).await;
        server.abort();
    }
}

#[tokio::test]
async fn wait_identity_kind_and_status_failures_preserve_child_without_logs() {
    let mut wrong_id = dto("different-secret", "terminal");
    wrong_id["exitCode"] = json!(0);
    let mut wrong_kind = dto(CHILD, "terminal");
    wrong_kind["kind"] = json!("session");
    let mut missing_kind = dto(CHILD, "terminal");
    missing_kind.as_object_mut().unwrap().remove("kind");
    for (status, body, expected) in [
        (200, wrong_id, Error::InvalidResponse),
        (200, wrong_kind, Error::InvalidResponse),
        (200, missing_kind, Error::InvalidResponse),
        (
            404,
            json!({"message":"sensitive-error"}),
            Error::HttpStatus { status: 404 },
        ),
    ] {
        let (p, mut rx, server) = fixture().await;
        let session = p.connect_shell_session(SESSION).unwrap();
        let mut run = Box::pin(session.run(COMMAND, Default::default(), options()));
        next_request(&mut rx, run.as_mut())
            .await
            .respond(201, dto(CHILD, "running"));
        let req = next_request(&mut rx, run.as_mut()).await;
        check_get(&req, false);
        req.respond(status, body);
        let err = timeout(Duration::from_secs(5), run)
            .await
            .unwrap()
            .unwrap_err();
        check_error(&err, ProcessExecutionPhase::Wait, expected, Some(CHILD));
        quiet(&mut rx).await;
        server.abort();
    }
}

#[tokio::test]
async fn unusable_or_session_id_ack_fails_start_without_followup() {
    for id in ["", ".", "..", "\u{1c}", SESSION] {
        let (p, mut rx, server) = fixture().await;
        let session = p.connect_shell_session(SESSION).unwrap();
        let mut run = Box::pin(session.run(COMMAND, Default::default(), options()));
        next_request(&mut rx, run.as_mut())
            .await
            .respond(201, dto(id, "running"));
        let err = timeout(Duration::from_secs(5), run)
            .await
            .unwrap()
            .unwrap_err();
        check_error(
            &err,
            ProcessExecutionPhase::Start,
            Error::InvalidResponse,
            None,
        );
        quiet(&mut rx).await;
        server.abort();
    }
}

#[tokio::test]
async fn pending_get_overall_and_wait_deadlines_are_distinct() {
    for overall_wins in [true, false] {
        let (p, mut rx, server) = fixture().await;
        let session = p.connect_shell_session(SESSION).unwrap();
        let mut opts = options();
        opts.timeout = Duration::from_secs(if overall_wins { 30 } else { 90 });
        opts.wait.timeout = Duration::from_secs(if overall_wins { 60 } else { 30 });
        let mut run = Box::pin(session.run(COMMAND, Default::default(), opts));
        next_request(&mut rx, run.as_mut())
            .await
            .respond(201, dto(CHILD, "running"));
        let held = next_request(&mut rx, run.as_mut()).await;
        check_get(&held, false);
        // GET arrival establishes the phase before advancing the monotonic clock.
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
        drop(held);
        quiet(&mut rx).await;
        server.abort();
    }
}

#[tokio::test]
async fn cancellation_after_observed_get_is_local_and_has_no_followup() {
    let (p, mut rx, server) = fixture().await;
    let session = p.connect_shell_session(SESSION).unwrap();
    let mut run = Box::pin(session.run(COMMAND, Default::default(), options()));
    next_request(&mut rx, run.as_mut())
        .await
        .respond(201, dto(CHILD, "running"));
    let held = next_request(&mut rx, run.as_mut()).await;
    check_get(&held, false);
    drop(run);
    drop(held);
    quiet(&mut rx).await;
    server.abort();
}
