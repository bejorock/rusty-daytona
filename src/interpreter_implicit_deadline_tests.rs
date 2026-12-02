//! Local, inert loopback evidence for the implicit service's shared deadline.
//! The runnable task prevents paused-time idle auto-advance. All clock advances
//! occur only after the relevant request or pending public future is observed.
use crate::{
    Error, ExecuteProcessOptions, ImplicitInterpreterOptions, PreparedToolbox,
    ProcessExecutionError, ProcessExecutionPhase,
};
use serde_json::{json, Value};
use std::{
    future::{poll_fn, Future},
    pin::Pin,
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

const CHILD: &str = "inert-child";
const WATCHDOG: Duration = Duration::from_secs(5);

async fn guarded<T>(future: impl Future<Output = T>) -> T {
    let (stop, stopped) = std::sync::mpsc::channel();
    let (fired, alarm) = oneshot::channel();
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
fn keep_runnable() -> JoinHandle<()> {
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
    fn route(&self, route: &str) {
        let text = std::str::from_utf8(&self.bytes).unwrap();
        assert_eq!(text.lines().next().unwrap(), route);
        assert!(text
            .to_ascii_lowercase()
            .contains("authorization: bearer inert-token\r\n"));
    }
    fn respond(self, status: u16, body: Value) {
        self.reply.send((status, body.to_string())).unwrap();
    }
}
async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0);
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
            token: "inert-token".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        },
        rx,
        server,
    )
}
fn options(timeout: u64) -> ImplicitInterpreterOptions<'static> {
    ImplicitInterpreterOptions {
        execution: ExecuteProcessOptions {
            timeout: Duration::from_secs(timeout),
            ..Default::default()
        },
        ..Default::default()
    }
}
fn child(state: &str) -> Value {
    json!({"id":CHILD,"kind":"code","cwd":"","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false,"exitCode":7})
}
fn page() -> Value {
    json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true})
}
fn start(req: Request) {
    req.route("POST /prefix/processes HTTP/1.1");
    req.respond(201, child("running"));
}
fn status(req: Request) {
    req.route("GET /prefix/processes/inert-child HTTP/1.1");
    req.respond(200, child("terminal"));
}
fn logs(req: Request) {
    req.route("GET /prefix/processes/inert-child/logs?encoding=base64&limit=128 HTTP/1.1");
    req.respond(200, page());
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
    if let Some(s) = error.status() {
        assert_eq!(s.process_id(), CHILD);
    }
    let text = format!("{error:?} {error}");
    for secret in [CHILD, "inert-token", "inert-code"] {
        assert!(!text.contains(secret));
    }
}
async fn pending<F: Future>(mut f: Pin<&mut F>) {
    poll_fn(|cx| match f.as_mut().poll(cx) {
        Poll::Pending => Poll::Ready(()),
        Poll::Ready(_) => panic!("expected pending public future"),
    })
    .await;
}
async fn next_with<F: Future>(
    rx: &mut mpsc::UnboundedReceiver<Request>,
    mut f: Pin<&mut F>,
) -> Request {
    guarded(async { tokio::select! { request = rx.recv() => request.expect("fixture disconnected"), _ = &mut f => panic!("run finished before expected request") } }).await
}
async fn quiet(rx: &mut mpsc::UnboundedReceiver<Request>) {
    for _ in 0..1024 {
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "unexpected request"
        );
        tokio::task::yield_now().await;
    }
}

// Both runs are public futures. The second is explicitly polled while the first
// POST response is held, not merely spawned and assumed to have queued.
#[tokio::test]
async fn queue_deadline_and_before_deadline_control() {
    for success in [false, true] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_runnable();
        let service = p.implicit_interpreter();
        let mut first = Box::pin(service.run("inert-code-first", options(30)));
        let held = next_with(&mut rx, first.as_mut()).await;
        held.route("POST /prefix/processes HTTP/1.1");
        let mut second = Box::pin(service.run("inert-code-second", options(10)));
        pending(second.as_mut()).await;
        if !success {
            tokio::time::advance(Duration::from_millis(10_001)).await;
            let err = guarded(second.as_mut()).await.unwrap_err();
            phase(
                &err,
                ProcessExecutionPhase::Start,
                Error::ProcessExecutionTimeout,
                None,
                false,
            );
            quiet(&mut rx).await;
        } else {
            tokio::time::advance(Duration::from_secs(2)).await;
        }
        start(held);
        status(next_with(&mut rx, first.as_mut()).await);
        logs(next_with(&mut rx, first.as_mut()).await);
        assert!(guarded(first.as_mut()).await.is_ok());
        if success {
            start(next_with(&mut rx, second.as_mut()).await);
            status(next_with(&mut rx, second.as_mut()).await);
            logs(next_with(&mut rx, second.as_mut()).await);
            assert!(guarded(second.as_mut()).await.is_ok());
        }
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

#[tokio::test]
async fn queued_and_holder_cancellation_release_local_gate() {
    for cancel_holder in [false, true] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_runnable();
        let service = p.implicit_interpreter();
        let mut first = Box::pin(service.run("inert-code-first", options(30)));
        let held = next_with(&mut rx, first.as_mut()).await;
        held.route("POST /prefix/processes HTTP/1.1");
        let mut cancelled = Box::pin(service.run("inert-code-cancelled", options(30)));
        pending(cancelled.as_mut()).await;
        drop(cancelled);
        let mut successor = Box::pin(service.run("inert-code-successor", options(30)));
        pending(successor.as_mut()).await;
        if cancel_holder {
            drop(first);
            drop(held);
        } else {
            start(held);
            status(next_with(&mut rx, first.as_mut()).await);
            logs(next_with(&mut rx, first.as_mut()).await);
            assert!(guarded(first.as_mut()).await.is_ok());
        }
        let req = next_with(&mut rx, successor.as_mut()).await;
        assert!(std::str::from_utf8(&req.bytes)
            .unwrap()
            .contains("inert-code-successor"));
        start(req);
        status(next_with(&mut rx, successor.as_mut()).await);
        logs(next_with(&mut rx, successor.as_mut()).await);
        assert!(guarded(successor.as_mut()).await.is_ok());
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

#[tokio::test]
async fn queued_time_is_not_reset_for_the_start_request() {
    for success in [false, true] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_runnable();
        let service = p.implicit_interpreter();
        let mut first = Box::pin(service.run("inert-code-first", options(30)));
        let held = next_with(&mut rx, first.as_mut()).await;
        let mut second = Box::pin(service.run("inert-code-second", options(10)));
        pending(second.as_mut()).await;
        tokio::time::advance(Duration::from_secs(7)).await;
        start(held);
        status(next_with(&mut rx, first.as_mut()).await);
        logs(next_with(&mut rx, first.as_mut()).await);
        assert!(guarded(first.as_mut()).await.is_ok());
        let launch = next_with(&mut rx, second.as_mut()).await;
        launch.route("POST /prefix/processes HTTP/1.1");
        if success {
            tokio::time::advance(Duration::from_secs(2)).await;
            start(launch);
            status(next_with(&mut rx, second.as_mut()).await);
            logs(next_with(&mut rx, second.as_mut()).await);
            assert!(guarded(second.as_mut()).await.is_ok());
        } else {
            tokio::time::advance(Duration::from_millis(3_001)).await;
            let err = guarded(second.as_mut()).await.unwrap_err();
            phase(
                &err,
                ProcessExecutionPhase::Start,
                Error::ProcessExecutionTimeout,
                None,
                false,
            );
            drop(launch);
        }
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

// Overall deadline wins after validated start; independent phase budgets win
// when shorter. Holding actual responses proves the driver reached the phase.
#[tokio::test]
async fn inherited_and_independent_phase_deadlines_preserve_metadata() {
    for (logs_phase, independent) in [(false, false), (true, false), (false, true), (true, true)] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_runnable();
        let service = p.implicit_interpreter();
        let mut opts = options(if independent { 30 } else { 10 });
        if independent {
            if logs_phase {
                opts.execution.logs.timeout = Duration::from_secs(3);
            } else {
                opts.execution.wait.timeout = Duration::from_secs(3);
            }
        }
        let mut run = Box::pin(service.run("inert-code", opts));
        start(next_with(&mut rx, run.as_mut()).await);
        let get = next_with(&mut rx, run.as_mut()).await;
        let held = if logs_phase {
            status(get);
            let request = next_with(&mut rx, run.as_mut()).await;
            request
                .route("GET /prefix/processes/inert-child/logs?encoding=base64&limit=128 HTTP/1.1");
            request
        } else {
            get.route("GET /prefix/processes/inert-child HTTP/1.1");
            get
        };
        tokio::time::advance(Duration::from_millis(if independent {
            3_001
        } else {
            10_001
        }))
        .await;
        let error = guarded(run.as_mut()).await.unwrap_err();
        phase(
            &error,
            if logs_phase {
                ProcessExecutionPhase::Logs
            } else {
                ProcessExecutionPhase::Wait
            },
            if independent {
                if logs_phase {
                    Error::ProcessLogCollectTimeout
                } else {
                    Error::ProcessWaitTimeout
                }
            } else {
                Error::ProcessExecutionTimeout
            },
            Some(CHILD),
            logs_phase,
        );
        drop(held);
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}

// The holder is dropped after the exact clock advance but before the queued
// public future is polled again: timeout_at can then observe a ready mutex.
#[tokio::test]
async fn ready_gate_at_deadline_is_rejected_before_post() {
    for equality in [true, false] {
        let (p, mut rx, server) = fixture().await;
        tokio::time::pause();
        let runnable = keep_runnable();
        let service = p.implicit_interpreter();
        let mut first = Box::pin(service.run("inert-code-first", options(30)));
        let held = next_with(&mut rx, first.as_mut()).await;
        held.route("POST /prefix/processes HTTP/1.1");
        let mut second = Box::pin(service.run("inert-code-second", options(10)));
        pending(second.as_mut()).await;
        tokio::time::advance(Duration::from_millis(if equality { 10_000 } else { 9_999 })).await;
        drop(first);
        drop(held);
        if equality {
            let err = guarded(second.as_mut()).await.unwrap_err();
            phase(
                &err,
                ProcessExecutionPhase::Start,
                Error::ProcessExecutionTimeout,
                None,
                false,
            );
        } else {
            start(next_with(&mut rx, second.as_mut()).await);
            status(next_with(&mut rx, second.as_mut()).await);
            logs(next_with(&mut rx, second.as_mut()).await);
            assert!(guarded(second.as_mut()).await.is_ok());
        }
        quiet(&mut rx).await;
        runnable.abort();
        tokio::time::resume();
        server.abort();
    }
}
