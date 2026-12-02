//! Synthetic loopback tests of local implicit interpreter ordering; no code is executed.
use crate::{Error, ImplicitInterpreterOptions, PreparedToolbox, ProcessExecutionPhase};
use serde_json::{json, Value};
use std::{future::Future, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::timeout,
};

const CHILD: &str = "child /☃?#%";
const CHILD_PATH: &str = "/prefix%2Fsecret/processes/child%20%2F%E2%98%83%3F%23%25";
fn dto(id: &str, state: &str) -> Value {
    json!({"id":id,"kind":"code","cwd":"cwd-secret","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
fn page() -> Value {
    json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true})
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

fn check(req: &Request, method: &str, path: &str) {
    let end = req.bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&req.bytes[..end]).unwrap();
    assert!(
        head.starts_with(&format!("{method} {path} HTTP/1.1\r\n")),
        "{head}"
    );
}

async fn poll_once<F: Future>(mut future: Pin<&mut F>) {
    std::future::poll_fn(|cx| {
        assert!(
            future.as_mut().poll(cx).is_pending(),
            "unexpected early completion"
        );
        std::task::Poll::Ready(())
    })
    .await;
}

async fn no_request_while_polling<F: Future>(
    rx: &mut mpsc::UnboundedReceiver<Request>,
    mut future: Pin<&mut F>,
) {
    let result = timeout(Duration::from_millis(150), async {
        tokio::select! {
            request = rx.recv() => panic!("unexpected request: {}", String::from_utf8_lossy(&request.unwrap().bytes)),
            _ = &mut future => panic!("queued operation completed"),
        }
    }).await;
    assert!(result.is_err());
}

async fn finish<F: Future>(
    rx: &mut mpsc::UnboundedReceiver<Request>,
    mut run: Pin<&mut F>,
) -> F::Output {
    let request = next_request(rx, run.as_mut()).await;
    check(&request, "GET", CHILD_PATH);
    request.respond(200, dto(CHILD, "terminal"));
    let request = next_request(rx, run.as_mut()).await;
    check(
        &request,
        "GET",
        &format!("{CHILD_PATH}/logs?encoding=base64&limit=128"),
    );
    request.respond(200, page());
    timeout(Duration::from_secs(5), run)
        .await
        .expect("completion watchdog")
}

#[tokio::test]
async fn default_and_explicit_python_are_ordered_through_held_status_and_logs() {
    let (p, mut rx, server) = fixture().await;
    let service = p.implicit_interpreter();
    let mut first = Box::pin(service.run("first inert", ImplicitInterpreterOptions::default()));
    let req = next_request(&mut rx, first.as_mut()).await;
    check(&req, "POST", "/prefix%2Fsecret/processes");
    req.respond(201, dto(CHILD, "terminal"));
    let status = next_request(&mut rx, first.as_mut()).await;
    check(&status, "GET", CHILD_PATH);
    let mut second = Box::pin(service.run(
        "second inert",
        ImplicitInterpreterOptions {
            language: Some("python"),
            ..Default::default()
        },
    ));
    no_request_while_polling(&mut rx, second.as_mut()).await;
    status.respond(200, dto(CHILD, "terminal"));
    let logs = next_request(&mut rx, first.as_mut()).await;
    check(
        &logs,
        "GET",
        &format!("{CHILD_PATH}/logs?encoding=base64&limit=128"),
    );
    no_request_while_polling(&mut rx, second.as_mut()).await;
    logs.respond(200, page());
    let first_result = timeout(Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_result.status().process_id(), CHILD);
    assert_eq!(first_result.expose_stdout(), "");
    let req = next_request(&mut rx, second.as_mut()).await;
    check(&req, "POST", "/prefix%2Fsecret/processes");
    req.respond(201, dto(CHILD, "terminal"));
    let result = finish(&mut rx, second.as_mut()).await.unwrap();
    assert_eq!(result.status().process_id(), CHILD);
    assert_eq!(result.expose_stdout(), "");
    assert!(timeout(Duration::from_millis(150), rx.recv())
        .await
        .is_err());
    server.abort();
}

#[tokio::test]
async fn distinct_literal_languages_and_separate_services_do_not_share_gates() {
    for separate in [false, true] {
        let (p, mut rx, server) = fixture().await;
        let first_service = p.implicit_interpreter();
        let other_service = p.implicit_interpreter();
        let mut first =
            Box::pin(first_service.run("held inert", ImplicitInterpreterOptions::default()));
        let held = next_request(&mut rx, first.as_mut()).await;
        check(&held, "POST", "/prefix%2Fsecret/processes");
        let service = if separate {
            &other_service
        } else {
            &first_service
        };
        let language = if separate { "python" } else { "Python" };
        let mut second = Box::pin(service.run(
            "concurrent inert",
            ImplicitInterpreterOptions {
                language: Some(language),
                ..Default::default()
            },
        ));
        let req = next_request(&mut rx, second.as_mut()).await;
        check(&req, "POST", "/prefix%2Fsecret/processes");
        req.respond(201, dto(CHILD, "terminal"));
        assert_eq!(
            finish(&mut rx, second.as_mut())
                .await
                .unwrap()
                .status()
                .process_id(),
            CHILD
        );
        held.respond(201, dto(CHILD, "terminal"));
        assert_eq!(
            finish(&mut rx, first.as_mut())
                .await
                .unwrap()
                .status()
                .process_id(),
            CHILD
        );
        assert!(timeout(Duration::from_millis(150), rx.recv())
            .await
            .is_err());
        server.abort();
    }
}

#[tokio::test]
async fn ordinary_failure_releases_gate_for_queued_run() {
    let (p, mut rx, server) = fixture().await;
    let service = p.implicit_interpreter();
    let mut first = Box::pin(service.run("first inert", ImplicitInterpreterOptions::default()));
    let req = next_request(&mut rx, first.as_mut()).await;
    req.respond(201, dto(CHILD, "running"));
    let status = next_request(&mut rx, first.as_mut()).await;
    check(&status, "GET", CHILD_PATH);
    let mut second = Box::pin(service.run("second inert", ImplicitInterpreterOptions::default()));
    no_request_while_polling(&mut rx, second.as_mut()).await;
    status.respond(500, json!({"message":"inert failure"}));
    let err = timeout(Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.phase(), ProcessExecutionPhase::Wait);
    assert_eq!(err.error(), &Error::HttpStatus { status: 500 });
    assert_eq!(err.process_id(), Some(CHILD));
    let req = next_request(&mut rx, second.as_mut()).await;
    check(&req, "POST", "/prefix%2Fsecret/processes");
    req.respond(201, dto(CHILD, "terminal"));
    assert_eq!(
        finish(&mut rx, second.as_mut())
            .await
            .unwrap()
            .status()
            .process_id(),
        CHILD
    );
    assert!(timeout(Duration::from_millis(150), rx.recv())
        .await
        .is_err());
    server.abort();
}

#[tokio::test]
async fn dropped_queued_and_cancelled_holder_do_not_keep_local_gate() {
    let (p, mut rx, server) = fixture().await;
    let service = p.implicit_interpreter();
    let mut first = Box::pin(service.run("held inert", ImplicitInterpreterOptions::default()));
    let held = next_request(&mut rx, first.as_mut()).await;
    let mut dropped =
        Box::pin(service.run("discarded inert", ImplicitInterpreterOptions::default()));
    poll_once(dropped.as_mut()).await;
    no_request_while_polling(&mut rx, dropped.as_mut()).await;
    drop(dropped);
    drop(first);
    timeout(Duration::from_secs(5), held.closed)
        .await
        .unwrap()
        .unwrap();
    let mut later = Box::pin(service.run("later inert", ImplicitInterpreterOptions::default()));
    let req = next_request(&mut rx, later.as_mut()).await;
    check(&req, "POST", "/prefix%2Fsecret/processes");
    let body = String::from_utf8_lossy(&req.bytes);
    assert!(body.contains("later inert"));
    req.respond(201, dto(CHILD, "terminal"));
    assert_eq!(
        finish(&mut rx, later.as_mut())
            .await
            .unwrap()
            .status()
            .process_id(),
        CHILD
    );
    assert!(timeout(Duration::from_millis(150), rx.recv())
        .await
        .is_err());
    server.abort();
}

#[tokio::test]
async fn queued_timeout_is_start_error_and_cannot_launch_after_release() {
    let (p, mut rx, server) = fixture().await;
    let service = p.implicit_interpreter();
    let mut first = Box::pin(service.run("held inert", ImplicitInterpreterOptions::default()));
    let held = next_request(&mut rx, first.as_mut()).await;
    check(&held, "POST", "/prefix%2Fsecret/processes");
    tokio::time::pause();
    let mut options = ImplicitInterpreterOptions::default();
    options.execution.timeout = Duration::from_secs(10);
    let mut queued = Box::pin(service.run("queued inert", options));
    poll_once(queued.as_mut()).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let err = timeout(Duration::from_secs(5), queued)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.phase(), ProcessExecutionPhase::Start);
    assert_eq!(err.error(), &Error::ProcessExecutionTimeout);
    assert!(err.process_id().is_none());
    assert!(err.status().is_none());
    drop(first);
    tokio::time::resume();
    timeout(Duration::from_secs(5), held.closed)
        .await
        .unwrap()
        .unwrap();
    assert!(timeout(Duration::from_millis(150), rx.recv())
        .await
        .is_err());
    server.abort();
}
