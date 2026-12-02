use crate::{
    Error, ExecuteProcessOptions, PreparedToolbox, ProcessExecutionPhase, SandboxBoundToolbox,
};
use std::{future::Future, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);
const ID: &str = "ctx-secret 雪/%?#";
const DTO: &str = r#"{"id":"child-secret","kind":"code","cwd":".","stdin":"closed","keepLogs":"on_exit_ttl","state":"terminal","createdAt":"2030-02-28T12:34:56Z","truncatedHead":false}"#;
const LOGS: &str = r#"{"frames":[],"nextCursor":"","truncatedHead":false,"eof":true}"#;

fn toolbox(listener: &TcpListener, bearer: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!(
            "http://{}/endpoint-secret/prefix%2Fpart",
            listener.local_addr().unwrap()
        ),
        token: bearer.into(),
        expires_at: "expiry".into(),
    }
}
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
async fn request(socket: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    loop {
        let mut buf = [0; 4096];
        let n = timeout(WATCH, socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let len = header(head, "content-length")
                .map(|v| v.parse::<usize>().unwrap())
                .unwrap_or(0);
            if bytes.len() >= end + 4 + len {
                assert!(bytes.len() == end + 4 + len);
                return String::from_utf8(bytes).unwrap();
            }
        }
    }
}
async fn reply(socket: &mut TcpStream, status: u16, body: &str) {
    let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    socket.write_all(response.as_bytes()).await.unwrap();
}
async fn accept_driving<F: Future>(listener: &TcpListener, mut future: Pin<&mut F>) -> TcpStream {
    tokio::select! {
        socket = timeout(WATCH, listener.accept()) => socket.unwrap().unwrap().0,
        _ = &mut future => panic!("operation finished before expected request"),
    }
}
async fn read_driving<F: Future>(socket: &mut TcpStream, mut future: Pin<&mut F>) -> String {
    tokio::select! {
        req = request(socket) => req,
        _ = &mut future => panic!("operation finished before complete request"),
    }
}
async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

// Keep the actual operation(s) scheduled for the entire observation. A single
// manual poll can start an asynchronous connection without yet producing an
// observable request, so it is not enough to establish gate exclusion.
async fn quiet_driving<F: Future>(listener: &TcpListener, mut run: Pin<&mut F>) {
    tokio::select! {
        _ = tokio::time::sleep(QUIET) => {},
        _ = listener.accept() => panic!("unexpected connection while run should be gated"),
        _ = &mut run => panic!("run completed while it should be gated"),
    }
}

async fn quiet_driving_both<F: Future, G: Future>(
    listener: &TcpListener,
    mut first: Pin<&mut F>,
    mut second: Pin<&mut G>,
) {
    tokio::select! {
        _ = tokio::time::sleep(QUIET) => {},
        _ = listener.accept() => panic!("unexpected connection while runs should be gated"),
        _ = &mut first => panic!("queued run completed while it should be gated"),
        _ = &mut second => panic!("rebound run completed while it should be gated"),
    }
}
fn check_post(req: &str, language: &str, code: &str) {
    let (head, body) = req.split_once("\r\n\r\n").unwrap();
    assert!(head.lines().next() == Some("POST /endpoint-secret/prefix%2Fpart/processes HTTP/1.1"));
    assert!(header(head, "authorization") == Some("Bearer bearer-secret"));
    let value: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(value["sessionId"] == ID && value["language"] == language && value["code"] == code);
}
fn check_delete(req: &str) {
    let (head, body) = req.split_once("\r\n\r\n").unwrap();
    assert!(head.lines().next() == Some("DELETE /endpoint-secret/prefix%2Fpart/sessions/ctx-secret%20%E9%9B%AA%2F%25%3F%23 HTTP/1.1"));
    assert!(body.is_empty());
    assert!(header(head, "content-length").unwrap_or("0") == "0");
    assert!(header(head, "transfer-encoding").is_none());
    assert!(header(head, "content-type").is_none());
    assert!(header(head, "authorization") == Some("Bearer bearer-secret"));
    assert!(header(head, "accept") == Some("application/json"));
    assert!(header(head, "accept-encoding") == Some("identity"));
    assert!(header(head, "x-daytona-source") == Some("sdk-rust"));
    assert!(header(head, "x-daytona-sdk-version") == Some(env!("CARGO_PKG_VERSION")));
    assert!(header(head, "user-agent") == Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION"))));
    assert!(!req.contains("platform-secret"));
}
fn safe(text: &str) {
    for marker in [
        "ctx-secret",
        "雪",
        "language-secret",
        "code-secret",
        "endpoint-secret",
        "bearer-secret",
        "response-secret",
        "child-secret",
    ] {
        assert!(!text.contains(marker));
    }
}

// A deletion must not change a live gate, regardless of status or cancellation.
async fn active_gate_delete(status: Option<u16>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wrapper = SandboxBoundToolbox {
        sandbox_id: "sandbox-secret".into(),
        toolbox: toolbox(&listener, "bearer-secret"),
    };
    let p = wrapper.toolbox();
    let service = p.ordered_interpreter();
    let first_ctx = p
        .connect_interpreter_context(ID, "language-secret")
        .unwrap();
    let queued_ctx = p.connect_interpreter_context(ID, "python").unwrap();
    let alternate = p.connect_interpreter_context(ID, "other-language").unwrap();
    let identity = wrapper.interpreter_context_identity(&alternate).unwrap();
    let rebound = wrapper.reconnect_interpreter_context(&identity).unwrap();
    let mut first = Box::pin(service.run(
        &first_ctx,
        "code-secret-first",
        None,
        ExecuteProcessOptions::default(),
    ));
    let mut post = accept_driving(&listener, first.as_mut()).await;
    check_post(
        &read_driving(&mut post, first.as_mut()).await,
        "language-secret",
        "code-secret-first",
    );
    reply(&mut post, 200, DTO).await;
    let mut status_socket = accept_driving(&listener, first.as_mut()).await;
    let req = read_driving(&mut status_socket, first.as_mut()).await;
    assert!(
        req.starts_with("GET /endpoint-secret/prefix%2Fpart/processes/child-secret HTTP/1.1\r\n")
    );
    let mut queued = Box::pin(service.run(
        &queued_ctx,
        "code-secret-queued",
        None,
        ExecuteProcessOptions::default(),
    ));
    quiet_driving(&listener, queued.as_mut()).await;
    let mut deletion = Box::pin(service.request_delete(&first_ctx));
    let mut delete_socket = accept_driving(&listener, deletion.as_mut()).await;
    check_delete(&read_driving(&mut delete_socket, deletion.as_mut()).await);
    match status {
        Some(code) => {
            reply(
                &mut delete_socket,
                code,
                if code == 204 { "" } else { "response-secret" },
            )
            .await;
            let result = timeout(WATCH, &mut deletion).await.unwrap();
            if code == 204 {
                assert!(result.is_ok());
            } else {
                let error = result.unwrap_err();
                assert!(error == Error::HttpStatus { status: code });
                safe(&format!("{error:?} {error}"));
            }
        }
        None => {
            drop(deletion);
        }
    }
    let mut rebound_run = Box::pin(service.run(
        &rebound,
        "code-secret-rebound",
        None,
        ExecuteProcessOptions::default(),
    ));
    quiet_driving_both(&listener, queued.as_mut(), rebound_run.as_mut()).await;
    // Do not assume FIFO among two admitted waiters: drop the first rebound
    // attempt and re-submit it only after the queued run has acquired the gate.
    drop(rebound_run);
    reply(&mut status_socket, 200, DTO).await;
    let mut logs = accept_driving(&listener, first.as_mut()).await;
    assert!(read_driving(&mut logs, first.as_mut())
        .await
        .starts_with("GET /endpoint-secret/prefix%2Fpart/processes/child-secret/logs?"));
    quiet_driving(&listener, queued.as_mut()).await;
    reply(&mut logs, 200, LOGS).await;
    timeout(WATCH, &mut first).await.unwrap().unwrap();
    let mut queued_post = accept_driving(&listener, queued.as_mut()).await;
    check_post(
        &read_driving(&mut queued_post, queued.as_mut()).await,
        "python",
        "code-secret-queued",
    );
    let mut rebound_run = Box::pin(service.run(
        &rebound,
        "code-secret-rebound",
        None,
        ExecuteProcessOptions::default(),
    ));
    quiet_driving(&listener, rebound_run.as_mut()).await;
    // An ordinary start error releases the queued holder without tombstoning.
    reply(&mut queued_post, 500, "response-secret").await;
    let err = timeout(WATCH, &mut queued).await.unwrap().unwrap_err();
    assert!(err.phase() == ProcessExecutionPhase::Start);
    assert!(err.error() == &Error::HttpStatus { status: 500 });
    safe(&format!("{err:?} {err}"));
    let mut rebound_post = accept_driving(&listener, rebound_run.as_mut()).await;
    check_post(
        &read_driving(&mut rebound_post, rebound_run.as_mut()).await,
        "other-language",
        "code-secret-rebound",
    );
    drop(rebound_run);
    quiet(&listener).await;
}

#[tokio::test]
async fn delete_success_does_not_disrupt_held_or_queued_runs() {
    active_gate_delete(Some(204)).await;
}
#[tokio::test]
async fn delete_opaque_404_does_not_disrupt_held_or_queued_runs() {
    active_gate_delete(Some(404)).await;
}
#[tokio::test]
async fn delete_ordinary_error_does_not_disrupt_held_or_queued_runs() {
    active_gate_delete(Some(500)).await;
}
#[tokio::test]
async fn cancel_observed_delete_does_not_disrupt_held_or_queued_runs() {
    active_gate_delete(None).await;
}

#[tokio::test]
async fn foreign_toolbox_rejected_before_options_body_or_traffic() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = toolbox(&listener, "bearer-secret");
    // Identical endpoint and credentials still do not make these the same object.
    let duplicate = toolbox(&listener, "bearer-secret");
    let foreign = toolbox(&other_listener, "bearer-secret-other");
    let service = p.ordered_interpreter();
    safe(&format!("{service:?}"));
    for ctx in [
        duplicate
            .connect_interpreter_context(ID, "language-secret")
            .unwrap(),
        foreign
            .connect_interpreter_context(ID, "language-secret")
            .unwrap(),
    ] {
        let mut options = ExecuteProcessOptions::default();
        options.wait.timeout = Duration::ZERO;
        let e = service
            .run(&ctx, &"code-secret".repeat(10_000), None, options)
            .await
            .unwrap_err();
        assert!(e.phase() == ProcessExecutionPhase::Preflight);
        assert!(e.error() == &Error::InvalidConfig);
        assert!(e.process_id().is_none() && e.status().is_none());
        safe(&format!("{e:?} {e}"));
        let e = service.request_delete(&ctx).await.unwrap_err();
        assert!(e == Error::InvalidConfig);
        safe(&format!("{e:?} {e}"));
    }
    quiet(&listener).await;
    quiet(&other_listener).await;
}
