//! Inert loopback evidence for ordered interpreter gate scope and lifetime.
use crate::{
    Error, ExecuteProcessOptions, ImplicitInterpreterOptions, PreparedToolbox,
    ProcessExecutionPhase, SandboxBoundToolbox,
};
use serde_json::{json, Value};
use std::{future::Future, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const CHILD: &str = "synthetic-child";
fn dto() -> Value {
    json!({"id":CHILD,"kind":"code","cwd":".","stdin":"closed","keepLogs":"on_exit_ttl","state":"terminal","createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
fn logs() -> Value {
    json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true})
}
struct Request {
    bytes: Vec<u8>,
    reply: oneshot::Sender<(u16, String)>,
    closed: oneshot::Receiver<()>,
}
impl Request {
    fn respond(self, status: u16, body: Value) {
        let _ = self.reply.send((status, body.to_string()));
    }
    fn parts(&self) -> (&str, &str) {
        std::str::from_utf8(&self.bytes)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap()
    }
    fn route(&self, route: &str) {
        assert_eq!(self.parts().0.lines().next().unwrap(), route);
    }
    fn body(&self) -> Value {
        serde_json::from_str(self.parts().1).unwrap()
    }
}
async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let mut buf = [0; 4096];
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n != 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let length = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find_map(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if bytes.len() >= end + 4 + length {
                return bytes;
            }
        }
    }
}
async fn fixture() -> (
    PreparedToolbox,
    mpsc::UnboundedReceiver<Request>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let bytes = timeout(WATCH, read_request(&mut socket)).await.unwrap();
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
                    result = response => if let Ok((status, body)) = result {
                        let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = socket.write_all(wire.as_bytes()).await;
                    },
                    result = socket.read(&mut buf) => if matches!(result, Ok(0) | Err(_)) { let _ = closed_tx.send(()); },
                }
            });
        }
    });
    (
        PreparedToolbox {
            endpoint,
            token: "synthetic-bearer".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        },
        rx,
        server,
    )
}
async fn next<F: Future>(
    rx: &mut mpsc::UnboundedReceiver<Request>,
    mut future: Pin<&mut F>,
) -> Request {
    timeout(WATCH, async { tokio::select! { req = rx.recv() => req.expect("server ended"), _ = &mut future => panic!("operation completed before request") } }).await.expect("request watchdog")
}
// Re-poll the actual future while independently accepting and reading sockets.
async fn blocked<F: Future>(rx: &mut mpsc::UnboundedReceiver<Request>, mut future: Pin<&mut F>) {
    timeout(WATCH, async {
        for _ in 0..100 {
            std::future::poll_fn(|cx| { assert!(future.as_mut().poll(cx).is_pending(), "unexpected completion"); std::task::Poll::Ready(()) }).await;
            tokio::task::yield_now().await;
            assert!(rx.try_recv().is_err(), "unexpected request");
        }
        let quiet = tokio::time::sleep(Duration::from_millis(50));
        tokio::pin!(quiet);
        tokio::select! {
            req = rx.recv() => { assert!(req.is_none(), "unexpected request"); panic!("server ended"); },
            _ = &mut future => panic!("unexpected completion"),
            _ = &mut quiet => {},
        }
    }).await.expect("blocked watchdog");
}
async fn finish<F: Future>(
    rx: &mut mpsc::UnboundedReceiver<Request>,
    mut run: Pin<&mut F>,
) -> F::Output {
    let status = next(rx, run.as_mut()).await;
    status.route("GET /prefix/processes/synthetic-child HTTP/1.1");
    status.respond(200, dto());
    let page = next(rx, run.as_mut()).await;
    page.route("GET /prefix/processes/synthetic-child/logs?encoding=base64&limit=128 HTTP/1.1");
    page.respond(200, logs());
    timeout(WATCH, run).await.expect("completion watchdog")
}

#[tokio::test]
async fn same_id_rebound_different_language_held_through_status_and_logs() {
    let (toolbox, mut rx, server) = fixture().await;
    let wrapper = SandboxBoundToolbox {
        sandbox_id: "synthetic-sandbox".into(),
        toolbox,
    };
    let a = wrapper
        .toolbox()
        .connect_interpreter_context("id /雪?", "python")
        .unwrap();
    let identity = wrapper.interpreter_context_identity(&a).unwrap();
    let rebound = wrapper.reconnect_interpreter_context(&identity).unwrap();
    let b = wrapper
        .toolbox()
        .connect_interpreter_context(rebound.expose_id(), "other-language")
        .unwrap();
    let service = wrapper.toolbox().ordered_interpreter();
    let mut first =
        Box::pin(service.run(&rebound, "inert-a", None, ExecuteProcessOptions::default()));
    let post = next(&mut rx, first.as_mut()).await;
    post.route("POST /prefix/processes HTTP/1.1");
    assert!(post.body()["sessionId"] == "id /雪?");
    assert!(post.body()["language"] == "python");
    post.respond(201, dto());
    let status = next(&mut rx, first.as_mut()).await;
    let mut second =
        Box::pin(service.run(&b, "inert-b", Some(""), ExecuteProcessOptions::default()));
    blocked(&mut rx, second.as_mut()).await;
    status.respond(200, dto());
    let page = next(&mut rx, first.as_mut()).await;
    page.route("GET /prefix/processes/synthetic-child/logs?encoding=base64&limit=128 HTTP/1.1");
    blocked(&mut rx, second.as_mut()).await;
    page.respond(200, logs());
    timeout(WATCH, &mut first).await.unwrap().unwrap();
    let post = next(&mut rx, second.as_mut()).await;
    post.route("POST /prefix/processes HTTP/1.1");
    assert!(post.body()["sessionId"] == "id /雪?");
    assert!(post.body()["language"] == "other-language");
    assert_eq!(post.body()["cwd"], "");
    post.respond(201, dto());
    finish(&mut rx, second.as_mut()).await.unwrap();
    server.abort();
}

#[tokio::test]
async fn exact_id_instance_legacy_and_implicit_are_independent() {
    let (toolbox, mut rx, server) = fixture().await;
    let service = toolbox.ordered_interpreter();
    let other = toolbox.ordered_interpreter();
    let same = toolbox
        .connect_interpreter_context("code-python", "python")
        .unwrap();
    let upper = toolbox
        .connect_interpreter_context("Code-python", "python")
        .unwrap();
    let spaced = toolbox
        .connect_interpreter_context(" code-python ", "python")
        .unwrap();
    let mut holder = Box::pin(service.run(&same, "held", None, ExecuteProcessOptions::default()));
    let held = next(&mut rx, holder.as_mut()).await;
    for ctx in [&upper, &spaced] {
        let mut run =
            Box::pin(service.run(ctx, "other-id", None, ExecuteProcessOptions::default()));
        let req = next(&mut rx, run.as_mut()).await;
        assert!(req.body()["sessionId"] == ctx.expose_id());
        req.respond(201, dto());
        finish(&mut rx, run.as_mut()).await.unwrap();
    }
    let mut separate =
        Box::pin(other.run(&same, "separate", None, ExecuteProcessOptions::default()));
    let req = next(&mut rx, separate.as_mut()).await;
    req.respond(201, dto());
    finish(&mut rx, separate.as_mut()).await.unwrap();
    let mut direct = Box::pin(same.run("direct", None, ExecuteProcessOptions::default()));
    let req = next(&mut rx, direct.as_mut()).await;
    assert!(req.body()["code"] == "direct");
    req.respond(201, dto());
    finish(&mut rx, direct.as_mut()).await.unwrap();
    let implicit = toolbox.implicit_interpreter();
    let mut run = Box::pin(implicit.run("implicit", ImplicitInterpreterOptions::default()));
    let req = next(&mut rx, run.as_mut()).await;
    assert!(req.body()["code"] == "implicit");
    req.respond(201, dto());
    finish(&mut rx, run.as_mut()).await.unwrap();
    let mut isolated = Box::pin(toolbox.run_isolated_interpreter(
        "isolated",
        "python",
        crate::IsolatedInterpreterOptions::default(),
    ));
    let create = next(&mut rx, isolated.as_mut()).await;
    create.route("POST /prefix/sessions HTTP/1.1");
    create.respond(201, json!({"id":"code-python","kernel":"python"}));
    let post = next(&mut rx, isolated.as_mut()).await;
    assert!(post.body()["sessionId"] == "code-python");
    post.respond(201, dto());
    let status = next(&mut rx, isolated.as_mut()).await;
    status.respond(200, dto());
    let page = next(&mut rx, isolated.as_mut()).await;
    page.respond(200, logs());
    let delete = next(&mut rx, isolated.as_mut()).await;
    delete.route("DELETE /prefix/sessions/code-python HTTP/1.1");
    delete.respond(200, json!({}));
    let result = timeout(WATCH, isolated).await.unwrap().unwrap();
    assert!(result.execution().is_ok());
    assert!(result.cleanup().is_ok());
    held.respond(201, dto());
    finish(&mut rx, holder.as_mut()).await.unwrap();
    server.abort();
}

#[tokio::test]
async fn failure_and_dropped_holder_release_and_dropped_waiter_never_submits() {
    let (toolbox, mut rx, server) = fixture().await;
    let service = toolbox.ordered_interpreter();
    let context = toolbox
        .connect_interpreter_context("same", "python")
        .unwrap();
    let mut first =
        Box::pin(service.run(&context, "first", None, ExecuteProcessOptions::default()));
    let post = next(&mut rx, first.as_mut()).await;
    post.respond(201, dto());
    let status = next(&mut rx, first.as_mut()).await;
    let mut second =
        Box::pin(service.run(&context, "second", None, ExecuteProcessOptions::default()));
    blocked(&mut rx, second.as_mut()).await;
    status.respond(500, json!({"message":"sensitive-error"}));
    let err = timeout(WATCH, &mut first).await.unwrap().unwrap_err();
    assert_eq!(err.phase(), ProcessExecutionPhase::Wait);
    assert_eq!(err.error(), &Error::HttpStatus { status: 500 });
    assert!(!format!("{err:?} {err}").contains("sensitive-error"));
    let held = next(&mut rx, second.as_mut()).await;
    assert!(held.body()["code"] == "second");
    let mut cancelled = Box::pin(service.run(
        &context,
        "cancelled",
        None,
        ExecuteProcessOptions::default(),
    ));
    blocked(&mut rx, cancelled.as_mut()).await;
    drop(cancelled);
    let mut successor = Box::pin(service.run(
        &context,
        "successor",
        None,
        ExecuteProcessOptions::default(),
    ));
    blocked(&mut rx, successor.as_mut()).await;
    drop(second);
    timeout(WATCH, held.closed).await.unwrap().unwrap();
    let post = next(&mut rx, successor.as_mut()).await;
    assert!(post.body()["code"] == "successor");
    post.respond(201, dto());
    finish(&mut rx, successor.as_mut()).await.unwrap();
    assert!(timeout(Duration::from_millis(100), rx.recv())
        .await
        .is_err());
    server.abort();
}
