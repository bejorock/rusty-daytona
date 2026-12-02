//! Offline ownership and identity-rebinding evidence for ordered interpreters.
use crate::{
    DaytonaClient, DaytonaConfig, Error, ExecuteProcessOptions, InterpreterContextCreateOptions,
    InterpreterContextIdentity, ProcessExecutionPhase, SandboxBoundToolbox,
};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(80);
const DTO: &str = r#"{"id":"child","kind":"code","cwd":".","stdin":"closed","keepLogs":"on_exit_ttl","state":"terminal","createdAt":"2030-02-28T12:34:56Z","truncatedHead":false}"#;
const LOGS: &str = r#"{"frames":[],"nextCursor":"","truncatedHead":false,"eof":true}"#;

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}
async fn request(socket: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    loop {
        let mut buf = [0; 4096];
        let n = timeout(WATCH, socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let len = header(head, "content-length")
                .map(|s| s.parse::<usize>().unwrap())
                .unwrap_or(0);
            if bytes.len() >= end + 4 + len {
                return String::from_utf8(bytes).unwrap();
            }
        }
    }
}
async fn reply(socket: &mut TcpStream, body: &str) {
    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    socket.write_all(response.as_bytes()).await.unwrap();
}
async fn prepare_pair() -> (
    SandboxBoundToolbox,
    SandboxBoundToolbox,
    TcpListener,
    TcpListener,
) {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", platform.local_addr().unwrap());
    let endpoint = format!("http://{}/prefix", toolbox.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for (step, bearer) in ["local-bearer-one", "local-bearer-two"]
            .into_iter()
            .enumerate()
            .flat_map(|(i, b)| [(2 * i, b), (2 * i + 1, b)])
        {
            let (mut socket, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
            let req = request(&mut socket).await;
            let (head, body) = req.split_once("\r\n\r\n").unwrap();
            assert_eq!(
                header(head, "authorization"),
                Some("Bearer platform-sentinel")
            );
            let response = if step % 2 == 0 {
                assert!(head.starts_with("GET /sandboxes/Sandbox HTTP/1.1\r\n"));
                assert!(body.is_empty());
                serde_json::json!({"id":"Sandbox","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
            } else {
                assert!(head.starts_with("POST /sandboxes/Sandbox/access-token HTTP/1.1\r\n"));
                assert_eq!(body, r#"{"operations":["toolbox:exec"],"ports":[]}"#);
                serde_json::json!({"access_token":bearer,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
            };
            reply(&mut socket, &response.to_string()).await;
        }
        platform
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-sentinel".into()),
        api_url: Some(api_url),
    })
    .unwrap();
    let first = client
        .prepare_sandbox_bound_toolbox("Sandbox")
        .await
        .unwrap();
    let second = client
        .prepare_sandbox_bound_toolbox("Sandbox")
        .await
        .unwrap();
    let platform = timeout(WATCH, server).await.unwrap().unwrap();
    (first, second, platform, toolbox)
}
fn pending<F: Future>(future: Pin<&mut F>) {
    let waker = std::task::Waker::noop();
    assert!(matches!(
        future.poll(&mut Context::from_waker(waker)),
        Poll::Pending
    ));
}
async fn accept_driving<F: Future>(listener: &TcpListener, mut future: Pin<&mut F>) -> TcpStream {
    tokio::select! {
        result = timeout(WATCH, listener.accept()) => result.unwrap().unwrap().0,
        _ = &mut future => panic!("operation completed before request"),
    }
}
async fn read_driving<F: Future>(socket: &mut TcpStream, mut future: Pin<&mut F>) -> String {
    tokio::select! {
        result = request(socket) => result,
        _ = &mut future => panic!("operation completed before request was read"),
    }
}
async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}
fn check_bearer(req: &str, expected: &str) {
    let (head, _) = req.split_once("\r\n\r\n").unwrap();
    assert_eq!(header(head, "authorization"), Some(expected));
    assert!(!req.contains("platform-sentinel"));
}

#[tokio::test]
async fn exact_toolbox_ownership_precedes_validation_and_no_io() {
    let (first, second, platform, toolbox) = prepare_pair().await;
    let a = first
        .toolbox()
        .connect_interpreter_context("ctx /雪?", " Python ")
        .unwrap();
    let b = second
        .toolbox()
        .connect_interpreter_context("ctx /雪?", " Python ")
        .unwrap();
    let service = first.toolbox().ordered_interpreter();
    let other_service = second.toolbox().ordered_interpreter();
    let mut invalid = ExecuteProcessOptions::default();
    invalid.wait.timeout = Duration::ZERO;
    let err = service
        .run(
            &b,
            &"sensitive-code".repeat(7000),
            Some("sensitive-cwd"),
            invalid,
        )
        .await
        .unwrap_err();
    assert_eq!(err.phase(), ProcessExecutionPhase::Preflight);
    assert_eq!(err.error(), &Error::InvalidConfig);
    assert!(err.process_id().is_none());
    assert!(err.status().is_none());
    let deletion = service.request_delete(&b).await.unwrap_err();
    assert_eq!(deletion, Error::InvalidConfig);
    assert_eq!(
        other_service.request_delete(&a).await.unwrap_err(),
        Error::InvalidConfig
    );
    let rendered = format!("{service:?} {err:?} {err} {deletion:?} {deletion}");
    for secret in [
        "ctx /雪?",
        " Python ",
        "sensitive-code",
        "sensitive-cwd",
        "local-bearer-one",
        "local-bearer-two",
        "platform-sentinel",
    ] {
        assert!(!rendered.contains(secret));
    }
    quiet(&platform).await;
    quiet(&toolbox).await;
    for (svc, handle, bearer) in [
        (&service, &a, "Bearer local-bearer-one"),
        (&other_service, &b, "Bearer local-bearer-two"),
    ] {
        let mut delete = Box::pin(svc.request_delete(handle));
        let mut socket = accept_driving(&toolbox, delete.as_mut()).await;
        let req = read_driving(&mut socket, delete.as_mut()).await;
        assert!(
            req.starts_with("DELETE /prefix/Sandbox/sessions/ctx%20%2F%E9%9B%AA%3F HTTP/1.1\r\n")
        );
        check_bearer(&req, bearer);
        reply(&mut socket, "{}").await;
        timeout(WATCH, &mut delete).await.unwrap().unwrap();
    }
    quiet(&platform).await;
    quiet(&toolbox).await;
}

#[tokio::test]
async fn serialized_identity_and_language_rebind_share_exact_id_gate_through_logs() {
    let (wrapper, _other, platform, toolbox) = prepare_pair().await;
    let original = wrapper
        .toolbox()
        .connect_interpreter_context("ctx /雪?", " Py\"雪 ")
        .unwrap();
    let identity = wrapper.interpreter_context_identity(&original).unwrap();
    let bytes = identity.to_json().unwrap();
    let decoded = InterpreterContextIdentity::from_json(&bytes).unwrap();
    let rebound = wrapper.reconnect_interpreter_context(&decoded).unwrap();
    let alternate = wrapper
        .toolbox()
        .connect_interpreter_context("ctx /雪?", "Other\\lang")
        .unwrap();
    let service = wrapper.toolbox().ordered_interpreter();
    let mut first =
        Box::pin(service.run(&original, "one\n雪", None, ExecuteProcessOptions::default()));
    let mut post = accept_driving(&toolbox, first.as_mut()).await;
    let req = read_driving(&mut post, first.as_mut()).await;
    assert!(req.starts_with("POST /prefix/Sandbox/processes HTTP/1.1\r\n"));
    check_bearer(&req, "Bearer local-bearer-one");
    assert_eq!(
        req.split_once("\r\n\r\n").unwrap().1,
        r#"{"kind":"code","code":"one\n雪","language":" Py\"雪 ","sessionId":"ctx /雪?","stdin":"closed","keepLogs":"on_exit_ttl"}"#
    );
    reply(&mut post, DTO).await;
    let mut status = accept_driving(&toolbox, first.as_mut()).await;
    let req = read_driving(&mut status, first.as_mut()).await;
    assert!(req.starts_with("GET /prefix/Sandbox/processes/child HTTP/1.1\r\n"));
    check_bearer(&req, "Bearer local-bearer-one");
    let mut second =
        Box::pin(service.run(&rebound, "two", Some(""), ExecuteProcessOptions::default()));
    let mut third = Box::pin(service.run(
        &alternate,
        "three",
        Some("dir/雪\""),
        ExecuteProcessOptions::default(),
    ));
    pending(second.as_mut());
    pending(third.as_mut());
    quiet(&toolbox).await;
    reply(&mut status, DTO).await;
    let mut logs = accept_driving(&toolbox, first.as_mut()).await;
    let req = read_driving(&mut logs, first.as_mut()).await;
    assert!(req.starts_with("GET /prefix/Sandbox/processes/child/logs?"));
    check_bearer(&req, "Bearer local-bearer-one");
    pending(second.as_mut());
    pending(third.as_mut());
    quiet(&toolbox).await;
    reply(&mut logs, LOGS).await;
    timeout(WATCH, &mut first).await.unwrap().unwrap();
    // Remove the competing waiter; no FIFO guarantee is assumed.
    drop(third);
    let mut post = accept_driving(&toolbox, second.as_mut()).await;
    let req = read_driving(&mut post, second.as_mut()).await;
    check_bearer(&req, "Bearer local-bearer-one");
    assert_eq!(
        req.split_once("\r\n\r\n").unwrap().1,
        r#"{"kind":"code","code":"two","language":" Py\"雪 ","sessionId":"ctx /雪?","cwd":"","stdin":"closed","keepLogs":"on_exit_ttl"}"#
    );
    reply(&mut post, DTO).await;
    let mut status = accept_driving(&toolbox, second.as_mut()).await;
    let _ = read_driving(&mut status, second.as_mut()).await;
    reply(&mut status, DTO).await;
    let mut logs = accept_driving(&toolbox, second.as_mut()).await;
    let _ = read_driving(&mut logs, second.as_mut()).await;
    reply(&mut logs, LOGS).await;
    timeout(WATCH, &mut second).await.unwrap().unwrap();
    let mut third = Box::pin(service.run(
        &alternate,
        "three",
        Some("dir/雪\""),
        ExecuteProcessOptions::default(),
    ));
    let mut post = accept_driving(&toolbox, third.as_mut()).await;
    let req = read_driving(&mut post, third.as_mut()).await;
    check_bearer(&req, "Bearer local-bearer-one");
    assert_eq!(
        req.split_once("\r\n\r\n").unwrap().1,
        r#"{"kind":"code","code":"three","language":"Other\\lang","sessionId":"ctx /雪?","cwd":"dir/雪\"","stdin":"closed","keepLogs":"on_exit_ttl"}"#
    );
    drop(third);
    quiet(&toolbox).await;
    quiet(&platform).await;
}

#[tokio::test]
async fn created_and_listed_handles_join_existing_gate() {
    let (wrapper, _other, platform, toolbox) = prepare_pair().await;
    let mut create = Box::pin(wrapper.toolbox().request_interpreter_context_create(
        "python",
        InterpreterContextCreateOptions {
            context_id: Some("same"),
            ..Default::default()
        },
    ));
    let mut socket = accept_driving(&toolbox, create.as_mut()).await;
    let req = read_driving(&mut socket, create.as_mut()).await;
    assert!(req.starts_with("POST /prefix/Sandbox/sessions HTTP/1.1\r\n"));
    check_bearer(&req, "Bearer local-bearer-one");
    reply(&mut socket, r#"{"id":"same","kernel":"python"}"#).await;
    let created = timeout(WATCH, &mut create).await.unwrap().unwrap();
    let mut list = Box::pin(wrapper.toolbox().list_interpreter_contexts());
    let mut socket = accept_driving(&toolbox, list.as_mut()).await;
    let req = read_driving(&mut socket, list.as_mut()).await;
    assert!(req.starts_with("GET /prefix/Sandbox/sessions HTTP/1.1\r\n"));
    check_bearer(&req, "Bearer local-bearer-one");
    reply(&mut socket, r#"{"items":[{"id":"same","kernel":"other"}]}"#).await;
    let listed = timeout(WATCH, &mut list).await.unwrap().unwrap();
    let service = wrapper.toolbox().ordered_interpreter();
    let mut holder =
        Box::pin(service.run(&created, "created", None, ExecuteProcessOptions::default()));
    let mut socket = accept_driving(&toolbox, holder.as_mut()).await;
    let req = read_driving(&mut socket, holder.as_mut()).await;
    assert!(req.contains(r#""code":"created","language":"python","sessionId":"same""#));
    let mut waiter = Box::pin(service.run(
        &listed[0],
        "listed",
        Some(""),
        ExecuteProcessOptions::default(),
    ));
    pending(waiter.as_mut());
    quiet(&toolbox).await;
    drop(holder);
    let mut socket = accept_driving(&toolbox, waiter.as_mut()).await;
    let req = read_driving(&mut socket, waiter.as_mut()).await;
    assert!(req.contains(r#""code":"listed","language":"other","sessionId":"same","cwd":"""#));
    check_bearer(&req, "Bearer local-bearer-one");
    drop(waiter);
    quiet(&toolbox).await;
    quiet(&platform).await;
}
