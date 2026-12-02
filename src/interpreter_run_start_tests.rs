use crate::{
    Error, ExecuteProcessOptions, PreparedToolbox, ProcessExecutionError, ProcessExecutionPhase,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);

fn toolbox(listener: &TcpListener, prefix: &str, token: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!("http://{}/{prefix}", listener.local_addr().unwrap()),
        token: token.to_owned(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}

async fn request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCHDOG, socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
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

fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
fn json_response(value: &Value) -> Vec<u8> {
    response(
        200,
        "Content-Type: application/json\r\n",
        value.to_string().as_bytes(),
    )
}
fn dto(id: &str, state: &str) -> Value {
    json!({"id":id,"kind":"code","cwd":"server-cwd","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
fn logs() -> Value {
    json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true})
}
async fn serve(listener: TcpListener, replies: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut requests = Vec::new();
    for reply in replies {
        let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
        requests.push(request(&mut socket).await);
        socket.write_all(&reply).await.unwrap();
    }
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected follow-up request"
    );
    requests
}
fn split(request: &[u8]) -> (&str, &str) {
    std::str::from_utf8(request)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
}
fn body(code: &str, language: &str, id: &str, cwd: Option<&str>) -> String {
    let quote = |s: &str| serde_json::to_string(s).unwrap();
    let cwd = cwd
        .map(|s| format!(",\"cwd\":{}", quote(s)))
        .unwrap_or_default();
    format!("{{\"kind\":\"code\",\"code\":{},\"language\":{},\"sessionId\":{}{cwd},\"stdin\":\"closed\",\"keepLogs\":\"on_exit_ttl\"}}", quote(code), quote(language), quote(id))
}
fn start_error(error: &ProcessExecutionError, expected: Error) {
    assert_eq!(error.phase(), ProcessExecutionPhase::Start);
    assert_eq!(error.error(), &expected);
    assert!(error.process_id().is_none());
    assert!(error.status().is_none());
    let rendered = format!("{error:?} {error} {:?}", std::error::Error::source(error));
    for secret in [
        "code-secret",
        "cwd-secret",
        "context-secret",
        "bearer-secret",
        "endpoint-secret",
        "response-secret",
    ] {
        assert!(!rendered.contains(secret), "secret in error");
    }
}
fn check_headers(head: &str, prefix: &str, token: &str) {
    assert_eq!(
        head.lines().next().unwrap(),
        format!("POST /{prefix}/processes HTTP/1.1")
    );
    let lower = head.to_ascii_lowercase();
    for expected in [
        format!("authorization: bearer {token}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "content-type: application/json".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(
            lower.lines().any(|line| line == expected),
            "missing header {expected}"
        );
    }
    assert!(!lower.contains("platform-secret"));
}

#[tokio::test]
async fn literal_wire_and_independent_toolboxes_use_acknowledged_children() {
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = toolbox(&listener_a, "a/endpoint-secret", "bearer-secret-a");
    let b = toolbox(&listener_b, "b/endpoint-secret", "bearer-secret-b");
    let child_a = "child/a ?";
    let child_b = "child-b";
    let server_a = tokio::spawn(serve(
        listener_a,
        vec![
            json_response(&dto(child_a, "terminal")),
            json_response(&dto(child_a, "terminal")),
            json_response(&logs()),
        ],
    ));
    let server_b = tokio::spawn(serve(
        listener_b,
        vec![
            json_response(&dto(child_b, "running")),
            json_response(&dto(child_b, "terminal")),
            json_response(&logs()),
        ],
    ));
    let context_a = a
        .connect_interpreter_context("context-secret", "python")
        .unwrap();
    let context_b = b
        .connect_interpreter_context("context-secret/雪\n", "λ\"\\\n")
        .unwrap();
    let run_a = context_a.run("", None, ExecuteProcessOptions::default());
    let run_b = context_b.run(
        "code-secret\n雪\"\\\u{0001}",
        Some(""),
        ExecuteProcessOptions::default(),
    );
    let (a_result, b_result) = tokio::time::timeout(WATCHDOG, async { tokio::join!(run_a, run_b) })
        .await
        .unwrap();
    assert_eq!(a_result.unwrap().status().process_id(), child_a);
    assert_eq!(b_result.unwrap().status().process_id(), child_b);
    for (requests, prefix, token, expected, child_route) in [
        (
            server_a.await.unwrap(),
            "a/endpoint-secret",
            "bearer-secret-a",
            body("", "python", "context-secret", None),
            "child%2Fa%20%3F",
        ),
        (
            server_b.await.unwrap(),
            "b/endpoint-secret",
            "bearer-secret-b",
            body(
                "code-secret\n雪\"\\\u{0001}",
                "λ\"\\\n",
                "context-secret/雪\n",
                Some(""),
            ),
            "child-b",
        ),
    ] {
        let (head, actual) = split(&requests[0]);
        check_headers(head, prefix, token);
        assert_eq!(actual, expected);
        assert_eq!(
            split(&requests[1]).0.lines().next().unwrap(),
            format!("GET /{prefix}/processes/{child_route} HTTP/1.1")
        );
        assert!(split(&requests[2])
            .0
            .lines()
            .next()
            .unwrap()
            .starts_with(&format!("GET /{prefix}/processes/{child_route}/logs?")));
        for request in &requests {
            assert!(!String::from_utf8_lossy(request).contains("platform-secret"));
        }
    }
}

#[tokio::test]
async fn serialized_cap_precedes_options_and_option_validation_is_before_io() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = toolbox(&listener, "prefix", "bearer-secret");
    let context = p
        .connect_interpreter_context("context-secret", "python")
        .unwrap();
    let base = body("", "python", "context-secret", None).len();
    // Newlines cost two serialized bytes, and a final ASCII byte adjusts parity.
    let make_code = |size: usize| {
        let n = size - base;
        format!("{}{}", "\n".repeat(n / 2), "x".repeat(n % 2))
    };
    let at_cap = make_code(65_536);
    let over_cap = make_code(65_537);
    assert_eq!(
        body(&at_cap, "python", "context-secret", None).len(),
        65_536
    );
    assert_eq!(
        body(&over_cap, "python", "context-secret", None).len(),
        65_537
    );
    let mut invalid = ExecuteProcessOptions::default();
    invalid.wait.timeout = Duration::ZERO;
    let err = context.run(&over_cap, None, invalid).await.unwrap_err();
    assert_eq!(err.phase(), ProcessExecutionPhase::Preflight);
    assert_eq!(err.error(), &Error::InvalidConfig);
    assert!(err.process_id().is_none() && err.status().is_none());
    for case in 0..4 {
        let mut options = ExecuteProcessOptions::default();
        match case {
            0 => {
                options.wait.timeout = Duration::ZERO;
                options.logs.cursor = Some(String::new());
                options.timeout = Duration::ZERO;
            }
            1 => {
                options.logs.cursor = Some(String::new());
                options.timeout = Duration::ZERO;
            }
            2 => options.logs.page_limit = 0,
            _ => options.timeout = Duration::ZERO,
        }
        let err = context.run("", None, options).await.unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Preflight);
        assert_eq!(
            err.error(),
            &if case == 1 || case == 2 {
                Error::InvalidLogCollectOptions
            } else {
                Error::InvalidWaitOptions
            }
        );
        assert!(err.process_id().is_none() && err.status().is_none());
    }
    assert!(timeout(QUIET, listener.accept()).await.is_err());
    let server = tokio::spawn(serve(
        listener,
        vec![
            json_response(&dto("child", "terminal")),
            json_response(&dto("child", "terminal")),
            json_response(&logs()),
        ],
    ));
    timeout(
        WATCHDOG,
        context.run(&at_cap, None, ExecuteProcessOptions::default()),
    )
    .await
    .unwrap()
    .unwrap();
    let requests = server.await.unwrap();
    assert_eq!(
        split(&requests[0]).1,
        body(&at_cap, "python", "context-secret", None)
    );
}

#[tokio::test]
async fn start_rejects_status_and_malformed_acknowledgements_without_retry() {
    let mut cases = vec![
        (
            response(
                404,
                "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
                b"response-secret {",
            ),
            Error::HttpStatus { status: 404 },
        ),
        (
            response(
                503,
                "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
                b"response-secret {",
            ),
            Error::HttpStatus { status: 503 },
        ),
        (
            response(
                200,
                "Content-Type: application/json\r\n",
                b"{\"response-secret\":",
            ),
            Error::InvalidResponse,
        ),
        (json_response(&json!([])), Error::InvalidResponse),
    ];
    for id in ["", " ", "\u{1c}", ".", "..", "context-secret"] {
        cases.push((json_response(&dto(id, "running")), Error::InvalidResponse));
    }
    let mut wrong_kind = dto("child", "running");
    wrong_kind["kind"] = json!("exec");
    cases.push((json_response(&wrong_kind), Error::InvalidResponse));
    for field in [
        "kind",
        "cwd",
        "stdin",
        "keepLogs",
        "state",
        "createdAt",
        "truncatedHead",
    ] {
        let mut invalid = dto("child", "running");
        invalid.as_object_mut().unwrap().remove(field);
        cases.push((json_response(&invalid), Error::InvalidResponse));
    }
    for (reply, expected) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = toolbox(&listener, "endpoint-secret", "bearer-secret");
        let server = tokio::spawn(serve(listener, vec![reply]));
        let context = p
            .connect_interpreter_context("context-secret", "python")
            .unwrap();
        let error = timeout(
            WATCHDOG,
            context.run(
                "code-secret",
                Some("cwd-secret"),
                ExecuteProcessOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        start_error(&error, expected);
        assert_eq!(server.await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn wrong_kind_or_id_on_fresh_status_stops_before_logs() {
    for bad in [
        {
            let mut v = dto("child", "terminal");
            v["kind"] = json!("exec");
            v
        },
        dto("different-child", "terminal"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = toolbox(&listener, "endpoint-secret", "bearer-secret");
        let server = tokio::spawn(serve(
            listener,
            vec![
                json_response(&dto("child", "terminal")),
                json_response(&bad),
            ],
        ));
        let context = p
            .connect_interpreter_context("context-secret", "python")
            .unwrap();
        let err = timeout(
            WATCHDOG,
            context.run("code-secret", None, ExecuteProcessOptions::default()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Wait);
        assert_eq!(err.error(), &Error::InvalidResponse);
        assert_eq!(err.process_id(), Some("child"));
        assert!(err.status().is_none());
        assert_eq!(server.await.unwrap().len(), 2);
    }
}

#[tokio::test]
async fn lost_ack_and_observed_timeout_do_not_retry_or_cleanup() {
    for delayed in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = toolbox(&listener, "endpoint-secret", "bearer-secret");
        let (seen, observed) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
            let req = request(&mut socket).await;
            seen.send(()).unwrap();
            timeout(WATCHDOG, released).await.unwrap().unwrap();
            drop(socket);
            assert!(timeout(QUIET, listener.accept()).await.is_err());
            req
        });
        let context = p
            .connect_interpreter_context("context-secret", "python")
            .unwrap();
        let mut options = ExecuteProcessOptions::default();
        if delayed {
            options.timeout = Duration::from_secs(1);
        }
        let run = context.run("code-secret", Some("cwd-secret"), options);
        let result = timeout(WATCHDOG, async {
            tokio::pin!(run);
            tokio::select! {
                _ = observed => {},
                _ = &mut run => panic!("run finished before observed request"),
            }
            if !delayed {
                release.send(()).unwrap();
                run.await.unwrap_err()
            } else {
                let error = run.await.unwrap_err();
                release.send(()).unwrap();
                error
            }
        })
        .await
        .unwrap();
        assert_eq!(result.phase(), ProcessExecutionPhase::Start);
        assert!(result.process_id().is_none() && result.status().is_none());
        if delayed {
            assert_eq!(result.error(), &Error::ProcessExecutionTimeout);
        }
        let req = server.await.unwrap();
        check_headers(split(&req).0, "endpoint-secret", "bearer-secret");
    }
}

#[tokio::test]
async fn dropping_observed_inflight_launch_does_not_retry_or_cleanup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = toolbox(&listener, "endpoint-secret", "bearer-secret");
    let (seen, observed) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
        let req = request(&mut socket).await;
        seen.send(()).unwrap();
        timeout(WATCHDOG, released).await.unwrap().unwrap();
        drop(socket);
        assert!(timeout(QUIET, listener.accept()).await.is_err());
        req
    });
    let context = p
        .connect_interpreter_context("context-secret", "python")
        .unwrap();
    {
        let run = context.run("code-secret", None, ExecuteProcessOptions::default());
        tokio::pin!(run);
        timeout(WATCHDOG, async {
            tokio::select! {
                _ = observed => {},
                _ = &mut run => panic!("launch unexpectedly completed"),
            }
        })
        .await
        .unwrap();
    } // The actual future is dropped, not merely its Pin<&mut _>.
    release.send(()).unwrap();
    let req = server.await.unwrap();
    check_headers(split(&req).0, "endpoint-secret", "bearer-secret");
}

#[tokio::test]
async fn escaped_cwd_is_preserved_without_optional_extra_fields() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = toolbox(&listener, "prefix", "bearer-secret");
    let server = tokio::spawn(serve(
        listener,
        vec![
            json_response(&dto("child", "running")),
            json_response(&dto("child", "terminal")),
            json_response(&logs()),
        ],
    ));
    let context = p
        .connect_interpreter_context("context-secret", "python")
        .unwrap();
    let cwd = " cwd-secret\n雪\"\\\u{0001} ";
    timeout(
        WATCHDOG,
        context.run(
            "payload-not-executed",
            Some(cwd),
            ExecuteProcessOptions::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let requests = server.await.unwrap();
    assert_eq!(
        split(&requests[0]).1,
        body(
            "payload-not-executed",
            "python",
            "context-secret",
            Some(cwd)
        )
    );
}
