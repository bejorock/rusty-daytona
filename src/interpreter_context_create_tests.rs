use crate::{
    interpreter_context_create::InterpreterContextCreateOptions, DaytonaClient, DaytonaConfig,
    Error, PreparedToolbox,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);

fn prepared(listener: &TcpListener) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!(
            "http://{}/prefix/endpoint-secret",
            listener.local_addr().unwrap()
        ),
        token: "bearer-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCHDOG, socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
            let h = std::str::from_utf8(&bytes[..end]).unwrap();
            let len = h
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
fn split(request: &[u8]) -> (&str, &str) {
    std::str::from_utf8(request)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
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
fn json_response(status: u16, body: &str) -> Vec<u8> {
    response(
        status,
        "Content-Type: application/json\r\n",
        body.as_bytes(),
    )
}
async fn server(replies: Vec<Vec<u8>>) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener);
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
            requests.push(read_request(&mut socket).await);
            socket.write_all(&reply).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
        requests
    });
    (p, task)
}
fn safe(text: &str) {
    for marker in [
        "id-secret",
        "returned-secret",
        "language-secret",
        "cwd-secret",
        "env-key-secret",
        "env-value-secret",
        "bearer-secret",
        "endpoint-secret",
        "platform-secret",
        "body-secret",
    ] {
        assert!(!text.contains(marker), "leaked {marker}");
    }
}
fn safe_error(err: &Error) {
    safe(&format!(
        "{err:?} {err} {:?}",
        std::error::Error::source(err)
    ));
}
fn assert_headers(head: &str) {
    let h = head.to_ascii_lowercase();
    for line in [
        "authorization: bearer bearer-secret".to_owned(),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "content-type: application/json".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(h.lines().any(|v| v == line), "missing {line}");
    }
    assert!(!h.contains("platform-secret"));
}

#[tokio::test]
async fn exact_body_literal_binding_and_debug() {
    let (p, task) = server(vec![
        json_response(
            201,
            r#"{"id":"returned-secret","kernel":"python","ignored":{"ok":true}}"#,
        ),
        json_response(
            200,
            r#"{"id":" returned-secret ","kernel":"language-secret"}"#,
        ),
        json_response(200, r#"{"id":"ok","kernel":"python"}"#),
    ])
    .await;
    let context = p
        .request_interpreter_context_create("python", Default::default())
        .await
        .unwrap();
    assert_eq!(context.expose_id(), "returned-secret");
    assert_eq!(context.expose_language(), "python");
    assert!(std::ptr::eq(context.toolbox, &p));
    safe(&format!("{context:?} {p:?}"));
    let env = BTreeMap::from([
        ("".to_string(), "".to_string()),
        (
            "env-key-secret\n".to_string(),
            "env-value-secret☃\"\\".to_string(),
        ),
    ]);
    let options = InterpreterContextCreateOptions {
        context_id: Some(" id-secret / "),
        cwd: Some(" cwd-secret\n☃ "),
        env: Some(&env),
    };
    safe(&format!("{options:?}"));
    let context = p
        .request_interpreter_context_create("language-secret", options)
        .await
        .unwrap();
    assert_eq!(context.expose_id(), " returned-secret ");
    assert_eq!(context.expose_language(), "language-secret");
    safe(&format!("{context:?}"));
    let empty = BTreeMap::new();
    p.request_interpreter_context_create(
        "python",
        InterpreterContextCreateOptions {
            context_id: None,
            cwd: Some(""),
            env: Some(&empty),
        },
    )
    .await
    .unwrap();
    let requests = task.await.unwrap();
    for req in &requests {
        assert!(split(req)
            .0
            .starts_with("POST /prefix/endpoint-secret/sessions HTTP/1.1\r\n"));
        assert_headers(split(req).0);
    }
    assert_eq!(split(&requests[0]).1, r#"{"kernel":"python"}"#);
    assert_eq!(split(&requests[1]).1, "{\"kernel\":\"language-secret\",\"id\":\" id-secret / \",\"cwd\":\" cwd-secret\\n☃ \",\"env\":{\"\":\"\",\"env-key-secret\\n\":\"env-value-secret☃\\\"\\\\\"}}");
    assert_eq!(
        split(&requests[2]).1,
        r#"{"kernel":"python","cwd":"","env":{}}"#
    );
    assert_eq!(
        serde_json::from_str::<Value>(split(&requests[1]).1).unwrap(),
        json!({"kernel":"language-secret","id":" id-secret / ","cwd":" cwd-secret\n☃ ","env":{"":"","env-key-secret\n":"env-value-secret☃\"\\"}})
    );
}

#[tokio::test]
async fn preflight_and_escaped_request_boundaries() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener);
    let huge = "x".repeat(70_000);
    for id in ["", " ", "\u{2003}", ".", ".."] {
        let err = p
            .request_interpreter_context_create(
                "shell",
                InterpreterContextCreateOptions {
                    context_id: Some(id),
                    cwd: Some(&huge),
                    env: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidProcessId);
        safe_error(&err);
    }
    for language in ["", "shell"] {
        let err = p
            .request_interpreter_context_create(language, Default::default())
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidConfig);
        safe_error(&err);
    }
    // The quote expands to two JSON bytes. Include it at both boundaries.
    let cwd = format!(
        "\"{}",
        "x".repeat(65_536 - r#"{"kernel":"python","cwd":"\""#.len() - 2)
    );
    let actual = serde_json::to_vec(&json!({"kernel":"python","cwd":cwd})).unwrap();
    assert_eq!(actual.len(), 65_536);
    let over = format!("{cwd}x");
    let err = p
        .request_interpreter_context_create(
            "python",
            InterpreterContextCreateOptions {
                cwd: Some(&over),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err, Error::InvalidConfig);
    safe_error(&err);
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
    let server = tokio::spawn(async move {
        let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
        let req = read_request(&mut socket).await;
        assert_eq!(split(&req).1.len(), 65_536);
        assert_eq!(
            serde_json::from_str::<Value>(split(&req).1).unwrap()["cwd"],
            cwd
        );
        socket
            .write_all(&json_response(201, r#"{"id":"ok","kernel":"python"}"#))
            .await
            .unwrap();
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
    });
    p.request_interpreter_context_create(
        "python",
        InterpreterContextCreateOptions {
            cwd: Some(&over[..over.len() - 1]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn unknown_and_whitespace_languages_reach_server_and_status_is_authoritative() {
    let (p, task) = server(vec![
        json_response(403, "body-secret"),
        json_response(503, "body-secret"),
    ])
    .await;
    for (lang, status) in [("language-secret", 403), (" ", 503)] {
        let err = p
            .request_interpreter_context_create(lang, Default::default())
            .await
            .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
        safe_error(&err);
    }
    let req = task.await.unwrap();
    assert_eq!(split(&req[0]).1, r#"{"kernel":"language-secret"}"#);
    assert_eq!(split(&req[1]).1, r#"{"kernel":" "}"#);
}

#[tokio::test]
async fn identity_and_strict_json_failures_are_atomic() {
    let cases = [
        "[]",
        "null",
        r#"{"session":{"id":"ok","kernel":"python"}}"#,
        r#"{"kernel":"python"}"#,
        r#"{"id":null,"kernel":"python"}"#,
        r#"{"id":1,"kernel":"python"}"#,
        r#"{"id":"","kernel":"python"}"#,
        r#"{"id":" ","kernel":"python"}"#,
        r#"{"id":".","kernel":"python"}"#,
        r#"{"id":"..","kernel":"python"}"#,
        r#"{"id":"ok"}"#,
        r#"{"id":"ok","kernel":null}"#,
        r#"{"id":"ok","kernel":1}"#,
        r#"{"id":"ok","kernel":""}"#,
        r#"{"id":"ok","kernel":"other"}"#,
        r#"{"id":"ok","kernel":"python","id":"ok"}"#,
        r#"{"id":"ok","kernel":"python","ignored":{"x":1,"x":2}}"#,
        r#"{"id":"ok","kernel":"python"} trailing"#,
    ];
    let (p, task) = server(cases.iter().map(|s| json_response(200, s)).collect()).await;
    for _ in cases {
        let err = p
            .request_interpreter_context_create("python", Default::default())
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidResponse);
        safe_error(&err);
    }
    assert_eq!(task.await.unwrap().len(), cases.len());
}

#[tokio::test]
async fn media_encoding_status_and_streamed_response_caps() {
    let mut replies = vec![
        response(403, "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n", b"body-secret"),
        response(404, "", b"body-secret"),
        response(500, "", b"body-secret"),
        response(200, "", b"{}"),
        response(200, "Content-Type: text/plain\r\n", b"{}"),
        response(200, "Content-Type: application/json\r\nContent-Type: application/json\r\n", b"{}"),
        response(200, "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", b"{}"),
        response(200, "Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: identity\r\n", br#"{"id":"ok","kernel":"python"}"#),
    ];
    let prefix = r#"{"id":"ok","kernel":"python","ignored":""#;
    let suffix = "\"}";
    let boundary = format!(
        "{prefix}{}{suffix}",
        "x".repeat(65_536 - prefix.len() - suffix.len())
    );
    let overflow = format!(
        "{prefix}{}{suffix}",
        "x".repeat(65_537 - prefix.len() - suffix.len())
    );
    replies.push(json_response(200, &boundary));
    replies.push(json_response(200, &overflow));
    let (p, task) = server(replies).await;
    for expected in [
        Error::HttpStatus { status: 403 },
        Error::HttpStatus { status: 404 },
        Error::HttpStatus { status: 500 },
        Error::InvalidResponse,
        Error::InvalidResponse,
        Error::InvalidResponse,
        Error::InvalidResponse,
    ] {
        let err = p
            .request_interpreter_context_create("python", Default::default())
            .await
            .unwrap_err();
        assert_eq!(err, expected);
        safe_error(&err);
    }
    for _ in 0..2 {
        assert_eq!(
            p.request_interpreter_context_create("python", Default::default())
                .await
                .unwrap()
                .expose_id(),
            "ok"
        );
    }
    let err = p
        .request_interpreter_context_create("python", Default::default())
        .await
        .unwrap_err();
    assert_eq!(err, Error::ResponseTooLarge);
    safe_error(&err);
    assert_eq!(task.await.unwrap().len(), 10);
}

#[tokio::test]
async fn observed_request_cancellation_and_header_body_timeout() {
    for phase in 0..4 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(&listener);
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
        if phase == 3 {
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| *slot.borrow_mut() = Some(chunk_tx));
        }
        let server = tokio::spawn(async move {
            let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
            let req = read_request(&mut socket).await;
            assert!(split(&req)
                .0
                .starts_with("POST /prefix/endpoint-secret/sessions HTTP/1.1\r\n"));
            assert_headers(split(&req).0);
            if phase >= 2 {
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
            }
            seen_tx.send(()).unwrap();
            let mut b = [0; 1];
            let closed = timeout(WATCHDOG, socket.read(&mut b)).await.unwrap();
            assert!(
                matches!(closed, Ok(0))
                    || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
            );
            assert!(timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err());
        });
        let task = tokio::spawn(async move {
            p.request_interpreter_context_create_inner(
                "language-secret",
                Default::default(),
                if phase == 0 || phase == 3 {
                    WATCHDOG
                } else {
                    Duration::from_millis(500)
                },
            )
            .await
            .map(|_| ())
        });
        timeout(WATCHDOG, seen_rx).await.unwrap().unwrap();
        if phase == 3 {
            timeout(WATCHDOG, chunk_rx).await.unwrap().unwrap();
        }
        if phase == 0 || phase == 3 {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let err = timeout(WATCHDOG, task).await.unwrap().unwrap().unwrap_err();
            assert_eq!(err, Error::Timeout);
            safe_error(&err);
        }
        timeout(WATCHDOG, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn transport_error_is_redacted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener);
    drop(listener);
    let err = p
        .request_interpreter_context_create(
            "language-secret",
            InterpreterContextCreateOptions {
                context_id: Some("id-secret"),
                cwd: Some("cwd-secret"),
                env: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err, Error::Transport);
    safe_error(&err);
}

#[tokio::test]
async fn real_preparation_preserves_credential_boundary() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let toolbox_url = format!(
        "http://{}/prefix/endpoint-secret",
        toolbox.local_addr().unwrap()
    );
    let (release, released) = tokio::sync::oneshot::channel();
    let platform_task = tokio::spawn(async move {
        for step in 0..2 {
            let (mut socket, _) = timeout(WATCHDOG, platform.accept()).await.unwrap().unwrap();
            let req = read_request(&mut socket).await;
            let (head, body) = split(&req);
            assert!(head
                .lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer platform-secret")));
            let value = if step == 0 {
                assert!(head.starts_with("GET /sandboxes/sandbox HTTP/1.1\r\n"));
                json!({"id":"sandbox","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":toolbox_url})
            } else {
                assert!(head.starts_with("POST /sandboxes/sandbox/access-token HTTP/1.1\r\n"));
                assert_eq!(body, r#"{"operations":["toolbox:exec"],"ports":[]}"#);
                json!({"access_token":"bearer-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
            };
            socket
                .write_all(&json_response(200, &value.to_string()))
                .await
                .unwrap();
        }
        timeout(WATCHDOG, released).await.unwrap().unwrap();
        assert!(timeout(Duration::from_millis(100), platform.accept())
            .await
            .is_err());
    });
    let toolbox_task = tokio::spawn(async move {
        let (mut socket, _) = timeout(WATCHDOG, toolbox.accept()).await.unwrap().unwrap();
        let req = read_request(&mut socket).await;
        assert!(split(&req)
            .0
            .starts_with("POST /prefix/endpoint-secret/sandbox/sessions HTTP/1.1\r\n"));
        assert_headers(split(&req).0);
        assert_eq!(split(&req).1, r#"{"kernel":"python"}"#);
        socket
            .write_all(&json_response(201, r#"{"id":"ok","kernel":"python"}"#))
            .await
            .unwrap();
        assert!(timeout(Duration::from_millis(100), toolbox.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let p = client.prepare_toolbox("sandbox").await.unwrap();
    let context = p
        .request_interpreter_context_create("python", Default::default())
        .await
        .unwrap();
    assert_eq!(context.expose_id(), "ok");
    assert!(std::ptr::eq(context.toolbox, &p));
    release.send(()).unwrap();
    timeout(WATCHDOG, platform_task).await.unwrap().unwrap();
    timeout(WATCHDOG, toolbox_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn chunked_response_cap_uses_streamed_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener);
    let server = tokio::spawn(async move {
        for size in [65_536usize, 65_537] {
            let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
            let _ = read_request(&mut socket).await;
            let prefix = r#"{"id":"ok","kernel":"python","ignored":""#;
            let suffix = "\"}";
            let body = format!(
                "{prefix}{}{suffix}",
                "x".repeat(size - prefix.len() - suffix.len())
            );
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            for chunk in body.as_bytes().chunks(8192) {
                socket
                    .write_all(format!("{:X}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                socket.write_all(chunk).await.unwrap();
                socket.write_all(b"\r\n").await.unwrap();
            }
            socket.write_all(b"0\r\n\r\n").await.unwrap();
        }
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
    });
    assert_eq!(
        p.request_interpreter_context_create("python", Default::default())
            .await
            .unwrap()
            .expose_id(),
        "ok"
    );
    let err = p
        .request_interpreter_context_create("python", Default::default())
        .await
        .unwrap_err();
    assert_eq!(err, Error::ResponseTooLarge);
    server.await.unwrap();
}
