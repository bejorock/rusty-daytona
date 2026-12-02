use crate::{
    Error, PreparedToolbox, ProcessStartState, ShellSessionCommandOptions, ShellSessionKeepLogs,
};
use serde_json::{json, Value};
use std::{
    future::Future,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const ID: &str = "session /?%\"\\☃";

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix%2Fsecret", l.local_addr().unwrap());
    (l, url)
}
fn prepared(endpoint: String, token: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: token.into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn request(s: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..pos]).unwrap();
            let len: usize = h
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().unwrap())
                })
                .unwrap();
            if data.len() >= pos + 4 + len {
                return data;
            }
        }
    }
}
fn body(req: &[u8]) -> &[u8] {
    let p = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    &req[p + 4..]
}
fn ack() -> Value {
    json!({"id":"process-secret","kind":"exec","cwd":"cwd-secret","stdin":"closed","keepLogs":"on_exit_ttl","state":"running","createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
fn response(status: u16, bytes: &[u8]) -> Vec<u8> {
    let mut result = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).into_bytes();
    result.extend_from_slice(bytes);
    result
}
async fn serve_once(l: TcpListener, reply: Vec<u8>) -> Vec<u8> {
    let (mut s, _) = timeout(Duration::from_secs(5), l.accept())
        .await
        .unwrap()
        .unwrap();
    let req = request(&mut s).await;
    s.write_all(&reply).await.unwrap();
    assert!(timeout(Duration::from_millis(40), l.accept())
        .await
        .is_err());
    req
}
async fn run(
    command: &str,
    options: ShellSessionCommandOptions<'_>,
    reply: Vec<u8>,
) -> (Result<crate::ProcessStartAccepted, Error>, Vec<u8>) {
    let (l, url) = listener().await;
    let task = tokio::spawn(serve_once(l, reply));
    let p = prepared(url, "toolbox-secret");
    let session = p.connect_shell_session(ID).unwrap();
    let result = session.request_command_start(command, options).await;
    (result, task.await.unwrap())
}
fn check_headers(req: &[u8], token: &str) {
    let pos = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = std::str::from_utf8(&req[..pos]).unwrap().to_lowercase();
    assert!(headers.starts_with("post /prefix%2fsecret/processes http/1.1\r\n"));
    for h in [
        format!("authorization: bearer {token}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "content-type: application/json".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(headers.contains(&h), "{h}");
    }
    assert!(!headers.contains("platform-secret"));
}
fn good() -> Vec<u8> {
    response(201, ack().to_string().as_bytes())
}

#[tokio::test]
async fn exact_wire_variants_and_sensitive_debug() {
    let (r, req) = run(
        "command-secret",
        ShellSessionCommandOptions::default(),
        good(),
    )
    .await;
    let r = r.unwrap();
    assert_eq!(r.state(), ProcessStartState::Running);
    assert!(!format!("{r:?}").contains("process-secret"));
    check_headers(&req, "toolbox-secret");
    assert_eq!(
        serde_json::from_slice::<Value>(body(&req)).unwrap(),
        json!({"kind":"exec","shellCommand":"command-secret","sessionId":ID,"stdin":"closed","keepLogs":"on_exit_ttl"})
    );
    for (retention, wire, open) in [
        (ShellSessionKeepLogs::OnExitTtl, "on_exit_ttl", true),
        (ShellSessionKeepLogs::UntilCleanup, "until_cleanup", false),
        (ShellSessionKeepLogs::None, "none", true),
    ] {
        let options = ShellSessionCommandOptions {
            open_stdin: open,
            execution_timeout: Duration::from_nanos(1),
            name: Some(""),
            keep_logs: retention,
        };
        let (r, req) = run("", options, good()).await;
        r.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(body(&req)).unwrap(),
            json!({"kind":"exec","shellCommand":"","sessionId":ID,"stdin":if open {"open"} else {"closed"},"keepLogs":wire,"name":"","timeoutMs":1})
        );
    }
    let options = ShellSessionCommandOptions {
        name: Some("name-secret"),
        ..Default::default()
    };
    assert!(!format!("{options:?}").contains("name-secret"));
    let p = prepared("http://127.0.0.1:1".into(), "toolbox-secret");
    let s = p.connect_shell_session(ID).unwrap();
    for secret in [ID, "toolbox-secret"] {
        assert!(!format!("{s:?}").contains(secret));
    }
}

#[tokio::test]
async fn timeout_and_serialized_size_boundaries_preflight() {
    let max = Duration::from_millis(2_147_483_647);
    let options = ShellSessionCommandOptions {
        execution_timeout: max,
        name: Some("name-secret"),
        ..Default::default()
    };
    let (r, req) = run("x", options, good()).await;
    r.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(body(&req)).unwrap()["timeoutMs"],
        json!(2_147_483_647u32)
    );
    // Determine padding from actual serialized bytes; the quote and Unicode exercise escaping/UTF-8.
    let (r, req) = run("\"☃", ShellSessionCommandOptions::default(), good()).await;
    r.unwrap();
    let baseline = body(&req).len();
    let exact = format!("\"☃{}", "x".repeat(65_536 - baseline));
    let (r, req) = run(&exact, ShellSessionCommandOptions::default(), good()).await;
    r.unwrap();
    assert_eq!(body(&req).len(), 65_536);
    let oversize = format!("{exact}x");
    let (l, url) = listener().await;
    let p = prepared(url, "toolbox-secret");
    let s = p.connect_shell_session(ID).unwrap();
    for (command, opts, expected) in [
        (
            &oversize,
            ShellSessionCommandOptions::default(),
            Error::InvalidConfig,
        ),
        (
            &oversize,
            ShellSessionCommandOptions {
                execution_timeout: max + Duration::from_nanos(1),
                ..Default::default()
            },
            Error::InvalidProcessExecutionTimeout,
        ),
        (
            &exact,
            ShellSessionCommandOptions {
                execution_timeout: max + Duration::from_nanos(1),
                ..Default::default()
            },
            Error::InvalidProcessExecutionTimeout,
        ),
    ] {
        let mut f = Box::pin(s.request_command_start(command, opts));
        let w = Waker::noop();
        assert!(
            matches!(f.as_mut().poll(&mut Context::from_waker(w)), Poll::Ready(Err(e)) if e == expected)
        );
    }
    assert!(timeout(Duration::from_millis(40), l.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn acknowledgement_projection_and_failures() {
    for (state, expected) in [
        ("starting", ProcessStartState::Starting),
        ("provisioning", ProcessStartState::Provisioning),
        ("running", ProcessStartState::Running),
        ("terminal", ProcessStartState::Terminal),
        ("future-secret", ProcessStartState::Unknown),
    ] {
        let mut a = ack();
        a["state"] = json!(state);
        a["sessionId"] = json!("different-session-secret");
        let (r, _) = run(
            "command-secret",
            ShellSessionCommandOptions::default(),
            response(201, a.to_string().as_bytes()),
        )
        .await;
        assert_eq!(r.unwrap().state(), expected);
    }
    let mut cases = Vec::new();
    for (key, value) in [
        ("kind", json!("session")),
        ("id", json!("")),
        ("cwd", json!(1)),
        ("stdin", json!(null)),
        ("keepLogs", json!(false)),
        ("createdAt", json!("bad")),
        ("truncatedHead", json!("false")),
    ] {
        let mut a = ack();
        a[key] = value;
        cases.push(response(201, a.to_string().as_bytes()));
    }
    for key in ["id", "kind", "state"] {
        let mut a = ack();
        a.as_object_mut().unwrap().remove(key);
        cases.push(response(201, a.to_string().as_bytes()));
    }
    cases.push(response(201, b"{invalid"));
    for reply in cases {
        let (r, _) = run(
            "command-secret",
            ShellSessionCommandOptions {
                name: Some("name-secret"),
                ..Default::default()
            },
            reply,
        )
        .await;
        let e = r.unwrap_err();
        assert_eq!(e, Error::InvalidResponse);
        for secret in [
            "command-secret",
            "name-secret",
            ID,
            "toolbox-secret",
            "cwd-secret",
            "process-secret",
        ] {
            assert!(!format!("{e:?} {e}").contains(secret));
        }
    }
    let (r, _) = run(
        "x",
        ShellSessionCommandOptions::default(),
        response(404, b"sensitive-body"),
    )
    .await;
    assert_eq!(r.unwrap_err(), Error::HttpStatus { status: 404 });
    let (r, _) = run(
        "x",
        ShellSessionCommandOptions::default(),
        response(201, &[b' '; 65_537]),
    )
    .await;
    assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
}

#[tokio::test]
async fn selected_toolbox_only() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let task1 = tokio::spawn(serve_once(l1, good()));
    let task2 = tokio::spawn(serve_once(l2, good()));
    let p1 = prepared(u1, "token-one");
    let p2 = prepared(u2, "token-two");
    let s1 = p1.connect_shell_session(ID).unwrap();
    let s2 = p2.connect_shell_session("other-id").unwrap();
    s1.request_command_start("one", Default::default())
        .await
        .unwrap();
    s2.request_command_start("two", Default::default())
        .await
        .unwrap();
    let r1 = task1.await.unwrap();
    let r2 = task2.await.unwrap();
    check_headers(&r1, "token-one");
    check_headers(&r2, "token-two");
    assert_eq!(
        serde_json::from_slice::<Value>(body(&r1)).unwrap()["sessionId"],
        ID
    );
    assert_eq!(
        serde_json::from_slice::<Value>(body(&r2)).unwrap()["sessionId"],
        "other-id"
    );
}

#[tokio::test]
async fn cancellation_after_observed_request_and_timeout_during_response_body() {
    let (l, url) = listener().await;
    let (seen_tx, seen_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(Duration::from_secs(5), l.accept())
            .await
            .unwrap()
            .unwrap();
        let req = request(&mut stream).await;
        seen_tx.send(req).unwrap();
        release_rx.await.unwrap();
        assert!(timeout(Duration::from_millis(40), l.accept())
            .await
            .is_err());
    });
    let p = prepared(url, "toolbox-secret");
    let s = p.connect_shell_session(ID).unwrap();
    let mut future = Box::pin(s.request_command_start("command-secret", Default::default()));
    let req = tokio::select! { r=seen_rx => r.unwrap(), _=&mut future => panic!("request unexpectedly completed") };
    check_headers(&req, "toolbox-secret");
    drop(future);
    release_tx.send(()).unwrap();
    server.await.unwrap();

    let (l, url) = listener().await;
    let (seen_tx, seen_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(Duration::from_secs(5), l.accept())
            .await
            .unwrap()
            .unwrap();
        let req = request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 201 Test\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
        seen_tx.send(req).unwrap();
        release_rx.await.unwrap();
        assert!(timeout(Duration::from_millis(40), l.accept())
            .await
            .is_err());
    });
    let p = prepared(url, "toolbox-secret");
    let s = p.connect_shell_session(ID).unwrap();
    let mut future = Box::pin(s.request_command_start_inner(
        "command-secret",
        Default::default(),
        Duration::from_millis(200),
    ));
    let req = tokio::select! { r=seen_rx => r.unwrap(), _=&mut future => panic!("request unexpectedly completed") };
    check_headers(&req, "toolbox-secret");
    let err = future.await.unwrap_err();
    assert_eq!(err, Error::Timeout);
    assert!(!format!("{err:?} {err}").contains("command-secret"));
    release_tx.send(()).unwrap();
    server.await.unwrap();
}
