use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(50);
const ID: &str = "id-secret-sentinel";
const TOKEN: &str = "bearer-secret-sentinel";
const CWD: &str = "cwd-secret-sentinel";
const PLATFORM: &str = "platform-secret-sentinel";

fn prepared(l: &TcpListener, token: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!("http://{}/prefix/box%2Fpart", l.local_addr().unwrap()),
        token: token.into(),
        expires_at: "expiry".into(),
    }
}
fn dto(id: &str, state: &str) -> Value {
    json!({"id":id,"kind":"session","cwd":CWD,"stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    loop {
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(i) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
            assert_eq!(bytes.len(), i + 4);
            return String::from_utf8(bytes).unwrap();
        }
    }
}
fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|v| v.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}
async fn quiet(l: &TcpListener) {
    assert!(timeout(QUIET, l.accept()).await.is_err());
}
fn assert_safe(e: &Error) {
    for text in [format!("{e:?}"), e.to_string()] {
        for secret in [ID, TOKEN, CWD, PLATFORM, "response-secret-sentinel"] {
            assert!(!text.contains(secret));
        }
    }
}
async fn exchange(wire: Vec<u8>) -> Result<ShellSessionStatus, Error> {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&l, TOKEN);
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        let _ = s.write_all(&wire).await;
    });
    let result = p.connect_shell_session(ID).unwrap().get().await;
    timeout(WATCH, server).await.unwrap().unwrap();
    if let Err(e) = &result {
        assert_safe(e);
    }
    result
}
async fn json_exchange(body: String) -> Result<ShellSessionStatus, Error> {
    exchange(response(
        200,
        "Content-Type: application/json\r\n",
        body.as_bytes(),
    ))
    .await
}

#[tokio::test]
async fn local_connect_wire_headers_isolation_and_redaction() {
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pa = prepared(&a, TOKEN);
    let pb = prepared(&b, "second-bearer-sentinel");
    for invalid in ["", " ", "\u{1c}\u{85}\u{a0}", ".", ".."] {
        let e = pa.connect_shell_session(invalid).unwrap_err();
        assert_eq!(e, Error::InvalidProcessId);
        assert_safe(&e);
    }
    let id = " 雪😀/%2F% ?# ";
    let session = pa.connect_shell_session(id).unwrap();
    assert_eq!(session.expose_id(), id);
    let second = pb.connect_shell_session(ID).unwrap();
    for secret in [id, TOKEN, PLATFORM] {
        assert!(!format!("{session:?}").contains(secret));
    }
    quiet(&a).await;
    quiet(&b).await;
    let server = |l: TcpListener, id: &'static str| {
        tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let req = request(&mut s).await;
            let mut body = dto(id, "terminal");
            body["cwd"] = json!("  /雪/\n\"secret  ");
            body["exitCode"] = json!(-3);
            body["reason"] = json!("signaled");
            s.write_all(&response(
                200,
                "Content-Type: application/json\r\n",
                body.to_string().as_bytes(),
            ))
            .await
            .unwrap();
            quiet(&l).await;
            req
        })
    };
    let sa = server(a, id);
    let sb = server(b, ID);
    let result = session.get().await.unwrap();
    let result_b = second.get().await.unwrap();
    assert_eq!(result.status().process_id(), id);
    assert_eq!(result.expose_cwd(), "  /雪/\n\"secret  ");
    assert_eq!(
        result.status().completion(),
        Some(ProcessCompletion {
            exit_code: Some(-3),
            reason: Some(ProcessTerminalReason::Signaled)
        })
    );
    assert_eq!(result_b.status().process_id(), ID);
    for text in [format!("{result:?}"), format!("{:?}", result.status())] {
        for secret in [id, "雪", "secret", TOKEN, PLATFORM] {
            assert!(!text.contains(secret));
        }
    }
    let first = timeout(WATCH, sa).await.unwrap().unwrap();
    let second = timeout(WATCH, sb).await.unwrap().unwrap();
    assert_eq!(
        first.lines().next().unwrap(),
        "GET /prefix/box%2Fpart/processes/%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20 HTTP/1.1"
    );
    assert_eq!(
        second.lines().next().unwrap(),
        format!("GET /prefix/box%2Fpart/processes/{ID} HTTP/1.1")
    );
    for (name, value) in [
        ("authorization", format!("Bearer {TOKEN}")),
        ("accept", "application/json".into()),
        ("accept-encoding", "identity".into()),
        ("x-daytona-source", "sdk-rust".into()),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION").into()),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")).into(),
        ),
    ] {
        assert_eq!(header(&first, name), Some(value.as_str()));
    }
    assert_eq!(
        header(&second, "authorization"),
        Some("Bearer second-bearer-sentinel")
    );
    assert!(!first.contains("second-bearer-sentinel") && !second.contains(TOKEN));
    assert!(!first.contains(PLATFORM) && !second.contains(PLATFORM));
    assert!(header(&first, "content-type").is_none());
    assert_eq!(header(&first, "content-length").unwrap_or("0"), "0");
    assert!(header(&first, "transfer-encoding").is_none());
}

#[tokio::test]
async fn projection_states_reasons_and_required_metadata() {
    for (state, expected) in [
        ("starting", ProcessStartState::Starting),
        ("provisioning", ProcessStartState::Provisioning),
        ("running", ProcessStartState::Running),
        ("terminal", ProcessStartState::Terminal),
        ("future-state-secret", ProcessStartState::Unknown),
    ] {
        let mut v = dto(ID, state);
        v["cwd"] = json!("");
        v["reason"] = json!("future-reason-secret");
        v["exitCode"] = json!(1);
        v["startedAt"] = json!({"not":"validated"});
        v["exitedAt"] = json!(false);
        let got = json_exchange(v.to_string()).await.unwrap();
        assert_eq!(got.expose_cwd(), "");
        assert_eq!(got.status().state(), expected);
        assert_eq!(
            got.status().completion(),
            (expected == ProcessStartState::Terminal).then_some(ProcessCompletion {
                exit_code: Some(1),
                reason: Some(ProcessTerminalReason::Unknown)
            })
        );
        assert!(!format!("{got:?}").contains("future-reason-secret"));
    }
    for (reason, expected) in [
        ("exited", ProcessTerminalReason::Exited),
        ("signaled", ProcessTerminalReason::Signaled),
        ("timed_out", ProcessTerminalReason::TimedOut),
        ("lost", ProcessTerminalReason::Lost),
        ("failed", ProcessTerminalReason::Failed),
    ] {
        let mut v = dto(ID, "terminal");
        v["reason"] = json!(reason);
        let got = json_exchange(v.to_string()).await.unwrap();
        assert_eq!(got.status().completion().unwrap().reason, Some(expected));
    }
    let mut bad = Vec::new();
    for field in [
        "id",
        "kind",
        "cwd",
        "stdin",
        "keepLogs",
        "state",
        "createdAt",
        "truncatedHead",
    ] {
        let mut v = dto(ID, "running");
        v.as_object_mut().unwrap().remove(field);
        bad.push(v.to_string());
        let mut v = dto(ID, "running");
        v[field] = Value::Null;
        bad.push(v.to_string());
    }
    for (field, val) in [
        ("id", json!("different")),
        ("kind", json!("exec")),
        ("cwd", json!(5)),
        ("createdAt", json!("2030-02-30T00:00:00Z")),
        ("truncatedHead", json!("false")),
        ("reason", json!(false)),
        ("signal", json!(1)),
    ] {
        let mut v = dto(ID, "running");
        v[field] = val;
        bad.push(v.to_string());
    }
    let valid = dto(ID, "terminal").to_string();
    bad.push(valid.replacen('{', "{\"id\":\"duplicate-secret\",", 1));
    bad.push("{\"cwd\":\"response-secret-sentinel\"".into());
    for body in bad {
        assert!(matches!(
            json_exchange(body).await,
            Err(Error::InvalidResponse)
        ));
    }
}

#[tokio::test]
async fn lexical_exit_code_boundaries() {
    for (raw, expected) in [
        ("-2147483648", Some(i32::MIN)),
        ("2147483647", Some(i32::MAX)),
        ("0", Some(0)),
        ("-0", Some(0)),
        ("null", None),
    ] {
        let body =
            dto(ID, "terminal")
                .to_string()
                .replacen('{', &format!("{{\"exitCode\":{raw},"), 1);
        assert_eq!(
            json_exchange(body)
                .await
                .unwrap()
                .status()
                .completion()
                .unwrap()
                .exit_code,
            expected
        );
    }
    assert_eq!(
        json_exchange(dto(ID, "terminal").to_string())
            .await
            .unwrap()
            .status()
            .completion()
            .unwrap()
            .exit_code,
        None
    );
    for raw in [
        "2147483648",
        "-2147483649",
        "0.0",
        "-0.0",
        "1e0",
        "true",
        "\"0\"",
    ] {
        let body =
            dto(ID, "running")
                .to_string()
                .replacen('{', &format!("{{\"exitCode\":{raw},"), 1);
        assert!(
            matches!(json_exchange(body).await, Err(Error::InvalidResponse)),
            "{raw}"
        );
    }
}

#[tokio::test]
async fn status_first_encoding_media_and_streamed_limits() {
    for status in [301, 401, 403, 404, 500] {
        let e = exchange(response(status, "Content-Type: text/plain\r\nContent-Encoding: gzip\r\nLocation: http://127.0.0.1:1/\r\n", b"response-secret-sentinel{")).await.unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
    }
    for headers in [
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
    ] {
        assert!(matches!(
            exchange(response(
                200,
                headers,
                dto(ID, "running").to_string().as_bytes()
            ))
            .await,
            Err(Error::InvalidResponse)
        ));
    }
    let oversized = vec![b'x'; 65_537];
    assert!(matches!(
        exchange(response(200, "Content-Type: text/plain\r\n", &oversized)).await,
        Err(Error::ResponseTooLarge)
    ));
    assert!(matches!(
        exchange(response(
            200,
            "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
            &oversized
        ))
        .await,
        Err(Error::InvalidResponse)
    ));
    for size in [65_536, 65_537] {
        let mut body = dto(ID, "running").to_string();
        body.push_str(&" ".repeat(size - body.len()));
        for framing in 0..4 {
            let wire = match framing {
                0 => response(200, "Content-Type: application/json\r\n", body.as_bytes()),
                1 => format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n", body.len(), body).into_bytes(),
                2 => format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}").into_bytes(),
                _ => format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n", body.len(), body).into_bytes(),
            };
            let result = exchange(wire).await;
            // Ambiguous framing may be rejected by the HTTP parser before body handling.
            if framing == 3 && matches!(result, Err(Error::Transport)) {
                continue;
            }
            if size == 65_536 {
                assert!(result.is_ok(), "framing {framing}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(Error::ResponseTooLarge)),
                    "framing {framing}: {result:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn redirect_is_not_followed() {
    let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&source, TOKEN);
    let destination = format!("http://{}/destination", target.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, source.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(&response(
            302,
            &format!("Location: {destination}\r\n"),
            b"not-json",
        ))
        .await
        .unwrap();
        quiet(&source).await;
        quiet(&target).await;
    });
    assert!(matches!(
        p.connect_shell_session(ID).unwrap().get().await,
        Err(Error::HttpStatus { status: 302 })
    ));
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn timeout_and_cancellation_after_midbody_observed_no_followup() {
    for cancel in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(&l, TOKEN);
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
            observed_tx.send(()).unwrap();
            let mut byte = [0; 1];
            let closed = timeout(WATCH, s.read(&mut byte)).await.unwrap();
            assert!(
                matches!(closed, Ok(0))
                    || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
            );
            quiet(&l).await;
        });
        let client = tokio::spawn(async move {
            let session = p.connect_shell_session(ID).unwrap();
            session.get_inner(Duration::from_millis(500)).await
        });
        timeout(WATCH, observed_rx).await.unwrap().unwrap();
        if cancel {
            client.abort();
            assert!(client.await.unwrap_err().is_cancelled());
        } else {
            let err = timeout(WATCH, client).await.unwrap().unwrap().unwrap_err();
            assert_eq!(err, Error::Timeout);
            assert_safe(&err);
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
