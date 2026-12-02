use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn dto(id: &str, state: &str) -> Value {
    json!({"id":id,"kind":"exec","cwd":"cwd-secret","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
fn prepared(endpoint: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: "token-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn mock(body: String, status: u16) -> (PreparedToolbox, tokio::task::JoinHandle<String>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix/box%2Fid", l.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut req = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0);
            req.extend_from_slice(&buf[..n]);
            if req.windows(4).any(|x| x == b"\r\n\r\n") {
                break;
            }
        }
        let reply = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        s.write_all(reply.as_bytes()).await.unwrap();
        String::from_utf8(req).unwrap()
    });
    (prepared(endpoint), task)
}
#[tokio::test]
async fn exact_route_headers_and_safe_projection() {
    let id = " ☃/%2F?# ";
    let mut v = dto(id, "terminal");
    v["exitCode"] = json!(-3);
    v["reason"] = json!("signaled");
    v["signal"] = json!("SIGSECRET");
    let (p, server) = mock(v.to_string(), 200).await;
    let status = p.get_process_status(id).await.unwrap();
    assert_eq!(status.process_id(), id);
    assert_eq!(
        status.completion(),
        Some(ProcessCompletion {
            exit_code: Some(-3),
            reason: Some(ProcessTerminalReason::Signaled)
        })
    );
    let debug = format!("{status:?}");
    for secret in [id, "SIGSECRET", "cwd-secret", "token-secret"] {
        assert!(!debug.contains(secret));
    }
    let req = server.await.unwrap();
    assert!(
        req.starts_with(
            "GET /prefix/box%2Fid/processes/%20%E2%98%83%2F%252F%3F%23%20 HTTP/1.1\r\n"
        ),
        "{req}"
    );
    let lower = req.to_lowercase();
    for header in [
        "authorization: bearer token-secret",
        "accept: application/json",
        "accept-encoding: identity",
        "x-daytona-source: sdk-rust",
        "x-daytona-sdk-version:",
        "user-agent: sdk-rust/",
    ] {
        assert!(lower.contains(header));
    }
    assert!(!lower.contains("content-length:"));
}
#[tokio::test]
async fn input_validation_before_io() {
    let p = prepared("http://127.0.0.1:1".into());
    for id in ["", "\u{1c}", ".", ".."] {
        assert!(matches!(
            p.get_process_status(id).await,
            Err(Error::InvalidProcessId)
        ));
        assert!(matches!(
            p.wait_process_completion(
                id,
                WaitProcessOptions {
                    timeout: Duration::ZERO,
                    poll_interval: Duration::ZERO
                }
            )
            .await,
            Err(Error::InvalidProcessId)
        ));
    }
    for opt in [
        WaitProcessOptions {
            timeout: Duration::ZERO,
            poll_interval: Duration::from_secs(1),
        },
        WaitProcessOptions {
            timeout: Duration::from_secs(86401),
            poll_interval: Duration::from_secs(1),
        },
        WaitProcessOptions {
            timeout: Duration::from_secs(1),
            poll_interval: Duration::from_millis(199),
        },
        WaitProcessOptions {
            timeout: Duration::from_secs(1),
            poll_interval: Duration::from_secs(61),
        },
    ] {
        assert!(matches!(
            p.wait_process_completion("id", opt).await,
            Err(Error::InvalidWaitOptions)
        ));
    }
    assert_eq!(
        WaitProcessOptions::default(),
        WaitProcessOptions {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1)
        }
    );
}
#[tokio::test]
async fn projection_and_strict_json() {
    let mut cases = vec![];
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
        let mut v = dto("id", "terminal");
        v.as_object_mut().unwrap().remove(field);
        cases.push(v.to_string());
        let mut v = dto("id", "terminal");
        v[field] = Value::Null;
        cases.push(v.to_string());
    }
    for (field, val) in [
        ("id", json!("different")),
        ("kind", json!("other")),
        ("createdAt", json!("2030-02-30T00:00:00Z")),
        ("exitCode", json!(true)),
        ("exitCode", json!(2147483648i64)),
        ("reason", json!(42)),
        ("signal", json!(2)),
    ] {
        let mut v = dto("id", "running");
        v[field] = val;
        cases.push(v.to_string());
    }
    let valid = dto("id", "terminal").to_string();
    cases.push(valid.replacen('{', "{\"id\":\"id\",", 1));
    cases.push(valid.replacen('{', "{\"extra\":{\"a\":1,\"a\":2},", 1));
    cases.push(valid.replacen(
        '{',
        &format!("{{\"extra\":{}0{},", "[".repeat(128), "]".repeat(128)),
        1,
    ));
    cases.push(valid.replacen('{', "{\"extra\":1e9999,", 1));
    for n in ["1.0", "1e0"] {
        cases.push(valid.replacen('{', &format!("{{\"exitCode\":{n},"), 1));
    }
    for body in cases {
        let (p, s) = mock(body.clone(), 200).await;
        assert!(
            matches!(
                p.get_process_status("id").await,
                Err(Error::InvalidResponse)
            ),
            "{body}"
        );
        s.await.unwrap();
    }
}
#[tokio::test]
async fn state_reason_and_http_errors() {
    for (state, expected) in [
        ("starting", ProcessStartState::Starting),
        ("provisioning", ProcessStartState::Provisioning),
        ("running", ProcessStartState::Running),
        ("terminal", ProcessStartState::Terminal),
        ("TERMINAL", ProcessStartState::Unknown),
    ] {
        let mut v = dto("id", state);
        v["exitCode"] = json!(i32::MIN);
        v["reason"] = json!("unknown-secret");
        let (p, s) = mock(v.to_string(), 200).await;
        let got = p.get_process_status("id").await.unwrap();
        s.await.unwrap();
        assert_eq!(got.state(), expected);
        assert_eq!(
            got.completion(),
            (expected == ProcessStartState::Terminal).then_some(ProcessCompletion {
                exit_code: Some(i32::MIN),
                reason: Some(ProcessTerminalReason::Unknown)
            })
        );
        assert!(!format!("{got:?}").contains("unknown-secret"));
    }
    for code in [301, 401, 403, 404, 500] {
        let (p, s) = mock("secret".into(), code).await;
        assert!(
            matches!(p.get_process_status("id").await, Err(Error::HttpStatus { status }) if status == code)
        );
        s.await.unwrap();
    }
}
#[tokio::test]
async fn terminal_immediate_and_sleep_deadline() {
    let (p, s) = mock(dto("id", "terminal").to_string(), 200).await;
    let got = p
        .wait_process_completion("id", WaitProcessOptions::default())
        .await
        .unwrap();
    s.await.unwrap();
    assert_eq!(
        got.completion(),
        Some(ProcessCompletion {
            exit_code: None,
            reason: None
        })
    );
    let (p, s) = mock(dto("id", "running").to_string(), 200).await;
    assert!(matches!(
        p.wait_process_completion(
            "id",
            WaitProcessOptions {
                timeout: Duration::from_millis(20),
                poll_interval: Duration::from_secs(1)
            }
        )
        .await,
        Err(Error::ProcessWaitTimeout)
    ));
    s.await.unwrap();
}

#[tokio::test]
async fn transitions_are_completion_spaced_and_stop_at_terminal() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!("http://{}/prefix", l.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let mut times = Vec::new();
        for state in [
            "starting",
            "provisioning",
            "running",
            "new-state",
            "terminal",
        ] {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0; 2048];
            let n = s.read(&mut b).await.unwrap();
            assert!(
                String::from_utf8_lossy(&b[..n]).starts_with("GET /prefix/processes/id HTTP/1.1")
            );
            let body = dto("id", state).to_string();
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
            s.write_all(reply.as_bytes()).await.unwrap();
            times.push(tokio::time::Instant::now());
        }
        assert!(tokio::time::timeout(Duration::from_millis(50), l.accept())
            .await
            .is_err());
        times
    });
    let result = p
        .wait_process_completion(
            "id",
            WaitProcessOptions {
                timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(200),
            },
        )
        .await
        .unwrap();
    assert_eq!(result.state(), ProcessStartState::Terminal);
    let times = server.await.unwrap();
    for pair in times.windows(2) {
        assert!(pair[1].duration_since(pair[0]) >= Duration::from_millis(190));
    }
}

#[tokio::test]
async fn in_flight_cancellation_and_deadline_do_not_poll_again() {
    for cancel in [true, false] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(format!("http://{}", l.local_addr().unwrap()));
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0; 1024];
            let n = s.read(&mut b).await.unwrap();
            assert!(String::from_utf8_lossy(&b[..n]).starts_with("GET /processes/id "));
            observed_tx.send(()).unwrap();
            let mut byte = [0; 1];
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), s.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            assert!(tokio::time::timeout(Duration::from_millis(250), l.accept())
                .await
                .is_err());
        });
        let task = tokio::spawn(async move {
            p.wait_process_completion(
                "id",
                WaitProcessOptions {
                    timeout: Duration::from_millis(150),
                    poll_interval: Duration::from_millis(200),
                },
            )
            .await
        });
        observed_rx.await.unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            assert!(matches!(
                task.await.unwrap(),
                Err(Error::ProcessWaitTimeout)
            ));
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn size_limit_and_body_disconnect() {
    for (len, ok) in [(65536, true), (65537, false)] {
        let mut body = dto("id", "terminal").to_string();
        body.push_str(&" ".repeat(len - body.len()));
        let (p, s) = mock(body, 200).await;
        let result = p.get_process_status("id").await;
        if ok {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        s.await.unwrap();
    }
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!("http://{}", l.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = [0; 1024];
        assert!(s.read(&mut b).await.unwrap() > 0);
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
        )
        .await
        .unwrap();
    });
    assert!(matches!(
        p.get_process_status("id").await,
        Err(Error::Transport)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn optional_metadata_and_reasons() {
    for (raw, expected) in [
        ("exited", ProcessTerminalReason::Exited),
        ("signaled", ProcessTerminalReason::Signaled),
        ("timed_out", ProcessTerminalReason::TimedOut),
        ("lost", ProcessTerminalReason::Lost),
        ("failed", ProcessTerminalReason::Failed),
        ("EXITED", ProcessTerminalReason::Unknown),
    ] {
        let mut v = dto("id", "terminal");
        v["reason"] = json!(raw);
        v["exitCode"] = json!(i32::MAX);
        v["signal"] = Value::Null;
        v["unselected"] = json!({"arbitrary":true});
        let (p, s) = mock(v.to_string(), 200).await;
        let status = p.get_process_status("id").await.unwrap();
        s.await.unwrap();
        assert_eq!(
            status.completion(),
            Some(ProcessCompletion {
                exit_code: Some(i32::MAX),
                reason: Some(expected)
            })
        );
    }
    let mut v = dto("id", "terminal");
    v["reason"] = Value::Null;
    v["exitCode"] = Value::Null;
    let (p, s) = mock(v.to_string(), 200).await;
    assert_eq!(
        p.get_process_status("id").await.unwrap().completion(),
        Some(ProcessCompletion {
            exit_code: None,
            reason: None
        })
    );
    s.await.unwrap();
    for (field, value) in [
        ("exitCode", json!("0")),
        ("exitCode", json!(-2147483649i64)),
        ("reason", json!({})),
        ("signal", json!({})),
    ] {
        let mut v = dto("id", "running");
        v[field] = value;
        let (p, s) = mock(v.to_string(), 200).await;
        assert!(matches!(
            p.get_process_status("id").await,
            Err(Error::InvalidResponse)
        ));
        s.await.unwrap();
    }
}

#[tokio::test]
async fn network_timeout_and_midbody_deadline() {
    for network in [true, false] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(format!("http://{}", l.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0; 1024];
            assert!(s.read(&mut b).await.unwrap() > 0);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            let mut b = [0; 1];
            let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await;
        });
        if network {
            assert!(matches!(
                p.get_process_status_inner("id", Duration::from_millis(30))
                    .await,
                Err(Error::Timeout)
            ));
        } else {
            assert!(matches!(
                p.wait_process_completion(
                    "id",
                    WaitProcessOptions {
                        timeout: Duration::from_millis(30),
                        poll_interval: Duration::from_millis(200)
                    }
                )
                .await,
                Err(Error::ProcessWaitTimeout)
            ));
        }
        server.await.unwrap();
    }
}

async fn read_headers(s: &mut tokio::net::TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut b = [0; 1024];
    loop {
        let n = s.read(&mut b).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&b[..n]);
        if bytes.windows(4).any(|v| v == b"\r\n\r\n") {
            return String::from_utf8(bytes).unwrap();
        }
    }
}
fn raw_ok(state: &str) -> Vec<u8> {
    let body = dto("id", state).to_string();
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).into_bytes()
}

#[tokio::test]
async fn slow_body_spacing_and_sleep_cancellation() {
    for cancel in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(format!("http://{}", l.local_addr().unwrap()));
        let (sent, got) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_headers(&mut s).await;
            let body = raw_ok("running");
            s.write_all(&body[..body.len() - 1]).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(250), l.accept())
                    .await
                    .is_err(),
                "overlap before response completion"
            );
            let release = tokio::time::Instant::now();
            s.write_all(&body[body.len() - 1..]).await.unwrap();
            drop(s);
            sent.send(()).unwrap();
            if cancel {
                assert!(tokio::time::timeout(Duration::from_millis(350), l.accept())
                    .await
                    .is_err());
            } else {
                let (mut s, _) = tokio::time::timeout(Duration::from_secs(2), l.accept())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(release.elapsed() >= Duration::from_millis(200));
                read_headers(&mut s).await;
                s.write_all(&raw_ok("terminal")).await.unwrap();
                assert!(tokio::time::timeout(Duration::from_millis(250), l.accept())
                    .await
                    .is_err());
            }
        });
        let (sleep_tx, sleep_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            p.wait_process_completion_inner(
                "id",
                WaitProcessOptions {
                    timeout: Duration::from_secs(3),
                    poll_interval: Duration::from_millis(200),
                },
                Some(sleep_tx),
            )
            .await
        });
        got.await.unwrap();
        if cancel {
            sleep_rx.await.unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            assert_eq!(
                task.await.unwrap().unwrap().state(),
                ProcessStartState::Terminal
            );
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn streamed_chunk_cap_without_content_length() {
    for len in [65536, 65537] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(format!("http://{}", l.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_headers(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            let mut body = dto("id", "terminal").to_string().into_bytes();
            body.resize(len, b' ');
            for chunk in body.chunks(22000) {
                let header = format!("{:x}\r\n", chunk.len());
                if s.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                if s.write_all(chunk).await.is_err() {
                    return;
                }
                if s.write_all(b"\r\n").await.is_err() {
                    return;
                }
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
        });
        let r = p.get_process_status("id").await;
        if len == 65536 {
            assert!(r.is_ok());
        } else {
            assert!(matches!(r, Err(Error::ResponseTooLarge)));
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn required_fields_wrong_type_media_and_encoding() {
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
        let mut v = dto("id", "terminal");
        v[field] = if field == "truncatedHead" {
            json!("false")
        } else {
            json!(false)
        };
        let (p, s) = mock(v.to_string(), 200).await;
        assert!(
            matches!(
                p.get_process_status("id").await,
                Err(Error::InvalidResponse)
            ),
            "{field}"
        );
        s.await.unwrap();
    }
    for headers in [
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        "",
    ] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(format!("http://{}", l.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_headers(&mut s).await;
            let body = dto("id", "terminal").to_string();
            let reply = format!(
                "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                body.len()
            );
            s.write_all(reply.as_bytes()).await.unwrap();
        });
        assert!(matches!(
            p.get_process_status("id").await,
            Err(Error::InvalidResponse)
        ));
        server.await.unwrap();
    }
}

#[tokio::test]
async fn start_then_wait_only_one_post_and_bearer_isolation() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!("http://{}/prefix", l.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let r = read_headers(&mut s).await;
        assert!(r.starts_with("POST /prefix/processes HTTP/1.1"));
        assert!(r
            .to_lowercase()
            .contains("authorization: bearer token-secret"));
        s.write_all(&raw_ok("running")).await.unwrap();
        let (mut s, _) = l.accept().await.unwrap();
        let r = read_headers(&mut s).await;
        assert!(r.starts_with("GET /prefix/processes/id HTTP/1.1"));
        assert!(r
            .to_lowercase()
            .contains("authorization: bearer token-secret"));
        s.write_all(&raw_ok("terminal")).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(250), l.accept())
            .await
            .is_err());
    });
    let accepted = p
        .request_process_start(ProcessCommand::Shell("secret-command".into()))
        .await
        .unwrap();
    assert_eq!(
        p.wait_process_completion(accepted.process_id(), WaitProcessOptions::default())
            .await
            .unwrap()
            .state(),
        ProcessStartState::Terminal
    );
    server.await.unwrap();
    let mut ps = Vec::new();
    let mut tasks = Vec::new();
    for token in ["token-a", "token-b"] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut p = prepared(format!("http://{}", l.local_addr().unwrap()));
        p.token = token.into();
        ps.push(p);
        tasks.push(tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let r = read_headers(&mut s).await.to_lowercase();
            assert!(r.contains(&format!("authorization: bearer {token}")));
            assert!(!r.contains(if token == "token-a" {
                "token-b"
            } else {
                "token-a"
            }));
            s.write_all(&raw_ok("terminal")).await.unwrap();
        }));
    }
    for p in ps {
        assert!(p.get_process_status("id").await.is_ok());
    }
    for t in tasks {
        t.await.unwrap();
    }
}

#[tokio::test]
async fn redirect_never_contacted_and_errors_are_static() {
    let dest = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("http://{}/url-secret", dest.local_addr().unwrap());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!("http://{}/url-secret", l.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_headers(&mut s).await;
        s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 1000000\r\n\r\nbody-secret").as_bytes()).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(250), l.accept())
            .await
            .is_err());
    });
    let e = p
        .wait_process_completion("id-secret", WaitProcessOptions::default())
        .await
        .unwrap_err();
    assert_eq!(e, Error::HttpStatus { status: 302 });
    for text in [format!("{e:?}"), e.to_string()] {
        for secret in ["id-secret", "url-secret", "token-secret", "body-secret"] {
            assert!(!text.contains(secret));
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(250), dest.accept())
            .await
            .is_err()
    );
    server.await.unwrap();
    assert_eq!(Error::InvalidProcessId.to_string(), "invalid process ID");
    assert_eq!(
        Error::ProcessWaitTimeout.to_string(),
        "process wait timed out"
    );
}

#[tokio::test(start_paused = true)]
async fn deadline_tie_wins_before_success_or_error() {
    for result in [Ok(()), Err(Error::HttpStatus { status: 404 })] {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let future = async move {
            tokio::time::advance(Duration::from_secs(1)).await;
            result
        };
        assert_eq!(
            process::before_process_deadline(deadline, future)
                .await
                .unwrap_err(),
            Error::ProcessWaitTimeout
        );
    }
    assert_eq!(
        process::before_process_deadline(tokio::time::Instant::now(), async {
            panic!("expired future was polled")
        })
        .await
        .unwrap_err(),
        Error::ProcessWaitTimeout
    );
}

#[tokio::test]
async fn inclusive_option_bounds_and_interval_larger_than_timeout() {
    for options in [
        WaitProcessOptions {
            timeout: Duration::from_secs(86400),
            poll_interval: Duration::from_secs(60),
        },
        WaitProcessOptions {
            timeout: Duration::from_millis(500),
            poll_interval: Duration::from_secs(60),
        },
    ] {
        let (p, s) = mock(dto("id", "terminal").to_string(), 200).await;
        let result = p.wait_process_completion("id", options).await;
        assert_eq!(result.unwrap().state(), ProcessStartState::Terminal);
        s.await.unwrap();
    }
    let p = prepared("http://127.0.0.1:1".into());
    let result = p
        .wait_process_completion(
            "id",
            WaitProcessOptions {
                timeout: Duration::from_millis(1),
                poll_interval: Duration::from_millis(200),
            },
        )
        .await;
    assert!(!matches!(result, Err(Error::InvalidWaitOptions)));
}

#[tokio::test]
async fn raw_negative_zero_is_integer_but_decimal_and_exponent_are_not() {
    for (literal, expected) in [
        ("-0", Some(0)),
        ("0", Some(0)),
        ("-0.0", None),
        ("-0e0", None),
        ("0.0", None),
        ("0e0", None),
    ] {
        let raw = dto("id", "terminal").to_string().replacen(
            '{',
            &format!("{{\"exitCode\":{literal},"),
            1,
        );
        let (p, server) = mock(raw, 200).await;
        let result = p.get_process_status("id").await;
        match expected {
            Some(code) => assert_eq!(
                result.unwrap().completion().unwrap().exit_code,
                Some(code),
                "{literal}"
            ),
            None => assert!(matches!(result, Err(Error::InvalidResponse)), "{literal}"),
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn wait_nonzero_and_authoritative_http_errors_do_not_poll() {
    for status in [200, 401, 403, 404] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(format!("http://{}", listener.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = read_headers(&mut socket).await;
            assert!(request.starts_with("GET /processes/id HTTP/1.1\r\n"));
            let mut v = dto("id", "terminal");
            v["exitCode"] = json!(-17);
            let body = if status == 200 {
                v.to_string()
            } else {
                "remote-secret".to_owned()
            };
            let reply = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            socket.write_all(reply.as_bytes()).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(300), listener.accept())
                    .await
                    .is_err(),
                "unexpected request after {status}"
            );
        });
        let result = p
            .wait_process_completion(
                "id",
                WaitProcessOptions {
                    timeout: Duration::from_secs(2),
                    poll_interval: Duration::from_millis(200),
                },
            )
            .await;
        if status == 200 {
            assert_eq!(result.unwrap().completion().unwrap().exit_code, Some(-17));
        } else {
            assert!(matches!(result, Err(Error::HttpStatus { status: got }) if got == status));
        }
        server.await.unwrap();
    }
}
