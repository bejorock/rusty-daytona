use super::*;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

fn ack() -> Value {
    json!({"id":"id-secret","kind":"exec","cwd":"cwd-secret","stdin":"closed","keepLogs":"on_exit_ttl","state":"running","createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
fn prepared(url: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: url,
        token: "token-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let u = format!("http://{}", l.local_addr().unwrap());
    (l, u)
}
async fn request(s: &mut TcpStream) -> Vec<u8> {
    let mut b = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        b.extend_from_slice(&buf[..n]);
        if let Some(i) = b.windows(4).position(|x| x == b"\r\n\r\n") {
            let h = std::str::from_utf8(&b[..i]).unwrap();
            let len = h
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if b.len() >= i + 4 + len {
                return b;
            }
        }
    }
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}
async fn once(
    reply: Vec<u8>,
    command: ProcessCommand,
) -> (Result<ProcessStartAccepted, Error>, Vec<u8>) {
    let (l, u) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let r = request(&mut s).await;
        let _ = s.write_all(&reply).await;
        assert!(timeout(Duration::from_millis(30), l.accept())
            .await
            .is_err());
        r
    });
    let result = prepared(format!("{u}/prefix/id%2Fsecret"))
        .request_process_start(command)
        .await;
    (result, task.await.unwrap())
}
fn good(v: &Value) -> Vec<u8> {
    response(
        201,
        "Content-Type: application/json\r\n",
        v.to_string().as_bytes(),
    )
}
fn body(req: &[u8]) -> Value {
    let i = req.windows(4).position(|x| x == b"\r\n\r\n").unwrap();
    serde_json::from_slice(&req[i + 4..]).unwrap()
}

#[tokio::test]
async fn wire_and_redaction() {
    for (command, expected) in [
        (
            ProcessCommand::Shell(" echo '☃ /' \n".into()),
            json!({"kind":"exec","shellCommand":" echo '☃ /' \n","stdin":"closed","keepLogs":"on_exit_ttl"}),
        ),
        (
            ProcessCommand::Shell("".into()),
            json!({"kind":"exec","shellCommand":"","stdin":"closed","keepLogs":"on_exit_ttl"}),
        ),
        (
            ProcessCommand::Argv(vec!["a b".into(), "".into(), "/☃'".into()]),
            json!({"kind":"exec","argv":["a b","","/☃'"],"stdin":"closed","keepLogs":"on_exit_ttl"}),
        ),
    ] {
        let (result, req) = once(good(&ack()), command).await;
        let result = result.unwrap();
        assert_eq!(result.process_id(), "id-secret");
        assert_eq!(result.state(), ProcessStartState::Running);
        assert!(!format!("{result:?}").contains("id-secret"));
        assert_eq!(body(&req), expected);
        let h = String::from_utf8(req).unwrap().to_lowercase();
        assert!(h.starts_with("post /prefix/id%2fsecret/processes http/1.1\r\n"));
        for expected in [
            "authorization: bearer token-secret",
            "accept: application/json",
            "accept-encoding: identity",
            "content-type: application/json",
            "x-daytona-source: sdk-rust",
            "x-daytona-sdk-version:",
            "user-agent: sdk-rust/",
        ] {
            assert!(h.contains(expected), "{expected}");
        }
        assert!(!h.contains("platform-secret"));
    }
    for command in [
        ProcessCommand::Shell("command-secret".into()),
        ProcessCommand::Argv(vec!["argv-secret".into()]),
    ] {
        let s = format!("{command:?}");
        assert!(!s.contains("secret"));
    }
    let (l, u) = listener().await;
    let p = prepared(u);
    assert_eq!(
        p.request_process_start(ProcessCommand::Argv(vec![]))
            .await
            .unwrap_err(),
        Error::InvalidProcessCommand
    );
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
    assert!(!format!("{p:?}").contains("token-secret"));
}

#[tokio::test]
async fn required_projection_states_and_strict_json() {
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
        for val in [None, Some(Value::Null), Some(json!({}))] {
            let mut a = ack();
            match val {
                Some(v) => {
                    a[field] = v;
                }
                None => {
                    a.as_object_mut().unwrap().remove(field);
                }
            };
            let (r, _) = once(good(&a), ProcessCommand::Shell("x".into())).await;
            assert_eq!(r.unwrap_err(), Error::InvalidResponse, "{field}");
        }
    }
    for (field, value) in [
        ("id", json!("")),
        ("kind", json!("pty")),
        ("createdAt", json!("2023-02-29T00:00:00Z")),
        ("createdAt", json!("2030-01-01T00:00:00")),
    ] {
        let mut a = ack();
        a[field] = value;
        assert_eq!(
            once(good(&a), ProcessCommand::Shell("x".into()))
                .await
                .0
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    for (s, want) in [
        ("starting", ProcessStartState::Starting),
        ("provisioning", ProcessStartState::Provisioning),
        ("running", ProcessStartState::Running),
        ("terminal", ProcessStartState::Terminal),
        ("future-secret", ProcessStartState::Unknown),
    ] {
        let mut a = ack();
        a["state"] = json!(s);
        a["exitCode"] = json!({"invalid":"secret"});
        let r = once(good(&a), ProcessCommand::Shell("x".into()))
            .await
            .0
            .unwrap();
        assert_eq!(r.state(), want);
        assert!(!format!("{r:?}").contains("secret"));
    }
    // Each fixture remains a valid acknowledgement apart from the strict JSON
    // violation in the otherwise ignored extra property.
    let prefix = ack().to_string();
    let prefix = prefix.strip_suffix('}').unwrap();
    for b in [
        format!(r#"{prefix},"extra":{{"duplicate":1,"duplicate":2}}}}"#).into_bytes(),
        format!(r#"{prefix},"extra":1e9999}}"#).into_bytes(),
        format!(
            r#"{prefix},"extra":{}0{}}}"#,
            "[".repeat(129),
            "]".repeat(129)
        )
        .into_bytes(),
    ] {
        let (r, _) = once(
            response(201, "Content-Type: application/json\r\n", &b),
            ProcessCommand::Shell("x".into()),
        )
        .await;
        assert_eq!(r.unwrap_err(), Error::InvalidResponse);
    }
}

#[tokio::test]
async fn limits_status_content_and_errors() {
    let raw = ack().to_string();
    for size in [65536, 65537] {
        let mut b = raw.clone().into_bytes();
        b.extend(vec![b' '; size - b.len()]);
        let (r, _) = once(
            response(201, "Content-Type: application/json\r\n", &b),
            ProcessCommand::Shell("command-secret".into()),
        )
        .await;
        if size == 65536 {
            assert!(r.is_ok());
        } else {
            assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
        }
    }
    for (headers, err) in [
        ("Content-Type: text/plain\r\n", Error::InvalidResponse),
        (
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            Error::InvalidResponse,
        ),
    ] {
        assert_eq!(
            once(
                response(201, headers, ack().to_string().as_bytes()),
                ProcessCommand::Shell("x".into())
            )
            .await
            .0
            .unwrap_err(),
            err
        );
    }
    for status in [301, 401, 403, 500] {
        let r = once(
            response(
                status,
                "Location: http://127.0.0.1:1/secret\r\n",
                b"response-secret",
            ),
            ProcessCommand::Shell("command-secret".into()),
        )
        .await
        .0
        .unwrap_err();
        assert_eq!(r, Error::HttpStatus { status });
        for s in [format!("{r:?}"), r.to_string()] {
            assert!(!s.contains("secret"));
        }
    }
}

#[tokio::test]
async fn body_timeout_disconnect_and_cancel_do_not_retry() {
    for cancel in [false, true] {
        let (l, u) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(
                b"HTTP/1.1 201 X\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
            )
            .await
            .unwrap();
            tx.send(()).unwrap();
            assert!(timeout(Duration::from_millis(150), l.accept())
                .await
                .is_err());
        });
        let p = prepared(u);
        let mut future = Box::pin(p.request_process_start_inner(
            ProcessCommand::Shell("x".into()),
            Duration::from_millis(40),
        ));
        tokio::select! { _=rx=>{}, r=&mut future=>panic!("unexpected {r:?}") };
        if cancel {
            drop(future);
        } else {
            assert_eq!(future.await.unwrap_err(), Error::Timeout);
        }
        task.await.unwrap();
    }
    let (r, _) = once(
        b"HTTP/1.1 201 X\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"
            .to_vec(),
        ProcessCommand::Shell("x".into()),
    )
    .await;
    assert_eq!(r.unwrap_err(), Error::Transport);
}

#[tokio::test]
async fn prepare_then_start_and_isolation() {
    let (tool, tool_url) = listener().await;
    let (platform, platform_url) = listener().await;
    let id = "id/雪";
    let detail = json!({"id":id,"name":"name","status":"running","class":"x","region_id":"","cpu":1,"cores_max":1,"memory_mib":1,"disk_mib":1,"port_map":[],"toolbox_proxy_url":format!("{tool_url}/prefix")});
    let token = json!({"access_token":"token-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]});
    let platform_task = tokio::spawn(async move {
        let mut reqs = Vec::new();
        for v in [detail, token] {
            let (mut s, _) = platform.accept().await.unwrap();
            reqs.push(request(&mut s).await);
            s.write_all(&good(&v)).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(100), platform.accept())
            .await
            .is_err());
        reqs
    });
    let tool_task = tokio::spawn(async move {
        let (mut s, _) = tool.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&good(&ack())).await.unwrap();
        assert!(timeout(Duration::from_millis(100), tool.accept())
            .await
            .is_err());
        req
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let h = c.prepare_toolbox(id).await.unwrap();
    drop(c);
    h.request_process_start(ProcessCommand::Argv(vec!["hello".into()]))
        .await
        .unwrap();
    let reqs = platform_task.await.unwrap();
    let a = String::from_utf8(reqs[0].clone()).unwrap();
    let b = String::from_utf8(reqs[1].clone()).unwrap();
    let t = String::from_utf8(tool_task.await.unwrap()).unwrap();
    assert!(a.starts_with("GET /sandboxes/id%2F%E9%9B%AA HTTP/1.1"));
    assert!(b.starts_with("POST /sandboxes/id%2F%E9%9B%AA/access-token HTTP/1.1"));
    for s in [&a, &b] {
        assert!(s
            .to_lowercase()
            .contains("authorization: bearer platform-secret"));
        assert!(!s.contains("token-secret"));
    }
    assert_eq!(
        body(reqs[1].as_slice()),
        json!({"operations":["toolbox:exec"],"ports":[]})
    );
    assert!(t.starts_with("POST /prefix/id%2F%E9%9B%AA/processes HTTP/1.1"));
    assert!(t
        .to_lowercase()
        .contains("authorization: bearer token-secret"));
    assert!(!t.contains("platform-secret"));
}

#[tokio::test]
async fn streamed_limit_and_redirect_not_followed() {
    for n in [65536, 65537] {
        let (l, u) = listener().await;
        let mut data = ack().to_string().into_bytes();
        data.resize(n, b' ');
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 201 X\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            for c in data.chunks(20000) {
                if s.write_all(format!("{:X}\r\n", c.len()).as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if s.write_all(c).await.is_err() {
                    break;
                }
                if s.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
        });
        let r = prepared(u)
            .request_process_start(ProcessCommand::Shell("x".into()))
            .await;
        if n == 65536 {
            assert!(r.is_ok());
        } else {
            assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
        }
        task.await.unwrap();
    }
    let (target, url) = listener().await;
    let (r, _) = once(
        response(302, &format!("Location: {url}/leak\r\n"), b"secret"),
        ProcessCommand::Shell("x".into()),
    )
    .await;
    assert_eq!(r.unwrap_err(), Error::HttpStatus { status: 302 });
    assert!(timeout(Duration::from_millis(50), target.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn independent_prepared_handles_and_unread_error_body() {
    let (a, ua) = listener().await;
    let (b, ub) = listener().await;
    let server = |l: TcpListener| {
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let req = request(&mut s).await;
            s.write_all(&good(&ack())).await.unwrap();
            req
        })
    };
    let ta = server(a);
    let tb = server(b);
    let mut pa = prepared(format!("{ua}/one"));
    pa.token = "token-one".into();
    let mut pb = prepared(format!("{ub}/two"));
    pb.token = "token-two".into();
    let (ra, rb) = tokio::join!(
        pa.request_process_start(ProcessCommand::Shell("a".into())),
        pb.request_process_start(ProcessCommand::Shell("b".into()))
    );
    assert!(ra.is_ok() && rb.is_ok());
    let a = String::from_utf8(ta.await.unwrap()).unwrap();
    let b = String::from_utf8(tb.await.unwrap()).unwrap();
    assert!(a.starts_with("POST /one/processes "));
    assert!(a.contains("Bearer token-one"));
    assert!(!a.contains("token-two"));
    assert!(b.starts_with("POST /two/processes "));
    assert!(b.contains("Bearer token-two"));
    assert!(!b.contains("token-one"));
    let (l, u) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 403 X\r\nContent-Length: 9999999\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let r = timeout(
        Duration::from_millis(100),
        prepared(u).request_process_start(ProcessCommand::Shell("x".into())),
    )
    .await
    .unwrap();
    assert_eq!(r.unwrap_err(), Error::HttpStatus { status: 403 });
    task.await.unwrap();
}

#[tokio::test]
async fn cancellation_after_preparation_causes_no_additional_requests() {
    let (tool, tool_url) = listener().await;
    let (platform, platform_url) = listener().await;
    let detail = json!({"id":"id","name":"name","status":"running","class":"x","region_id":"","cpu":1,"cores_max":1,"memory_mib":1,"disk_mib":1,"port_map":[],"toolbox_proxy_url":tool_url});
    let token = json!({"access_token":"token-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]});
    let (sent, received) = tokio::sync::oneshot::channel();
    let platform_task = tokio::spawn(async move {
        for v in [detail, token] {
            let (mut s, _) = platform.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&good(&v)).await.unwrap();
        }
        received.await.unwrap();
        assert!(timeout(Duration::from_millis(150), platform.accept())
            .await
            .is_err());
    });
    let (observed, post) = tokio::sync::oneshot::channel();
    let tool_task = tokio::spawn(async move {
        let (mut s, _) = tool.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(
            b"HTTP/1.1 201 X\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
        )
        .await
        .unwrap();
        observed.send(()).unwrap();
        assert!(timeout(Duration::from_millis(150), tool.accept())
            .await
            .is_err());
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let p = c.prepare_toolbox("id").await.unwrap();
    let mut future =
        Box::pin(p.request_process_start(ProcessCommand::Shell("command-secret".into())));
    tokio::select! { _=post => {}, r=&mut future => panic!("unexpected {r:?}") }
    drop(future);
    sent.send(()).unwrap();
    tool_task.await.unwrap();
    platform_task.await.unwrap();
}

#[tokio::test]
async fn launch_options_wire_and_order() {
    use std::collections::BTreeMap;
    let cases = vec![
        (ProcessLaunchOptions::default(), json!({})),
        (
            ProcessLaunchOptions {
                cwd: Some("".into()),
                env: None,
            },
            json!({"cwd":""}),
        ),
        (
            ProcessLaunchOptions {
                cwd: None,
                env: Some(BTreeMap::new()),
            },
            json!({"env":{}}),
        ),
        (
            ProcessLaunchOptions {
                cwd: Some("cwd-secret\n\0☃\\\"".into()),
                env: Some(BTreeMap::from([
                    ("z-secret".into(), "value-secret\0\n=\\\"☃".into()),
                    ("".into(), "".into()),
                    ("a=secret".into(), " ".into()),
                ])),
            },
            json!({"cwd":"cwd-secret\n\0☃\\\"","env":{"z-secret":"value-secret\0\n=\\\"☃","":"","a=secret":" "}}),
        ),
        (
            ProcessLaunchOptions {
                cwd: None,
                env: Some(BTreeMap::from([("NAME".into(), "VALUE".into())])),
            },
            json!({"env":{"NAME":"VALUE"}}),
        ),
        (
            ProcessLaunchOptions {
                cwd: Some("/only".into()),
                env: Some(BTreeMap::from([("NAME".into(), "VALUE".into())])),
            },
            json!({"cwd":"/only","env":{"NAME":"VALUE"}}),
        ),
        (
            ProcessLaunchOptions {
                cwd: Some("/shell".into()),
                env: Some(BTreeMap::from([("NAME".into(), "VALUE".into())])),
            },
            json!({"cwd":"/shell","env":{"NAME":"VALUE"}}),
        ),
    ];
    for (i, (launch, extra)) in cases.into_iter().enumerate() {
        let debug = format!("{launch:?}");
        for marker in ["cwd-secret", "z-secret", "value-secret", "a=secret"] {
            assert!(!debug.contains(marker));
        }
        let (l, u) = listener().await;
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let r = request(&mut s).await;
            s.write_all(&good(&ack())).await.unwrap();
            assert!(timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
            r
        });
        let command = if i % 2 == 0 {
            ProcessCommand::Shell("cmd☃".into())
        } else {
            ProcessCommand::Argv(vec!["a b".into(), "".into()])
        };
        prepared(format!("{u}/prefix/id%2Fsecret"))
            .request_process_start_with_options(command, launch)
            .await
            .unwrap();
        let req = task.await.unwrap();
        let header = String::from_utf8_lossy(&req).to_lowercase();
        assert!(header.starts_with("post /prefix/id%2fsecret/processes http/1.1\r\n"));
        for h in [
            "authorization: bearer token-secret",
            "accept: application/json",
            "accept-encoding: identity",
            "content-type: application/json",
            "x-daytona-source: sdk-rust",
            "x-daytona-sdk-version:",
            "user-agent: sdk-rust/",
        ] {
            assert!(header.contains(h));
        }
        let mut expected = if i % 2 == 0 {
            json!({"kind":"exec","shellCommand":"cmd☃","stdin":"closed","keepLogs":"on_exit_ttl"})
        } else {
            json!({"kind":"exec","argv":["a b",""],"stdin":"closed","keepLogs":"on_exit_ttl"})
        };
        expected
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert_eq!(body(&req), expected);
        let raw = String::from_utf8(req).unwrap();
        assert!(!raw.contains("DAYTONA_LAUNCH_SENTINEL_14"));
        if i == 3 {
            assert!(raw.find("\"\":\"\"").unwrap() < raw.find("\"a=secret\"").unwrap());
            assert!(raw.find("\"a=secret\"").unwrap() < raw.find("\"z-secret\"").unwrap());
        }
    }
}

#[tokio::test]
async fn launch_errors_are_safe_and_no_replay() {
    use std::{collections::BTreeMap, error::Error as _};
    for (status, body_bytes, expected) in [
        (
            401,
            b"server-echo-cwd-secret".to_vec(),
            Error::HttpStatus { status: 401 },
        ),
        (
            403,
            b"server-echo-cwd-secret".to_vec(),
            Error::HttpStatus { status: 403 },
        ),
        (
            404,
            b"server-echo-cwd-secret".to_vec(),
            Error::HttpStatus { status: 404 },
        ),
        (
            409,
            b"server-echo-cwd-secret".to_vec(),
            Error::HttpStatus { status: 409 },
        ),
        (
            503,
            b"server-echo-cwd-secret".to_vec(),
            Error::HttpStatus { status: 503 },
        ),
        (
            200,
            b"server-echo-cwd-secret".to_vec(),
            Error::InvalidResponse,
        ),
        (200, vec![b'x'; 65_537], Error::ResponseTooLarge),
    ] {
        let (l, u) = listener().await;
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&response(
                status,
                "Content-Type: application/json\r\n",
                &body_bytes,
            ))
            .await
            .unwrap();
            assert!(timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
        });
        let launch = ProcessLaunchOptions {
            cwd: Some("cwd-secret".into()),
            env: Some(BTreeMap::from([(
                "key-secret".into(),
                "value-secret".into(),
            )])),
        };
        let err = prepared(format!("{u}/url-secret"))
            .execute_process_with_options(
                ProcessCommand::Shell("command-secret".into()),
                launch,
                ExecuteProcessOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Start);
        assert_eq!(err.error(), &expected);
        assert!(err.process_id().is_none() && err.status().is_none());
        let diagnostics = format!("{err:?} {err} {:?}", err.source());
        for marker in [
            "cwd-secret",
            "key-secret",
            "value-secret",
            "command-secret",
            "url-secret",
            "token-secret",
            "server-echo",
        ] {
            assert!(!diagnostics.contains(marker));
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn launch_preflight_and_inflight_cancel() {
    let (l, u) = listener().await;
    let p = prepared(u);
    let mut execution = ExecuteProcessOptions::default();
    execution.wait.timeout = Duration::ZERO;
    let err = p
        .execute_process_with_options(
            ProcessCommand::Argv(vec![]),
            ProcessLaunchOptions::default(),
            execution,
        )
        .await
        .unwrap_err();
    assert_eq!(err.phase(), ProcessExecutionPhase::Preflight);
    assert_eq!(err.error(), &Error::InvalidProcessCommand);
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
    let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
    let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let r = request(&mut s).await;
        assert_eq!(body(&r)["cwd"], "cwd-secret");
        observed_tx.send(()).unwrap();
        cancelled_rx.await.unwrap();
        assert!(timeout(Duration::from_millis(100), l.accept())
            .await
            .is_err());
    });
    let future = tokio::spawn(async move {
        p.execute_process_with_options(
            ProcessCommand::Shell("cmd".into()),
            ProcessLaunchOptions {
                cwd: Some("cwd-secret".into()),
                env: None,
            },
            ExecuteProcessOptions::default(),
        )
        .await
    });
    timeout(Duration::from_secs(2), observed_rx)
        .await
        .unwrap()
        .unwrap();
    future.abort();
    assert!(future.await.unwrap_err().is_cancelled());
    cancelled_tx.send(()).unwrap();
    task.await.unwrap();
}

#[test]
fn launch_does_not_inherit_local_environment() {
    const KEY: &str = "DAYTONA_LAUNCH_SENTINEL_14";
    if std::env::var_os("DAYTONA_LAUNCH_CHILD_14").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "process_tests::launch_does_not_inherit_local_environment",
            ])
            .env("DAYTONA_LAUNCH_CHILD_14", "1")
            .env(KEY, "local-only-secret")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    assert_eq!(std::env::var(KEY).unwrap(), "local-only-secret");
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let (l, u) = listener().await;
        let t = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let r = request(&mut s).await;
            s.write_all(&good(&ack())).await.unwrap();
            r
        });
        prepared(u)
            .request_process_start_with_options(
                ProcessCommand::Shell("cmd".into()),
                ProcessLaunchOptions::default(),
            )
            .await
            .unwrap();
        let r = t.await.unwrap();
        assert!(body(&r).get("env").is_none());
        let text = String::from_utf8(r).unwrap();
        assert!(!text.contains(KEY));
        assert!(!text.contains("local-only-secret"));
    });
}

#[tokio::test]
async fn deadline_wire_boundaries_and_preflight() {
    use std::collections::BTreeMap;
    let cases = [
        (Duration::ZERO, None),
        (Duration::from_nanos(1), Some(1)),
        (Duration::from_nanos(999_999), Some(1)),
        (Duration::from_millis(1), Some(1)),
        (Duration::from_nanos(1_000_001), Some(2)),
        (Duration::from_nanos(1_234_567_891), Some(1235)),
        (Duration::from_millis(2_147_483_647), Some(2_147_483_647)),
    ];
    for (i, (duration, expected)) in cases.into_iter().enumerate() {
        let (l, u) = listener().await;
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let req = request(&mut s).await;
            s.write_all(&good(&ack())).await.unwrap();
            assert!(timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
            req
        });
        let command = if i % 2 == 0 {
            ProcessCommand::Shell("cmd-secret".into())
        } else {
            ProcessCommand::Argv(vec!["arg-secret".into()])
        };
        let launch = if i % 2 == 0 {
            ProcessLaunchOptions::default()
        } else {
            ProcessLaunchOptions {
                cwd: Some("cwd-secret".into()),
                env: Some(BTreeMap::from([(
                    "key-secret".into(),
                    "value-secret".into(),
                )])),
            }
        };
        prepared(format!("{u}/prefix/id%2Fsecret"))
            .request_process_start_with_deadline(command, launch, duration)
            .await
            .unwrap();
        let req = task.await.unwrap();
        let h = String::from_utf8_lossy(&req).to_lowercase();
        assert!(h.starts_with("post /prefix/id%2fsecret/processes http/1.1\r\n"));
        for v in [
            "authorization: bearer token-secret",
            "accept: application/json",
            "accept-encoding: identity",
            "content-type: application/json",
            "x-daytona-source: sdk-rust",
            "user-agent: sdk-rust/",
        ] {
            assert!(h.contains(v));
        }
        let mut expected_body = if i % 2 == 0 {
            json!({"kind":"exec","shellCommand":"cmd-secret","stdin":"closed","keepLogs":"on_exit_ttl"})
        } else {
            json!({"kind":"exec","argv":["arg-secret"],"stdin":"closed","keepLogs":"on_exit_ttl","cwd":"cwd-secret","env":{"key-secret":"value-secret"}})
        };
        if let Some(v) = expected {
            expected_body["timeoutMs"] = json!(v);
        }
        assert_eq!(body(&req), expected_body);
    }
    let (l, u) = listener().await;
    let p = prepared(u);
    for duration in [
        Duration::from_millis(2_147_483_647) + Duration::from_nanos(1),
        Duration::MAX,
    ] {
        assert_eq!(
            p.request_process_start_with_deadline(
                ProcessCommand::Shell("secret".into()),
                ProcessLaunchOptions::default(),
                duration
            )
            .await
            .unwrap_err(),
            Error::InvalidProcessExecutionTimeout
        );
        let mut options = ExecuteProcessOptions::default();
        options.wait.timeout = Duration::ZERO;
        let e = p
            .execute_process_with_deadline(
                ProcessCommand::Shell("secret".into()),
                ProcessLaunchOptions::default(),
                duration,
                options,
            )
            .await
            .unwrap_err();
        assert_eq!(e.phase(), ProcessExecutionPhase::Preflight);
        assert_eq!(e.error(), &Error::InvalidProcessExecutionTimeout);
        assert!(e.process_id().is_none());
        let mut options = ExecuteProcessOptions::default();
        options.wait.timeout = Duration::ZERO;
        let e = p
            .execute_process_with_deadline(
                ProcessCommand::Argv(vec![]),
                ProcessLaunchOptions::default(),
                duration,
                options,
            )
            .await
            .unwrap_err();
        assert_eq!(e.error(), &Error::InvalidProcessCommand);
        assert_eq!(
            p.request_process_start_with_deadline(
                ProcessCommand::Argv(vec![]),
                ProcessLaunchOptions::default(),
                duration
            )
            .await
            .unwrap_err(),
            Error::InvalidProcessCommand
        );
    }
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn deadline_cancel_actual_new_futures() {
    for execute in [false, true] {
        let (l, u) = listener().await;
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let req = request(&mut s).await;
            assert_eq!(body(&req)["timeoutMs"], 1000);
            seen_tx.send(()).unwrap();
            done_rx.await.unwrap();
            assert!(timeout(Duration::from_millis(250), l.accept())
                .await
                .is_err());
        });
        let p = prepared(u);
        let client = tokio::spawn(async move {
            if execute {
                let _ = p
                    .execute_process_with_deadline(
                        ProcessCommand::Shell("secret".into()),
                        ProcessLaunchOptions::default(),
                        Duration::from_secs(1),
                        ExecuteProcessOptions::default(),
                    )
                    .await;
            } else {
                let _ = p
                    .request_process_start_with_deadline(
                        ProcessCommand::Shell("secret".into()),
                        ProcessLaunchOptions::default(),
                        Duration::from_secs(1),
                    )
                    .await;
            }
        });
        timeout(Duration::from_secs(2), seen_rx)
            .await
            .unwrap()
            .unwrap();
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        done_tx.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn deadline_execute_terminal_and_log_pages() {
    use std::collections::BTreeMap;
    for (index, reason) in [Some("timed_out"), Some("future-secret"), None]
        .into_iter()
        .enumerate()
    {
        let (l, u) = listener().await;
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for n in 0..4 {
                let (mut s, _) = l.accept().await.unwrap();
                let req = request(&mut s).await;
                requests.push(req);
                let mut dto = ack();
                dto["state"] = json!("terminal");
                dto["exitCode"] = json!(7);
                if let Some(r) = reason {
                    dto["reason"] = json!(r);
                }
                let payload = match n {
                    0 | 1 => dto,
                    2 => {
                        json!({"frames":[{"cursor":"frame-secret","channel":"channel-secret","timestamp":0,"data":"AP8="}],"nextCursor":"cursor-secret","truncatedHead":true,"firstAvailableCursor":"first-secret","eof":false})
                    }
                    _ => json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true}),
                };
                s.write_all(&good(&payload)).await.unwrap();
            }
            assert!(timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
            requests
        });
        let command = if index % 2 == 0 {
            ProcessCommand::Shell("command-secret".into())
        } else {
            ProcessCommand::Argv(vec!["argv-secret".into()])
        };
        let launch = if index % 2 == 0 {
            ProcessLaunchOptions::default()
        } else {
            ProcessLaunchOptions {
                cwd: Some("cwd-secret".into()),
                env: Some(BTreeMap::from([(
                    "key-secret".into(),
                    "value-secret".into(),
                )])),
            }
        };
        let r = prepared(format!("{u}/prefix/id%2Fsecret"))
            .execute_process_with_deadline(
                command,
                launch,
                Duration::from_nanos(1_000_001),
                ExecuteProcessOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(r.status().completion().unwrap().exit_code, Some(7));
        assert_eq!(
            r.status().completion().unwrap().reason,
            match reason {
                Some("timed_out") => Some(ProcessTerminalReason::TimedOut),
                Some(_) => Some(ProcessTerminalReason::Unknown),
                None => None,
            }
        );
        assert_eq!(r.logs().pages().len(), 2);
        assert!(r.logs().pages()[0].truncated_head());
        assert_eq!(r.logs().pages()[0].frames()[0].data(), &[0, 255]);
        let reqs = server.await.unwrap();
        let mut expected = if index % 2 == 0 {
            json!({"kind":"exec","shellCommand":"command-secret","stdin":"closed","keepLogs":"on_exit_ttl"})
        } else {
            json!({"kind":"exec","argv":["argv-secret"],"stdin":"closed","keepLogs":"on_exit_ttl","cwd":"cwd-secret","env":{"key-secret":"value-secret"}})
        };
        expected["timeoutMs"] = json!(2);
        assert_eq!(body(&reqs[0]), expected);
        assert!(String::from_utf8_lossy(&reqs[0])
            .starts_with("POST /prefix/id%2Fsecret/processes HTTP/1.1\r\n"));
        assert!(String::from_utf8_lossy(&reqs[1])
            .starts_with("GET /prefix/id%2Fsecret/processes/id-secret HTTP/1.1\r\n"));
        assert!(String::from_utf8_lossy(&reqs[3]).contains("cursor=cursor-secret"));
        assert!(!format!("{r:?}").contains("secret"));
    }
}

#[tokio::test]
async fn deadline_start_failures_safe() {
    use std::error::Error as _;
    for (status, payload, expected) in [
        (
            401,
            b"response-secret".to_vec(),
            Error::HttpStatus { status: 401 },
        ),
        (
            403,
            b"response-secret".to_vec(),
            Error::HttpStatus { status: 403 },
        ),
        (
            404,
            b"response-secret".to_vec(),
            Error::HttpStatus { status: 404 },
        ),
        (
            409,
            b"response-secret".to_vec(),
            Error::HttpStatus { status: 409 },
        ),
        (
            503,
            b"response-secret".to_vec(),
            Error::HttpStatus { status: 503 },
        ),
        (200, b"response-secret".to_vec(), Error::InvalidResponse),
        (200, vec![b'x'; 65537], Error::ResponseTooLarge),
    ] {
        let (l, u) = listener().await;
        let t = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&response(
                status,
                "Content-Type: application/json\r\n",
                &payload,
            ))
            .await
            .unwrap();
            assert!(timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
        });
        let e = prepared(format!("{u}/url-secret"))
            .execute_process_with_deadline(
                ProcessCommand::Shell("command-secret".into()),
                ProcessLaunchOptions {
                    cwd: Some("cwd-secret".into()),
                    env: None,
                },
                Duration::from_secs(1),
                ExecuteProcessOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(e.phase(), ProcessExecutionPhase::Start);
        assert_eq!(e.error(), &expected);
        assert!(e.process_id().is_none());
        let diag = format!("{e:?} {e} {:?}", e.source());
        for secret in [
            "command-secret",
            "cwd-secret",
            "url-secret",
            "token-secret",
            "response-secret",
        ] {
            assert!(!diag.contains(secret));
        }
        t.await.unwrap();
    }
}

#[tokio::test]
async fn deadline_execute_invalid_options_and_local_expiry() {
    let (l, u) = listener().await;
    let p = prepared(u);
    for case in 0..10 {
        let mut o = ExecuteProcessOptions::default();
        match case {
            0 => o.wait.timeout = Duration::ZERO,
            1 => o.wait.poll_interval = Duration::ZERO,
            2 => o.logs.page_limit = 0,
            3 => o.logs.max_pages = 0,
            4 => o.logs.max_frames = 0,
            5 => o.logs.max_decoded_bytes = 0,
            6 => o.logs.cursor = Some("cursor-secret".into()),
            7 => o.logs.timeout = Duration::ZERO,
            8 => o.timeout = Duration::ZERO,
            _ => {
                o.wait.timeout = Duration::ZERO;
                o.logs.page_limit = 0;
                o.timeout = Duration::ZERO;
            }
        }
        let e = p
            .execute_process_with_deadline(
                ProcessCommand::Shell("secret".into()),
                ProcessLaunchOptions::default(),
                Duration::from_secs(1),
                o,
            )
            .await
            .unwrap_err();
        assert_eq!(e.phase(), ProcessExecutionPhase::Preflight);
        assert_eq!(
            e.error(),
            if !(2..8).contains(&case) {
                &Error::InvalidWaitOptions
            } else {
                &Error::InvalidLogCollectOptions
            }
        );
        assert!(e.process_id().is_none());
    }
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(&good(&ack())).await.unwrap();
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(timeout(Duration::from_millis(250), l.accept())
            .await
            .is_err());
    });
    let o = ExecuteProcessOptions {
        timeout: Duration::from_millis(50),
        ..ExecuteProcessOptions::default()
    };
    let e = p
        .execute_process_with_deadline(
            ProcessCommand::Shell("secret".into()),
            ProcessLaunchOptions::default(),
            Duration::from_secs(10),
            o,
        )
        .await
        .unwrap_err();
    assert_eq!(e.phase(), ProcessExecutionPhase::Wait);
    assert_eq!(e.error(), &Error::ProcessExecutionTimeout);
    assert_eq!(e.process_id(), Some("id-secret"));
    assert!(e.status().is_none());
    assert!(!format!("{e:?} {e}").contains("secret"));
    server.await.unwrap();
}

#[tokio::test]
async fn deadline_execute_status_log_failures_and_negative_zero() {
    for case in 0..4 {
        let (l, u) = listener().await;
        let t = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&good(&ack())).await.unwrap();
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            if case == 0 {
                s.write_all(&response(404, "", b"status-secret"))
                    .await
                    .unwrap();
            } else if case == 1 {
                s.write_all(&response(
                    200,
                    "Content-Type: application/json\r\n",
                    b"{invalid",
                ))
                .await
                .unwrap();
            } else {
                let mut dto = ack();
                dto["state"] = json!("terminal");
                dto["exitCode"] = json!(0);
                dto["reason"] = json!("timed_out");
                let raw = dto.to_string().replace("\"exitCode\":0", "\"exitCode\":-0");
                s.write_all(&response(
                    200,
                    "Content-Type: application/json\r\n",
                    raw.as_bytes(),
                ))
                .await
                .unwrap();
                let (mut s, _) = l.accept().await.unwrap();
                request(&mut s).await;
                let raw = if case == 2 {
                    b"bad-log-secret".to_vec()
                } else {
                    vec![b'x'; 65537]
                };
                s.write_all(&response(200, "Content-Type: application/json\r\n", &raw))
                    .await
                    .unwrap();
            }
            assert!(timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
        });
        let e = prepared(u)
            .execute_process_with_deadline(
                ProcessCommand::Shell("command-secret".into()),
                ProcessLaunchOptions::default(),
                Duration::from_secs(1),
                ExecuteProcessOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(e.process_id(), Some("id-secret"));
        if case < 2 {
            assert_eq!(e.phase(), ProcessExecutionPhase::Wait);
            assert_eq!(
                e.error(),
                if case == 0 {
                    &Error::HttpStatus { status: 404 }
                } else {
                    &Error::InvalidResponse
                }
            );
            assert!(e.status().is_none());
        } else {
            assert_eq!(e.phase(), ProcessExecutionPhase::Logs);
            assert_eq!(
                e.error(),
                if case == 2 {
                    &Error::InvalidResponse
                } else {
                    &Error::ResponseTooLarge
                }
            );
            let completion = e.status().unwrap().completion().unwrap();
            assert_eq!(completion.exit_code, Some(0));
            assert_eq!(completion.reason, Some(ProcessTerminalReason::TimedOut));
        }
        assert!(!format!("{e:?} {e}").contains("secret"));
        t.await.unwrap();
    }
}

#[tokio::test]
async fn deadline_zero_preserves_old_start_bytes_and_execute_omits_field() {
    let (l, u) = listener().await;
    let t = tokio::spawn(async move {
        let mut requests = Vec::new();
        for n in 0..5 {
            let (mut s, _) = l.accept().await.unwrap();
            let req = request(&mut s).await;
            requests.push(req);
            let payload = if n < 3 {
                ack()
            } else if n == 3 {
                let mut d = ack();
                d["state"] = json!("terminal");
                d
            } else {
                json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true})
            };
            s.write_all(&good(&payload)).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(30), l.accept())
            .await
            .is_err());
        requests
    });
    let p = prepared(u);
    p.request_process_start_with_options(
        ProcessCommand::Shell("same".into()),
        ProcessLaunchOptions::default(),
    )
    .await
    .unwrap();
    p.request_process_start_with_deadline(
        ProcessCommand::Shell("same".into()),
        ProcessLaunchOptions::default(),
        Duration::ZERO,
    )
    .await
    .unwrap();
    p.execute_process_with_deadline(
        ProcessCommand::Shell("same".into()),
        ProcessLaunchOptions::default(),
        Duration::ZERO,
        ExecuteProcessOptions::default(),
    )
    .await
    .unwrap();
    let r = t.await.unwrap();
    let raw = |i: usize| {
        let offset = r[i].windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        &r[i][offset..]
    };
    assert_eq!(raw(0), raw(1));
    assert_eq!(raw(1), raw(2));
    assert_eq!(
        body(&r[0]),
        json!({"kind":"exec","shellCommand":"same","stdin":"closed","keepLogs":"on_exit_ttl"})
    );
}

#[tokio::test]
async fn deadline_direct_start_errors_no_replay() {
    for (status, payload, expected) in [
        (
            401,
            b"response-secret".to_vec(),
            Error::HttpStatus { status: 401 },
        ),
        (
            403,
            b"response-secret".to_vec(),
            Error::HttpStatus { status: 403 },
        ),
        (
            404,
            b"response-secret".to_vec(),
            Error::HttpStatus { status: 404 },
        ),
        (
            409,
            b"response-secret".to_vec(),
            Error::HttpStatus { status: 409 },
        ),
        (
            503,
            b"response-secret".to_vec(),
            Error::HttpStatus { status: 503 },
        ),
        (200, b"response-secret".to_vec(), Error::InvalidResponse),
        (200, vec![b'x'; 65537], Error::ResponseTooLarge),
    ] {
        let (l, u) = listener().await;
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&response(
                status,
                "Content-Type: application/json\r\n",
                &payload,
            ))
            .await
            .unwrap();
            assert!(timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
        });
        let err = prepared(format!("{u}/url-secret"))
            .request_process_start_with_deadline(
                ProcessCommand::Shell("command-secret".into()),
                ProcessLaunchOptions {
                    cwd: Some("cwd-secret".into()),
                    env: None,
                },
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert_eq!(err, expected);
        let diag = format!("{err:?} {err}");
        for secret in [
            "url-secret",
            "command-secret",
            "cwd-secret",
            "token-secret",
            "response-secret",
        ] {
            assert!(!diag.contains(secret));
        }
        task.await.unwrap();
    }
}

// Fixed pre-deadline wire snapshots: do not derive these from the shared serializer.
#[tokio::test]
async fn legacy_and_zero_deadline_start_wire_snapshots() {
    use std::collections::BTreeMap;

    for method in 0..6 {
        for argv in [false, true] {
            let populated = method == 1 || method == 3 || method >= 4;
            let command = if argv {
                ProcessCommand::Argv(vec!["a b".into(), "\"☃\n".into()])
            } else {
                ProcessCommand::Shell("echo \"☃\"\n".into())
            };
            let launch = ProcessLaunchOptions {
                cwd: populated.then(|| "/tmp/\"☃\n".into()),
                env: populated.then(|| {
                    BTreeMap::from([("Z".into(), "\\\n".into()), ("A".into(), "value".into())])
                }),
            };
            let expected = match (argv, populated) {
                (false, false) => "{\"kind\":\"exec\",\"shellCommand\":\"echo \\\"☃\\\"\\n\",\"stdin\":\"closed\",\"keepLogs\":\"on_exit_ttl\"}",
                (true, false) => "{\"kind\":\"exec\",\"argv\":[\"a b\",\"\\\"☃\\n\"],\"stdin\":\"closed\",\"keepLogs\":\"on_exit_ttl\"}",
                (false, true) => "{\"kind\":\"exec\",\"shellCommand\":\"echo \\\"☃\\\"\\n\",\"stdin\":\"closed\",\"keepLogs\":\"on_exit_ttl\",\"cwd\":\"/tmp/\\\"☃\\n\",\"env\":{\"A\":\"value\",\"Z\":\"\\\\\\n\"}}",
                (true, true) => "{\"kind\":\"exec\",\"argv\":[\"a b\",\"\\\"☃\\n\"],\"stdin\":\"closed\",\"keepLogs\":\"on_exit_ttl\",\"cwd\":\"/tmp/\\\"☃\\n\",\"env\":{\"A\":\"value\",\"Z\":\"\\\\\\n\"}}",
            };
            let (l, u) = listener().await;
            let host = l.local_addr().unwrap().to_string();
            let task = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let post = request(&mut s).await;
                s.write_all(&good(&ack())).await.unwrap();
                if method == 2 || method == 3 || method == 5 {
                    let (mut s, _) = l.accept().await.unwrap();
                    request(&mut s).await;
                    let mut status = ack();
                    status["state"] = json!("terminal");
                    s.write_all(&good(&status)).await.unwrap();
                    let (mut s, _) = l.accept().await.unwrap();
                    request(&mut s).await;
                    s.write_all(&good(
                        &json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true}),
                    ))
                    .await
                    .unwrap();
                }
                assert!(timeout(Duration::from_millis(30), l.accept())
                    .await
                    .is_err());
                post
            });
            let p = prepared(format!("{u}/prefix/id%2Fsecret"));
            match method {
                0 => {
                    p.request_process_start(command).await.unwrap();
                }
                1 => {
                    p.request_process_start_with_options(command, launch)
                        .await
                        .unwrap();
                }
                2 => {
                    p.execute_process(command, ExecuteProcessOptions::default())
                        .await
                        .unwrap();
                }
                3 => {
                    p.execute_process_with_options(
                        command,
                        launch,
                        ExecuteProcessOptions::default(),
                    )
                    .await
                    .unwrap();
                }
                4 => {
                    p.request_process_start_with_deadline(command, launch, Duration::ZERO)
                        .await
                        .unwrap();
                }
                5 => {
                    p.execute_process_with_deadline(
                        command,
                        launch,
                        Duration::ZERO,
                        ExecuteProcessOptions::default(),
                    )
                    .await
                    .unwrap();
                }
                _ => unreachable!(),
            }
            let raw = task.await.unwrap();
            let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            assert_eq!(
                &raw[split + 4..],
                expected.as_bytes(),
                "method {method}, argv {argv}"
            );
            let headers = std::str::from_utf8(&raw[..split]).unwrap();
            let mut lines = headers.split("\r\n");
            assert_eq!(
                lines.next().unwrap(),
                "POST /prefix/id%2Fsecret/processes HTTP/1.1"
            );
            let actual: BTreeMap<_, _> = lines.map(|line| line.split_once(": ").unwrap()).collect();
            let length = expected.len().to_string();
            let version = env!("CARGO_PKG_VERSION");
            let user_agent = format!("sdk-rust/{version}");
            let expected_headers = BTreeMap::from([
                ("accept", "application/json"),
                ("accept-encoding", "identity"),
                ("authorization", "Bearer token-secret"),
                ("content-length", length.as_str()),
                ("content-type", "application/json"),
                ("host", host.as_str()),
                ("user-agent", user_agent.as_str()),
                ("x-daytona-sdk-version", version),
                ("x-daytona-source", "sdk-rust"),
            ]);
            assert_eq!(actual, expected_headers);
        }
    }
}

#[tokio::test]
async fn deadline_execute_rejects_oversized_status_without_followup() {
    let (l, u) = listener().await;
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let post = request(&mut s).await;
        assert_eq!(body(&post)["timeoutMs"], json!(1000));
        s.write_all(&good(&ack())).await.unwrap();
        let (mut s, _) = l.accept().await.unwrap();
        let get = request(&mut s).await;
        assert!(get.starts_with(b"GET /processes/id-secret HTTP/1.1\r\n"));
        s.write_all(&response(
            200,
            "Content-Type: application/json\r\n",
            &vec![b'x'; 65_537],
        ))
        .await
        .unwrap();
        assert!(timeout(Duration::from_millis(400), l.accept())
            .await
            .is_err());
    });
    let e = prepared(u)
        .execute_process_with_deadline(
            ProcessCommand::Shell("command-secret".into()),
            ProcessLaunchOptions::default(),
            Duration::from_secs(1),
            ExecuteProcessOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.error(), &Error::ResponseTooLarge);
    assert_eq!(e.phase(), ProcessExecutionPhase::Wait);
    assert_eq!(e.process_id(), Some("id-secret"));
    assert!(e.status().is_none());
    assert!(!format!("{e:?} {e}").contains("secret"));
    t.await.unwrap();
}
