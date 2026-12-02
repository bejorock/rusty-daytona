use crate::{
    DaytonaClient, DaytonaConfig, Error, PreparedToolbox, ProcessCommand, ProcessLaunchOptions,
    ProcessStartState, PtyTerminalSize,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, error::Error as _, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix%2Fsecret", listener.local_addr().unwrap());
    (listener, endpoint)
}
fn prepared(endpoint: String, token: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: token.into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..pos]).unwrap();
            let len: usize = headers
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= pos + 4 + len {
                return data;
            }
        }
    }
}
fn body(data: &[u8]) -> &[u8] {
    let pos = data.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    &data[pos + 4..]
}
fn ack(kind: &str) -> Value {
    json!({"id":"id-secret","kind":kind,"cwd":"response-secret","stdin":"closed","keepLogs":"arbitrary","state":"running","createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
async fn run(
    pty: bool,
    command: Option<&str>,
    launch: ProcessLaunchOptions,
    terminal: Option<PtyTerminalSize>,
    reply: Vec<u8>,
) -> (Result<crate::ProcessStartAccepted, Error>, Vec<u8>) {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&reply).await.unwrap();
        assert!(timeout(Duration::from_millis(20), l.accept())
            .await
            .is_err());
        req
    });
    let p = prepared(url, "token-secret");
    let result = if pty {
        p.request_pty_start(command, launch, terminal).await
    } else {
        p.request_process_start_with_open_stdin(
            ProcessCommand::Shell(command.unwrap_or_default().into()),
            launch,
        )
        .await
    };
    (result, server.await.unwrap())
}
fn good(kind: &str) -> Vec<u8> {
    response(
        201,
        "Content-Type: application/json\r\n",
        ack(kind).to_string().as_bytes(),
    )
}
fn check_headers(req: &[u8], token: &str) {
    check_headers_at(req, token, "/prefix%2fsecret/processes");
}
fn check_headers_at(req: &[u8], token: &str, path: &str) {
    let header =
        std::str::from_utf8(&req[..req.windows(4).position(|w| w == b"\r\n\r\n").unwrap()])
            .unwrap()
            .to_lowercase();
    assert!(header.starts_with(&format!("post {path} http/1.1\r\n")));
    for part in [
        format!("authorization: bearer {token}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "content-type: application/json".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(header.contains(&part), "{part}");
    }
    assert!(!header.contains("platform-secret"));
}
#[tokio::test]
async fn wire_defaults_overrides_and_isolation() {
    for command in [None, Some("")] {
        let (r, req) = run(
            true,
            command,
            ProcessLaunchOptions::default(),
            None,
            good("pty"),
        )
        .await;
        let r = r.unwrap();
        assert_eq!(r.state(), ProcessStartState::Running);
        assert!(!format!("{r:?}").contains("id-secret"));
        let mut expected = json!({"kind":"pty","stdin":"open","keepLogs":"until_cleanup","env":{"TERM":"xterm-256color"},"terminal":{"cols":80,"rows":24}});
        if let Some(c) = command {
            expected["shellCommand"] = json!(c);
        }
        assert_eq!(
            serde_json::from_slice::<Value>(body(&req)).unwrap(),
            expected
        );
        check_headers(&req, "token-secret");
    }
    for term in ["", "caller-term"] {
        let env = BTreeMap::from([
            ("TERM".into(), term.into()),
            ("term".into(), "lower".into()),
            ("OTHER".into(), "☃\n".into()),
        ]);
        let (r, req) = run(
            true,
            Some("echo ☃\n"),
            ProcessLaunchOptions {
                cwd: Some("".into()),
                env: Some(env),
            },
            Some(PtyTerminalSize {
                cols: 1,
                rows: 65535,
            }),
            good("pty"),
        )
        .await;
        r.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(body(&req)).unwrap(),
            json!({"kind":"pty","shellCommand":"echo ☃\n","stdin":"open","keepLogs":"until_cleanup","cwd":"","env":{"TERM":term,"term":"lower","OTHER":"☃\n"},"terminal":{"cols":1,"rows":65535}})
        );
    }
    let (r, req) = run(
        false,
        Some(""),
        ProcessLaunchOptions {
            cwd: Some("".into()),
            env: Some(BTreeMap::new()),
        },
        None,
        good("exec"),
    )
    .await;
    r.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(body(&req)).unwrap(),
        json!({"kind":"exec","shellCommand":"","stdin":"open","keepLogs":"on_exit_ttl","cwd":"","env":{}})
    );
    let (platform, platform_url) = listener().await;
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let platform_task = tokio::spawn(async move {
        for (index, url) in [
            u1.replace("prefix%2Fsecret", "prefix-secret"),
            u2.replace("prefix%2Fsecret", "prefix-secret"),
        ]
        .iter()
        .enumerate()
        {
            let id = if index == 0 { "id-one" } else { "id-two" };
            for step in 0..2 {
                let (mut stream, _) = timeout(Duration::from_secs(5), platform.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let req = request(&mut stream).await;
                let text = std::str::from_utf8(&req).unwrap();
                assert!(text
                    .to_lowercase()
                    .contains("authorization: bearer platform-secret"));
                let reply = if step == 0 {
                    assert!(text
                        .starts_with(&format!("GET /prefix%2Fsecret/sandboxes/{id} HTTP/1.1\r\n")));
                    json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                } else {
                    assert!(text.starts_with(&format!(
                        "POST /prefix%2Fsecret/sandboxes/{id}/access-token HTTP/1.1\r\n"
                    )));
                    assert_eq!(body(&req), br#"{"operations":["toolbox:exec"],"ports":[]}"#);
                    json!({"access_token":if index==0 {"token-one"} else {"token-two"},"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
                };
                stream
                    .write_all(&response(
                        200,
                        "Content-Type: application/json\r\n",
                        reply.to_string().as_bytes(),
                    ))
                    .await
                    .unwrap();
            }
        }
        // Keep the platform listener alive through both launches to observe remint/follow-up.
        (platform, ())
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let first = client.prepare_toolbox("id-one").await.unwrap();
    let second = client.prepare_toolbox("id-two").await.unwrap();
    let (platform, ()) = platform_task.await.unwrap();
    let server = tokio::spawn(async move {
        let (mut s1, _) = timeout(Duration::from_secs(5), l1.accept())
            .await
            .unwrap()
            .unwrap();
        let a = request(&mut s1).await;
        s1.write_all(&good("exec")).await.unwrap();
        let (mut s2, _) = timeout(Duration::from_secs(5), l2.accept())
            .await
            .unwrap()
            .unwrap();
        let b = request(&mut s2).await;
        s2.write_all(&good("pty")).await.unwrap();
        assert!(timeout(Duration::from_millis(40), l1.accept())
            .await
            .is_err());
        assert!(timeout(Duration::from_millis(40), l2.accept())
            .await
            .is_err());
        assert!(timeout(Duration::from_millis(40), platform.accept())
            .await
            .is_err());
        (a, b)
    });
    first
        .request_process_start_with_open_stdin(
            ProcessCommand::Argv(vec!["a ☃".into(), "".into()]),
            ProcessLaunchOptions::default(),
        )
        .await
        .unwrap();
    second
        .request_pty_start(None, ProcessLaunchOptions::default(), None)
        .await
        .unwrap();
    let (a, b) = server.await.unwrap();
    check_headers_at(&a, "token-one", "/prefix-secret/id-one/processes");
    check_headers_at(&b, "token-two", "/prefix-secret/id-two/processes");
    assert_eq!(
        serde_json::from_slice::<Value>(body(&a)).unwrap(),
        json!({"kind":"exec","argv":["a ☃",""],"stdin":"open","keepLogs":"on_exit_ttl"})
    );
    assert!(!String::from_utf8_lossy(&a).contains("token-two"));
    assert!(!String::from_utf8_lossy(&b).contains("token-one"));
}

#[tokio::test]
async fn preflight_and_exact_serialized_bounds() {
    let (l, u) = listener().await;
    let p = prepared(u, "token-secret");
    let future = p.request_pty_start(None, ProcessLaunchOptions::default(), None);
    assert!(timeout(Duration::from_millis(20), l.accept())
        .await
        .is_err());
    drop(future);
    let oversized = || ProcessLaunchOptions {
        cwd: Some("x".repeat(70_000)),
        env: None,
    };
    assert_eq!(
        p.request_process_start_with_open_stdin(ProcessCommand::Argv(vec![]), oversized())
            .await
            .unwrap_err(),
        Error::InvalidProcessCommand
    );
    for t in [
        PtyTerminalSize { cols: 0, rows: 1 },
        PtyTerminalSize { cols: 1, rows: 0 },
    ] {
        assert_eq!(
            p.request_pty_start(None, oversized(), Some(t))
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    assert!(timeout(Duration::from_millis(20), l.accept())
        .await
        .is_err());
    for pty in [false, true] {
        let (_, req) = run(
            pty,
            Some("☃\n\""),
            ProcessLaunchOptions::default(),
            None,
            good(if pty { "pty" } else { "exec" }),
        )
        .await;
        let baseline = body(&req).len();
        for target in [65_536, 65_537] {
            let command = format!("☃\n\"{}", "x".repeat(target - baseline));
            if target == 65_536 {
                let (r, req) = run(
                    pty,
                    Some(&command),
                    ProcessLaunchOptions::default(),
                    None,
                    good(if pty { "pty" } else { "exec" }),
                )
                .await;
                r.unwrap();
                assert_eq!(body(&req).len(), target);
            } else {
                let (l, u) = listener().await;
                let p = prepared(u, "token-secret");
                let result = if pty {
                    p.request_pty_start(Some(&command), ProcessLaunchOptions::default(), None)
                        .await
                } else {
                    p.request_process_start_with_open_stdin(
                        ProcessCommand::Shell(command),
                        ProcessLaunchOptions::default(),
                    )
                    .await
                };
                assert_eq!(result.unwrap_err(), Error::InvalidConfig);
                assert!(timeout(Duration::from_millis(20), l.accept())
                    .await
                    .is_err());
            }
        }
    }
}

#[tokio::test]
async fn projection_strictness_status_and_redaction() {
    for pty in [false, true] {
        let kind = if pty { "pty" } else { "exec" };
        for (state, expected) in [
            ("starting", ProcessStartState::Starting),
            ("provisioning", ProcessStartState::Provisioning),
            ("running", ProcessStartState::Running),
            ("terminal", ProcessStartState::Terminal),
            ("unknown-secret", ProcessStartState::Unknown),
        ] {
            let mut a = ack(kind);
            a["state"] = json!(state);
            let (r, _) = run(
                pty,
                Some("command-secret"),
                ProcessLaunchOptions::default(),
                None,
                response(
                    201,
                    "Content-Type: application/json\r\n",
                    a.to_string().as_bytes(),
                ),
            )
            .await;
            assert_eq!(r.unwrap().state(), expected);
        }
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
            for remove in [true, false] {
                let mut a = ack(kind);
                if remove {
                    a.as_object_mut().unwrap().remove(field);
                } else {
                    a[field] = Value::Null;
                }
                let (r, _) = run(
                    pty,
                    Some("command-secret"),
                    ProcessLaunchOptions::default(),
                    None,
                    response(
                        201,
                        "Content-Type: application/json\r\n",
                        a.to_string().as_bytes(),
                    ),
                )
                .await;
                assert_eq!(r.unwrap_err(), Error::InvalidResponse);
            }
        }
        for (field, value) in [
            ("id", json!("")),
            ("kind", json!(if pty { "exec" } else { "pty" })),
            ("kind", json!(123)),
            ("createdAt", json!("2023-02-29T00:00:00Z")),
        ] {
            let mut a = ack(kind);
            a[field] = value;
            let (r, _) = run(
                pty,
                Some("command-secret"),
                ProcessLaunchOptions::default(),
                None,
                response(
                    201,
                    "Content-Type: application/json\r\n",
                    a.to_string().as_bytes(),
                ),
            )
            .await;
            assert_eq!(r.unwrap_err(), Error::InvalidResponse);
        }
        let raw = ack(kind).to_string();
        let prefix = raw.strip_suffix('}').unwrap();
        let mut invalid_utf8 = raw.replace("response-secret", "utf8-marker").into_bytes();
        let marker = invalid_utf8
            .windows(b"utf8-marker".len())
            .position(|w| w == b"utf8-marker")
            .unwrap();
        invalid_utf8[marker] = 0xff;
        for invalid in [
            format!(r#"{prefix},"extra":{{"x":1,"x":2}}}}"#).into_bytes(),
            format!(
                r#"{prefix},"extra":{}0{}}}"#,
                "[".repeat(129),
                "]".repeat(129)
            )
            .into_bytes(),
            format!("{raw} trailing").into_bytes(),
            invalid_utf8,
        ] {
            let (r, _) = run(
                pty,
                Some("command-secret"),
                ProcessLaunchOptions::default(),
                None,
                response(201, "Content-Type: application/json\r\n", &invalid),
            )
            .await;
            assert_eq!(r.unwrap_err(), Error::InvalidResponse);
        }
        for (status, headers, expected) in [
            (403, "", Error::HttpStatus { status: 403 }),
            (201, "Content-Type: text/plain\r\n", Error::InvalidResponse),
            (
                201,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                Error::InvalidResponse,
            ),
        ] {
            let (r, _) = run(
                pty,
                Some("command-secret"),
                ProcessLaunchOptions {
                    cwd: Some("cwd-secret".into()),
                    env: Some(BTreeMap::from([(
                        "env-secret".into(),
                        "value-secret".into(),
                    )])),
                },
                None,
                response(status, headers, b"response-secret"),
            )
            .await;
            let e = r.unwrap_err();
            assert_eq!(e, expected);
            let diagnostic = format!("{e:?} {e} {:?}", e.source());
            for secret in [
                "command-secret",
                "cwd-secret",
                "env-secret",
                "value-secret",
                "token-secret",
                "response-secret",
                "id-secret",
                "prefix%2Fsecret",
            ] {
                assert!(!diagnostic.contains(secret));
            }
        }
        for size in [65_536, 65_537] {
            let mut bytes = raw.as_bytes().to_vec();
            bytes.resize(size, b' ');
            let (r, _) = run(
                pty,
                None,
                ProcessLaunchOptions::default(),
                None,
                response(201, "Content-Type: application/json\r\n", &bytes),
            )
            .await;
            if size == 65_536 {
                r.unwrap();
            } else {
                assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
            }
        }
    }
}

#[tokio::test]
async fn observed_post_cancellation_and_body_timeout() {
    for pty in [false, true] {
        for cancel in [false, true] {
            let (l, u) = listener().await;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let req = request(&mut s).await;
                check_headers(&req, "token-secret");
                s.write_all(b"HTTP/1.1 201 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                tx.send(()).unwrap();
                let mut buf = [0; 1];
                let closed = timeout(Duration::from_secs(2), s.read(&mut buf))
                    .await
                    .unwrap();
                assert!(
                    matches!(closed, Ok(0))
                        || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
                );
                assert!(timeout(Duration::from_millis(40), l.accept())
                    .await
                    .is_err());
            });
            let p = prepared(u, "token-secret");
            let mut future: std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<crate::ProcessStartAccepted, Error>>
                        + '_,
                >,
            > = if pty {
                Box::pin(p.pty_start_inner(
                    Some("command-secret"),
                    ProcessLaunchOptions::default(),
                    None,
                    Duration::from_millis(200),
                ))
            } else {
                Box::pin(p.request_process_start_open_inner(
                    ProcessCommand::Shell("command-secret".into()),
                    ProcessLaunchOptions::default(),
                    Duration::from_millis(200),
                ))
            };
            tokio::select! { _=rx=>{}, result=&mut future=>panic!("unexpected {result:?}") };
            if cancel {
                drop(future);
            } else {
                assert_eq!(future.await.unwrap_err(), Error::Timeout);
            }
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn chunked_response_actual_byte_cap_and_media_precedence() {
    for pty in [false, true] {
        for size in [65_536, 65_537] {
            let (l, u) = listener().await;
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                request(&mut s).await;
                s.write_all(b"HTTP/1.1 201 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\nConnection: close\r\n\r\n").await.unwrap();
                let mut data = ack(if pty { "pty" } else { "exec" })
                    .to_string()
                    .into_bytes();
                data.resize(size, b' ');
                for chunk in data.chunks(4096) {
                    if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if s.write_all(chunk).await.is_err() {
                        break;
                    }
                    if s.write_all(b"\r\n").await.is_err() {
                        break;
                    }
                }
                let _ = s.write_all(b"0\r\n\r\n").await;
                assert!(timeout(Duration::from_millis(30), l.accept())
                    .await
                    .is_err());
            });
            let p = prepared(u, "token-secret");
            let r = if pty {
                p.request_pty_start(None, ProcessLaunchOptions::default(), None)
                    .await
            } else {
                p.request_process_start_with_open_stdin(
                    ProcessCommand::Shell(String::new()),
                    ProcessLaunchOptions::default(),
                )
                .await
            };
            if size == 65_536 {
                r.unwrap();
            } else {
                assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
            }
            server.await.unwrap();
        }
        let bytes = vec![b' '; 65_537];
        let (r, _) = run(
            pty,
            None,
            ProcessLaunchOptions::default(),
            None,
            response(201, "Content-Type: text/plain\r\n", &bytes),
        )
        .await;
        assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
    }
}

#[tokio::test]
async fn public_launch_cancellation_after_observed_post() {
    for pty in [false, true] {
        let (l, u) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(Duration::from_secs(5), l.accept())
                .await
                .unwrap()
                .unwrap();
            let req = request(&mut s).await;
            check_headers(&req, "token-secret");
            s.write_all(b"HTTP/1.1 201 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            tx.send(()).unwrap();
            let mut buf = [0; 1];
            let closed = timeout(Duration::from_secs(5), s.read(&mut buf))
                .await
                .unwrap();
            assert!(
                matches!(closed, Ok(0))
                    || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
            );
            assert!(timeout(Duration::from_millis(80), l.accept())
                .await
                .is_err());
        });
        let p = prepared(u, "token-secret");
        let mut future: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<crate::ProcessStartAccepted, Error>> + '_>,
        > = if pty {
            Box::pin(p.request_pty_start(
                Some("command-secret"),
                ProcessLaunchOptions::default(),
                None,
            ))
        } else {
            Box::pin(p.request_process_start_with_open_stdin(
                ProcessCommand::Shell("command-secret".into()),
                ProcessLaunchOptions::default(),
            ))
        };
        tokio::select! { result = rx => result.unwrap(), result = &mut future => panic!("unexpected {result:?}") };
        drop(future);
        timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn launch_redirect_does_not_reach_retained_target() {
    for pty in [false, true] {
        let (target, target_url) = listener().await;
        let (r, _) = run(
            pty,
            None,
            ProcessLaunchOptions::default(),
            None,
            response(
                301,
                &format!("Location: {target_url}/redirect\r\n"),
                b"response-secret",
            ),
        )
        .await;
        assert_eq!(r.unwrap_err(), Error::HttpStatus { status: 301 });
        assert!(timeout(Duration::from_millis(80), target.accept())
            .await
            .is_err());
    }
}
