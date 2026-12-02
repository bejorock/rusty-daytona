use super::*;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout},
};

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(4),
        poll_interval: Duration::from_millis(200),
    }
}
fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some("secret-key".into()),
        api_url: Some(url.into()),
    }
}
fn detail(status: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"id":"id", "name":"n", "status":status, "class":"c", "region_id":"", "cpu":1, "cores_max":2, "memory_mib":3, "disk_mib":4, "port_map":[]})).unwrap()
}
fn response(status: u16, typ: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 {status} X\r\nContent-Type: {typ}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let u = format!("http://{}", l.local_addr().unwrap());
    (l, u)
}
async fn read_request(s: &mut TcpStream) -> String {
    let mut v = Vec::new();
    let mut b = [0; 4096];
    loop {
        let n = s.read(&mut b).await.unwrap();
        assert!(n > 0);
        v.extend_from_slice(&b[..n]);
        if let Some(i) = v.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = String::from_utf8_lossy(&v[..i]);
            let len = h
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if v.len() >= i + 4 + len {
                return String::from_utf8(v).unwrap();
            }
        }
    }
}
async fn scripted(
    replies: Vec<Vec<u8>>,
) -> (
    String,
    tokio::task::JoinHandle<Vec<(String, tokio::time::Instant)>>,
) {
    let (l, u) = listener().await;
    let t = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut s, _) = l.accept().await.unwrap();
            let r = read_request(&mut s).await;
            requests.push((r, tokio::time::Instant::now()));
            s.write_all(&reply).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(250), l.accept())
            .await
            .is_err());
        requests
    });
    (u, t)
}
fn ok(status: &str) -> Vec<u8> {
    response(200, "application/json", &detail(status))
}

#[tokio::test]
async fn state_sequences_and_request_contract() {
    for statuses in [
        vec!["queued", "pending", "assigned", "booting", "running"],
        vec![
            "paused",
            "stopped",
            "pausing",
            "stopping",
            "future-secret",
            "Running",
            "running",
        ],
    ] {
        let (url, server) = scripted(statuses.iter().map(|s| ok(s)).collect()).await;
        let c = DaytonaClient::new(config(&format!("{url}/prefix"))).unwrap();
        let result = c.wait_sandbox_started("a/b ?雪", options()).await.unwrap();
        assert_eq!(result.state, SandboxState::Started);
        let requests = server.await.unwrap();
        assert_eq!(requests.len(), statuses.len());
        for (req, _) in &requests {
            assert!(req.starts_with("GET /prefix/sandboxes/a%2Fb%20%3F%E9%9B%AA HTTP/1.1\r\n"));
            let lower = req.to_ascii_lowercase();
            for h in [
                "authorization: bearer secret-key",
                "accept: application/json",
                "accept-encoding: identity",
                "x-daytona-source: sdk-rust",
            ] {
                assert!(lower.contains(h));
            }
            assert!(req.ends_with("\r\n\r\n"));
        }
        for pair in requests.windows(2) {
            assert!(pair[1].1.duration_since(pair[0].1) >= Duration::from_millis(195));
        }
    }
}
#[tokio::test]
async fn initial_success_and_terminal_states_are_immediate_and_safe() {
    for (status, expected) in [
        ("running", None),
        ("deleting", Some(SandboxState::Destroying)),
        ("deleted", Some(SandboxState::Destroyed)),
        ("failed", Some(SandboxState::Error)),
        ("lost", Some(SandboxState::Error)),
    ] {
        let (url, server) = scripted(vec![ok(status)]).await;
        let result = DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_started("id-secret", options())
            .await;
        match expected {
            None => assert_eq!(result.unwrap().status, "running"),
            Some(state) => {
                let e = result.unwrap_err();
                assert_eq!(e, Error::SandboxTerminalState { state });
                for text in [format!("{e:?}"), e.to_string()] {
                    for secret in ["id-secret", "secret-key", status, &url] {
                        assert!(!text.contains(secret));
                    }
                }
            }
        }
        assert_eq!(server.await.unwrap().len(), 1);
    }
}
#[tokio::test]
async fn options_validation_and_deadline_sleep() {
    assert_eq!(
        WaitSandboxOptions::default(),
        WaitSandboxOptions {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1)
        }
    );
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url)).unwrap();
    let bads = [
        WaitSandboxOptions {
            timeout: Duration::ZERO,
            ..options()
        },
        WaitSandboxOptions {
            timeout: Duration::from_secs(86401),
            ..options()
        },
        WaitSandboxOptions {
            timeout: Duration::MAX,
            ..options()
        },
        WaitSandboxOptions {
            poll_interval: Duration::from_millis(199),
            ..options()
        },
        WaitSandboxOptions {
            poll_interval: Duration::from_secs(61),
            ..options()
        },
    ];
    for bad in bads {
        assert_eq!(
            c.wait_sandbox_started(".", bad).await.unwrap_err(),
            Error::InvalidSandboxId
        );
        assert_eq!(
            c.wait_sandbox_started("id", bad).await.unwrap_err(),
            Error::InvalidWaitOptions
        );
    }
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
    drop(l);
    // A closed local port tests validation boundaries without depending on a
    // request being scheduled within the minimum one-millisecond budget.
    for (t, i) in [
        (Duration::from_millis(1), Duration::from_millis(200)),
        (Duration::from_secs(86400), Duration::from_secs(60)),
    ] {
        let (port, url) = listener().await;
        drop(port);
        let c = DaytonaClient::new(config(&url)).unwrap();
        let error = c
            .wait_sandbox_started(
                "id",
                WaitSandboxOptions {
                    timeout: t,
                    poll_interval: i,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Transport | Error::WaitTimeout));
    }
    let (url, server) = scripted(vec![ok("queued")]).await;
    let c = DaytonaClient::new(config(&url)).unwrap();
    assert_eq!(
        c.wait_sandbox_started(
            "id",
            WaitSandboxOptions {
                timeout: Duration::from_millis(60),
                poll_interval: Duration::from_secs(1)
            }
        )
        .await
        .unwrap_err(),
        Error::WaitTimeout
    );
    server.await.unwrap();
}
#[tokio::test]
async fn hung_headers_and_body_and_per_request_timeout() {
    for body in [false, true] {
        for request_timeout in [Duration::from_millis(50), Duration::from_secs(2)] {
            let (l, url) = listener().await;
            let (tx, rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                read_request(&mut s).await;
                if body {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                }
                let _ = tx.send(());
                sleep(Duration::from_millis(350)).await;
                assert!(timeout(Duration::from_millis(50), l.accept())
                    .await
                    .is_err());
            });
            let c = DaytonaClient::build(config(&url), request_timeout, MAX_BODY).unwrap();
            let wait = c.wait_sandbox_started(
                "id",
                WaitSandboxOptions {
                    timeout: Duration::from_millis(160),
                    ..options()
                },
            );
            let (r, _) = tokio::join!(wait, rx);
            assert_eq!(
                r.unwrap_err(),
                if request_timeout.as_millis() == 50 {
                    Error::Timeout
                } else {
                    Error::WaitTimeout
                }
            );
            server.await.unwrap();
        }
    }
}
#[tokio::test]
async fn errors_propagate_without_retry_or_secrets() {
    let mut cases = vec![];
    for code in [302, 404, 408, 429, 500, 503] {
        cases.push((
            response(code, "application/json", b"body-secret"),
            Error::HttpStatus { status: code },
        ));
    }
    cases.extend([
        (
            response(200, "application/json", b"body-secret"),
            Error::InvalidResponse,
        ),
        (
            response(200, "text/plain", &detail("running")),
            Error::InvalidResponse,
        ),
        (
            response(200, "application/json", br#"{}"#),
            Error::InvalidResponse,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\n\r\n{"
                .to_vec(),
            Error::Transport,
        ),
    ]);
    for (reply, expected) in cases {
        let (url, server) = scripted(vec![reply]).await;
        let c = DaytonaClient::new(config(&url)).unwrap();
        let e = c
            .wait_sandbox_started("id-secret", options())
            .await
            .unwrap_err();
        assert_eq!(e, expected);
        for s in [format!("{e:?}"), e.to_string()] {
            for secret in ["id-secret", "secret-key", "body-secret", &url] {
                assert!(!s.contains(secret));
            }
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn cancellation_stops_polling_during_request_and_sleep() {
    for during_sleep in [false, true] {
        let (listener, url) = listener().await;
        let (tx, rx) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            if during_sleep {
                socket.write_all(&ok("queued")).await.unwrap();
            }
            tx.send(()).unwrap();
            let _ = released.await;
            assert!(timeout(Duration::from_millis(350), listener.accept())
                .await
                .is_err());
        });
        let mut client = DaytonaClient::new(config(&url)).unwrap();
        let (sleep_tx, mut sleep_rx) = tokio::sync::mpsc::unbounded_channel();
        client.wait_sleep_observer = Some(sleep_tx);
        let task = tokio::spawn(async move { client.wait_sandbox_started("id", options()).await });
        rx.await.unwrap();
        if during_sleep {
            timeout(Duration::from_secs(2), sleep_rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn explicit_create_then_wait_never_reposts_or_cleans_up() {
    for last in ["running", "failed"] {
        let accepted = response(
            202,
            "application/json",
            br#"{"id":"id","status":"running"}"#,
        );
        let (url, server) = scripted(vec![accepted, ok("queued"), ok(last)]).await;
        let c = DaytonaClient::new(config(&url)).unwrap();
        let created = c
            .request_sandbox_create(CreateSandboxRequest {
                source: SandboxCreateSource::DefaultImage,
                idempotency_key: "key".into(),
            })
            .await
            .unwrap();
        assert_eq!(created.state, SandboxState::Started);
        let result = c.wait_sandbox_started(&created.id, options()).await;
        if last == "running" {
            assert_eq!(result.unwrap().state, SandboxState::Started);
        } else {
            assert_eq!(
                result.unwrap_err(),
                Error::SandboxTerminalState {
                    state: SandboxState::Error
                }
            );
        }
        let requests = server.await.unwrap();
        assert!(requests[0].0.starts_with("POST /sandboxes HTTP/1.1\r\n"));
        assert!(requests[0].0.contains("\"wait_seconds\":0"));
        for (r, _) in &requests[1..] {
            assert!(r.starts_with("GET /sandboxes/id HTTP/1.1\r\n"));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn deadline_wins_when_ready_or_error_arrives_at_deadline() {
    for result in [Ok(()), Err(Error::HttpStatus { status: 404 })] {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let future = async move {
            tokio::time::advance(Duration::from_secs(1)).await;
            result
        };
        assert_eq!(
            before_deadline(deadline, future).await.unwrap_err(),
            Error::WaitTimeout
        );
    }
    let deadline = tokio::time::Instant::now();
    let result = before_deadline(deadline, async { panic!("expired future polled") }).await;
    assert_eq!(result.unwrap_err(), Error::WaitTimeout);
}

#[tokio::test]
async fn polling_waits_full_interval_after_slow_body_without_overlap() {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        read_request(&mut first).await;
        let response = ok("queued");
        // Withhold the final byte for longer than a complete poll interval.
        first
            .write_all(&response[..response.len() - 1])
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(350), listener.accept())
                .await
                .is_err(),
            "overlapping poll while first response body is incomplete"
        );
        let released = tokio::time::Instant::now();
        first
            .write_all(&response[response.len() - 1..])
            .await
            .unwrap();
        let (mut second, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let received = tokio::time::Instant::now();
        assert!(
            received.duration_since(released) >= Duration::from_millis(200),
            "next request preceded the full completion-based interval"
        );
        read_request(&mut second).await;
        second.write_all(&ok("running")).await.unwrap();
        assert!(timeout(Duration::from_millis(250), listener.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(config(&url)).unwrap();
    assert_eq!(
        client
            .wait_sandbox_started("id", options())
            .await
            .unwrap()
            .state,
        SandboxState::Started
    );
    server.await.unwrap();
}

#[tokio::test]
async fn create_then_wait_timeout_never_reposts_or_cleans_up() {
    let accepted = response(
        202,
        "application/json",
        br#"{"id":"id","status":"running"}"#,
    );
    let (url, server) = scripted(vec![accepted, ok("queued")]).await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    let created = client
        .request_sandbox_create(CreateSandboxRequest {
            source: SandboxCreateSource::DefaultImage,
            idempotency_key: "key".into(),
        })
        .await
        .unwrap();
    let error = client
        .wait_sandbox_started(
            &created.id,
            WaitSandboxOptions {
                timeout: Duration::from_millis(60),
                poll_interval: Duration::from_secs(1),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::WaitTimeout);
    let requests = server.await.unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].0.starts_with("POST /sandboxes HTTP/1.1\r\n"));
    assert!(requests[0].0.contains("\"wait_seconds\":0"));
    assert!(requests[1].0.starts_with("GET /sandboxes/id HTTP/1.1\r\n"));
}

#[tokio::test]
async fn stopped_state_matrix_and_fixed_targets() {
    for status in [
        "queued",
        "pending",
        "assigned",
        "booting",
        "running",
        "pausing",
        "paused",
        "stopping",
        "future-secret",
        "Stopped",
    ] {
        let (url, server) = scripted(vec![ok(status), ok("stopped")]).await;
        let detail = DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_stopped("id", options())
            .await
            .unwrap();
        assert_eq!(detail.state, SandboxState::Stopped);
        assert_eq!(server.await.unwrap().len(), 2);
    }
    for (status, state) in [
        ("deleting", SandboxState::Destroying),
        ("deleted", SandboxState::Destroyed),
        ("failed", SandboxState::Error),
        ("lost", SandboxState::Error),
    ] {
        let (url, server) = scripted(vec![ok(status)]).await;
        let e = DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_stopped("id-secret", options())
            .await
            .unwrap_err();
        assert_eq!(e, Error::SandboxTerminalState { state });
        for s in [format!("{e:?}"), e.to_string()] {
            for secret in ["id-secret", "secret-key", status, &url] {
                assert!(!s.contains(secret));
            }
        }
        assert_eq!(server.await.unwrap().len(), 1);
    }
    for stopped in [false, true] {
        let (url, server) = scripted(if stopped {
            vec![ok("running"), ok("stopped")]
        } else {
            vec![ok("stopped"), ok("running")]
        })
        .await;
        let c = DaytonaClient::new(config(&url)).unwrap();
        let result = if stopped {
            c.wait_sandbox_stopped("id", options()).await
        } else {
            c.wait_sandbox_started("id", options()).await
        }
        .unwrap();
        assert_eq!(
            result.state,
            if stopped {
                SandboxState::Stopped
            } else {
                SandboxState::Started
            }
        );
        assert_eq!(server.await.unwrap().len(), 2);
    }
}

#[tokio::test]
async fn stopped_fresh_alias_detail_route_headers_and_sequence() {
    let mut v: serde_json::Value = serde_json::from_slice(&detail("stopped")).unwrap();
    v["id"] = json!("different-alias");
    v["cpu"] = json!(1.5);
    v["extra_test"] = json!({"n":42});
    let (url, server) = scripted(vec![
        ok("running"),
        ok("stopping"),
        response(200, "application/json", &serde_json::to_vec(&v).unwrap()),
    ])
    .await;
    let c = DaytonaClient::new(config(&format!("{url}/prefix"))).unwrap();
    let d = c.wait_sandbox_stopped("a/b ?雪", options()).await.unwrap();
    assert_eq!(d.id, "different-alias");
    assert_eq!(d.cpu, 1.5);
    assert_eq!(d.extra["extra_test"], json!({"n":42}));
    let requests = server.await.unwrap();
    for (r, _) in requests {
        assert!(r.starts_with("GET /prefix/sandboxes/a%2Fb%20%3F%E9%9B%AA HTTP/1.1\r\n"));
        let lower = r.to_ascii_lowercase();
        for h in [
            "authorization: bearer secret-key",
            "accept: application/json",
            "accept-encoding: identity",
            "x-daytona-source: sdk-rust",
            "user-agent: sdk-rust/",
            "x-daytona-sdk-version:",
        ] {
            assert!(lower.contains(h), "missing {h}: {lower}");
        }
        assert!(r.ends_with("\r\n\r\n"));
    }
    let (url, server) = scripted(vec![ok("stopped")]).await;
    assert_eq!(
        DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_stopped("id", options())
            .await
            .unwrap()
            .state,
        SandboxState::Stopped
    );
    assert_eq!(server.await.unwrap().len(), 1);
}

#[tokio::test]
async fn stopped_options_and_unpolled_are_pre_io() {
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url)).unwrap();
    drop(c.wait_sandbox_stopped("id", options()));
    let bads = [
        WaitSandboxOptions {
            timeout: Duration::from_nanos(999_999),
            ..options()
        },
        WaitSandboxOptions {
            timeout: Duration::from_secs(86400) + Duration::from_nanos(1),
            ..options()
        },
        WaitSandboxOptions {
            timeout: Duration::MAX,
            ..options()
        },
        WaitSandboxOptions {
            poll_interval: Duration::from_millis(200) - Duration::from_nanos(1),
            ..options()
        },
        WaitSandboxOptions {
            poll_interval: Duration::from_secs(60) + Duration::from_nanos(1),
            ..options()
        },
    ];
    for bad in bads {
        assert_eq!(
            c.wait_sandbox_stopped(".", bad).await.unwrap_err(),
            Error::InvalidSandboxId
        );
        assert_eq!(
            c.wait_sandbox_stopped("id", bad).await.unwrap_err(),
            Error::InvalidWaitOptions
        );
    }
    for id in ["", " \t\n", ".", ".."] {
        assert_eq!(
            c.wait_sandbox_stopped(id, options()).await.unwrap_err(),
            Error::InvalidSandboxId
        );
    }
    assert!(timeout(Duration::from_millis(50), l.accept())
        .await
        .is_err());
    drop(l);
    for (t, i) in [
        (Duration::from_millis(1), Duration::from_millis(200)),
        (Duration::from_secs(86400), Duration::from_secs(60)),
        (Duration::from_millis(1501), Duration::from_micros(200001)),
    ] {
        let (l, url) = listener().await;
        drop(l);
        let err = DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_stopped(
                "id",
                WaitSandboxOptions {
                    timeout: t,
                    poll_interval: i,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Transport | Error::WaitTimeout));
    }
    let (url, server) = scripted(vec![ok("paused")]).await;
    assert_eq!(
        DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_stopped(
                "id",
                WaitSandboxOptions {
                    timeout: Duration::from_millis(60),
                    poll_interval: Duration::from_secs(1)
                }
            )
            .await
            .unwrap_err(),
        Error::WaitTimeout
    );
    server.await.unwrap();
}

#[tokio::test]
async fn stopped_error_paths_are_immediate_and_redacted() {
    let mut cases = Vec::new();
    for code in [302, 401, 403, 404, 409, 500, 503] {
        cases.push((
            response(code, "application/json", b"body-secret"),
            Error::HttpStatus { status: code },
        ));
    }
    for body in [b"body-secret".as_slice(), br#"{}"#, br#"{"status":4}"#] {
        cases.push((
            response(200, "application/json", body),
            Error::InvalidResponse,
        ));
    }
    let mut missing: serde_json::Value = serde_json::from_slice(&detail("stopped")).unwrap();
    missing.as_object_mut().unwrap().remove("status");
    cases.push((
        response(
            200,
            "application/json",
            &serde_json::to_vec(&missing).unwrap(),
        ),
        Error::InvalidResponse,
    ));
    missing["status"] = json!(42);
    cases.push((
        response(
            200,
            "application/json",
            &serde_json::to_vec(&missing).unwrap(),
        ),
        Error::InvalidResponse,
    ));
    cases.push((
        response(200, "text/plain", &detail("stopped")),
        Error::InvalidResponse,
    ));
    cases.push((
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\n\r\n{"
            .to_vec(),
        Error::Transport,
    ));
    for (reply, expected) in cases {
        let (url, server) = scripted(vec![reply]).await;
        let e = DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_stopped("id-secret", options())
            .await
            .unwrap_err();
        assert_eq!(e, expected);
        for text in [format!("{e:?}"), e.to_string()] {
            for secret in ["id-secret", "secret-key", "body-secret", &url] {
                assert!(!text.contains(secret));
            }
        }
        assert_eq!(server.await.unwrap().len(), 1);
    }
    let (url, server) = scripted(vec![ok("stopped")]).await;
    let e = DaytonaClient::build(config(&url), Duration::from_secs(2), 5)
        .unwrap()
        .wait_sandbox_stopped("id", options())
        .await
        .unwrap_err();
    assert_eq!(e, Error::ResponseTooLarge);
    server.await.unwrap();
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        drop(s);
        assert!(timeout(Duration::from_millis(250), l.accept())
            .await
            .is_err());
    });
    assert_eq!(
        DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_stopped("id", options())
            .await
            .unwrap_err(),
        Error::Transport
    );
    server.await.unwrap();
    let (url, server) = scripted(vec![ok("unknown-secret")]).await;
    let e = DaytonaClient::new(config(&url))
        .unwrap()
        .wait_sandbox_stopped(
            "id-secret",
            WaitSandboxOptions {
                timeout: Duration::from_millis(60),
                poll_interval: Duration::from_secs(1),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e, Error::WaitTimeout);
    for text in [format!("{e:?}"), e.to_string()] {
        assert!(!text.contains("unknown-secret"));
    }
    server.await.unwrap();
}

#[tokio::test]
async fn stopped_deadline_held_headers_body_and_request_timeout() {
    for body in [false, true] {
        for request_timeout in [Duration::from_millis(50), Duration::from_secs(2)] {
            let (l, url) = listener().await;
            let (tx, rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                read_request(&mut s).await;
                if body {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                }
                tx.send(()).unwrap();
                sleep(Duration::from_millis(350)).await;
                assert!(timeout(Duration::from_millis(50), l.accept())
                    .await
                    .is_err());
            });
            let c = DaytonaClient::build(config(&url), request_timeout, MAX_BODY).unwrap();
            let wait = c.wait_sandbox_stopped(
                "id",
                WaitSandboxOptions {
                    timeout: Duration::from_millis(160),
                    ..options()
                },
            );
            let (r, observed) = tokio::join!(wait, rx);
            observed.unwrap();
            assert_eq!(
                r.unwrap_err(),
                if request_timeout == Duration::from_millis(50) {
                    Error::Timeout
                } else {
                    Error::WaitTimeout
                }
            );
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn stopped_abort_join_pending_body_and_sleep_no_later_io() {
    for during_sleep in [false, true] {
        let (l, url) = listener().await;
        let (tx, rx) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            if during_sleep {
                s.write_all(&ok("stopping")).await.unwrap();
            } else {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            }
            tx.send(()).unwrap();
            released.await.unwrap();
            assert!(timeout(Duration::from_millis(350), l.accept())
                .await
                .is_err());
        });
        let mut c = DaytonaClient::new(config(&url)).unwrap();
        let (sleep_tx, mut sleep_rx) = tokio::sync::mpsc::unbounded_channel();
        c.wait_sleep_observer = Some(sleep_tx);
        let task = tokio::spawn(async move { c.wait_sandbox_stopped("id", options()).await });
        rx.await.unwrap();
        if during_sleep {
            timeout(Duration::from_secs(2), sleep_rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn stopped_completion_spaced_no_overlapping_reads() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        let r = ok("stopping");
        s.write_all(&r[..r.len() - 1]).await.unwrap();
        assert!(timeout(Duration::from_millis(350), l.accept())
            .await
            .is_err());
        let released = tokio::time::Instant::now();
        s.write_all(&r[r.len() - 1..]).await.unwrap();
        let (mut next, _) = timeout(Duration::from_secs(2), l.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(tokio::time::Instant::now().duration_since(released) >= Duration::from_millis(200));
        read_request(&mut next).await;
        next.write_all(&ok("stopped")).await.unwrap();
        assert!(timeout(Duration::from_millis(250), l.accept())
            .await
            .is_err());
    });
    assert_eq!(
        DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_stopped("id", options())
            .await
            .unwrap()
            .state,
        SandboxState::Stopped
    );
    server.await.unwrap();
}

#[tokio::test]
async fn explicit_stop_then_wait_or_failure_no_mutation_replay() {
    for last in ["stopped", "failed", "stopping"] {
        let (url, server) = scripted(vec![response(204, "text/plain", b""), ok(last)]).await;
        let c = DaytonaClient::new(config(&url)).unwrap();
        c.request_sandbox_stop("id").await.unwrap();
        let r = c
            .wait_sandbox_stopped(
                "id",
                WaitSandboxOptions {
                    timeout: Duration::from_millis(80),
                    poll_interval: Duration::from_secs(1),
                },
            )
            .await;
        match last {
            "stopped" => assert_eq!(r.unwrap().state, SandboxState::Stopped),
            "failed" => assert_eq!(
                r.unwrap_err(),
                Error::SandboxTerminalState {
                    state: SandboxState::Error
                }
            ),
            _ => assert_eq!(r.unwrap_err(), Error::WaitTimeout),
        }
        let requests = server.await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0]
            .0
            .starts_with("POST /sandboxes/id/stop HTTP/1.1\r\n"));
        assert!(requests[1].0.starts_with("GET /sandboxes/id HTTP/1.1\r\n"));
    }
}
