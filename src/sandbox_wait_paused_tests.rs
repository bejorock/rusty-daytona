use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{timeout, Instant},
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(300);

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(4),
        poll_interval: Duration::from_millis(200),
    }
}
fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some("synthetic-key-secret".into()),
        api_url: Some(url.into()),
    }
}
fn detail(status: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"id":"returned-id", "name":"test-name", "status":status, "class":"test-class", "region_id":"test-region", "cpu":1.5, "cores_max":2.25, "memory_mib":1024, "disk_mib":42, "port_map":[{"host_port":1234,"vm_port":80,"proto":"tcp","port-extra":"yes"}], "extra-field":{"nested":true}})).unwrap()
}
fn response(code: u16, media: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!("HTTP/1.1 {code} test\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
fn ok(status: &str) -> Vec<u8> {
    response(200, "application/json", &detail(status))
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn accept(l: &TcpListener) -> TcpStream {
    timeout(WATCHDOG, l.accept())
        .await
        .expect("accept watchdog")
        .unwrap()
        .0
}
async fn read_request(stream: &mut TcpStream) -> String {
    timeout(WATCHDOG, async {
        let mut data = Vec::new();
        let mut buf = [0; 2048];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            data.extend_from_slice(&buf[..n]);
            if let Some(end) = data.windows(4).position(|x| x == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&data[..end]);
                let len = headers
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if data.len() >= end + 4 + len {
                    break String::from_utf8(data).unwrap();
                }
            }
        }
    })
    .await
    .expect("request watchdog")
}
async fn quiet(l: &TcpListener) {
    assert!(
        timeout(QUIET, l.accept()).await.is_err(),
        "unexpected extra request"
    );
}
async fn scripted(replies: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<Vec<String>>) {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let mut s = accept(&l).await;
            requests.push(read_request(&mut s).await);
            s.write_all(&reply).await.unwrap();
        }
        quiet(&l).await;
        requests
    });
    (url, task)
}
async fn join<T>(task: tokio::task::JoinHandle<T>) -> T {
    timeout(WATCHDOG, task)
        .await
        .expect("task watchdog")
        .unwrap()
}

#[tokio::test]
async fn paused_target_maps_all_states_and_terminal_stops() {
    for (wire, terminal) in [
        ("paused", None),
        ("running", Some(SandboxState::Started)),
        ("deleting", Some(SandboxState::Destroying)),
        ("deleted", Some(SandboxState::Destroyed)),
        ("failed", Some(SandboxState::Error)),
        ("lost", Some(SandboxState::Error)),
    ] {
        let (url, server) = scripted(vec![ok(wire)]).await;
        let result = DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_paused("synthetic-id-secret", options())
            .await;
        if let Some(state) = terminal {
            let error = result.unwrap_err();
            assert_eq!(error, Error::SandboxTerminalState { state });
            for text in [format!("{error:?}"), error.to_string()] {
                for secret in [
                    "synthetic-id-secret",
                    "synthetic-key-secret",
                    wire,
                    url.as_str(),
                ] {
                    assert!(!text.contains(secret));
                }
            }
        } else {
            assert_eq!(result.unwrap().state, SandboxState::Paused);
        }
        assert_eq!(join(server).await.len(), 1);
    }
    for wire in [
        "queued",
        "pending",
        "assigned",
        "booting",
        "pausing",
        "stopping",
        "stopped",
        "started",
        "future-sensitive-status",
        "Paused",
        "Running",
    ] {
        let (url, server) = scripted(vec![ok(wire), ok("paused")]).await;
        let result = DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_paused("id", options())
            .await
            .unwrap();
        assert_eq!(result.state, SandboxState::Paused);
        assert_eq!(join(server).await.len(), 2);
    }
}

#[tokio::test]
async fn three_targets_do_not_change_each_other() {
    for (wire, target, first_success, first_terminal) in [
        ("running", 0, true, false),
        ("running", 1, false, false),
        ("running", 2, false, true),
        ("stopped", 0, false, false),
        ("stopped", 1, true, false),
        ("stopped", 2, false, false),
        ("paused", 0, false, false),
        ("paused", 1, false, false),
        ("paused", 2, true, false),
    ] {
        let final_wire = ["running", "stopped", "paused"][target];
        let mut replies = vec![ok(wire)];
        if !first_success && !first_terminal {
            replies.push(ok(final_wire));
        }
        let count = replies.len();
        let (url, server) = scripted(replies).await;
        let c = DaytonaClient::new(config(&url)).unwrap();
        let result = match target {
            0 => c.wait_sandbox_started("id", options()).await,
            1 => c.wait_sandbox_stopped("id", options()).await,
            _ => c.wait_sandbox_paused("id", options()).await,
        };
        if first_terminal {
            assert_eq!(
                result.unwrap_err(),
                Error::SandboxTerminalState {
                    state: SandboxState::Started
                }
            );
        } else {
            assert_eq!(result.unwrap().status, final_wire);
        }
        assert_eq!(join(server).await.len(), count);
    }
}

#[tokio::test]
async fn complete_alias_detail_and_wire() {
    let (url, server) = scripted(vec![ok("paused")]).await;
    let c = DaytonaClient::new(config(&format!("{url}/prefix"))).unwrap();
    let d = c
        .wait_sandbox_paused("alias/a ?雪", options())
        .await
        .unwrap();
    assert_eq!(
        (
            &*d.id,
            &*d.name,
            &*d.status,
            d.state,
            &*d.class,
            &*d.region_id
        ),
        (
            "returned-id",
            "test-name",
            "paused",
            SandboxState::Paused,
            "test-class",
            "test-region"
        )
    );
    assert_eq!(
        (d.cpu, d.cores_max, d.memory_mib, d.disk_mib),
        (1.5, 2.25, 1024, 42)
    );
    assert_eq!(d.port_map.len(), 1);
    assert_eq!(
        (
            d.port_map[0].host_port,
            d.port_map[0].vm_port,
            &*d.port_map[0].proto
        ),
        (1234, 80, "tcp")
    );
    assert_eq!(d.port_map[0].extra["port-extra"], json!("yes"));
    assert_eq!(d.extra["extra-field"], json!({"nested":true}));
    let requests = join(server).await;
    assert_eq!(requests.len(), 1);
    let req = &requests[0];
    assert!(req.starts_with("GET /prefix/sandboxes/alias%2Fa%20%3F%E9%9B%AA HTTP/1.1\r\n"));
    let lower = req.to_ascii_lowercase();
    for header in [
        "authorization: bearer synthetic-key-secret".to_owned(),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.contains(&header), "missing {header}");
    }
    assert!(req.ends_with("\r\n\r\n"));
}

#[tokio::test]
async fn unpolled_and_preflight_are_io_free() {
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url)).unwrap();
    drop(c.wait_sandbox_paused("id", options()));
    assert_eq!(
        WaitSandboxOptions::default(),
        WaitSandboxOptions {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1)
        }
    );
    for id in ["", " \u{1c}\t", ".", ".."] {
        assert_eq!(
            c.wait_sandbox_paused(
                id,
                WaitSandboxOptions {
                    timeout: Duration::ZERO,
                    ..options()
                }
            )
            .await
            .unwrap_err(),
            Error::InvalidSandboxId
        );
    }
    for bad in [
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
        WaitSandboxOptions {
            poll_interval: Duration::MAX,
            ..options()
        },
    ] {
        assert_eq!(
            c.wait_sandbox_paused("id", bad).await.unwrap_err(),
            Error::InvalidWaitOptions
        );
    }
    quiet(&l).await;
    drop(l);
    for (t, i) in [
        (Duration::from_secs(86400), Duration::from_secs(60)),
        (
            Duration::from_micros(500_500),
            Duration::from_micros(200_500),
        ),
    ] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let mut stream = accept(&l).await;
            read_request(&mut stream).await;
            stream.write_all(&ok("paused")).await.unwrap();
            quiet(&l).await;
        });
        let result = DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_paused(
                "id",
                WaitSandboxOptions {
                    timeout: t,
                    poll_interval: i,
                },
            )
            .await;
        assert_eq!(result.unwrap().state, SandboxState::Paused);
        join(server).await;
    }
}

#[tokio::test(start_paused = true)]
async fn one_millisecond_boundary_is_valid_and_cancellation_stops_polling() {
    use std::future::{poll_fn, Future};

    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url)).unwrap();
    {
        let wait = c.wait_sandbox_paused(
            "id",
            WaitSandboxOptions {
                timeout: Duration::from_millis(1),
                poll_interval: Duration::from_millis(200),
            },
        );
        tokio::pin!(wait);
        // With the clock frozen, one poll must pass validation and begin the
        // first read, rather than losing a race to the 1 ms deadline.
        assert!(poll_fn(|cx| std::task::Poll::Ready(wait.as_mut().poll(cx)))
            .await
            .is_pending());
        // Dropping the future may leave its first connection in the accept queue,
        // even if the HTTP request itself was never completely transmitted.
    }
    tokio::time::resume();
    if let Ok(accepted) = timeout(QUIET, l.accept()).await {
        let (_first_connection, _) = accepted.unwrap();
    }
    // Permit at most that one initial connection, never a follow-up. The listener
    // remains open throughout both observation windows.
    quiet(&l).await;
}

#[tokio::test]
async fn deadlines_cover_held_headers_and_body_and_request_timeout() {
    for body in [false, true] {
        for per_request in [false, true] {
            let (l, url) = listener().await;
            let (seen_tx, seen_rx) = oneshot::channel();
            let (release_tx, release_rx) = oneshot::channel();
            let server = tokio::spawn(async move {
                let mut s = accept(&l).await;
                read_request(&mut s).await;
                if body {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                }
                seen_tx.send(()).unwrap();
                let _ = timeout(WATCHDOG, release_rx).await;
                quiet(&l).await;
            });
            let c = DaytonaClient::build(
                config(&url),
                if per_request {
                    Duration::from_millis(350)
                } else {
                    Duration::from_secs(4)
                },
                MAX_BODY,
            )
            .unwrap();
            let task = tokio::spawn(async move {
                c.wait_sandbox_paused(
                    "id",
                    WaitSandboxOptions {
                        timeout: Duration::from_millis(900),
                        ..options()
                    },
                )
                .await
            });
            timeout(WATCHDOG, seen_rx).await.unwrap().unwrap();
            let e = join(task).await.unwrap_err();
            assert_eq!(
                e,
                if per_request {
                    Error::Timeout
                } else {
                    Error::WaitTimeout
                }
            );
            release_tx.send(()).unwrap();
            join(server).await;
        }
    }
}

#[tokio::test]
async fn expiry_during_observed_sleep_has_no_final_read() {
    let (l, url) = listener().await;
    let (done, completed) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut s = accept(&l).await;
        read_request(&mut s).await;
        s.write_all(&ok("pausing")).await.unwrap();
        timeout(WATCHDOG, completed).await.unwrap().unwrap();
        assert!(timeout(Duration::from_secs(1), l.accept()).await.is_err());
    });
    let mut c = DaytonaClient::new(config(&url)).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    c.wait_sleep_observer = Some(tx);
    let task = tokio::spawn(async move {
        c.wait_sandbox_paused(
            "id",
            WaitSandboxOptions {
                timeout: Duration::from_millis(400),
                poll_interval: Duration::from_secs(1),
            },
        )
        .await
    });
    timeout(WATCHDOG, rx.recv()).await.unwrap().unwrap();
    assert_eq!(join(task).await.unwrap_err(), Error::WaitTimeout);
    done.send(()).unwrap();
    join(server).await;
}

#[tokio::test]
async fn cancellation_of_pending_body_and_observed_sleep_stops_local_reads() {
    for during_sleep in [false, true] {
        let (l, url) = listener().await;
        let (seen_tx, seen_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut s = accept(&l).await;
            read_request(&mut s).await;
            if during_sleep {
                s.write_all(&ok("pausing")).await.unwrap();
            } else {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            }
            seen_tx.send(()).unwrap();
            let _ = timeout(WATCHDOG, release_rx).await;
            quiet(&l).await;
        });
        let mut c = DaytonaClient::new(config(&url)).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        c.wait_sleep_observer = Some(tx);
        let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
        c.test_body_chunk_observer = Some(chunk_tx);
        let task = tokio::spawn(async move { c.wait_sandbox_paused("id", options()).await });
        timeout(WATCHDOG, seen_rx).await.unwrap().unwrap();
        if during_sleep {
            timeout(WATCHDOG, rx.recv()).await.unwrap().unwrap();
        } else {
            assert_eq!(timeout(WATCHDOG, chunk_rx.recv()).await.unwrap(), Some(1));
        }
        task.abort();
        assert!(timeout(WATCHDOG, task)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled());
        release_tx.send(()).unwrap();
        join(server).await;
    }
}

#[tokio::test]
async fn slow_body_completes_before_interval_and_no_overlap() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let mut first = accept(&l).await;
        read_request(&mut first).await;
        let reply = ok("pausing");
        first.write_all(&reply[..reply.len() - 1]).await.unwrap();
        quiet(&l).await;
        let released = Instant::now();
        first.write_all(&reply[reply.len() - 1..]).await.unwrap();
        let mut second = accept(&l).await;
        let received = Instant::now();
        assert!(received.duration_since(released) >= Duration::from_millis(200));
        read_request(&mut second).await;
        second.write_all(&ok("paused")).await.unwrap();
        quiet(&l).await;
    });
    let c = DaytonaClient::new(config(&url)).unwrap();
    assert_eq!(
        c.wait_sandbox_paused("id", options()).await.unwrap().state,
        SandboxState::Paused
    );
    join(server).await;
}

#[tokio::test]
async fn failures_are_immediate_bounded_and_redacted() {
    let mut cases = Vec::new();
    for code in [302, 401, 403, 404, 409, 500, 503] {
        cases.push((
            response(code, "application/json", b"synthetic-body-secret"),
            Error::HttpStatus { status: code },
        ));
    }
    let mut missing: Value = serde_json::from_slice(&detail("paused")).unwrap();
    missing.as_object_mut().unwrap().remove("status");
    let mut nonstring = missing.clone();
    nonstring["status"] = json!(42);
    cases.extend([
        (response(200, "application/json", &serde_json::to_vec(&missing).unwrap()), Error::InvalidResponse),
        (response(200, "application/json", &serde_json::to_vec(&nonstring).unwrap()), Error::InvalidResponse),
        (response(200, "application/json", b"{synthetic-body-secret"), Error::InvalidResponse),
        (response(200, "text/plain", &detail("paused")), Error::InvalidResponse),
        (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{".to_vec(), Error::Transport),
    ]);
    for (reply, expected) in cases {
        let (url, server) = scripted(vec![reply]).await;
        let c = DaytonaClient::new(config(&url)).unwrap();
        let error = c
            .wait_sandbox_paused("synthetic-id-secret", options())
            .await
            .unwrap_err();
        assert_eq!(error, expected);
        for text in [format!("{error:?}"), error.to_string()] {
            for secret in [
                "synthetic-id-secret",
                "synthetic-key-secret",
                "synthetic-body-secret",
                url.as_str(),
            ] {
                assert!(!text.contains(secret));
            }
        }
        assert_eq!(join(server).await.len(), 1);
    }
    let (url, server) = scripted(vec![ok("paused")]).await;
    let c = DaytonaClient::build(config(&url), Duration::from_secs(3), 16).unwrap();
    assert_eq!(
        c.wait_sandbox_paused("id", options()).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    assert_eq!(join(server).await.len(), 1);
}

#[tokio::test]
async fn unknown_status_and_terminal_reason_do_not_leak_from_error() {
    let mut terminal: Value = serde_json::from_slice(&detail("failed")).unwrap();
    terminal["reason"] = json!("synthetic-reason-secret");
    let (url, server) = scripted(vec![
        ok("synthetic-unknown-secret"),
        response(
            200,
            "application/json",
            &serde_json::to_vec(&terminal).unwrap(),
        ),
    ])
    .await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    let error = client
        .wait_sandbox_paused("synthetic-id-secret", options())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        Error::SandboxTerminalState {
            state: SandboxState::Error
        }
    );
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [
            "synthetic-unknown-secret",
            "synthetic-reason-secret",
            "synthetic-id-secret",
            "synthetic-key-secret",
            url.as_str(),
        ] {
            assert!(!text.contains(secret));
        }
    }
    assert_eq!(join(server).await.len(), 2);
}
