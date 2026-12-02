use super::*;
use crate::snapshots::WaitSnapshotOptions;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout, Instant},
};

const KEY: &str = "secret-snapshot-key";
const REFERENCE: &str = "secret-snapshot-reference";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_url: Some(url.into()),
        api_key: Some(key.into()),
    }
}
fn options() -> WaitSnapshotOptions {
    WaitSnapshotOptions {
        timeout: Duration::from_secs(3),
        poll_interval: Duration::from_millis(200),
    }
}
fn item(status: &str) -> Value {
    json!({"id":"secret-returned-id", "name":"secret-name", "status":status,
        "region_id":"secret-region", "kind":"secret-kind", "class":"secret-class",
        "region_ids":["r2","r1","r2"], "created_at":"2024-02-29t23:59:59.123456789+23:59",
        "updated_at":"2020-01-02T03:04:05.001Z", "ignored":{"ok":true}})
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut b = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    b.extend_from_slice(body);
    b
}
fn success(status: &str) -> Vec<u8> {
    reply(
        200,
        "Content-Type: application/json\r\n",
        item(status).to_string().as_bytes(),
    )
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let u = format!("http://{}", l.local_addr().unwrap());
    (l, u)
}
async fn accept(l: &TcpListener) -> (TcpStream, std::net::SocketAddr) {
    timeout(Duration::from_secs(4), l.accept())
        .await
        .expect("expected request")
        .unwrap()
}
async fn request(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        out.extend_from_slice(&buf[..n]);
        assert!(out.len() < 16384);
        if out.windows(4).any(|w| w == b"\r\n\r\n") {
            return String::from_utf8(out).unwrap();
        }
    }
}
async fn no_extra(l: &TcpListener, duration: Duration) {
    assert!(
        timeout(duration, l.accept()).await.is_err(),
        "unexpected extra request"
    );
}
async fn peer_closed(s: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(Duration::from_secs(3), s.read(&mut b))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected EOF or connection reset, got {other:?}"),
    }
}
fn assert_request(req: &str, path: &str, key: &str, other: &str) {
    assert!(
        req.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
        "{req}"
    );
    assert!(req.ends_with("\r\n\r\n"));
    let lower = req.to_ascii_lowercase();
    for h in [
        format!("authorization: bearer {key}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.contains(&format!("\r\n{h}\r\n")), "missing {h}");
    }
    assert!(!lower.contains(other));
    assert!(!lower.contains("transfer-encoding:"));
    for line in lower.lines() {
        if let Some(n) = line.strip_prefix("content-length:") {
            assert_eq!(n.trim(), "0");
        }
    }
}
async fn scripted(wires: Vec<Vec<u8>>, cap: usize) -> Result<SnapshotSummary, Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for wire in wires {
            let (mut s, _) = timeout(Duration::from_secs(4), l.accept())
                .await
                .unwrap()
                .unwrap();
            assert_request(
                &request(&mut s).await,
                "/snapshots/secret-snapshot-reference",
                KEY,
                "other-secret-key",
            );
            let _ = s.write_all(&wire).await;
        }
        no_extra(&l, Duration::from_millis(260)).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), cap).unwrap();
    let result = c.wait_snapshot_settled(REFERENCE, options()).await;
    server.await.unwrap();
    result
}

#[tokio::test]
async fn preflight_defaults_boundaries_and_order() {
    assert_eq!(
        WaitSnapshotOptions::default(),
        WaitSnapshotOptions {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1)
        }
    );
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    let bad = WaitSnapshotOptions {
        timeout: Duration::ZERO,
        poll_interval: Duration::ZERO,
    };
    for r in [
        "search",
        "",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{a0}\u{2003}",
        ".",
        "..",
    ] {
        assert_eq!(
            c.wait_snapshot_settled(r, bad).await.unwrap_err(),
            Error::InvalidConfig
        );
    }
    for o in [
        WaitSnapshotOptions {
            timeout: Duration::from_micros(999),
            ..options()
        },
        WaitSnapshotOptions {
            timeout: Duration::from_secs(86400) + Duration::from_nanos(1),
            ..options()
        },
        WaitSnapshotOptions {
            timeout: Duration::MAX,
            ..options()
        },
        WaitSnapshotOptions {
            poll_interval: Duration::from_millis(200) - Duration::from_nanos(1),
            ..options()
        },
        WaitSnapshotOptions {
            poll_interval: Duration::from_secs(60) + Duration::from_nanos(1),
            ..options()
        },
    ] {
        assert_eq!(
            c.wait_snapshot_settled("Search", o).await.unwrap_err(),
            Error::InvalidWaitOptions
        );
    }
    no_extra(&l, Duration::from_millis(50)).await;
    let lower = c
        .wait_snapshot_settled(
            "Search",
            WaitSnapshotOptions {
                timeout: Duration::from_millis(1),
                poll_interval: Duration::from_millis(200),
            },
        )
        .await;
    assert_eq!(lower.unwrap_err(), Error::Timeout);
    // The short-lived request may or may not reach the listener before deadline.
    let _ = timeout(Duration::from_millis(10), l.accept()).await;
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut s, _) = timeout(Duration::from_secs(3), l.accept())
                .await
                .unwrap()
                .unwrap();
            assert_request(
                &request(&mut s).await,
                "/snapshots/Search",
                KEY,
                "other-secret-key",
            );
            s.write_all(&success("ready")).await.unwrap();
        }
        no_extra(&l, Duration::from_millis(220)).await;
    });
    for o in [
        WaitSnapshotOptions {
            timeout: Duration::from_secs(86400),
            poll_interval: Duration::from_secs(60),
        },
        WaitSnapshotOptions {
            timeout: Duration::from_millis(500),
            poll_interval: Duration::from_millis(501),
        },
        WaitSnapshotOptions {
            timeout: Duration::from_millis(501) + Duration::from_nanos(1),
            poll_interval: Duration::from_millis(200) + Duration::from_nanos(1),
        },
    ] {
        let result = c.wait_snapshot_settled("Search", o).await;
        assert!(result.is_ok());
    }
    server.await.unwrap();
}

#[tokio::test]
async fn settled_projection_is_success_and_credentials_are_isolated() {
    let (a, ua) = listener().await;
    let (b, ub) = listener().await;
    let ca = DaytonaClient::new(config(&format!("{ua}/prefix///"), "secret-key-one")).unwrap();
    let cb = DaytonaClient::new(config(&format!("{ub}/other"), "secret-key-two")).unwrap();
    let sa = tokio::spawn(async move {
        for status in ["ready", "failed", "error"] {
            let (mut s, _) = accept(&a).await;
            assert_request(
                &request(&mut s).await,
                "/prefix/snapshots/%20a%2B%2F%3F%E9%9B%AA%20",
                "secret-key-one",
                "secret-key-two",
            );
            s.write_all(&success(status)).await.unwrap();
        }
        no_extra(&a, Duration::from_millis(260)).await;
    });
    let sb = tokio::spawn(async move {
        let (mut s, _) = accept(&b).await;
        assert_request(
            &request(&mut s).await,
            "/other/snapshots/Search",
            "secret-key-two",
            "secret-key-one",
        );
        s.write_all(&success("ready")).await.unwrap();
        no_extra(&b, Duration::from_millis(260)).await;
    });
    for status in ["ready", "failed", "error"] {
        let r = ca
            .wait_snapshot_settled(" a+/?雪 ", options())
            .await
            .unwrap();
        assert_eq!(r.expose_id(), "secret-returned-id");
        assert_eq!(r.expose_name(), "secret-name");
        assert_eq!(r.expose_status(), status);
        assert_eq!(r.expose_region_id(), "secret-region");
        assert_eq!(r.expose_kind(), "secret-kind");
        assert_eq!(r.expose_sandbox_class(), "secret-class");
        assert_eq!(r.expose_region_ids(), ["r2", "r1", "r2"]);
        assert_eq!(r.expose_created_at(), "2024-02-29t23:59:59.123456789+23:59");
        assert_eq!(r.expose_updated_at(), "2020-01-02T03:04:05.001Z");
        assert!(!format!("{r:?}").contains("secret"));
    }
    assert_eq!(
        cb.wait_snapshot_settled("Search", options())
            .await
            .unwrap()
            .expose_status(),
        "ready"
    );
    sa.await.unwrap();
    sb.await.unwrap();
}

#[tokio::test]
async fn pending_unknown_and_case_variants_wait_after_completion() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let mut last_complete = None;
        for status in ["pending", "Ready", "FAILED", "", "future-state", "ready"] {
            let (mut s, _) = timeout(Duration::from_secs(4), l.accept())
                .await
                .unwrap()
                .unwrap();
            let start = Instant::now();
            if let Some(last) = last_complete {
                assert!(start.duration_since(last) >= Duration::from_millis(195));
            }
            assert_request(
                &request(&mut s).await,
                "/snapshots/secret-snapshot-reference",
                KEY,
                "other-secret-key",
            );
            sleep(Duration::from_millis(35)).await;
            // No overlapping request while a response is still in flight.
            assert!(timeout(Duration::from_millis(15), l.accept())
                .await
                .is_err());
            s.write_all(&success(status)).await.unwrap();
            last_complete = Some(Instant::now());
        }
        no_extra(&l, Duration::from_millis(260)).await;
    });
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    assert_eq!(
        c.wait_snapshot_settled(REFERENCE, options())
            .await
            .unwrap()
            .expose_status(),
        "ready"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn errors_after_pending_are_terminal_and_redacted() {
    let valid = item("ready").to_string();
    let duplicate = format!(
        "{},\"ignored\":{{\"x\":1,\"x\":2}}}}",
        valid.trim_end_matches('}')
    );
    let mut bad_time = item("ready");
    bad_time["created_at"] = json!("2024-02-30T00:00:00Z");
    let mut bad_field = item("ready");
    bad_field["region_ids"] = json!([null]);
    let cases = vec![
        (
            reply(404, "", b"secret-body"),
            Error::HttpStatus { status: 404 },
        ),
        (
            reply(408, "", b"secret-body"),
            Error::HttpStatus { status: 408 },
        ),
        (
            reply(429, "", b"secret-body"),
            Error::HttpStatus { status: 429 },
        ),
        (
            reply(503, "", b"secret-body"),
            Error::HttpStatus { status: 503 },
        ),
        (
            reply(200, "Content-Type: application/json\r\n", b"{secret-broken"),
            Error::InvalidResponse,
        ),
        (
            reply(
                200,
                "Content-Type: application/json\r\n",
                duplicate.as_bytes(),
            ),
            Error::InvalidResponse,
        ),
        (
            reply(
                200,
                "Content-Type: application/json\r\n",
                bad_time.to_string().as_bytes(),
            ),
            Error::InvalidResponse,
        ),
        (
            reply(
                200,
                "Content-Type: application/json\r\n",
                bad_field.to_string().as_bytes(),
            ),
            Error::InvalidResponse,
        ),
        (
            reply(200, "Content-Type: text/plain\r\n", valid.as_bytes()),
            Error::InvalidResponse,
        ),
        (
            reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                b"\x1f\x8bsecret",
            ),
            Error::InvalidResponse,
        ),
        (
            reply(
                200,
                "Content-Type: application/json\r\nContent-Type: application/json\r\n",
                valid.as_bytes(),
            ),
            Error::InvalidResponse,
        ),
    ];
    for (wire, expected) in cases {
        let err = scripted(vec![success("pending"), wire], 65536)
            .await
            .unwrap_err();
        assert_eq!(err, expected);
        for text in [format!("{err:?}"), format!("{err}")] {
            assert!(!text.contains("secret"));
        }
    }
}

#[tokio::test]
async fn status_first_and_redirect_never_followed() {
    let (dest, dest_url) = listener().await;
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for status in [302, 404, 408, 429, 500] {
            let (mut s, _) = accept(&l).await;
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {dest_url}/secret\r\nContent-Length: 999\r\n\r\n").as_bytes()).await.unwrap();
            peer_closed(&mut s).await;
        }
        no_extra(&l, Duration::from_millis(260)).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    for status in [302, 404, 408, 429, 500] {
        let err = timeout(
            Duration::from_millis(500),
            c.wait_snapshot_settled(REFERENCE, options()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
        for text in [format!("{err:?}"), format!("{err}")] {
            assert!(!text.contains("secret"));
            assert!(!text.contains(&url));
        }
    }
    server.await.unwrap();
    no_extra(&dest, Duration::from_millis(260)).await;
}

async fn streamed(size: usize, cap: usize) -> Result<SnapshotSummary, Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = accept(&l).await;
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/problem+json\r\nContent-Encoding: IdEnTiTy\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut payload = item("ready").to_string().into_bytes();
        payload.resize(size, b' ');
        for part in payload.chunks(1024) {
            let mut chunk = format!("{:x}\r\n", part.len()).into_bytes();
            chunk.extend_from_slice(part);
            chunk.extend_from_slice(b"\r\n");
            if s.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
        no_extra(&l, Duration::from_millis(260)).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), cap).unwrap();
    let result = c.wait_snapshot_settled(REFERENCE, options()).await;
    server.await.unwrap();
    result
}

#[tokio::test]
async fn streamed_limits_apply_to_wait() {
    assert!(streamed(65536, 100000).await.is_ok());
    assert_eq!(
        streamed(65537, 100000).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    assert!(streamed(512, 512).await.is_ok());
    assert_eq!(
        streamed(513, 512).await.unwrap_err(),
        Error::ResponseTooLarge
    );
}

#[tokio::test]
async fn disconnection_after_pending_does_not_retry() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut first, _) = accept(&l).await;
        request(&mut first).await;
        first.write_all(&success("pending")).await.unwrap();
        drop(first);
        let (mut second, _) = accept(&l).await;
        request(&mut second).await;
        drop(second);
        no_extra(&l, Duration::from_millis(300)).await;
    });
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    assert_eq!(
        c.wait_snapshot_settled(REFERENCE, options())
            .await
            .unwrap_err(),
        Error::Transport
    );
    server.await.unwrap();
}

#[tokio::test]
async fn deadline_and_cancellation_close_inflight_requests() {
    // Header stall and partial-body stall; request timeout independently wins in
    // the third case.  Observing each request precedes cancellation.
    for (partial, cancel, request_timeout, budget) in [
        (
            false,
            false,
            Duration::from_secs(2),
            Duration::from_millis(180),
        ),
        (
            true,
            false,
            Duration::from_secs(2),
            Duration::from_millis(180),
        ),
        (
            true,
            false,
            Duration::from_millis(120),
            Duration::from_secs(2),
        ),
        (false, true, Duration::from_secs(2), Duration::from_secs(2)),
        (true, true, Duration::from_secs(2), Duration::from_secs(2)),
    ] {
        let (l, url) = listener().await;
        let c = DaytonaClient::build(config(&url, KEY), request_timeout, 65536).unwrap();
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = accept(&l).await;
            request(&mut s).await;
            if partial {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"secret-body\":").await.unwrap();
            }
            tx.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l, Duration::from_millis(260)).await;
        });
        let task = tokio::spawn(async move {
            c.wait_snapshot_settled(
                REFERENCE,
                WaitSnapshotOptions {
                    timeout: budget,
                    ..options()
                },
            )
            .await
        });
        timeout(Duration::from_secs(2), rx).await.unwrap().unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let e = timeout(Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(e, Error::Timeout);
            for text in [format!("{e:?}"), format!("{e}")] {
                assert!(!text.contains("secret"));
                assert!(!text.contains(&url));
            }
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn deadline_during_interval_does_not_issue_another_request() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = accept(&l).await;
        request(&mut s).await;
        s.write_all(&success("pending")).await.unwrap();
        no_extra(&l, Duration::from_millis(450)).await;
    });
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    let e = c
        .wait_snapshot_settled(
            REFERENCE,
            WaitSnapshotOptions {
                timeout: Duration::from_millis(120),
                poll_interval: Duration::from_millis(200),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e, Error::Timeout);
    server.await.unwrap();
}

#[tokio::test]
async fn cancellation_after_pending_response_does_not_poll_again() {
    let (l, url) = listener().await;
    let (tx, rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = accept(&l).await;
        request(&mut s).await;
        s.write_all(&success("pending")).await.unwrap();
        drop(s);
        tx.send(()).unwrap();
        no_extra(&l, Duration::from_millis(500)).await;
    });
    let mut c = DaytonaClient::new(config(&url, KEY)).unwrap();
    let (sleep_tx, mut sleep_rx) = tokio::sync::mpsc::unbounded_channel();
    c.wait_sleep_observer = Some(sleep_tx);
    let task = tokio::spawn(async move { c.wait_snapshot_settled(REFERENCE, options()).await });
    rx.await.unwrap();
    timeout(Duration::from_secs(2), sleep_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(!task.is_finished());
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}

#[tokio::test]
async fn projection_deadline_ties_win_and_earlier_error_is_preserved() {
    use crate::snapshots::SnapshotProjectionObserver;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    // A test-only hook advances Tokio's clock synchronously after the real
    // projection, before the outer deadline check and public error mapping.
    // The GET and strict JSON decode also remain in the exercised path.
    for (valid, before_deadline, expected_timeout) in [
        (true, Duration::ZERO, true),
        (false, Duration::ZERO, true),
        (false, Duration::from_secs(1), false),
    ] {
        let (l, url) = listener().await;
        let mut value = item("ready");
        if !valid {
            value["created_at"] = json!("not-a-timestamp");
        }
        let wire = reply(
            200,
            "Content-Type: application/json\r\n",
            value.to_string().as_bytes(),
        );
        let server = tokio::spawn(async move {
            let (mut s, _) = accept(&l).await;
            request(&mut s).await;
            s.write_all(&wire).await.unwrap();
            drop(s);
            l
        });
        let mut c = DaytonaClient::new(config(&url, KEY)).unwrap();
        let reached = Arc::new(AtomicBool::new(false));
        c.snapshot_projection_observer = Some(SnapshotProjectionObserver {
            deadline: Arc::new(Mutex::new(None)),
            before_deadline,
            reached: reached.clone(),
        });
        let result = c
            .wait_snapshot_settled(
                REFERENCE,
                WaitSnapshotOptions {
                    timeout: Duration::from_secs(5),
                    ..options()
                },
            )
            .await;
        assert!(reached.load(Ordering::SeqCst));
        assert_eq!(
            result.unwrap_err(),
            if expected_timeout {
                Error::Timeout
            } else {
                Error::InvalidResponse
            }
        );
        tokio::time::resume();
        let l = server.await.unwrap();
        no_extra(&l, Duration::from_millis(260)).await;
    }
}
