//! Loopback-only watch wire and lifecycle tests; registration belongs to integration.
use super::*;
use std::{future::Future, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const START: &[u8] = b"event: start\ndata: not-json\n\n";
const FS: &[u8] = b"event: fs\ndata: {\"type\":\"changed\",\"name\":\"event-secret\",\"isDir\":false,\"timestamp\":42}\n\n";

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
fn prepared(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "fs-secret-marker".into(),
        expires_at: "2000-01-01T00:00:00Z".into(),
    }
}
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
            let len = header(&head, "content-length")
                .map(|v| v.parse::<usize>().unwrap())
                .unwrap_or(0);
            if bytes.len() >= end + 4 + len {
                return (head, bytes[end + 4..].to_vec());
            }
        }
    }
}
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
fn json_reply(value: serde_json::Value) -> Vec<u8> {
    reply(
        200,
        "Content-Type: application/json\r\n",
        value.to_string().as_bytes(),
    )
}
async fn serve_once(
    bytes: Vec<u8>,
) -> (
    PreparedFilesystem,
    tokio::task::JoinHandle<(String, Vec<u8>)>,
) {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let req = request(&mut s).await;
        let _ = s.write_all(&bytes).await;
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
        req
    });
    (prepared(format!("{url}/endpoint-secret")), task)
}
fn safe(error: &Error) {
    let text = format!("{error} {error:?}");
    for secret in [
        "fs-secret-marker",
        "platform-secret-marker",
        "endpoint-secret",
        "path-secret",
        "event-secret",
        "payload-secret",
    ] {
        assert!(!text.contains(secret));
    }
}
fn expect_fs(event: DirectoryWatchEvent) {
    match event {
        DirectoryWatchEvent::Fs(e) => {
            assert_eq!(e.expose_type(), "changed");
            assert_eq!(e.expose_name(), "event-secret");
            assert!(!e.is_dir());
            assert_eq!(e.timestamp_ms(), 42);
        }
        DirectoryWatchEvent::Overflow { .. } => panic!("expected fs event"),
    }
}

#[tokio::test]
async fn real_preparations_are_isolated_and_query_headers_exact() {
    let (platform, platform_url) = listener().await;
    let (one, one_url) = listener().await;
    let (two, two_url) = listener().await;
    let prep = tokio::spawn(async move {
        let detail = |url: &str| serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url});
        let token = |secret: &str| serde_json::json!({"access_token":secret,"token_type":"Bearer","expires_at":"2000-01-01T00:00:00Z","operations":["toolbox:fs"],"ports":[]});
        for response in [
            detail(&format!("{one_url}/one")),
            token("fs-one-secret"),
            detail(&format!("{two_url}/two")),
            token("fs-two-secret"),
        ] {
            let (mut s, _) = platform.accept().await.unwrap();
            let (h, _) = request(&mut s).await;
            assert_eq!(
                header(&h, "authorization"),
                Some("Bearer platform-secret-marker")
            );
            s.write_all(&json_reply(response)).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(200), platform.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret-marker".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let a = client.prepare_filesystem("id").await.unwrap();
    let b = client.prepare_filesystem("id").await.unwrap();
    let server =
        |l: TcpListener, target: &'static str, bearer: &'static str, other: &'static str| {
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let (h, body) = request(&mut s).await;
                assert_eq!(h.lines().next().unwrap(), target);
                assert!(body.is_empty());
                assert_eq!(header(&h, "authorization"), Some(bearer));
                assert_eq!(header(&h, "accept"), Some("text/event-stream"));
                assert_eq!(header(&h, "accept-encoding"), Some("identity"));
                assert_eq!(header(&h, "x-daytona-source"), Some("sdk-rust"));
                assert_eq!(
                    header(&h, "x-daytona-sdk-version"),
                    Some(env!("CARGO_PKG_VERSION"))
                );
                assert_eq!(
                    header(&h, "user-agent"),
                    Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
                );
                assert!(!h.contains("platform-secret-marker"));
                assert!(!h.contains(other));
                s.write_all(&reply(200, "Content-Type: text/event-stream\r\n", START))
                    .await
                    .unwrap();
                assert!(timeout(Duration::from_millis(150), l.accept())
                    .await
                    .is_err());
            })
        };
    let t1 = server(
        one,
        "GET /one/id/files/watch?path=%2Fa%20b%2F%E9%9B%AA%3F%26%3D%23%2B%25 HTTP/1.1",
        "Bearer fs-one-secret",
        "fs-two-secret",
    );
    let t2 = server(
        two,
        "GET /two/id/files/watch?path=%2F%2F..%2Fx&recursive=true HTTP/1.1",
        "Bearer fs-two-secret",
        "fs-one-secret",
    );
    let mut wa = a.watch_dir("/a b/雪?&=#+%", false).await.unwrap();
    let mut wb = b.watch_dir("//../x", true).await.unwrap();
    wa.close();
    wb.close();
    t1.await.unwrap();
    t2.await.unwrap();
    prep.await.unwrap();
}

#[tokio::test]
async fn invalid_path_precedes_deadline_and_network() {
    let (l, url) = listener().await;
    let fs = prepared(url);
    for path in ["", "relative", " path-secret"] {
        assert!(matches!(
            fs.watch_dir_inner(path, false, Duration::ZERO, Duration::ZERO)
                .await,
            Err(Error::InvalidConfig)
        ));
    }
    assert!(timeout(Duration::from_millis(80), l.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn status_precedes_headers_and_does_not_redirect_or_refresh() {
    for status in [301, 401, 403, 500] {
        let (target, url) = listener().await;
        let bytes = reply(status, &format!("Content-Type: invalid\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nLocation: {url}/leak\r\n"), b"payload-secret");
        let (fs, task) = serve_once(bytes).await;
        let err = fs.watch_dir("/path-secret", false).await.err().unwrap();
        assert_eq!(err, Error::HttpStatus { status });
        safe(&err);
        task.await.unwrap();
        assert!(timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err());
    }
}

#[tokio::test]
async fn strict_media_and_encoding() {
    for headers in [
        "Content-Type: text/event-stream\r\n",
        "Content-Type: TeXt/EvEnT-StReAm; charset=utf-8\r\nContent-Encoding: IDENTITY\r\n",
    ] {
        let (fs, task) = serve_once(reply(200, headers, START)).await;
        fs.watch_dir("/path-secret", false).await.unwrap().close();
        task.await.unwrap();
    }
    for headers in ["", "Content-Type: application/json\r\n", "Content-Type: text/event-stream, text/event-stream\r\n", "Content-Type: text/event-stream; charset=\r\n", "Content-Type: text/event-stream\r\nContent-Type: text/event-stream\r\n", "Content-Type: text/event-stream\r\nContent-Encoding: gzip\r\n", "Content-Type: text/event-stream\r\nContent-Encoding: identity, identity\r\n", "Content-Type: text/event-stream\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: text/event-stream\r\nContent-Encoding:\r\n", "Content-Type: text/event-stream\r\nContent-Encoding: id entity\r\n"] {
        let (fs, task) = serve_once(reply(200, headers, START)).await;
        let err = fs.watch_dir("/path-secret", false).await.err().unwrap_or_else(|| panic!("accepted invalid headers: {headers:?}"));
        assert_eq!(err, Error::InvalidResponse, "{headers:?}"); safe(&err);
        task.await.unwrap();
    }
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(START).unwrap();
    let (fs, task) = serve_once(reply(
        200,
        "Content-Type: text/event-stream\r\nContent-Encoding: gzip\r\n",
        &encoder.finish().unwrap(),
    ))
    .await;
    assert!(matches!(
        fs.watch_dir("/", false).await,
        Err(Error::InvalidResponse)
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn missing_and_misleading_content_length_and_eof() {
    for head in ["HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 10000\r\nConnection: close\r\n\r\n"] {
        let mut bytes = head.as_bytes().to_vec(); bytes.extend_from_slice(START);
        let (fs, task) = serve_once(bytes).await;
        let mut watch = fs.watch_dir("/", false).await.unwrap();
        assert!(matches!(watch.next().await, Err(Error::Transport)));
        assert!(matches!(watch.next().await, Ok(None)));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn held_order_eof_and_debug_redaction() {
    let mut bytes = FS.to_vec();
    bytes.extend_from_slice(b"event: overflow\ndata: {\"dropped\":false}\n\nevent: start\n\nevent: error\ndata: payload-secret\n\n");
    bytes.extend_from_slice(START);
    bytes.extend_from_slice(b"event: start\ndata:\n\n");
    bytes.extend_from_slice(FS);
    let (fs, task) = serve_once(reply(200, "Content-Type: text/event-stream\r\n", &bytes)).await;
    let mut watch = fs.watch_dir("/path-secret", false).await.unwrap();
    let wd = format!("{watch:?}");
    let first = watch.next().await.unwrap().unwrap();
    let ed = format!("{first:?}");
    if let DirectoryWatchEvent::Fs(ref e) = first {
        let d = format!("{e:?}");
        for secret in ["event-secret", "changed", "42", "false"] {
            assert!(!d.contains(secret));
        }
    } else {
        panic!("expected fs event");
    }
    for d in [&wd, &ed] {
        for secret in [
            "path-secret",
            "endpoint-secret",
            "fs-secret-marker",
            "event-secret",
            "changed",
            "42",
            "false",
            "Fs",
            "Overflow",
        ] {
            assert!(!d.contains(secret));
        }
    }
    expect_fs(first);
    assert!(matches!(
        watch.next().await.unwrap(),
        Some(DirectoryWatchEvent::Overflow { dropped: false })
    ));
    expect_fs(watch.next().await.unwrap().unwrap());
    assert!(matches!(watch.next().await, Err(Error::Transport)));
    assert!(matches!(watch.next().await, Ok(None)));
    assert!(matches!(watch.next().await, Ok(None)));
    task.await.unwrap();
}

#[tokio::test]
async fn startup_cancellation_releases_connection_without_cleanup_request() {
    let (l, url) = listener().await;
    let (observed_tx, observed_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: start\ndata:",
        )
        .await
        .unwrap();
        observed_tx.send(()).unwrap();
        let mut byte = [0];
        let result = timeout(Duration::from_secs(2), s.read(&mut byte))
            .await
            .unwrap();
        assert!(
            matches!(result, Ok(0))
                || matches!(result, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset)
        );
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
    });
    let fs = prepared(url);
    let mut future = Box::pin(fs.watch_dir("/", false));
    tokio::select! { result = &mut future => panic!("unexpected startup completion: {:?}", result.err()), result = observed_rx => result.unwrap() }
    assert!(matches!(
        std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await,
        Poll::Pending
    ));
    drop(future);
    server.await.unwrap();
}

#[tokio::test]
async fn cancel_pending_next_then_resume_same_handle_without_loss() {
    let (l, url) = listener().await;
    let (partial_tx, partial_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await
            .unwrap();
        s.write_all(START).await.unwrap();
        s.write_all(&FS[..20]).await.unwrap();
        partial_tx.send(()).unwrap();
        resume_rx.await.unwrap();
        s.write_all(&FS[20..]).await.unwrap();
        s.write_all(FS).await.unwrap();
        drop(s);
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
    });
    let fs = prepared(url);
    let mut watch = fs.watch_dir("/", false).await.unwrap();
    partial_rx.await.unwrap();
    {
        let mut next = Box::pin(watch.next());
        assert!(timeout(Duration::from_millis(40), &mut next).await.is_err());
    }
    resume_tx.send(()).unwrap();
    expect_fs(watch.next().await.unwrap().unwrap());
    expect_fs(watch.next().await.unwrap().unwrap());
    assert!(matches!(watch.next().await, Err(Error::Transport)));
    assert!(matches!(watch.next().await, Ok(None)));
    server.await.unwrap();
}

#[tokio::test]
async fn close_and_drop_release_local_stream_and_never_send_cleanup() {
    for close in [false, true] {
        let (l, url) = listener().await;
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
                .await
                .unwrap();
            s.write_all(FS).await.unwrap();
            s.write_all(START).await.unwrap();
            let mut byte = [0];
            assert_eq!(
                timeout(Duration::from_secs(2), s.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            tx.send(()).unwrap();
            assert!(timeout(Duration::from_millis(80), l.accept())
                .await
                .is_err());
        });
        let fs = prepared(url);
        let mut watch = fs.watch_dir("/", false).await.unwrap();
        if close {
            watch.close();
            watch.close();
            assert!(matches!(watch.next().await, Ok(None)));
            assert!(matches!(watch.next().await, Ok(None)));
        }
        drop(watch);
        rx.await.unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn startup_deadlines_cover_headers_and_first_start() {
    for headers in [false, true] {
        let (l, url) = listener().await;
        let (observed_tx, observed_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            if headers {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: start\ndata:").await.unwrap();
            }
            observed_tx.send(()).unwrap();
            let mut byte = [0];
            assert_eq!(
                timeout(Duration::from_secs(2), s.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            assert!(timeout(Duration::from_millis(80), l.accept())
                .await
                .is_err());
        });
        let fs = prepared(url);
        let mut future = Box::pin(fs.watch_dir_inner(
            "/",
            false,
            Duration::from_millis(150),
            Duration::from_secs(2),
        ));
        tokio::select! { result = &mut future => panic!("premature result: {:?}", result.err()), result = observed_rx => result.unwrap() }
        assert!(matches!(future.await, Err(Error::Timeout)));
        server.await.unwrap();
    }
}

#[tokio::test]
async fn lifetime_expires_while_idle_before_held_event_without_autonomous_close() {
    let (l, url) = listener().await;
    let (ready_tx, ready_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let (still_open_tx, still_open_rx) = oneshot::channel();
    let (probe_tx, probe_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await
            .unwrap();
        s.write_all(FS).await.unwrap();
        s.write_all(START).await.unwrap();
        ready_tx.send(()).unwrap();
        probe_rx.await.unwrap();
        let mut b = [0];
        assert_eq!(
            s.try_read(&mut b).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        still_open_tx.send(()).unwrap();
        release_rx.await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), s.read(&mut b))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
    });
    let fs = prepared(url);
    let mut watch = fs
        .watch_dir_inner("/", false, Duration::from_secs(5), Duration::from_secs(1))
        .await
        .unwrap();
    ready_rx.await.unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    // No poll occurred during the idle interval; the peer still owns an open socket.
    probe_tx.send(()).unwrap();
    still_open_rx.await.unwrap();
    assert!(matches!(watch.next().await, Err(Error::Timeout)));
    assert!(matches!(watch.next().await, Ok(None)));
    tokio::time::resume();
    release_tx.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn shorter_lifetime_wins_over_startup_and_is_measured_from_request() {
    let (l, url) = listener().await;
    let (ready_tx, ready_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let (head, body) = request(&mut s).await;
        assert_eq!(
            head.lines().next().unwrap(),
            "GET /files/watch?path=%2F HTTP/1.1"
        );
        assert!(body.is_empty());
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await
            .unwrap();
        let mut b = [0];
        // Establish that the peer has not already disconnected before the deadline.
        assert!(timeout(Duration::from_millis(50), s.read(&mut b))
            .await
            .is_err());
        ready_tx.send(()).unwrap();
        // Arm the real socket timeout only after the client resumed the clock.
        release_rx.await.unwrap();
        let result = timeout(Duration::from_secs(2), s.read(&mut b))
            .await
            .unwrap();
        assert!(
            matches!(result, Ok(0))
                || matches!(result, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset)
        );
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
    });
    let fs = prepared(url);
    let mut future = Box::pin(fs.watch_dir_inner(
        "/",
        false,
        Duration::from_secs(300),
        Duration::from_secs(100),
    ));
    tokio::select! { result = &mut future => panic!("unexpected startup completion: {:?}", result.err()), result = ready_rx => result.unwrap() }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(101)).await;
    assert!(matches!(future.await, Err(Error::Timeout)));
    tokio::time::resume();
    release_tx.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn delayed_wire_readiness_does_not_restart_lifetime() {
    let (l, url) = listener().await;
    let (headers_tx, headers_rx) = oneshot::channel();
    let (start_tx, start_rx) = oneshot::channel();
    let (probe_tx, probe_rx) = oneshot::channel();
    let (open_tx, open_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let (head, body) = request(&mut s).await;
        assert_eq!(
            head.lines().next().unwrap(),
            "GET /files/watch?path=%2F HTTP/1.1"
        );
        assert!(body.is_empty());
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await
            .unwrap();
        headers_tx.send(()).unwrap();
        start_rx.await.unwrap();
        let mut bytes = START.to_vec();
        bytes.extend_from_slice(FS);
        s.write_all(&bytes).await.unwrap();
        probe_rx.await.unwrap();
        let mut byte = [0];
        // An early peer disconnect must not count as a deadline-induced closure.
        assert!(timeout(Duration::from_millis(50), s.read(&mut byte))
            .await
            .is_err());
        open_tx.send(()).unwrap();
        release_rx.await.unwrap();
        let result = timeout(Duration::from_secs(2), s.read(&mut byte))
            .await
            .unwrap();
        assert!(
            matches!(result, Ok(0))
                || matches!(result, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset)
        );
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
    });
    let fs = prepared(url);
    let mut opening = Box::pin(fs.watch_dir_inner(
        "/",
        false,
        Duration::from_secs(900),
        Duration::from_secs(1000),
    ));
    tokio::select! {
        result = &mut opening => panic!("unexpected startup completion: {:?}", result.err()),
        result = headers_rx => result.unwrap(),
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(600)).await;
    // Real socket readiness must not be awaited while Tokio's clock is paused.
    tokio::time::resume();
    start_tx.send(()).unwrap();
    let mut watch = opening.await.unwrap();
    probe_tx.send(()).unwrap();
    open_rx.await.unwrap();
    tokio::time::pause();
    // 600 + 401 exceeds the request lifetime, but 401 is well below a new
    // 1000-second lifetime incorrectly restarted at readiness.
    tokio::time::advance(Duration::from_secs(401)).await;
    assert!(matches!(watch.next().await, Err(Error::Timeout)));
    assert!(matches!(watch.next().await, Ok(None)));
    tokio::time::resume();
    release_tx.send(()).unwrap();
    server.await.unwrap();
}
