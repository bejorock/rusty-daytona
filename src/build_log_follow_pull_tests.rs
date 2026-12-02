//! Synthetic loopback pull tests; no SDK boundary is mocked.
use crate::{
    BuildLogEvent, BuildLogFollow, BuildLogFollowOptions, DaytonaClient, DaytonaConfig, Error,
    ImageBuildLogsUrl,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(80);

async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    (listener, origin)
}
fn client(origin: &str, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("synthetic-key-secret".into()),
            api_url: Some(origin.into()),
        },
        WATCH,
        cap,
    )
    .unwrap()
}
fn image_url(origin: &str) -> ImageBuildLogsUrl {
    ImageBuildLogsUrl::from_test_url(
        reqwest::Url::parse(&format!("{origin}/build-logs/images/image-sentinel")).unwrap(),
    )
}
async fn request(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut part = [0; 1024];
    loop {
        let n = timeout(WATCH, stream.read(&mut part))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&part[..n]);
        assert!(data.len() < 16_384);
        if data.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(data).unwrap()
}
async fn no_more(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected extra request"
    );
}
fn headers(length: usize) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {length}\r\n\r\n"
    )
}
fn log(id: &str, start: u64, end: u64, base64: &str) -> String {
    format!("event: log\nid: {id}\ndata: {{\"data_base64\":\"{base64}\",\"start_offset\":\"{start}\",\"next_offset\":\"{end}\"}}\n\n")
}
fn done(cursor: &str) -> String {
    format!("event: done\ndata: {{\"status\":\"ready\",\"reason\":\"terminal\",\"output_complete\":true,\"cursor\":\"{cursor}\"}}\n\n")
}
async fn pull(follow: &mut BuildLogFollow) -> Result<Option<BuildLogEvent>, Error> {
    timeout(WATCH, follow.next()).await.expect("pull watchdog")
}
async fn open_body(
    body: String,
    cap: usize,
    cursor: Option<&str>,
) -> (BuildLogFollow, tokio::task::JoinHandle<String>) {
    let (listener, origin) = listen().await;
    let c = client(&origin, cap);
    let u = image_url(&origin);
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let req = request(&mut s).await;
        s.write_all(headers(body.len()).as_bytes()).await.unwrap();
        s.write_all(body.as_bytes()).await.unwrap();
        no_more(&listener).await;
        req
    });
    let follow = timeout(
        WATCH,
        c.follow_image_build_logs(
            &u,
            &origin,
            BuildLogFollowOptions {
                cursor,
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap()
    .unwrap();
    (follow, server)
}
fn assert_log(event: BuildLogEvent, bytes: &[u8], start: u64, end: u64) {
    match event {
        BuildLogEvent::Log {
            bytes: actual,
            start_offset,
            next_offset,
        } => {
            assert_eq!(actual, bytes);
            assert_eq!((start_offset, next_offset), (start, end));
        }
        other => panic!("expected log, got {other:?}"),
    }
}
fn assert_fused(result: Result<Option<BuildLogEvent>, Error>) {
    assert!(matches!(result, Ok(None)));
}

#[tokio::test]
async fn ordered_events_checkpoint_and_done_fuses() {
    let body = format!("event: state\ndata: {{\"status\":\"building\",\"deadline_at\":null,\"error\":null}}\n\n{}event: mystery\nid: \u{7f}\ndata: not-json\n\n{}event: unavailable\ndata: {{\"reason\":\"waiting\"}}\n\n{}{}", log("cp-one", 0, 2, "AP8="), "event: gap\nid: cp-two\ndata: {\"requested_offset\":\"2\",\"first_available_offset\":\"5\",\"dropped_bytes\":\"3\",\"reason\":\"other\"}\n\n", done("cp-two"), log("ignored", 5, 6, "eA=="));
    let (mut f, server) = open_body(body, 2_097_152, None).await;
    assert_eq!(f.expose_cursor(), None);
    assert!(
        matches!(pull(&mut f).await.unwrap(), Some(BuildLogEvent::State { status, deadline_at: None, error: None }) if status == "building")
    );
    assert_eq!(f.expose_cursor(), None);
    assert_log(pull(&mut f).await.unwrap().unwrap(), &[0, 255], 0, 2);
    assert_eq!(f.expose_cursor(), Some("cp-one"));
    assert!(
        matches!(pull(&mut f).await.unwrap(), Some(BuildLogEvent::Gap { requested_offset: 2, first_available_offset: 5, dropped_bytes: 3, reason }) if reason == "other")
    );
    assert_eq!(f.expose_cursor(), Some("cp-two"));
    assert!(
        matches!(pull(&mut f).await.unwrap(), Some(BuildLogEvent::Unavailable { reason }) if reason == "waiting")
    );
    assert_eq!(f.expose_cursor(), Some("cp-two"));
    assert!(
        matches!(pull(&mut f).await.unwrap(), Some(BuildLogEvent::Done { status, reason, output_complete: false }) if status == "ready" && reason == "terminal")
    );
    assert_eq!(f.expose_cursor(), Some("cp-two"));
    assert_fused(pull(&mut f).await);
    f.close();
    f.close();
    assert_eq!(f.expose_cursor(), Some("cp-two"));
    let req = timeout(WATCH, server).await.unwrap().unwrap();
    assert!(req
        .starts_with("GET /build-logs/images/image-sentinel?follow=true&format=sse HTTP/1.1\r\n"));
}

#[tokio::test]
async fn terminal_source_and_both_error_modes_are_data_once() {
    for frame in [
        "event: source_changed\ndata: {\"reason\":\"source-secret\"}\n\n",
        "event: error\ndata: {\"error\":\"error-secret\",\"code\":\"retry\",\"retryable\":true,\"trace_id\":\"trace-secret\"}\n\n",
        "event: error\ndata: {\"error\":\"error-secret\",\"code\":\"stop\",\"retryable\":false}\n\n",
    ] {
        let (mut f, server) = open_body(format!("{}{frame}{}", log("checkpoint", 0, 1, "eA=="), done("checkpoint")), 100_000, None).await;
        assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
        let event = pull(&mut f).await.unwrap().unwrap();
        assert!(!format!("{event:?}").contains("secret"));
        match event {
            BuildLogEvent::SourceChanged { reason } => assert_eq!(reason, "source-secret"),
            BuildLogEvent::Error { error, code, retryable, trace_id } => {
                assert_eq!(error, "error-secret");
                assert_eq!(retryable, code == "retry");
                assert_eq!(trace_id.as_deref(), if retryable { Some("trace-secret") } else { None });
            }
            other => panic!("unexpected event {other:?}"),
        }
        assert_eq!(f.expose_cursor(), Some("checkpoint"));
        assert_fused(pull(&mut f).await); assert_fused(pull(&mut f).await);
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn eof_invalid_suffix_and_close_retain_checkpoint() {
    for (suffix, expected) in [
        ("", Error::Transport),
        (
            "event: log\nid: next-secret\ndata: {broken}\n\n",
            Error::InvalidResponse,
        ),
    ] {
        let (mut f, server) = open_body(
            format!("{}{suffix}", log("retained-secret", 0, 1, "eA==")),
            100_000,
            None,
        )
        .await;
        assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
        let error = pull(&mut f).await.unwrap_err();
        assert_eq!(error, expected);
        for text in [format!("{error:?}"), error.to_string(), format!("{f:?}")] {
            assert!(!text.contains("secret"));
            assert!(!text.contains("image-sentinel"));
        }
        assert_eq!(f.expose_cursor(), Some("retained-secret"));
        assert_fused(pull(&mut f).await);
        f.close();
        f.close();
        assert_eq!(f.expose_cursor(), Some("retained-secret"));
        timeout(WATCH, server).await.unwrap().unwrap();
    }
    let (mut f, server) = open_body(
        format!("{}{}", log("keep", 0, 1, "eA=="), done("keep")),
        100_000,
        None,
    )
    .await;
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
    f.close();
    f.close();
    assert_eq!(f.expose_cursor(), Some("keep"));
    assert_fused(pull(&mut f).await);
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn resumed_unknown_offset_and_encoded_cursor() {
    let (mut f, server) = open_body(
        format!(
            "{}{}",
            log("new-cursor", 42, 43, "eA=="),
            done("new-cursor")
        ),
        100_000,
        Some("opaque +/é"),
    )
    .await;
    assert_eq!(f.expose_cursor(), Some("opaque +/é"));
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 42, 43);
    assert_eq!(f.expose_cursor(), Some("new-cursor"));
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(BuildLogEvent::Done {
            output_complete: true,
            ..
        })
    ));
    assert_fused(pull(&mut f).await);
    let req = timeout(WATCH, server).await.unwrap().unwrap();
    assert!(req.starts_with("GET /build-logs/images/image-sentinel?follow=true&format=sse&cursor=opaque+%2B%2F%C3%A9 HTTP/1.1\r\n"));
    let lower = req.to_ascii_lowercase();
    assert!(lower.contains("\r\naccept: text/event-stream\r\n"));
    assert!(lower.contains("\r\naccept-encoding: identity\r\n"));
    for forbidden in [
        "authorization:",
        "cookie:",
        "referer:",
        "x-daytona",
        "synthetic-key-secret",
    ] {
        assert!(!lower.contains(forbidden));
    }
}

#[tokio::test]
async fn aggregate_exact_cap_and_extra_byte_and_terminal_discard() {
    let first = log("cap-checkpoint", 0, 1, "eA==");
    let (mut f, server) = open_body(first.clone(), first.len(), None).await;
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::Transport);
    assert_eq!(f.expose_cursor(), Some("cap-checkpoint"));
    assert_fused(pull(&mut f).await);
    timeout(WATCH, server).await.unwrap().unwrap();

    let (mut f, server) = open_body(format!("{first}x"), first.len(), None).await;
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::ResponseTooLarge);
    assert_eq!(f.expose_cursor(), Some("cap-checkpoint"));
    assert_fused(pull(&mut f).await);
    timeout(WATCH, server).await.unwrap().unwrap();

    let terminal = done("first");
    let (mut f, server) = open_body(format!("{terminal}discarded"), terminal.len(), None).await;
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(BuildLogEvent::Done { .. })
    ));
    assert_eq!(f.expose_cursor(), Some("first"));
    assert_fused(pull(&mut f).await);
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn event_limit_includes_terminal_and_rejects_before_checkpoint() {
    let state = "event: state\ndata: {\"status\":\"building\"}\n\n";
    let (mut f, server) = open_body(
        format!("{}{}", state.repeat(255), done("finish")),
        100_000,
        None,
    )
    .await;
    for _ in 0..255 {
        assert!(matches!(
            pull(&mut f).await.unwrap(),
            Some(BuildLogEvent::State { .. })
        ));
    }
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(BuildLogEvent::Done { .. })
    ));
    assert_eq!(f.expose_cursor(), Some("finish"));
    assert_fused(pull(&mut f).await);
    timeout(WATCH, server).await.unwrap().unwrap();
    let (mut f, server) = open_body(
        format!(
            "{}{}{}",
            log("before", 0, 1, "eA=="),
            state.repeat(255),
            log("must-not-commit", 1, 2, "eQ==")
        ),
        100_000,
        None,
    )
    .await;
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
    for _ in 0..255 {
        assert!(matches!(
            pull(&mut f).await.unwrap(),
            Some(BuildLogEvent::State { .. })
        ));
    }
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::ResponseTooLarge);
    assert_eq!(f.expose_cursor(), Some("before"));
    assert_fused(pull(&mut f).await);
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn cancelled_pending_pull_reuses_same_stream_and_close_releases_peer() {
    for close_instead in [false, true] {
        let (listener, origin) = listen().await;
        let c = client(&origin, 100_000);
        let u = image_url(&origin);
        let frame = log("cancel-checkpoint", 0, 2, "AP8=");
        let split = frame.len() / 2;
        let (phase_tx, phase_rx) = oneshot::channel();
        let (continue_tx, continue_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let req = request(&mut s).await;
            s.write_all(headers(frame.len()).as_bytes()).await.unwrap();
            s.write_all(&frame.as_bytes()[..split]).await.unwrap();
            phase_tx.send(()).unwrap();
            timeout(WATCH, continue_rx).await.unwrap().unwrap();
            if close_instead {
                let mut b = [0; 1];
                match timeout(WATCH, s.read(&mut b)).await.unwrap() {
                    Ok(0) => (),
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
                    other => panic!("expected closed peer: {other:?}"),
                }
            } else {
                s.write_all(&frame.as_bytes()[split..]).await.unwrap();
            }
            no_more(&listener).await;
            req
        });
        let mut f = timeout(
            WATCH,
            c.follow_image_build_logs(&u, &origin, BuildLogFollowOptions::default()),
        )
        .await
        .unwrap()
        .unwrap();
        timeout(WATCH, phase_rx).await.unwrap().unwrap();
        {
            let pending = f.next();
            tokio::pin!(pending);
            tokio::select! {
                result = &mut pending => panic!("partial frame unexpectedly completed: {result:?}"),
                _ = tokio::time::sleep(Duration::from_millis(40)) => (),
            }
        }
        assert_eq!(f.expose_cursor(), None);
        if close_instead {
            f.close();
            f.close();
            continue_tx.send(()).unwrap();
            assert_fused(pull(&mut f).await);
        } else {
            continue_tx.send(()).unwrap();
            assert_log(pull(&mut f).await.unwrap().unwrap(), &[0, 255], 0, 2);
            assert_eq!(f.expose_cursor(), Some("cancel-checkpoint"));
            assert_eq!(pull(&mut f).await.unwrap_err(), Error::Transport);
            assert_eq!(f.expose_cursor(), Some("cancel-checkpoint"));
            assert_fused(pull(&mut f).await);
        }
        let req = timeout(WATCH, server).await.unwrap().unwrap();
        assert!(req.starts_with("GET /build-logs/images/image-sentinel?follow=true&format=sse "));
    }
}

// A thread-based watchdog remains live while Tokio's test clock is paused.
fn real_watchdog() -> oneshot::Receiver<()> {
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        std::thread::sleep(WATCH);
        let _ = tx.send(());
    });
    rx
}

#[tokio::test]
async fn expired_deadline_wins_over_buffered_valid_and_malformed_events() {
    for suffix in [
        log("late-secret", 1, 2, "eQ=="),
        "event: log\nid: bad\ndata: {broken}\n\n".to_owned(),
    ] {
        let first = log("prior", 0, 1, "eA==");
        let (mut f, server) = open_body(format!("{first}{suffix}"), 100_000, None).await;
        assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
        assert_eq!(f.expose_cursor(), Some("prior"));
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(60)).await;
        let mut watchdog = real_watchdog();
        let result = tokio::select! { r = f.next() => r, _ = &mut watchdog => panic!("real deadline watchdog") };
        assert_eq!(result.unwrap_err(), Error::Timeout);
        assert_eq!(f.expose_cursor(), Some("prior"));
        assert_fused(f.next().await);
        tokio::time::resume();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn stalled_body_uses_fixed_lifetime_not_an_idle_reset() {
    let (listener, origin) = listen().await;
    let c = client(&origin, 100_000);
    let u = image_url(&origin);
    let (written_tx, written_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
        let frame = log("prior", 0, 1, "eA==");
        s.write_all(format!("{:x}\r\n{frame}\r\n", frame.len()).as_bytes())
            .await
            .unwrap();
        written_tx.send(()).unwrap();
        release_rx.await.unwrap();
        no_more(&listener).await;
    });
    let mut f = timeout(
        WATCH,
        c.follow_image_build_logs(&u, &origin, BuildLogFollowOptions::default()),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WATCH, written_rx).await.unwrap().unwrap();
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
    tokio::time::pause();
    let mut watchdog = real_watchdog();
    let pending = f.next();
    tokio::pin!(pending);
    tokio::select! { r = &mut pending => panic!("stalled body completed: {r:?}"), _ = tokio::task::yield_now() => () }
    tokio::time::advance(Duration::from_secs(60)).await;
    let result = tokio::select! { r = &mut pending => r, _ = &mut watchdog => panic!("real stalled-body watchdog") };
    assert_eq!(result.unwrap_err(), Error::Timeout);
    tokio::time::resume();
    release_tx.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn opening_deadline_spans_sandbox_discovery_and_destination_body() {
    let (platform, platform_origin) = listen().await;
    let (destination, target_origin) = listen().await;
    // The platform request timeout must exceed the follower budget so this
    // fixture measures the follower's lifetime rather than the client timeout.
    let c = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("synthetic-key-secret".into()),
            api_url: Some(platform_origin.clone()),
        },
        Duration::from_secs(120),
        100_000,
    )
    .unwrap();
    let (discovered_tx, discovered_rx) = oneshot::channel();
    let (allow_discovery_tx, allow_discovery_rx) = oneshot::channel();
    let (target_tx, target_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let url = format!("{target_origin}/build-logs/sandboxes/sandbox-id");
    let platform_task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
        let req = request(&mut s).await;
        discovered_tx.send(()).unwrap();
        allow_discovery_rx.await.unwrap();
        let body = serde_json::json!({"url": url}).to_string();
        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        req
    });
    let target_task = tokio::spawn(async move {
        let (mut s, _) = destination.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while !buf.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut chunk).await.unwrap();
            assert!(n > 0 && buf.len() + n < 16_384);
            buf.extend_from_slice(&chunk[..n]);
        }
        let req = String::from_utf8(buf).unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
        target_tx.send(()).unwrap();
        let _ = release_rx.await;
        req
    });
    let opening = c.follow_sandbox_build_logs(
        "sandbox-id",
        &target_origin,
        BuildLogFollowOptions::default(),
    );
    tokio::pin!(opening);
    tokio::select! { r = &mut opening => panic!("opened before discovery reply: {r:?}"), r = discovered_rx => r.unwrap() }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    allow_discovery_tx.send(()).unwrap();
    let mut watchdog = real_watchdog();
    // Keep the paused runtime runnable while real loopback I/O progresses:
    // otherwise Tokio auto-advances directly to the deadline when temporarily idle.
    let mut f = loop {
        tokio::select! {
            r = &mut opening => break r.unwrap(),
            _ = &mut watchdog => panic!("real open watchdog"),
            _ = tokio::task::yield_now() => (),
        }
    };
    // The server explicitly observed and answered the destination request.
    tokio::select! { r = target_rx => r.unwrap(), _ = &mut watchdog => panic!("target phase watchdog") }
    tokio::time::advance(Duration::from_secs(30)).await;
    let r = tokio::select! { r = f.next() => r, _ = &mut watchdog => panic!("real body watchdog") };
    assert_eq!(r.unwrap_err(), Error::Timeout);
    assert_fused(f.next().await);
    tokio::time::resume();
    release_tx.send(()).unwrap();
    let platform_req = timeout(WATCH, platform_task).await.unwrap().unwrap();
    let target_req = timeout(WATCH, target_task).await.unwrap().unwrap();
    assert!(
        platform_req.starts_with("GET /sandboxes/sandbox-id/build-logs-url "),
        "unexpected platform path"
    );
    assert!(target_req.starts_with("GET /build-logs/sandboxes/sandbox-id?follow=true&format=sse "));
    assert!(!target_req.to_ascii_lowercase().contains("authorization:"));
}

#[tokio::test]
async fn ignored_frames_still_consume_aggregate_budget() {
    let unknown = "event: future\nid: \u{7f}\ndata: invalid-json\n\n";
    let first = log("known", 0, 1, "eA==");
    let prefix = format!("{first}{}", unknown.repeat(300));
    let (mut f, server) = open_body(format!("{prefix}x"), prefix.len(), None).await;
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::ResponseTooLarge);
    assert_eq!(f.expose_cursor(), Some("known"));
    assert_fused(pull(&mut f).await);
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn resumed_offset_must_remain_contiguous() {
    let (mut f, server) = open_body(
        format!(
            "{}{}",
            log("first", 40, 41, "eA=="),
            log("invalid", 42, 43, "eQ==")
        ),
        100_000,
        Some("resumed"),
    )
    .await;
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 40, 41);
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::InvalidResponse);
    assert_eq!(f.expose_cursor(), Some("first"));
    assert_fused(pull(&mut f).await);
    timeout(WATCH, server).await.unwrap().unwrap();
}

// Exercise the actual HTTP chunk decoder and the follower's raw accounting,
// rather than invoking the SSE decoder directly.
async fn open_chunked(
    chunks: Vec<Vec<u8>>,
    cap: usize,
) -> (BuildLogFollow, tokio::task::JoinHandle<String>) {
    let (listener, origin) = listen().await;
    let c = client(&origin, cap);
    let u = image_url(&origin);
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let req = request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
        for chunk in chunks {
            if !chunk.is_empty() {
                s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                s.write_all(&chunk).await.unwrap();
                s.write_all(b"\r\n").await.unwrap();
            }
        }
        s.write_all(b"0\r\n\r\n").await.unwrap();
        no_more(&listener).await;
        req
    });
    let f = timeout(
        WATCH,
        c.follow_image_build_logs(&u, &origin, BuildLogFollowOptions::default()),
    )
    .await
    .unwrap()
    .unwrap();
    (f, server)
}

#[tokio::test]
async fn chunked_split_bom_utf8_crlf_and_aggregate_bytes() {
    let chunks = vec![
        b"\xef".to_vec(),
        b"\xbb".to_vec(),
        b"\xbf:event\r".to_vec(),
        b"\nevent: state\r\ndata: {\"status\":\"".to_vec(),
        b"\xc3".to_vec(),
        b"\xa9\"}\r".to_vec(),
        b"\n\r".to_vec(),
        b"\n".to_vec(),
        log("chunk-cursor", 0, 1, "eA==").into_bytes(),
    ];
    let cap = chunks.iter().map(Vec::len).sum();
    let (mut f, server) = open_chunked(chunks, cap).await;
    assert!(
        matches!(pull(&mut f).await.unwrap(), Some(BuildLogEvent::State { status, .. }) if status == "é")
    );
    assert_eq!(f.expose_cursor(), None);
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
    assert_eq!(f.expose_cursor(), Some("chunk-cursor"));
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::Transport);
    assert_fused(pull(&mut f).await);
    assert!(timeout(WATCH, server)
        .await
        .unwrap()
        .unwrap()
        .starts_with("GET /build-logs/images/"));
}

#[tokio::test]
async fn chunked_frame_cap_cr_reserve_and_blank_lf_accounting() {
    const FRAME: usize = 131_072;
    // Blank CR dispatches before its optional LF. That LF is nevertheless
    // charged to the aggregate budget, even though the next frame ignores it.
    let initial = log("prior", 0, 1, "eA==");
    let prefix = b"event: state\r\ndata: {\"status\":\"ok\"}\r\n:";
    let mut frame = prefix.to_vec();
    frame.resize(FRAME - 3, b'x');
    frame.extend_from_slice(b"\n\r");
    assert_eq!(frame.len(), FRAME - 1);
    for extra in [false, true] {
        let mut tail = frame.clone();
        if extra {
            tail.insert(FRAME - 3, b'x');
        }
        let chunks = vec![
            initial.as_bytes().to_vec(),
            tail[..65_535].to_vec(),
            tail[65_535..].to_vec(),
            b"\n".to_vec(),
        ];
        let cap = initial.len() + tail.len() + 1;
        let (mut f, server) = open_chunked(chunks, cap).await;
        assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
        if extra {
            assert_eq!(pull(&mut f).await.unwrap_err(), Error::ResponseTooLarge);
        } else {
            assert!(
                matches!(pull(&mut f).await.unwrap(), Some(BuildLogEvent::State { status, .. }) if status == "ok")
            );
            assert_eq!(pull(&mut f).await.unwrap_err(), Error::Transport);
        }
        assert_eq!(f.expose_cursor(), Some("prior"));
        assert_fused(pull(&mut f).await);
        timeout(WATCH, server).await.unwrap().unwrap();
    }
    // A CR in the last byte is refused because there is no reserved LF slot.
    let mut reserved = vec![b':'];
    reserved.resize(FRAME - 1, b'x');
    reserved.push(b'\r');
    let (mut f, server) = open_chunked(vec![initial.into_bytes(), reserved], FRAME + 1000).await;
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::ResponseTooLarge);
    assert_eq!(f.expose_cursor(), Some("prior"));
    assert_fused(pull(&mut f).await);
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn chunked_blank_cr_lf_counts_toward_actual_aggregate_limit() {
    let first = log("prior", 0, 1, "eA==");
    let state = b"event: state\r\ndata: {\"status\":\"ok\"}\r\n\r";
    let cap = first.len() + state.len();
    let (mut f, server) = open_chunked(
        vec![first.into_bytes(), state.to_vec(), b"\n".to_vec()],
        cap,
    )
    .await;
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(BuildLogEvent::State { .. })
    ));
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::ResponseTooLarge);
    assert_eq!(f.expose_cursor(), Some("prior"));
    assert_fused(pull(&mut f).await);
    timeout(WATCH, server).await.unwrap().unwrap();
}

// Pause before opening so the 60-second advance lands exactly on the deadline.
// The runnable yield branch prevents Tokio's paused clock from auto-advancing
// while loopback I/O is being driven by the reactor.
#[tokio::test]
async fn exact_deadline_beats_pending_event_malformed_eof_and_cap() {
    for case in ["event", "malformed", "eof", "cap"] {
        let (listener, origin) = listen().await;
        let first = log("prior", 0, 1, "eA==");
        let cap = if case == "cap" { first.len() } else { 100_000 };
        let c = client(&origin, cap);
        let u = image_url(&origin);
        let (ready_tx, ready_rx) = oneshot::channel();
        let (send_tx, send_rx) = oneshot::channel();
        let (sent_tx, sent_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let req = request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
            s.write_all(format!("{:x}\r\n{first}\r\n", first.len()).as_bytes())
                .await
                .unwrap();
            ready_tx.send(()).unwrap();
            send_rx.await.unwrap();
            let bytes = match case {
                "event" => format!(
                    "{:x}\r\n{}\r\n",
                    log("late", 1, 2, "eQ==").len(),
                    log("late", 1, 2, "eQ==")
                ),
                "malformed" => {
                    let s = "event: log\nid: bad\ndata: {broken}\n\n";
                    format!("{:x}\r\n{s}\r\n", s.len())
                }
                "eof" => "0\r\n\r\n".into(),
                _ => "1\r\nx\r\n".into(),
            };
            s.write_all(bytes.as_bytes()).await.unwrap();
            sent_tx.send(()).unwrap();
            let _ = release_rx.await;
            no_more(&listener).await;
            req
        });
        tokio::time::pause();
        let mut watchdog = real_watchdog();
        let opening = c.follow_image_build_logs(&u, &origin, BuildLogFollowOptions::default());
        tokio::pin!(opening);
        let mut f = loop {
            tokio::select! { r = &mut opening => break r.unwrap(), _ = &mut watchdog => panic!("open watchdog"), _ = tokio::task::yield_now() => () }
        };
        let mut ready_rx = ready_rx;
        loop {
            tokio::select! { r = &mut ready_rx => { r.unwrap(); break; }, _ = &mut watchdog => panic!("ready watchdog"), _ = tokio::task::yield_now() => () }
        }
        let mut initial = Box::pin(f.next());
        let event = loop {
            tokio::select! { r = &mut initial => break r.unwrap().unwrap(), _ = &mut watchdog => panic!("initial watchdog"), _ = tokio::task::yield_now() => () }
        };
        assert_log(event, b"x", 0, 1);
        // Drop the completed future's mutable borrow before starting the next.
        drop(initial);
        assert_eq!(f.expose_cursor(), Some("prior"));
        let mut pending = Box::pin(f.next());
        tokio::select! { r = &mut pending => panic!("unexpected early result: {r:?}"), _ = tokio::task::yield_now() => () }
        send_tx.send(()).unwrap();
        let mut sent_rx = sent_rx;
        loop {
            tokio::select! { r = &mut sent_rx => { r.unwrap(); break; }, _ = &mut watchdog => panic!("sent watchdog"), _ = tokio::task::yield_now() => () }
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        let result = tokio::select! { r = &mut pending => r, _ = &mut watchdog => panic!("deadline watchdog") };
        assert_eq!(result.unwrap_err(), Error::Timeout);
        drop(pending);
        assert_eq!(f.expose_cursor(), Some("prior"));
        assert_fused(f.next().await);
        tokio::time::resume();
        release_tx.send(()).unwrap();
        assert!(timeout(WATCH, server)
            .await
            .unwrap()
            .unwrap()
            .starts_with("GET /build-logs/images/"));
    }
}

#[tokio::test]
async fn exact_deadline_beats_destination_status_and_stalled_headers() {
    for send_status in [false, true] {
        let (listener, origin) = listen().await;
        let c = client(&origin, 100_000);
        let u = image_url(&origin);
        let (requested_tx, requested_rx) = oneshot::channel();
        let (reply_tx, reply_rx) = oneshot::channel();
        let (sent_tx, sent_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let req = request(&mut s).await;
            requested_tx.send(()).unwrap();
            reply_rx.await.unwrap();
            if send_status {
                s.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
            sent_tx.send(()).unwrap();
            let _ = release_rx.await;
            no_more(&listener).await;
            req
        });
        tokio::time::pause();
        let mut watchdog = real_watchdog();
        let opening = c.follow_image_build_logs(&u, &origin, BuildLogFollowOptions::default());
        tokio::pin!(opening);
        let mut requested_rx = requested_rx;
        loop {
            tokio::select! { r = &mut opening => panic!("premature open: {r:?}"), r = &mut requested_rx => { r.unwrap(); break; }, _ = &mut watchdog => panic!("request watchdog"), _ = tokio::task::yield_now() => () }
        }
        reply_tx.send(()).unwrap();
        let mut sent_rx = sent_rx;
        loop {
            tokio::select! { r = &mut sent_rx => { r.unwrap(); break; }, _ = &mut watchdog => panic!("reply watchdog"), _ = tokio::task::yield_now() => () }
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        let result = tokio::select! { r = &mut opening => r, _ = &mut watchdog => panic!("opening deadline watchdog") };
        assert_eq!(result.unwrap_err(), Error::Timeout);
        tokio::time::resume();
        release_tx.send(()).unwrap();
        assert!(timeout(WATCH, server)
            .await
            .unwrap()
            .unwrap()
            .starts_with("GET /build-logs/images/"));
    }
}

#[tokio::test]
async fn misleading_content_length_does_not_override_actual_byte_cap() {
    let (listener, origin) = listen().await;
    let first = log("prior", 0, 1, "eA==");
    let c = client(&origin, first.len());
    let u = image_url(&origin);
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let req = request(&mut s).await;
        // The announced size is deliberately larger than the bytes sent;
        // keep the response open so EOF framing cannot cause the error.
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 999999\r\n\r\n",
        )
        .await
        .unwrap();
        s.write_all(first.as_bytes()).await.unwrap();
        s.write_all(b"x").await.unwrap();
        release_rx.await.unwrap();
        no_more(&listener).await;
        req
    });
    let mut f = timeout(
        WATCH,
        c.follow_image_build_logs(&u, &origin, BuildLogFollowOptions::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_log(pull(&mut f).await.unwrap().unwrap(), b"x", 0, 1);
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::ResponseTooLarge);
    assert_eq!(f.expose_cursor(), Some("prior"));
    assert_fused(pull(&mut f).await);
    release_tx.send(()).unwrap();
    assert!(timeout(WATCH, server)
        .await
        .unwrap()
        .unwrap()
        .starts_with("GET /build-logs/images/"));
}
