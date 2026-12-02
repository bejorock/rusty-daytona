//! Loopback tests of the actual public pull driver; no live services.
use crate::{Error, PreparedToolbox, ProcessLogEvent, ProcessLogFollow, ProcessLogFollowOptions};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(80);
const RAW_LIMIT: usize = 2_097_152;

fn prepared(endpoint: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: "bearer-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn listener() -> (TcpListener, PreparedToolbox) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!("http://{}/prefix", listener.local_addr().unwrap()));
    (listener, p)
}
async fn request(socket: &mut TcpStream) {
    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    while !request.ends_with(b"\r\n\r\n") {
        let n = timeout(WATCH, socket.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        request.extend_from_slice(&buffer[..n]);
        assert!(request.len() < 16_384);
    }
    assert!(request.starts_with(b"GET /prefix/processes/id-secret/logs?"));
}
async fn headers(socket: &mut TcpStream, len: usize) {
    socket
        .write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {len}\r\n\r\n").as_bytes())
        .await
        .unwrap();
}
async fn no_more(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
}
fn event(name: &str, cursor: &str) -> String {
    format!("event: {name}\ndata: {{\"cursor\":\"{cursor}\"}}\n\n")
}
fn log(cursor: &str) -> String {
    format!("event: log\ndata: {{\"cursor\":\"{cursor}\",\"channel\":\"stdout\",\"timestamp\":-0,\"data\":\"AP8=\"}}\n\n")
}
async fn open(p: &PreparedToolbox) -> ProcessLogFollow {
    timeout(
        WATCH,
        p.follow_process_logs("id-secret", ProcessLogFollowOptions::default()),
    )
    .await
    .unwrap()
    .unwrap()
}
async fn pull(f: &mut ProcessLogFollow) -> Result<Option<ProcessLogEvent>, Error> {
    timeout(WATCH, f.next()).await.expect("pull watchdog")
}
async fn open_body(body: Vec<u8>) -> (ProcessLogFollow, tokio::task::JoinHandle<()>) {
    let (listener, p) = listener().await;
    let task = tokio::spawn(async move {
        let (mut socket, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut socket).await;
        headers(&mut socket, body.len()).await;
        // Small writes intentionally do not assume preservation by HTTP/TCP.
        for chunk in body.chunks(113) {
            if socket.write_all(chunk).await.is_err() {
                break;
            }
        }
        drop(socket);
        no_more(&listener).await;
    });
    (open(&p).await, task)
}
fn assert_fused(result: Result<Option<ProcessLogEvent>, Error>) {
    assert!(matches!(result, Ok(None)));
}

#[tokio::test]
async fn ordered_unknown_and_eof_ignore_unread_tail() {
    let body = format!("{}event: future\nid: unsafe\ndata: not-json\n\nevent: warning\nid: fallback\ndata: {{\"message\":\"warning-secret\",\"firstAvailableCursor\":\"\"}}\n\n{}{}", log("first-secret"), event("eof", "last-secret"), "invalid-tail");
    let consumed = body.len() - "invalid-tail".len();
    let (mut f, task) = open_body(body.into_bytes()).await;
    assert_eq!(f.expose_cursor(), None);
    assert!(!format!("{f:?}").contains("secret"));
    let first = pull(&mut f).await.unwrap().unwrap();
    assert!(matches!(first, ProcessLogEvent::Log(_)));
    assert_eq!(f.expose_cursor(), Some("first-secret"));
    let warning = pull(&mut f).await.unwrap().unwrap();
    assert!(matches!(warning, ProcessLogEvent::Warning { .. }));
    assert!(!format!("{warning:?}").contains("warning-secret"));
    assert_eq!(f.expose_cursor(), Some("fallback"));
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(ProcessLogEvent::Eof { .. })
    ));
    assert_eq!(f.expose_cursor(), Some("last-secret"));
    assert_eq!(f.consumed_raw(), consumed);
    assert_fused(pull(&mut f).await);
    task.await.unwrap();
}

#[tokio::test]
async fn missing_eof_and_held_cr_at_http_end() {
    for suffix in ["", "event: eof\ndata: {\"cursor\":\"bad\"}"] {
        let body = format!("{}{suffix}", log("accepted"));
        let (mut f, task) = open_body(body.into_bytes()).await;
        assert!(pull(&mut f).await.unwrap().is_some());
        assert_eq!(pull(&mut f).await.unwrap_err(), Error::Transport);
        assert_eq!(f.expose_cursor(), Some("accepted"));
        assert_fused(pull(&mut f).await);
        task.await.unwrap();
    }
    // Last blank line terminator is a held CR; HTTP EOF completes it.
    let (mut f, task) = open_body(b"event: eof\rdata: {\"cursor\":\"done\"}\r\r".to_vec()).await;
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(ProcessLogEvent::Eof { .. })
    ));
    assert_eq!(f.expose_cursor(), Some("done"));
    assert_fused(pull(&mut f).await);
    task.await.unwrap();
    // A held CR may complete a nonterminal event; the next pull reports EOF.
    let (mut f, task) = open_body(b"event: warning\rdata: {\"cursor\":\"held\",\"message\":\"\",\"firstAvailableCursor\":\"\"}\r\r".to_vec()).await;
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(ProcessLogEvent::Warning { .. })
    ));
    assert_eq!(f.expose_cursor(), Some("held"));
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::Transport);
    assert_fused(pull(&mut f).await);
    task.await.unwrap();
}

// Complete comment-only frames so no single frame exceeds its own 64KiB cap.
fn comments(mut len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while len > 0 {
        let mut n = len.min(60_000);
        if len > n && len - n < 3 {
            n -= 3;
        }
        assert!(n >= 3);
        out.push(b':');
        out.resize(out.len() + n - 3, b'x');
        out.extend_from_slice(b"\n\n");
        len -= n;
    }
    out
}

#[tokio::test]
async fn raw_budget_exact_cr_lookahead_and_unread_tail() {
    let eof = b"event: eof\rdata: {\"cursor\":\"done\"}\r\r";
    for tail in [&b""[..], &b"Xinvalid and ignored"[..], &b"\n"[..]] {
        let mut body = comments(RAW_LIMIT - eof.len());
        body.extend_from_slice(eof);
        body.extend_from_slice(tail);
        let (mut f, task) = open_body(body).await;
        let result = pull(&mut f).await;
        if tail == b"\n" {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
            assert_eq!(f.expose_cursor(), None);
        } else {
            assert!(matches!(result.unwrap(), Some(ProcessLogEvent::Eof { .. })));
            assert_eq!(f.expose_cursor(), Some("done"));
        }
        assert_fused(pull(&mut f).await);
        task.await.unwrap();
    }
    // A whole chunk may include vastly more than the consumed EOF prefix.
    let mut body = event("eof", "early").into_bytes();
    body.extend(vec![0xff; 100_000]);
    let (mut f, task) = open_body(body).await;
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(ProcessLogEvent::Eof { .. })
    ));
    assert_fused(pull(&mut f).await);
    task.await.unwrap();
}

#[tokio::test]
async fn frame_and_total_caps_count_comments_and_ignored_names() {
    for extra in [0, 1] {
        let mut body = vec![b':'];
        body.extend(vec![b'x'; 65_533 + extra]);
        body.extend_from_slice(b"\n\n");
        body.extend_from_slice(event("eof", "done").as_bytes());
        let (mut f, task) = open_body(body).await;
        let result = pull(&mut f).await;
        if extra == 0 {
            assert!(matches!(result.unwrap(), Some(ProcessLogEvent::Eof { .. })));
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
        task.await.unwrap();
    }
    let mut body = comments(RAW_LIMIT);
    body.extend_from_slice(event("eof", "never").as_bytes());
    let (mut f, task) = open_body(body).await;
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::ResponseTooLarge);
    assert_eq!(f.expose_cursor(), None);
    assert_fused(pull(&mut f).await);
    task.await.unwrap();
}

#[tokio::test]
async fn event_limit_before_projection_unknown_and_error_precedence() {
    for tail in [
        "event: log\ndata: not-json\n\n",
        "event: error\ndata: {\"message\":\"remote-secret\",\"cursor\":null}\n\n",
        "event: error\ndata: {\"message\":null,\"cursor\":\"bad\"}\n\n",
    ] {
        let mut body = String::new();
        for i in 0..256 {
            body.push_str(&event("eof-not-known", "ignored"));
            body.push_str(&log(&format!("checkpoint-{i}")));
        }
        body.push_str(tail);
        let (mut f, task) = open_body(body.into_bytes()).await;
        for i in 0..256 {
            assert!(matches!(
                pull(&mut f).await.unwrap(),
                Some(ProcessLogEvent::Log(_))
            ));
            assert_eq!(f.expose_cursor(), Some(format!("checkpoint-{i}").as_str()));
        }
        let error = pull(&mut f).await.unwrap_err();
        let expected = if tail.starts_with("event: log") {
            Error::ResponseTooLarge
        } else if tail.contains("null,\"cursor\"") {
            Error::InvalidResponse
        } else {
            Error::Transport
        };
        assert_eq!(error, expected);
        for text in [format!("{error:?}"), format!("{error}")] {
            assert!(!text.contains("remote-secret"));
        }
        assert_eq!(f.expose_cursor(), Some("checkpoint-255"));
        assert_fused(pull(&mut f).await);
        task.await.unwrap();
    }
}

#[tokio::test]
async fn close_fuses_and_preserves_accepted_checkpoint() {
    let body = format!("{}{}", log("cursor-secret"), event("eof", "later"));
    let (mut f, task) = open_body(body.into_bytes()).await;
    assert!(pull(&mut f).await.unwrap().is_some());
    f.close();
    f.close();
    assert_eq!(f.expose_cursor(), Some("cursor-secret"));
    assert_fused(pull(&mut f).await);
    task.await.unwrap();
}

#[tokio::test]
async fn observed_cancel_of_pending_borrowed_pull_preserves_partial_frame() {
    let (listener, p) = listener().await;
    let (release_tx, release_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        let first = log("first");
        let prefix = "event: eof\ndata: {\"cursor\":";
        let suffix = "\"resumed\"}\n\n";
        headers(&mut socket, first.len() + prefix.len() + suffix.len()).await;
        socket.write_all(first.as_bytes()).await.unwrap();
        socket.write_all(prefix.as_bytes()).await.unwrap();
        release_rx.await.unwrap();
        socket.write_all(suffix.as_bytes()).await.unwrap();
        drop(socket);
        no_more(&listener).await;
    });
    let mut f = open(&p).await;
    assert!(pull(&mut f).await.unwrap().is_some());
    let (observed_tx, observed_rx) = oneshot::channel();
    f.observe_before_read(observed_tx);
    let mut pending = Box::pin(f.next());
    tokio::select! {
        r = &mut pending => panic!("pull unexpectedly completed: {r:?}"),
        r = timeout(WATCH, observed_rx) => r.unwrap().unwrap(),
    }
    // A subsequent poll must reach the stalled read before cancellation.
    assert!(timeout(Duration::from_millis(30), &mut pending)
        .await
        .is_err());
    drop(pending);
    assert_eq!(f.expose_cursor(), Some("first"));
    release_tx.send(()).unwrap();
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(ProcessLogEvent::Eof { .. })
    ));
    assert_eq!(f.expose_cursor(), Some("resumed"));
    assert_fused(pull(&mut f).await);
    task.await.unwrap();
}

#[tokio::test]
async fn body_deadline_and_buffered_deadline_are_effective_after_headers() {
    let (listener, p) = listener().await;
    let (sent_tx, sent_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        headers(&mut socket, 100).await;
        sent_tx.send(()).unwrap();
        let _ = release_rx.await;
        no_more(&listener).await;
    });
    let mut f = p
        .follow_process_logs(
            "id-secret",
            ProcessLogFollowOptions {
                timeout: Duration::from_millis(150),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    sent_rx.await.unwrap();
    assert_eq!(pull(&mut f).await.unwrap_err(), Error::Timeout);
    assert_fused(pull(&mut f).await);
    release_tx.send(()).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn misleading_length_chunked_and_counting_consumed_bytes() {
    for overflow in [false, true] {
        let (listener, p) = listener().await;
        let mut body = if overflow {
            let mut body = comments(RAW_LIMIT);
            body.extend_from_slice(b"x");
            body
        } else {
            let eof = event("eof", "at-limit");
            let mut body = comments(RAW_LIMIT - eof.len());
            body.extend_from_slice(eof.as_bytes());
            body.extend_from_slice(b"unconsumed");
            body
        };
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            request(&mut socket).await;
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nContent-Length: 7\r\n\r\n").await.unwrap();
            // One declared HTTP chunk, streamed without materializing another body.
            socket
                .write_all(format!("{:x}\r\n", body.len()).as_bytes())
                .await
                .unwrap();
            for bytes in body.chunks_mut(16_000) {
                if socket.write_all(bytes).await.is_err() {
                    break;
                }
            }
            let _ = socket.write_all(b"\r\n0\r\n\r\n").await;
            drop(socket);
            no_more(&listener).await;
        });
        let mut f = open(&p).await;
        let result = pull(&mut f).await;
        if overflow {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        } else {
            assert!(matches!(result.unwrap(), Some(ProcessLogEvent::Eof { .. })));
            assert_eq!(f.expose_cursor(), Some("at-limit"));
        }
        assert_eq!(f.consumed_raw(), RAW_LIMIT);
        assert_fused(pull(&mut f).await);
        task.await.unwrap();
    }
}

#[tokio::test]
async fn deadline_tie_beats_buffered_event_and_malformed_frame() {
    for tail in [
        event("eof", "never"),
        "event: log\ndata: not-json\n\n".to_owned(),
    ] {
        let body = format!("{}{tail}", log("prior"));
        let (mut f, task) = open_body(body.into_bytes()).await;
        assert!(pull(&mut f).await.unwrap().is_some());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(pull(&mut f).await.unwrap_err(), Error::Timeout);
        assert_eq!(f.expose_cursor(), Some("prior"));
        assert_fused(pull(&mut f).await);
        tokio::time::resume();
        task.await.unwrap();
    }
}

#[tokio::test]
async fn terminal_eof_is_allowed_as_the_256th_deliverable() {
    let mut body = String::new();
    for i in 0..255 {
        body.push_str(&log(&format!("c{i}")));
    }
    body.push_str(&event("eof", "last"));
    body.push_str("event: log\ndata: invalid\n\n");
    let (mut f, task) = open_body(body.into_bytes()).await;
    for _ in 0..255 {
        assert!(matches!(
            pull(&mut f).await.unwrap(),
            Some(ProcessLogEvent::Log(_))
        ));
    }
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(ProcessLogEvent::Eof { .. })
    ));
    assert_eq!(f.expose_cursor(), Some("last"));
    assert_fused(pull(&mut f).await);
    task.await.unwrap();
}

#[tokio::test]
async fn synchronous_deadline_checks_prevent_checkpoint_commit() {
    for projection in [false, true] {
        // Use failures whose own error would win if the corresponding
        // post-operation deadline check were removed.
        let mut body = log("prior").into_bytes();
        if projection {
            body.extend_from_slice(b"event: log\ndata: not-json\n\n");
        } else {
            body.extend_from_slice(b"data: \xff\n\n");
        }
        let (mut f, task) = open_body(body).await;
        assert!(pull(&mut f).await.unwrap().is_some());
        if projection {
            f.expire_during_next_projection();
        } else {
            f.expire_during_next_frame();
        }
        assert_eq!(pull(&mut f).await.unwrap_err(), Error::Timeout);
        assert_eq!(f.expose_cursor(), Some("prior"));
        assert_fused(pull(&mut f).await);
        task.await.unwrap();
    }
}

#[tokio::test]
async fn eof_charges_only_prefix_of_observed_received_chunk() {
    let (listener, p) = listener().await;
    let eof = event("eof", "done");
    let tail = "unconsumed-tail";
    let body = format!("{eof}{tail}");
    let body_len = body.len();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        // One write includes headers and all body bytes. The assertion below
        // verifies the actual reqwest chunk, not this write's boundaries.
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {body_len}\r\n\r\n{body}");
        socket.write_all(response.as_bytes()).await.unwrap();
        drop(socket);
        no_more(&listener).await;
    });
    let mut f = open(&p).await;
    assert!(matches!(
        pull(&mut f).await.unwrap(),
        Some(ProcessLogEvent::Eof { .. })
    ));
    assert_eq!(f.unread_at_accept(), tail.len());
    assert_eq!(f.consumed_raw(), eof.len());
    assert_fused(pull(&mut f).await);
    task.await.unwrap();
}
