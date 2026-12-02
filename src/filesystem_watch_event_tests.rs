//! Loopback-only watch state-machine and limit tests. Transport/header tests live separately.
use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{timeout, Duration},
};

const START: &[u8] = b"event: start\ndata:\n\n";

fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "secret-fs-token".into(),
        expires_at: "expired".into(),
    }
}

async fn request(socket: &mut TcpStream) {
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    while !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = socket.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
    }
}

async fn serve(body: Vec<u8>) -> (PreparedFilesystem, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        let headers = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        // The client is allowed to close as soon as a limit/error is reached.
        let _ = socket.write_all(headers.as_bytes()).await;
        let _ = socket.write_all(&body).await;
    });
    (fs(endpoint), task)
}

fn frame(event: &str, data: &str) -> Vec<u8> {
    format!("event: {event}\ndata: {data}\n\n").into_bytes()
}

fn fs_frame(name: &str) -> Vec<u8> {
    frame(
        "fs",
        &format!(r#"{{"type":"moved","name":"{name}","isDir":false,"timestamp":1}}"#),
    )
}

fn assert_fs(event: DirectoryWatchEvent, kind: &str, name: &str, is_dir: bool, timestamp: i64) {
    match event {
        DirectoryWatchEvent::Fs(e) => {
            assert_eq!(e.expose_type(), kind);
            assert_eq!(e.expose_name(), name);
            assert_eq!(e.is_dir(), is_dir);
            assert_eq!(e.timestamp_ms(), timestamp);
        }
        DirectoryWatchEvent::Overflow { .. } => panic!("expected fs"),
    }
}

async fn assert_fused(watch: &mut DirectoryWatch, expected: Error) {
    assert_eq!(watch.next().await.unwrap_err(), expected);
    assert!(watch.next().await.unwrap().is_none());
    assert!(watch.next().await.unwrap().is_none());
}

// Produce ignored complete frames of precisely `size` raw bytes, each safely
// below the individual frame cap. This tests stream totals independently.
fn ignored(mut size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size);
    while size > 0 {
        let mut n = size.min(32_000);
        if size > n && size - n < 3 {
            n -= 3 - (size - n);
        }
        assert!(n >= 3);
        out.push(b':');
        out.resize(out.len() + n - 3, b'x');
        out.extend_from_slice(b"\n\n");
        size -= n;
    }
    out
}

#[tokio::test]
async fn startup_is_gated_split_frames_and_early_order() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prepared = fs(format!("http://{}", listener.local_addr().unwrap()));
    let (sent_tx, sent_rx) = oneshot::channel();
    let (go_tx, go_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        socket
            .write_all(b"event: start\n\nevent: error\ndata: not-json\n\n")
            .await
            .unwrap();
        socket.write_all(&fs_frame("first")).await.unwrap();
        socket
            .write_all(&frame("overflow", r#"{"dropped":false}"#))
            .await
            .unwrap();
        socket.write_all(b"event: st").await.unwrap();
        sent_tx.send(()).unwrap();
        go_rx.await.unwrap();
        socket
            .write_all(b"art\ndata: definitely-not-json\n\n")
            .await
            .unwrap();
        socket
            .write_all(&frame("start", "ignored duplicate"))
            .await
            .unwrap();
        socket.write_all(&fs_frame("later")).await.unwrap();
    });
    let mut startup = Box::pin(prepared.watch_dir("/secret-path", true));
    tokio::select! {
        result = &mut startup => panic!("startup returned before start: {result:?}"),
        sent = sent_rx => sent.unwrap(),
    }
    // No framed data-bearing start has arrived. Poll the actual startup future.
    assert!(timeout(Duration::from_millis(40), &mut startup)
        .await
        .is_err());
    go_tx.send(()).unwrap();
    let mut watch = startup.await.unwrap();
    assert_fs(
        watch.next().await.unwrap().unwrap(),
        "moved",
        "first",
        false,
        1,
    );
    assert!(matches!(
        watch.next().await.unwrap(),
        Some(DirectoryWatchEvent::Overflow { dropped: false })
    ));
    assert_fs(
        watch.next().await.unwrap().unwrap(),
        "moved",
        "later",
        false,
        1,
    );
    assert_fused(&mut watch, Error::Transport).await;
    server.await.unwrap();
}

#[tokio::test]
async fn values_and_all_debug_surfaces_are_redacted() {
    let mut body = START.to_vec();
    for (kind, name, dir, timestamp) in [
        (
            "unknown-secret-type",
            "secret-name",
            true,
            "-9223372036854775808",
        ),
        ("", "", false, "9223372036854775807"),
        ("moved", "zero", false, "-0"),
    ] {
        body.extend(frame("fs", &format!(r#"{{"type":"{kind}","name":"{name}","isDir":{dir},"timestamp":{timestamp},"extra":{{"ok":1}}}}"#)));
    }
    body.extend(frame("overflow", r#"{"dropped":false}"#));
    let (prepared, server) = serve(body).await;
    let mut watch = prepared.watch_dir("/secret-path", false).await.unwrap();
    let watch_debug = format!("{watch:?}");
    for secret in ["secret", "prefix", "true", "false", "256", "0"] {
        assert!(
            !watch_debug.contains(secret),
            "watch debug leaked {secret}: {watch_debug}"
        );
    }
    let first = watch.next().await.unwrap().unwrap();
    let event_debug = format!("{first:?}");
    for secret in ["secret", "Fs", "true", "9223372036854775808"] {
        assert!(
            !event_debug.contains(secret),
            "event debug leaked {secret}: {event_debug}"
        );
    }
    if let DirectoryWatchEvent::Fs(ref e) = first {
        let debug = format!("{e:?}");
        for secret in ["secret", "true", "9223372036854775808"] {
            assert!(!debug.contains(secret), "fs debug leaked {secret}: {debug}");
        }
    }
    assert_fs(first, "unknown-secret-type", "secret-name", true, i64::MIN);
    assert_fs(
        watch.next().await.unwrap().unwrap(),
        "",
        "",
        false,
        i64::MAX,
    );
    assert_fs(
        watch.next().await.unwrap().unwrap(),
        "moved",
        "zero",
        false,
        0,
    );
    let overflow = watch.next().await.unwrap().unwrap();
    let debug = format!("{overflow:?}");
    assert!(!debug.contains("Overflow") && !debug.contains("false"));
    assert!(matches!(
        overflow,
        DirectoryWatchEvent::Overflow { dropped: false }
    ));
    assert_fused(&mut watch, Error::Transport).await;
    server.await.unwrap();
}

#[tokio::test]
async fn known_payloads_are_strict_even_before_start_and_errors_are_redacted() {
    let deep = format!(
        r#"{{"type":"x","name":"n","isDir":false,"timestamp":1,"extra":{}0{}}}"#,
        "[".repeat(150),
        "]".repeat(150)
    );
    let invalid = vec![
        "".to_string(),
        "null".into(),
        "[]".into(),
        "{}".into(),
        r#"{"type":null,"name":"n","isDir":false,"timestamp":0}"#.into(),
        r#"{"type":1,"name":"n","isDir":false,"timestamp":0}"#.into(),
        r#"{"type":"x","name":null,"isDir":false,"timestamp":0}"#.into(),
        r#"{"type":"x","name":1,"isDir":false,"timestamp":0}"#.into(),
        r#"{"type":"x","name":"n","isDir":null,"timestamp":0}"#.into(),
        r#"{"type":"x","name":"n","isDir":0,"timestamp":0}"#.into(),
        r#"{"type":"x","name":"n","isDir":false}"#.into(),
        r#"{"type":"x","name":"n","isDir":false,"timestamp":null}"#.into(),
        r#"{"type":"x","name":"n","isDir":false,"timestamp":true}"#.into(),
        r#"{"type":"x","name":"n","isDir":false,"timestamp":"1"}"#.into(),
        r#"{"type":"x","name":"n","isDir":false,"timestamp":1.0}"#.into(),
        r#"{"type":"x","name":"n","isDir":false,"timestamp":1e0}"#.into(),
        r#"{"type":"x","name":"n","isDir":false,"timestamp":9223372036854775808}"#.into(),
        r#"{"type":"x","name":"n","isDir":false,"timestamp":-9223372036854775809}"#.into(),
        r#"{"type":"x","name":"n","isDir":false,"timestamp":1,"timestamp":2}"#.into(),
        r#"{"type":"x","name":"n","isDir":false,"timestamp":1,"extra":{"x":1,"x":2}}"#.into(),
        r#"{"type":"x","name":"n","isDir":false,"timestamp":1} true"#.into(),
        r#"{"type":"secret-payload""#.into(),
        deep,
    ];
    for payload in invalid {
        for before in [true, false] {
            let mut body = Vec::new();
            if !before {
                body.extend_from_slice(START);
            }
            body.extend(frame("fs", &payload));
            if before {
                body.extend_from_slice(START);
            }
            let (prepared, server) = serve(body).await;
            let error = if before {
                prepared
                    .watch_dir("/secret-path", false)
                    .await
                    .expect_err("invalid pre-start event")
            } else {
                let mut watch = prepared.watch_dir("/secret-path", false).await.unwrap();
                let err = watch.next().await.unwrap_err();
                assert!(watch.next().await.unwrap().is_none());
                err
            };
            assert_eq!(error, Error::InvalidResponse, "payload {payload}");
            for rendered in [format!("{error}"), format!("{error:?}")] {
                assert!(!rendered.contains("secret"));
                assert!(!rendered.contains("timestamp"));
            }
            server.await.unwrap();
        }
    }
    for payload in [
        "",
        "null",
        "{}",
        r#"{"dropped":null}"#,
        r#"{"dropped":0}"#,
        r#"{"dropped":true,"dropped":false}"#,
    ] {
        let mut body = frame("overflow", payload);
        body.extend_from_slice(START);
        let (prepared, server) = serve(body).await;
        assert_eq!(
            prepared.watch_dir("/x", false).await.err().unwrap(),
            Error::InvalidResponse
        );
        server.await.unwrap();
    }
    for bad in [
        b"event: fs\ndata: \xff\n\n".as_slice(),
        b"event: unknown\ndata: \xff\n\n".as_slice(),
        b":\xff\n\n".as_slice(),
    ] {
        let (prepared, server) = serve([bad, START].concat()).await;
        assert_eq!(
            prepared.watch_dir("/x", false).await.err().unwrap(),
            Error::InvalidResponse
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn early_hold_limits_and_delivery_limit_are_independent() {
    for count in [255, 256, 257] {
        let mut body = Vec::new();
        for i in 0..count {
            body.extend(fs_frame(&i.to_string()));
        }
        body.extend_from_slice(START);
        // Malformed suffix proves readiness does not decode post-start frames eagerly.
        body.extend(frame("fs", "invalid"));
        let (prepared, server) = serve(body).await;
        if count == 257 {
            assert_eq!(
                prepared.watch_dir("/x", false).await.err().unwrap(),
                Error::ResponseTooLarge
            );
        } else {
            let mut watch = prepared.watch_dir("/x", false).await.unwrap();
            for i in 0..count {
                assert_fs(
                    watch.next().await.unwrap().unwrap(),
                    "moved",
                    &i.to_string(),
                    false,
                    1,
                );
            }
            let expected = if count == 256 {
                Error::ResponseTooLarge
            } else {
                Error::InvalidResponse
            };
            assert_fused(&mut watch, expected).await;
        }
        server.await.unwrap();
    }
    for count in [255, 256, 257] {
        let mut body = START.to_vec();
        for i in 0..count {
            body.extend(fs_frame(&i.to_string()));
        }
        let (prepared, server) = serve(body).await;
        let mut watch = prepared.watch_dir("/x", false).await.unwrap();
        for i in 0..count.min(256) {
            assert_fs(
                watch.next().await.unwrap().unwrap(),
                "moved",
                &i.to_string(),
                false,
                1,
            );
        }
        assert_fused(
            &mut watch,
            if count == 255 {
                Error::Transport
            } else {
                Error::ResponseTooLarge
            },
        )
        .await;
        server.await.unwrap();
    }
}

#[tokio::test]
async fn delivery_cap_does_not_wait_for_an_open_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prepared = fs(format!("http://{}", listener.local_addr().unwrap()));
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        socket.write_all(START).await.unwrap();
        for _ in 0..256 {
            socket
                .write_all(&frame("overflow", r#"{"dropped":true}"#))
                .await
                .unwrap();
        }
        let _ = release_rx.await;
    });
    let mut watch = prepared.watch_dir("/x", false).await.unwrap();
    for _ in 0..256 {
        assert!(matches!(
            watch.next().await.unwrap(),
            Some(DirectoryWatchEvent::Overflow { dropped: true })
        ));
    }
    assert_eq!(
        timeout(Duration::from_secs(1), watch.next())
            .await
            .unwrap()
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    assert!(watch.next().await.unwrap().is_none());
    release_tx.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn per_frame_raw_limit_counts_comments_and_terminators() {
    for size in [65_535, 65_536, 65_537] {
        let suffix = b"\nevent: start\ndata:\n\n";
        let mut body = vec![b':'];
        body.resize(size - suffix.len(), b'x');
        body.extend_from_slice(suffix);
        assert_eq!(body.len(), size);
        let (prepared, server) = serve(body).await;
        if size <= 65_536 {
            let mut watch = prepared.watch_dir("/x", false).await.unwrap();
            assert_fused(&mut watch, Error::Transport).await;
        } else {
            assert_eq!(
                prepared.watch_dir("/x", false).await.err().unwrap(),
                Error::ResponseTooLarge
            );
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn prestart_and_aggregate_raw_byte_limits_are_inclusive() {
    const PRE: usize = 1_048_576;
    const ALL: usize = 2_097_152;
    for total in [PRE - 1, PRE, PRE + 1] {
        let mut body = ignored(total - START.len());
        body.extend_from_slice(START);
        let (prepared, server) = serve(body).await;
        if total <= PRE {
            let mut watch = prepared.watch_dir("/x", false).await.unwrap();
            assert_fused(&mut watch, Error::Transport).await;
        } else {
            assert_eq!(
                prepared.watch_dir("/x", false).await.err().unwrap(),
                Error::ResponseTooLarge
            );
        }
        server.await.unwrap();
    }
    for total in [ALL - 1, ALL, ALL + 1] {
        let mut body = START.to_vec();
        body.extend(ignored(total - START.len()));
        let (prepared, server) = serve(body).await;
        let mut watch = prepared.watch_dir("/x", false).await.unwrap();
        assert_fused(
            &mut watch,
            if total <= ALL {
                Error::Transport
            } else {
                Error::ResponseTooLarge
            },
        )
        .await;
        server.await.unwrap();
    }
}

#[tokio::test]
async fn cr_at_prestart_limit_resolves_without_consuming_next_frame_byte() {
    const PRE: usize = 1_048_576;
    let start_cr = b"event: start\ndata:\n\r";
    let mut body = ignored(PRE - start_cr.len());
    body.extend_from_slice(start_cr);
    body.extend(fs_frame("after"));
    let (prepared, server) = serve(body).await;
    let mut watch = prepared.watch_dir("/x", false).await.unwrap();
    assert_fs(
        watch.next().await.unwrap().unwrap(),
        "moved",
        "after",
        false,
        1,
    );
    assert_fused(&mut watch, Error::Transport).await;
    server.await.unwrap();

    // An LF is part of CRLF and must not be counted beyond the cap, even
    // though it would otherwise complete the start frame.
    let mut body = ignored(PRE - start_cr.len());
    body.extend_from_slice(start_cr);
    body.push(b'\n');
    let (prepared, server) = serve(body).await;
    assert_eq!(
        prepared.watch_dir("/x", false).await.err().unwrap(),
        Error::ResponseTooLarge
    );
    server.await.unwrap();

    // A data-less blank completion is not readiness; the same unconsumed
    // non-LF byte still exceeds the pre-start budget.
    let mut body = ignored(PRE - 1);
    body.extend_from_slice(b"\revent: start\ndata:\n\n");
    let (prepared, server) = serve(body).await;
    assert_eq!(
        prepared.watch_dir("/x", false).await.err().unwrap(),
        Error::ResponseTooLarge
    );
    server.await.unwrap();

    // EOF resolves the held CR without a further counted byte.
    let mut body = ignored(PRE - start_cr.len());
    body.extend_from_slice(start_cr);
    let (prepared, server) = serve(body).await;
    let mut watch = prepared.watch_dir("/x", false).await.unwrap();
    assert_fused(&mut watch, Error::Transport).await;
    server.await.unwrap();
}

#[tokio::test]
async fn cr_at_aggregate_limit_can_publish_but_not_consume_extra_byte() {
    const ALL: usize = 2_097_152;
    let event_cr = b"event: overflow\ndata: {\"dropped\":false}\n\r";
    for suffix in [b"x".as_slice(), b"\n".as_slice(), b"".as_slice()] {
        let mut body = START.to_vec();
        body.extend(ignored(ALL - START.len() - event_cr.len()));
        body.extend_from_slice(event_cr);
        body.extend_from_slice(suffix);
        let (prepared, server) = serve(body).await;
        let mut watch = prepared.watch_dir("/x", false).await.unwrap();
        if suffix == b"\n" {
            assert_fused(&mut watch, Error::ResponseTooLarge).await;
        } else {
            assert!(matches!(
                watch.next().await.unwrap(),
                Some(DirectoryWatchEvent::Overflow { dropped: false })
            ));
            assert_fused(
                &mut watch,
                if suffix.is_empty() {
                    Error::Transport
                } else {
                    Error::ResponseTooLarge
                },
            )
            .await;
        }
        server.await.unwrap();
    }
    // Data-less CR boundary likewise does not permit an extra byte.
    let mut body = START.to_vec();
    body.extend(ignored(ALL - START.len() - 1));
    body.extend_from_slice(b"\rx");
    let (prepared, server) = serve(body).await;
    let mut watch = prepared.watch_dir("/x", false).await.unwrap();
    assert_fused(&mut watch, Error::ResponseTooLarge).await;
    server.await.unwrap();
}

#[tokio::test]
async fn eof_cases_finish_held_cr_but_discard_incomplete_tail() {
    for body in [
        Vec::new(),
        b"event: start\n\n".to_vec(),
        b"event: error\ndata: ignored\n\n".to_vec(),
        b"event: start\ndata: incomplete".to_vec(),
    ] {
        let (prepared, server) = serve(body).await;
        assert_eq!(
            prepared.watch_dir("/x", false).await.err().unwrap(),
            Error::Transport
        );
        server.await.unwrap();
    }
    for tail in [
        b"".as_slice(),
        b"event: error\ndata: ignored\n\n".as_slice(),
        b"event: fs\ndata: incomplete".as_slice(),
    ] {
        let mut body = fs_frame("held");
        body.extend_from_slice(START);
        body.extend(fs_frame("complete"));
        body.extend_from_slice(tail);
        let (prepared, server) = serve(body).await;
        let mut watch = prepared.watch_dir("/x", false).await.unwrap();
        assert_fs(
            watch.next().await.unwrap().unwrap(),
            "moved",
            "held",
            false,
            1,
        );
        assert_fs(
            watch.next().await.unwrap().unwrap(),
            "moved",
            "complete",
            false,
            1,
        );
        assert_fused(&mut watch, Error::Transport).await;
        server.await.unwrap();
    }
    let mut body = START.to_vec();
    body.extend_from_slice(b"event: overflow\ndata: {\"dropped\":true}\n\r");
    let (prepared, server) = serve(body).await;
    let mut watch = prepared.watch_dir("/x", false).await.unwrap();
    assert!(matches!(
        watch.next().await.unwrap(),
        Some(DirectoryWatchEvent::Overflow { dropped: true })
    ));
    assert_fused(&mut watch, Error::Transport).await;
    server.await.unwrap();
    let mut body = START.to_vec();
    body.extend_from_slice(b"event: fs\ndata: malformed\n\r");
    let (prepared, server) = serve(body).await;
    let mut watch = prepared.watch_dir("/x", false).await.unwrap();
    assert_fused(&mut watch, Error::InvalidResponse).await;
    server.await.unwrap();
}

#[tokio::test]
async fn exact_prestart_cap_waits_for_input_before_deciding_oversize() {
    const PRE: usize = 1_048_576;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prepared = fs(format!("http://{}", listener.local_addr().unwrap()));
    let (sent_tx, sent_rx) = oneshot::channel();
    let (go_tx, go_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut bytes = ignored(PRE - 10);
        bytes.extend_from_slice(b"event: sta");
        assert_eq!(bytes.len(), PRE);
        socket.write_all(&bytes).await.unwrap();
        sent_tx.send(()).unwrap();
        go_rx.await.unwrap();
        socket.write_all(b"r").await.unwrap();
    });
    let mut startup = Box::pin(prepared.watch_dir("/x", false));
    tokio::select! {
        result = &mut startup => panic!("premature result: {result:?}"),
        sent = sent_rx => sent.unwrap(),
    }
    assert!(timeout(Duration::from_millis(50), &mut startup)
        .await
        .is_err());
    go_tx.send(()).unwrap();
    assert_eq!(startup.await.err().unwrap(), Error::ResponseTooLarge);
    server.await.unwrap();
}

#[tokio::test]
async fn close_clears_held_and_remainder_and_fuses_idempotently() {
    let mut body = fs_frame("held");
    body.extend_from_slice(START);
    body.extend(frame("fs", "malformed"));
    let (prepared, server) = serve(body).await;
    let mut watch = prepared.watch_dir("/x", false).await.unwrap();
    watch.close();
    watch.close();
    assert!(watch.next().await.unwrap().is_none());
    assert!(watch.next().await.unwrap().is_none());
    server.await.unwrap();
}

#[test]
fn timestamp_normalization_is_only_top_level_watch_fs_mode() {
    let body = br#"{"type":"x","name":"n","isDir":false,"timestamp":-0,"nested":{"timestamp":-0},"array":[{"timestamp":-0}]}"#;
    let ordinary = JsonParser::parse(body).unwrap();
    let watch = JsonParser::parse_modes_inner(body, false, false, false, false, false, false, true)
        .unwrap();
    assert_eq!(watch["timestamp"].as_i64(), Some(0));
    assert_eq!(watch["nested"], ordinary["nested"]);
    assert_eq!(watch["array"], ordinary["array"]);
    let native: Value = serde_json::from_slice(b"-0").unwrap();
    assert_eq!(ordinary["timestamp"], native);
    assert_eq!(
        JsonParser::parse_process_status(body).unwrap()["timestamp"],
        native
    );
    assert_eq!(
        JsonParser::parse_file_metadata(body).unwrap()["timestamp"],
        native
    );
    assert_eq!(
        JsonParser::parse_file_list(body).unwrap()["timestamp"],
        native
    );
    assert_eq!(
        JsonParser::parse_file_grep(body).unwrap()["timestamp"],
        native
    );
    assert_eq!(
        JsonParser::parse_bulk_write(body).unwrap()["timestamp"],
        native
    );
}
