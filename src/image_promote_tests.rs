use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const KEY: &str = "promote-key-secret";
const REFERENCE: &str = "promote-reference-secret";
const BODY: &str = "promote-body-secret";
const WAIT: Duration = Duration::from_secs(2);

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn no_extra(l: &TcpListener) {
    let mut accept = Box::pin(l.accept());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(std::future::Future::poll(accept.as_mut(), &mut cx).is_pending());
}
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = timeout(WAIT, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&bytes[..pos])
                .unwrap()
                .to_ascii_lowercase();
            let len: usize = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .unwrap()
                .parse()
                .unwrap();
            if bytes.len() >= pos + 4 + len {
                break;
            }
        }
    }
    String::from_utf8(bytes).unwrap()
}
async fn peer_closed(s: &mut TcpStream) {
    let mut buf = [0; 1];
    match s.read(&mut buf).await {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected peer closure, got {other:?}"),
    }
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}
fn sanitized(e: &Error, url: &str, extra: &[&str]) {
    for text in [e.to_string(), format!("{e:?}")] {
        for secret in [KEY, REFERENCE, BODY, url, "promotion-name-secret"]
            .into_iter()
            .chain(extra.iter().copied())
        {
            assert!(!text.contains(secret), "error leaked {secret:?}: {text}");
        }
    }
}
async fn one(wire: Vec<u8>) -> Result<(), Error> {
    let (l, url) = listener().await;
    let (done, wait_done) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("PATCH /images/promote-reference-secret HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        wait_done.await.unwrap();
        no_extra(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), WAIT, 1).unwrap();
    let result = c
        .request_image_promote(REFERENCE, "promotion-name-secret")
        .await;
    if let Err(e) = &result {
        sanitized(e, &url, &[]);
    }
    done.send(()).unwrap();
    server.await.unwrap();
    result
}
fn decoded_segment(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    let b = s.as_bytes();
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap();
            assert_eq!(hex, hex.to_ascii_uppercase());
            out.push(u8::from_str_radix(hex, 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

#[tokio::test]
async fn independent_endpoints_wire_and_opaque_references() {
    let (a, au) = listener().await;
    let (b, bu) = listener().await;
    let ca = DaytonaClient::new(config(&format!("{au}/prefix/"), "first-key")).unwrap();
    let cb = DaytonaClient::new(config(&format!("{bu}/other"), "second-key")).unwrap();
    let cases = [
        ("search", "search"),
        (
            " a/%?#雪😀\0\u{1}\u{1f} ",
            "%20a%2F%25%3F%23%E9%9B%AA%F0%9F%98%80%00%01%1F%20",
        ),
        (" . ", "%20.%20"),
        ("a..b~_-", "a..b~_-"),
    ];
    let (done_a, wait_a) = oneshot::channel();
    let (done_b, wait_b) = oneshot::channel();
    let server_a = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..cases.len() {
            let (mut s, _) = a.accept().await.unwrap();
            requests.push(request(&mut s).await);
            s.write_all(&reply(204, "", b"")).await.unwrap();
        }
        wait_a.await.unwrap();
        no_extra(&a).await;
        requests
    });
    let server_b = tokio::spawn(async move {
        let (mut s, _) = b.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&reply(204, "", b"")).await.unwrap();
        wait_b.await.unwrap();
        no_extra(&b).await;
        req
    });
    for (reference, _) in cases {
        ca.request_image_promote(reference, "promotion-name-secret")
            .await
            .unwrap();
    }
    cb.request_image_promote("second", "promotion-name-secret")
        .await
        .unwrap();
    done_a.send(()).unwrap();
    done_b.send(()).unwrap();
    let requests = server_a.await.unwrap();
    for (req, (original, encoded)) in requests.iter().zip(cases) {
        let first = req.lines().next().unwrap();
        assert_eq!(first, format!("PATCH /prefix/images/{encoded} HTTP/1.1"));
        assert_eq!(decoded_segment(encoded), original.as_bytes());
        assert!(req.ends_with(r#"{"name":"promotion-name-secret"}"#));
        let lower = req.to_ascii_lowercase();
        for h in [
            "authorization: bearer first-key".to_string(),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.lines().any(|line| line == h), "missing {h}");
        }
        assert!(!lower.contains("second-key"));
        assert!(
            lower.contains("content-type: application/json")
                && !lower.contains("idempotency-key:")
                && !lower.contains("transfer-encoding:")
        );
    }
    let req = server_b.await.unwrap();
    assert!(req.starts_with("PATCH /other/images/second HTTP/1.1\r\n"));
    assert!(req
        .to_ascii_lowercase()
        .contains("authorization: bearer second-key\r\n"));
    assert!(!req.contains("first-key"));
}

#[tokio::test]
async fn invalid_references_and_get_guard_do_no_io() {
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    let debug = format!("{c:?}");
    for secret in [KEY, &url, REFERENCE, "promotion-name-secret", BODY] {
        assert!(!debug.contains(secret));
    }
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for id in [
        "",
        " \t\n\r",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{85}\u{a0}",
        ".",
        "..",
    ] {
        let mut future = Box::pin(c.request_image_promote(id, "promotion-name-secret"));
        let std::task::Poll::Ready(Err(e)) = std::future::Future::poll(future.as_mut(), &mut cx)
        else {
            panic!("invalid reference did not fail on first poll");
        };
        assert_eq!(e, Error::InvalidConfig);
        sanitized(&e, &url, &[]);
    }
    for invalid in [config(&url, ""), config("not-a-url-promote-secret", KEY)] {
        let e = DaytonaClient::new(invalid).unwrap_err();
        assert_eq!(e, Error::InvalidConfig);
        sanitized(&e, &url, &["not-a-url-promote-secret"]);
    }

    no_extra(&l).await;
}

#[tokio::test]
async fn response_media_json_and_encoding() {
    for (status, headers, body) in [
        (204, "", b"".as_slice()),
        (202, "Content-Type: application/json\r\n", b"".as_slice()),
        (
            200,
            "Content-Type: application/json\r\n",
            b"null".as_slice(),
        ),
        (
            201,
            "Content-Type: Application/Problem+JSON; charset=utf-8\r\n",
            br#"[1,true,{"a":2}]"#.as_slice(),
        ),
        (
            206,
            "Content-Type: application/json\r\n",
            b"\"scalar\"".as_slice(),
        ),
        (200, "", b"\xffpromote-body-secret".as_slice()),
        (200, "Content-Type: text/plain\r\n", b"\xff".as_slice()),
        (
            200,
            "Content-Type: application/(json)\r\n",
            b"\xff".as_slice(),
        ),
        (
            200,
            "Content-Type: text/plain\r\nContent-Type: application/json\r\n",
            b"\xff".as_slice(),
        ),
        (
            200,
            "Content-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",
            b"data".as_slice(),
        ),
    ] {
        assert_eq!(one(reply(status, headers, body)).await, Ok(()));
    }
    let deep = format!("{}0{}", "[".repeat(130), "]".repeat(130));
    for body in [
        b"\xff".as_slice(),
        b"{promote-body-secret",
        br#"{"x":1,"x":2}"#,
        b"null true",
        deep.as_bytes(),
    ] {
        assert_eq!(
            one(reply(200, "Content-Type: application/json\r\n", body)).await,
            Err(Error::InvalidResponse)
        );
    }
    assert_eq!(
        one(reply(
            200,
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            b"\xff"
        ))
        .await,
        Err(Error::InvalidResponse)
    );
    for headers in [
        "Content-Encoding: gzip\r\n",
        "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
        "Content-Encoding: identity, gzip\r\n",
    ] {
        use std::io::Write;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(BODY.as_bytes()).unwrap();
        assert_eq!(
            one(reply(200, headers, &gzip.finish().unwrap())).await,
            Err(Error::InvalidResponse)
        );
    }
}

#[tokio::test]
async fn streamed_fixed_cap_is_inclusive_and_independent_of_client_limit() {
    for json in [false, true] {
        for size in [65_536, 65_537] {
            for misleading_length in [false, true] {
                let (l, url) = listener().await;
                let (ready_tx, mut ready_rx) = tokio::sync::mpsc::channel(1);
                let (advance_tx, mut advance_rx) = tokio::sync::mpsc::channel(1);
                let (done, wait_done) = oneshot::channel();
                let server = tokio::spawn(async move {
                    let (mut s, _) = l.accept().await.unwrap();
                    request(&mut s).await;
                    let typ = if json {
                        "application/json"
                    } else {
                        "application/octet-stream"
                    };
                    let length = if misleading_length {
                        "Content-Length: 9999999\r\n"
                    } else {
                        ""
                    };
                    s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {typ}\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    let mut data = vec![b'x'; size];
                    data[1..1 + BODY.len()].copy_from_slice(BODY.as_bytes());
                    if json {
                        data[0] = b'"';
                        data[size - 1] = b'"';
                    }
                    let chunks: Vec<_> = data.chunks(16_384).collect();
                    for (i, chunk) in chunks.iter().enumerate() {
                        let mut frame = format!("{:X}\r\n", chunk.len()).into_bytes();
                        frame.extend_from_slice(chunk);
                        frame.extend_from_slice(b"\r\n");
                        if s.write_all(&frame).await.is_err() {
                            assert_eq!(size, 65_537);
                            break;
                        }
                        if i == 0 {
                            ready_tx.send(()).await.unwrap();
                            advance_rx.recv().await.unwrap();
                        }
                    }
                    let _ = s.write_all(b"0\r\n\r\n").await;
                    wait_done.await.unwrap();
                    no_extra(&l).await;
                });
                let c = DaytonaClient::build(config(&url, KEY), WAIT, 1).unwrap();
                let task = tokio::spawn(async move {
                    c.request_image_promote(REFERENCE, "promotion-name-secret")
                        .await
                });
                timeout(WAIT, ready_rx.recv()).await.unwrap().unwrap();
                advance_tx.send(()).await.unwrap();
                let result = timeout(WAIT, task).await.unwrap().unwrap();
                if let Err(e) = &result {
                    sanitized(e, &url, &[]);
                }
                assert_eq!(
                    result,
                    if size == 65_536 {
                        Ok(())
                    } else {
                        Err(Error::ResponseTooLarge)
                    }
                );
                done.send(()).unwrap();
                server.await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn errors_are_status_first_without_body_read_retry_or_redirect() {
    let (destination, target) = listener().await;
    for status in [301, 302, 307, 308, 400, 401, 403, 404, 409, 500] {
        let (l, url) = listener().await;
        let location = format!("{target}/target-secret");
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {location}\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\nContent-Length: 99999\r\n\r\n{BODY}").as_bytes()).await.unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        let c = DaytonaClient::build(config(&url, KEY), WAIT, 1).unwrap();
        let e = timeout(
            WAIT,
            c.request_image_promote(REFERENCE, "promotion-name-secret"),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        sanitized(&e, &url, &[&target, "target-secret"]);
        server.await.unwrap();
    }
    no_extra(&destination).await;
}

#[tokio::test]
async fn cancellation_and_request_and_body_timeouts_close_inflight_connection() {
    for mode in [
        "cancel",
        "body-cancel",
        "request-timeout",
        "body-timeout",
        "request-long-timeout",
        "body-long-timeout",
    ] {
        let (l, url) = listener().await;
        let (sent, received) = oneshot::channel();
        let mut server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            assert!(request(&mut s)
                .await
                .starts_with("PATCH /images/promote-reference-secret HTTP/1.1\r\n"));
            if mode.starts_with("body-") {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n\"promote-body-secret").await.unwrap();
            }
            sent.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        // A deliberately overlong client is a negative control for both phases.
        let long_timeout = mode.ends_with("long-timeout");
        let deadline = if long_timeout { 3600 } else { 60 };
        let mut c =
            DaytonaClient::build(config(&url, KEY), Duration::from_secs(deadline), 1).unwrap();
        let (body_tx, mut body_rx) = tokio::sync::mpsc::unbounded_channel();
        c.image_ack_observer = Some(body_tx);
        let task = tokio::spawn(async move {
            c.request_image_promote(REFERENCE, "promotion-name-secret")
                .await
        });
        timeout(WAIT, received).await.unwrap().unwrap();
        if mode.starts_with("body-") {
            assert!(timeout(WAIT, body_rx.recv()).await.unwrap().unwrap() >= BODY.len());
        }
        if mode == "cancel" || mode == "body-cancel" {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            // Use a wall-clock watchdog independent of the paused Tokio clock.
            // If the deadline breaks, abort and join both in-flight tasks.
            let (done, finished) = std::sync::mpsc::channel::<()>();
            let client_abort = task.abort_handle();
            let server_abort = server.abort_handle();
            let watchdog = std::thread::spawn(move || {
                if finished.recv_timeout(Duration::from_secs(10)).is_err() {
                    client_abort.abort();
                    server_abort.abort();
                    true
                } else {
                    false
                }
            });
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(61)).await;
            let boundary = tokio::time::Instant::now();
            // Remain runnable: awaiting the task here would let the paused
            // runtime automatically advance to an incorrectly long deadline.
            for _ in 0..1024 {
                if task.is_finished() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(tokio::time::Instant::now(), boundary);
            let completed_at_boundary = task.is_finished();
            if long_timeout {
                tokio::time::advance(Duration::from_secs(3540)).await;
                for _ in 0..1024 {
                    if task.is_finished() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            }
            let result = if task.is_finished() {
                Some(task.await)
            } else {
                task.abort();
                let _ = task.await;
                None
            };
            let _ = done.send(());
            let expired = watchdog.join().unwrap();
            tokio::time::resume();
            if expired {
                let _ = (&mut server).await;
                panic!("image promotion deadline watchdog expired ({mode})");
            }
            assert_eq!(
                completed_at_boundary, !long_timeout,
                "wrong completion at 61 seconds ({mode})"
            );
            let e = result
                .expect("deadline did not complete")
                .unwrap()
                .unwrap_err();
            assert_eq!(e, Error::Timeout);
            sanitized(&e, &url, &[]);
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn transport_failure_is_sanitized_and_not_retried() {
    for partial in [false, true] {
        let (l, url) = listener().await;
        let (done, wait_done) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            if partial {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\npromote-body-secret")
                    .await
                    .unwrap();
            }
            drop(s);
            wait_done.await.unwrap();
            no_extra(&l).await;
        });
        let c = DaytonaClient::build(config(&url, KEY), WAIT, 1).unwrap();
        let e = c
            .request_image_promote(REFERENCE, "promotion-name-secret")
            .await
            .unwrap_err();
        assert_eq!(e, Error::Transport);
        sanitized(&e, &url, &[]);
        done.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn body_boundaries_validation_and_exact_json() {
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for (id, name) in [
        ("", ""),
        (".", ""),
        ("..", ""),
        ("\u{1c}\u{1d}\u{1e}\u{1f}", ""),
        ("valid", ""),
        ("valid", "\u{1c}\u{1d}\u{1e}\u{1f}"),
    ] {
        let mut f = Box::pin(c.request_image_promote(id, name));
        assert_eq!(
            std::future::Future::poll(f.as_mut(), &mut cx),
            std::task::Poll::Ready(Err(Error::InvalidConfig))
        );
    }
    let huge_blank = " ".repeat(100_000);
    assert_eq!(
        c.request_image_promote("valid", &huge_blank).await,
        Err(Error::InvalidConfig)
    );
    assert_eq!(
        c.request_image_promote(".", &"x".repeat(100_000)).await,
        Err(Error::InvalidConfig)
    );
    for name in [
        "x".repeat(65_526),
        format!("{}\"", "x".repeat(65_524)),
        format!("{}雪", "x".repeat(65_523)),
        "x".repeat(1_000_000),
    ] {
        let e = c.request_image_promote(REFERENCE, &name).await.unwrap_err();
        assert_eq!(e, Error::ResponseTooLarge);
        sanitized(&e, &url, &[]);
    }
    let cases = [
        ("search", "img_reserved".to_string()),
        (" . ", ".".to_string()),
        (" a/%?#雪\u{1}", " q\"\\\n雪 ".to_string()),
        ("..x", "..".to_string()),
        ("limit", "x".repeat(65_525)),
        ("escaped", format!("{}\"", "x".repeat(65_523))),
        ("utf8", format!("{}雪", "x".repeat(65_522))),
    ];
    let (done, wait_done) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut out = Vec::new();
        for _ in 0..7 {
            let (mut s, _) = l.accept().await.unwrap();
            out.push(request(&mut s).await);
            s.write_all(&reply(204, "", b"")).await.unwrap();
        }
        wait_done.await.unwrap();
        no_extra(&l).await;
        out
    });
    for (id, name) in &cases {
        c.request_image_promote(id, name).await.unwrap();
    }
    done.send(()).unwrap();
    let requests = server.await.unwrap();
    for ((id, name), req) in cases.iter().zip(requests) {
        assert!(req.starts_with(&format!(
            "PATCH /images/{} HTTP/1.1\r\n",
            encode_sandbox_id(id)
        )));
        let body = req.split_once("\r\n\r\n").unwrap().1;
        assert_eq!(
            body,
            serde_json::to_string(&serde_json::json!({"name":name})).unwrap()
        );
    }
    assert_eq!(
        encode_sandbox_id(" a/%?#雪\u{1}"),
        "%20a%2F%25%3F%23%E9%9B%AA%01"
    );
}
