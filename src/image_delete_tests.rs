use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const KEY: &str = "delete-key-secret";
const REFERENCE: &str = "delete-reference-secret";
const BODY: &str = "delete-body-secret";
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
    assert!(timeout(Duration::from_millis(70), l.accept())
        .await
        .is_err());
}
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = timeout(WAIT, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(bytes).unwrap()
}
async fn peer_closed(s: &mut TcpStream) {
    let mut buf = [0; 1];
    match timeout(WAIT, s.read(&mut buf)).await.unwrap() {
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
        for secret in [KEY, REFERENCE, BODY, url]
            .into_iter()
            .chain(extra.iter().copied())
        {
            assert!(!text.contains(secret), "error leaked {secret:?}: {text}");
        }
    }
}
async fn one(wire: Vec<u8>) -> Result<(), Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("DELETE /images/delete-reference-secret HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        no_extra(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), WAIT, 1).unwrap();
    let result = c.request_image_delete(REFERENCE).await;
    if let Err(e) = &result {
        sanitized(e, &url, &[]);
    }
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
    let server_a = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..cases.len() {
            let (mut s, _) = a.accept().await.unwrap();
            requests.push(request(&mut s).await);
            s.write_all(&reply(204, "", b"")).await.unwrap();
        }
        no_extra(&a).await;
        requests
    });
    let server_b = tokio::spawn(async move {
        let (mut s, _) = b.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&reply(204, "", b"")).await.unwrap();
        no_extra(&b).await;
        req
    });
    for (reference, _) in cases {
        ca.request_image_delete(reference).await.unwrap();
    }
    cb.request_image_delete("second").await.unwrap();
    let requests = server_a.await.unwrap();
    for (req, (original, encoded)) in requests.iter().zip(cases) {
        let first = req.lines().next().unwrap();
        assert_eq!(first, format!("DELETE /prefix/images/{encoded} HTTP/1.1"));
        assert_eq!(decoded_segment(encoded), original.as_bytes());
        assert!(req.ends_with("\r\n\r\n"));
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
            !lower.contains("content-type:")
                && !lower.contains("idempotency-key:")
                && !lower.contains("transfer-encoding:")
        );
        assert!(!lower
            .lines()
            .any(|line| line.starts_with("content-length:") && line.trim() != "content-length: 0"));
    }
    let req = server_b.await.unwrap();
    assert!(req.starts_with("DELETE /other/images/second HTTP/1.1\r\n"));
    assert!(req
        .to_ascii_lowercase()
        .contains("authorization: bearer second-key\r\n"));
    assert!(!req.contains("first-key"));
}

#[tokio::test]
async fn invalid_references_and_get_guard_do_no_io() {
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for id in [
        "",
        " \t\n\r",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{85}\u{a0}",
        ".",
        "..",
    ] {
        let mut future = Box::pin(c.request_image_delete(id));
        let std::task::Poll::Ready(Err(e)) = std::future::Future::poll(future.as_mut(), &mut cx)
        else {
            panic!("invalid reference did not fail on first poll");
        };
        assert_eq!(e, Error::InvalidConfig);
        sanitized(&e, &url, &[]);
    }
    for invalid in [config(&url, ""), config("not-a-url-delete-secret", KEY)] {
        let e = DaytonaClient::new(invalid).unwrap_err();
        assert_eq!(e, Error::InvalidConfig);
        sanitized(&e, &url, &["not-a-url-delete-secret"]);
    }
    let e = c.get_image("search").await.unwrap_err();
    assert_eq!(e, Error::InvalidConfig);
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
        (200, "", b"\xffdelete-body-secret".as_slice()),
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
        b"{delete-body-secret",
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
                    no_extra(&l).await;
                });
                let c = DaytonaClient::build(config(&url, KEY), WAIT, 1).unwrap();
                let mut task = tokio::spawn(async move { c.request_image_delete(REFERENCE).await });
                timeout(WAIT, ready_rx.recv()).await.unwrap().unwrap();
                assert!(timeout(Duration::from_millis(30), &mut task).await.is_err());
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
            Duration::from_millis(500),
            c.request_image_delete(REFERENCE),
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
    for mode in ["cancel", "request-timeout", "body-timeout"] {
        let (l, url) = listener().await;
        let (sent, received) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            assert!(request(&mut s)
                .await
                .starts_with("DELETE /images/delete-reference-secret HTTP/1.1\r\n"));
            if mode == "body-timeout" {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n\"delete-body-secret").await.unwrap();
            }
            sent.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        let mut c = DaytonaClient::build(config(&url, KEY), Duration::from_millis(800), 1).unwrap();
        let (body_tx, mut body_rx) = tokio::sync::mpsc::unbounded_channel();
        c.image_ack_observer = Some(body_tx);
        let task = tokio::spawn(async move { c.request_image_delete(REFERENCE).await });
        timeout(WAIT, received).await.unwrap().unwrap();
        if mode == "body-timeout" {
            assert!(timeout(WAIT, body_rx.recv()).await.unwrap().unwrap() >= BODY.len());
        }
        if mode == "cancel" {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let e = timeout(WAIT, task).await.unwrap().unwrap().unwrap_err();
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
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            if partial {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\ndelete-body-secret")
                    .await
                    .unwrap();
            }
            drop(s);
            no_extra(&l).await;
        });
        let c = DaytonaClient::build(config(&url, KEY), WAIT, 1).unwrap();
        let e = c.request_image_delete(REFERENCE).await.unwrap_err();
        assert_eq!(e, Error::Transport);
        sanitized(&e, &url, &[]);
        server.await.unwrap();
    }
}
