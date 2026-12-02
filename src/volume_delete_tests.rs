//! Public-API tests against synthetic loopback peers; acknowledgements prove no remote effect.
use super::*;
use std::{future::Future, io::Write, task::Poll};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "secret-delete-key";
const REFERENCE: &str = "secret-delete-reference";
const BODY_SECRET: &str = "secret-delete-body";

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
    assert!(timeout(Duration::from_millis(40), l.accept())
        .await
        .is_err());
}
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        assert!(bytes.len() < 16384);
        if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            assert_eq!(bytes.len(), i + 4, "unexpected DELETE body");
            let headers = String::from_utf8(bytes).unwrap();
            let lower = headers.to_ascii_lowercase();
            assert!(!lower.contains("\r\ntransfer-encoding:"));
            for line in lower
                .lines()
                .filter(|line| line.starts_with("content-length:"))
            {
                assert_eq!(line.split_once(':').unwrap().1.trim(), "0");
            }
            return headers;
        }
    }
}
async fn peer_closed(s: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(Duration::from_secs(3), s.read(&mut b))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected peer close, got {other:?}"),
    }
}
fn safe(err: &Error, url: &str) {
    for text in [format!("{err}"), format!("{err:?}")] {
        for secret in [KEY, REFERENCE, BODY_SECRET, url] {
            assert!(!text.contains(secret), "sensitive value in error: {text}");
        }
    }
}
async fn call(c: &DaytonaClient, id_only: bool, reference: &str) -> Result<(), Error> {
    if id_only {
        c.request_volume_delete_by_id(reference).await
    } else {
        c.request_volume_delete(reference).await
    }
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}
async fn one(id_only: bool, wire: Vec<u8>, cap: usize) -> Result<(), Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let h = request(&mut s).await;
        let query = if id_only { "?id_only=true" } else { "" };
        assert!(h.starts_with(&format!("DELETE /volumes/{REFERENCE}{query} HTTP/1.1\r\n")));
        let _ = s.write_all(&wire).await;
        no_extra(&l).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), cap).unwrap();
    let result = call(&client, id_only, REFERENCE).await;
    if let Err(e) = &result {
        safe(e, &url);
    }
    server.await.unwrap();
    result
}

#[tokio::test]
async fn exact_opaque_paths_headers_and_independent_clients() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), "secret-key-one")).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "secret-key-two")).unwrap();
    let s1 = tokio::spawn(async move {
        let mut seen = Vec::new();
        for _ in 0..5 {
            let (mut s, _) = l1.accept().await.unwrap();
            seen.push(request(&mut s).await);
            s.write_all(&response(204, "", b"")).await.unwrap();
        }
        no_extra(&l1).await;
        seen
    });
    let s2 = tokio::spawn(async move {
        let (mut s, _) = l2.accept().await.unwrap();
        let h = request(&mut s).await;
        s.write_all(&response(204, "", b"")).await.unwrap();
        no_extra(&l2).await;
        h
    });
    let opaque = " /%+?#雪\u{1} ";
    let (a, b) = tokio::join!(
        c1.request_volume_delete(opaque),
        c2.request_volume_delete_by_id(opaque)
    );
    a.unwrap();
    b.unwrap();
    for name in ["search", "not-a-uuid", ".a", "..."] {
        c1.request_volume_delete_by_id(name).await.unwrap();
    }
    let h1 = s1.await.unwrap();
    let h2 = s2.await.unwrap();
    let encoded = "%20%2F%25%2B%3F%23%E9%9B%AA%01%20";
    assert!(h1[0].starts_with(&format!("DELETE /prefix/volumes/{encoded} HTTP/1.1\r\n")));
    for (h, name) in h1[1..].iter().zip(["search", "not-a-uuid", ".a", "..."]) {
        assert!(h.starts_with(&format!(
            "DELETE /prefix/volumes/{name}?id_only=true HTTP/1.1\r\n"
        )));
    }
    assert!(h2.starts_with(&format!(
        "DELETE /other/volumes/{encoded}?id_only=true HTTP/1.1\r\n"
    )));
    for (h, key, other) in h1
        .iter()
        .map(|h| (h, "secret-key-one", "secret-key-two"))
        .chain(std::iter::once((&h2, "secret-key-two", "secret-key-one")))
    {
        let lower = h.to_ascii_lowercase();
        for expected in [
            format!("authorization: bearer {key}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(
                lower.contains(&format!("\r\n{expected}\r\n")),
                "missing {expected}"
            );
        }
        assert!(!lower.contains(other));
    }
}

#[tokio::test]
async fn invalid_references_fail_on_first_poll_without_io() {
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    for id_only in [false, true] {
        for reference in [
            "",
            " \t\r\n",
            "\u{1c}",
            "\u{1d}",
            "\u{1e}",
            "\u{1f}",
            "\u{a0}\u{2003}",
            ".",
            "..",
        ] {
            let mut future = Box::pin(call(&c, id_only, reference));
            let result = std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
                Poll::Ready(r) => Poll::Ready(r),
                Poll::Pending => panic!("invalid reference must fail on first poll"),
            })
            .await;
            let e = result.unwrap_err();
            assert_eq!(e, Error::InvalidConfig);
            safe(&e, &url);
        }
    }
    no_extra(&l).await;
}

#[tokio::test]
async fn acknowledgement_json_media_and_encoding() {
    for id_only in [false, true] {
        for (status, headers, body) in [
            (204, "", &b""[..]),
            (202, "Content-Type: application/json\r\n", &br#"{"id":"operation","status":"pending"}"#[..]),
            (200, "Content-Type: Application/Problem+JSON; charset=bad\r\n", &b"[true,null,42]"[..]),
            (201, "Content-Type: application/json\r\n", &b""[..]),
            (206, "", &b"\xffnot-json"[..]),
            (200, "Content-Type: text/plain\r\nContent-Type: application/json\r\n", &b"not-json"[..]),
            (200, "Content-Type: application/json+\r\n", &b"not-json"[..]),
            (200, "Content-Type: application/json\r\nContent-Encoding: IdEnTiTy\r\nContent-Encoding: identity\r\n", &b"null"[..]),
        ] {
            assert_eq!(one(id_only, response(status, headers, body), 1).await, Ok(()));
        }
        let nested = format!("{}0{}", "[".repeat(129), "]".repeat(129));
        for body in [
            b"\xff".to_vec(),
            b"{broken".to_vec(),
            b"null true".to_vec(),
            br#"{"x":{"a":1,"a":2}}"#.to_vec(),
            nested.into_bytes(),
            b"1e9999".to_vec(),
            BODY_SECRET.as_bytes().to_vec(),
        ] {
            assert_eq!(
                one(
                    id_only,
                    response(
                        202,
                        "Content-Type: application/json; ignored=yes\r\n",
                        &body
                    ),
                    1
                )
                .await,
                Err(Error::InvalidResponse)
            );
        }
        for headers in [
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            "Content-Type: application/vnd.foo+json\r\n",
        ] {
            assert_eq!(
                one(id_only, response(200, headers, b"not-json"), 1).await,
                Err(Error::InvalidResponse)
            );
        }
        // Use an actual gzip stream, not just a compression label.
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(BODY_SECRET.as_bytes()).unwrap();
        let compressed = encoder.finish().unwrap();
        assert_eq!(
            one(
                id_only,
                response(200, "Content-Encoding: gzip\r\n", &compressed),
                1
            )
            .await,
            Err(Error::InvalidResponse)
        );
        let mut non_utf8_type = b"HTTP/1.1 200 OK\r\nContent-Type: ".to_vec();
        non_utf8_type
            .extend_from_slice(b"\xff\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnot-json");
        assert_eq!(one(id_only, non_utf8_type, 1).await, Ok(()));
        for encoding in [
            "identity, identity",
            "gzip",
            "identity\r\nContent-Encoding: gzip",
        ] {
            let headers = format!("Content-Encoding: {encoding}\r\n");
            assert_eq!(
                one(id_only, response(202, &headers, b"\x1f\x8b\x08\x00"), 1).await,
                Err(Error::InvalidResponse)
            );
        }
    }
}

#[tokio::test]
async fn actual_streamed_ack_cap_is_inclusive_and_independent_of_max_body() {
    for id_only in [false, true] {
        for json in [false, true] {
            for size in [65_536usize, 65_537] {
                let (l, url) = listener().await;
                let server = tokio::spawn(async move {
                    let (mut s, _) = l.accept().await.unwrap();
                    request(&mut s).await;
                    let media = if json {
                        "Content-Type: application/json\r\n"
                    } else {
                        "Content-Type: application/octet-stream\r\n"
                    };
                    s.write_all(format!("HTTP/1.1 200 OK\r\n{media}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    let mut bytes = vec![b' '; size];
                    if json {
                        bytes[0] = b'0';
                    } else {
                        bytes[0] = 0xff;
                    }
                    for chunk in bytes.chunks(4096) {
                        if s.write_all(format!("{:X}\r\n", chunk.len()).as_bytes())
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
                    no_extra(&l).await;
                });
                let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 1).unwrap();
                let result = call(&c, id_only, REFERENCE).await;
                if size == 65_536 {
                    assert_eq!(result, Ok(()));
                } else {
                    let e = result.unwrap_err();
                    assert_eq!(e, Error::ResponseTooLarge);
                    safe(&e, &url);
                }
                server.await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn errors_are_status_first_even_when_body_stalls_and_no_followup_occurs() {
    for id_only in [false, true] {
        for status in [400, 404, 409, 502] {
            let (l, url) = listener().await;
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                request(&mut s).await;
                s.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 1000\r\n\r\n{BODY_SECRET}").as_bytes()).await.unwrap();
                peer_closed(&mut s).await;
                no_extra(&l).await;
            });
            let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 1).unwrap();
            let e = timeout(Duration::from_millis(750), call(&c, id_only, REFERENCE))
                .await
                .expect("status waited for stalled body")
                .unwrap_err();
            assert_eq!(e, Error::HttpStatus { status });
            safe(&e, &url);
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn redirects_are_not_followed() {
    for id_only in [false, true] {
        let (source, url) = listener().await;
        let (target, target_url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = source.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&response(
                302,
                &format!("Location: {target_url}/secret-redirect\r\n"),
                b"secret-delete-body",
            ))
            .await
            .unwrap();
            no_extra(&source).await;
            no_extra(&target).await;
        });
        let c = DaytonaClient::new(config(&url, KEY)).unwrap();
        let e = call(&c, id_only, REFERENCE).await.unwrap_err();
        assert_eq!(e, Error::HttpStatus { status: 302 });
        safe(&e, &url);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn request_and_body_deadlines_and_inflight_cancellation_close_peer() {
    for id_only in [false, true] {
        for body_started in [false, true] {
            let (l, url) = listener().await;
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                request(&mut s).await;
                if body_started {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
                }
                peer_closed(&mut s).await;
                no_extra(&l).await;
            });
            let c = DaytonaClient::build(config(&url, KEY), Duration::from_millis(150), 1).unwrap();
            let e = timeout(Duration::from_secs(3), call(&c, id_only, REFERENCE))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(e, Error::Timeout);
            safe(&e, &url);
            server.await.unwrap();
        }
        let (l, url) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            tx.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 1).unwrap();
        let task = tokio::spawn(async move { call(&c, id_only, REFERENCE).await });
        timeout(Duration::from_secs(3), rx).await.unwrap().unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        server.await.unwrap();
    }
}

#[tokio::test]
async fn transport_error_is_sanitized() {
    let (l, url) = listener().await;
    drop(l);
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(1), 1).unwrap();
    for id_only in [false, true] {
        let e = call(&c, id_only, REFERENCE).await.unwrap_err();
        assert_eq!(e, Error::Transport);
        safe(&e, &url);
    }
}
