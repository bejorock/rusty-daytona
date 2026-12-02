use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
fn client(url: &str, key: &str, t: Duration, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(url.into()),
        },
        t,
        cap,
    )
    .unwrap()
}
async fn request(s: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut b = [0; 2048];
    loop {
        let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&b[..n]);
        if bytes.windows(4).any(|v| v == b"\r\n\r\n") {
            return bytes;
        }
    }
}
async fn no_more(l: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), l.accept())
        .await
        .is_err());
}
fn response(headers: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}
async fn run(reply: Vec<u8>, cap: usize, max: usize) -> Result<SandboxEntrypointLogs, Error> {
    let (l, url) = listener().await;
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(&reply).await.unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        no_more(&l).await;
    });
    let c = client(&url, "secret-key", WATCH, cap);
    let result = timeout(WATCH, c.get_sandbox_entrypoint_logs("secret-id", max))
        .await
        .unwrap();
    if let Err(e) = &result {
        for s in [e.to_string(), format!("{e:?}")] {
            for secret in ["secret-key", "secret-id", "secret-body", &url] {
                assert!(!s.contains(secret));
            }
        }
    }
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}
#[tokio::test]
async fn wire_validation_isolation_and_redaction() {
    let (l1, url1) = listener().await;
    let (l2, url2) = listener().await;
    let c1 = client(&format!("{url1}/prefix/"), "key-one", WATCH, 100);
    let c2 = client(&url2, "key-two", WATCH, 100);
    for id in ["", " \u{1c}\u{1f}\u{85}", ".", ".."] {
        assert!(matches!(
            c1.get_sandbox_entrypoint_logs(id, 0).await,
            Err(Error::InvalidSandboxId)
        ));
    }
    for n in [0, 1_048_577] {
        assert!(matches!(
            c1.get_sandbox_entrypoint_logs("id", n).await,
            Err(Error::InvalidConfig)
        ));
    }
    no_more(&l1).await;
    let (release1, released1) = oneshot::channel();
    let (release2, released2) = oneshot::channel();
    let t1 = tokio::spawn(async move {
        let mut requests = Vec::new();
        for body in [&b"secret-text"[..], &b""[..]] {
            let (mut s, _) = timeout(WATCH, l1.accept()).await.unwrap().unwrap();
            requests.push(request(&mut s).await);
            s.write_all(&response("Content-Type: text/plain\r\n", body))
                .await
                .unwrap();
        }
        timeout(WATCH, released1).await.unwrap().unwrap();
        no_more(&l1).await;
        requests
    });
    let t2 = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l2.accept()).await.unwrap().unwrap();
        let r = request(&mut s).await;
        s.write_all(&response("Content-Type: text/plain\r\n", b"x"))
            .await
            .unwrap();
        timeout(WATCH, released2).await.unwrap().unwrap();
        no_more(&l2).await;
        r
    });
    let a = c1
        .get_sandbox_entrypoint_logs(" a/%?#雪 ", 1_048_576)
        .await
        .unwrap();
    let b = c1
        .clone()
        .get_sandbox_entrypoint_logs("id", 1)
        .await
        .unwrap();
    assert_eq!(a.expose_text(), "secret-text");
    assert_eq!(b.expose_text(), "");
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert!(!format!("{a:?}").contains("secret-text"));
    assert_eq!(
        c2.get_sandbox_entrypoint_logs("id", 1)
            .await
            .unwrap()
            .expose_text(),
        "x"
    );
    release1.send(()).unwrap();
    release2.send(()).unwrap();
    let r = timeout(WATCH, t1).await.unwrap().unwrap();
    let first = String::from_utf8(r[0].clone()).unwrap();
    assert!(
        first.starts_with("GET /prefix/sandboxes/%20a%2F%25%3F%23%E9%9B%AA%20/logs HTTP/1.1\r\n")
    );
    assert!(first.ends_with("\r\n\r\n"));
    let lower = first.to_ascii_lowercase();
    for h in [
        "authorization: bearer key-one".to_owned(),
        "accept: text/plain".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.lines().any(|x| x == h), "{h}");
    }
    assert_eq!(
        lower.lines().filter(|x| x.starts_with("accept:")).count(),
        1
    );
    assert!(!lower.contains("content-type:") && !lower.contains("toolbox"));
    assert!(String::from_utf8(r[1].clone())
        .unwrap()
        .to_ascii_lowercase()
        .contains("authorization: bearer key-one"));
    let other = String::from_utf8(timeout(WATCH, t2).await.unwrap().unwrap())
        .unwrap()
        .to_ascii_lowercase();
    assert!(other.contains("authorization: bearer key-two"));
    assert!(!other.contains("key-one"));
}
#[tokio::test]
async fn media_and_encoding() {
    for typ in [
        "text/plain",
        "TeXt/PlAiN",
        "  text/plain \t",
        "text/plain; charset=utf-8",
        "text/plain;charset=unknown",
        "text/plain;a=\"\"",
        "text/plain;x=\"a\\\"b\\\\c\"; y=z;x=other",
    ] {
        let h = format!("Content-Type: {typ}\r\n");
        assert_eq!(
            run(response(&h, b"\xff"), 10, 10)
                .await
                .unwrap()
                .expose_text(),
            "�",
            "{typ}"
        );
    }
    for h in [
        "",
        "Content-Type: text/plain\r\nContent-Type: text/plain\r\n",
        "Content-Type: text/plain, text/plain\r\n",
        "Content-Type: application/json\r\n",
        "Content-Type: application/problem+json\r\n",
        "Content-Type: text/plainx\r\n",
        "Content-Type: text /plain\r\n",
        "Content-Type: text/ plain\r\n",
        "Content-Type: text/plain; a =b\r\n",
        "Content-Type: text/plain; a= b\r\n",
        "Content-Type: text/plain;a=\r\n",
        "Content-Type: text/plain;a\r\n",
        "Content-Type: text/plain;\r\n",
        "Content-Type: text/plain;a=\"bad\r\n",
        "Content-Type: text/plain;a=\"bad\\\r\n",
        "Content-Type: text/plain junk\r\n",
    ] {
        assert!(
            matches!(
                run(response(h, b"ok"), 10, 10).await,
                Err(Error::InvalidResponse)
            ),
            "{h:?}"
        );
    }
    // Hyper rejects DEL before the SDK receives response metadata. Test
    // the HTTP boundary and the local media grammar independently.
    assert!(matches!(
        run(
            response("Content-Type: text/plain;a=\"x\u{7f}y\"\r\n", b"ok"),
            10,
            10
        )
        .await,
        Err(Error::Transport)
    ));
    assert!(valid_text_type(b"text/plain;a=\"xy\""));
    assert!(!valid_text_type(b"text/plain;a=\"x\x7fy\""));
    assert!(!valid_text_type(b"text/plain;a=\"x\x01y\""));

    for h in [
        "Content-Encoding: identity\r\n",
        "Content-Encoding: IdEnTiTy\r\n",
    ] {
        assert!(run(
            response(&format!("Content-Type: text/plain\r\n{h}"), b"ok"),
            10,
            10
        )
        .await
        .is_ok());
    }
    let gzip = [
        0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 203, 200, 4, 0, 172, 42, 147, 216, 2, 0, 0, 0,
    ];
    for h in [
        "Content-Encoding: identity\r\nContent-Encoding: identity\r\n",
        "Content-Encoding: identity, identity\r\n",
        "Content-Encoding: gzip\r\n",
        "Content-Encoding: gzip, identity\r\n",
    ] {
        assert!(
            matches!(
                run(
                    response(&format!("Content-Type: text/plain\r\n{h}"), &gzip),
                    100,
                    100
                )
                .await,
                Err(Error::InvalidResponse)
            ),
            "{h}"
        );
    }
}
async fn chunks(
    parts: Vec<Vec<u8>>,
    cap: usize,
    max: usize,
) -> Result<SandboxEntrypointLogs, Error> {
    let (l, url) = listener().await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut c = client(&url, "key", WATCH, cap);
    c.test_body_chunk_observer = Some(tx);
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
        for part in parts {
            s.write_all(format!("{:x}\r\n", part.len()).as_bytes())
                .await
                .unwrap();
            s.write_all(&part).await.unwrap();
            s.write_all(b"\r\n").await.unwrap();
            timeout(WATCH, rx.recv()).await.unwrap().unwrap();
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
        timeout(WATCH, released).await.unwrap().unwrap();
        no_more(&l).await;
    });
    let result = timeout(WATCH, c.get_sandbox_entrypoint_logs("id", max))
        .await
        .unwrap();
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}
#[tokio::test]
async fn raw_and_limits() {
    assert_eq!(
        run(response("Content-Type: text/plain\r\n", b""), 10, 1)
            .await
            .unwrap()
            .expose_text(),
        ""
    );
    let data = b"\xef\xbb\xbfhello\0\r\n";
    assert_eq!(
        run(response("Content-Type: text/plain\r\n", data), 100, 100)
            .await
            .unwrap()
            .expose_text(),
        std::str::from_utf8(data).unwrap()
    );
    let parts = vec![
        vec![0xe2],
        vec![0x82],
        vec![0xac, 0xff, 0xe2],
        vec![0x28, 0xa1, 0xf0, 0x9f],
    ];
    let expected = parts.concat();
    assert_eq!(
        chunks(parts, 100, 100).await.unwrap().expose_text(),
        String::from_utf8_lossy(&expected)
    );
    assert_eq!(
        chunks(vec![b"ab".to_vec(), b"cd".to_vec()], 4, 4)
            .await
            .unwrap()
            .expose_text(),
        "abcd"
    );
    assert!(matches!(
        chunks(vec![b"ab".to_vec(), b"cde".to_vec()], 10, 4).await,
        Err(Error::ResponseTooLarge)
    ));
    assert!(matches!(
        chunks(vec![b"ab".to_vec(), b"cd".to_vec()], 3, 10).await,
        Err(Error::ResponseTooLarge)
    ));
    let big = vec![b'x'; 1_048_576];
    assert_eq!(
        run(
            response("Content-Type: text/plain\r\n", &big),
            1_048_577,
            1_048_576
        )
        .await
        .unwrap()
        .expose_text()
        .len(),
        1_048_576
    );
    let mut big = big;
    big.push(b'x');
    assert!(matches!(
        run(
            response("Content-Type: text/plain\r\n", &big),
            1_048_577,
            1_048_576
        )
        .await,
        Err(Error::ResponseTooLarge)
    ));
}
#[tokio::test]
async fn status_and_headers_do_not_wait_for_body() {
    let (target, target_url) = listener().await;
    for status in [302, 401, 403, 404, 418, 502] {
        let (l, url) = listener().await;
        let (release, done) = oneshot::channel();
        let redirect = target_url.clone();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {redirect}/stolen\r\nContent-Type: wrong/type\r\nContent-Encoding: gzip\r\nContent-Length: 100\r\n\r\n").as_bytes()).await.unwrap();
            timeout(WATCH, done).await.unwrap().unwrap();
            no_more(&l).await;
        });
        let c = client(&url, "key", WATCH, 100);
        assert!(
            matches!(timeout(Duration::from_secs(2), c.get_sandbox_entrypoint_logs("id", 2)).await.unwrap(), Err(Error::HttpStatus { status: s }) if s == status)
        );
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
    no_more(&target).await;
    for headers in [
        "Content-Type: application/json\r\n",
        "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
    ] {
        let (l, url) = listener().await;
        let (release, done) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(
                format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 100\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            timeout(WATCH, done).await.unwrap().unwrap();
            no_more(&l).await;
        });
        let c = client(&url, "key", WATCH, 100);
        assert!(matches!(
            timeout(
                Duration::from_secs(2),
                c.get_sandbox_entrypoint_logs("id", 2)
            )
            .await
            .unwrap(),
            Err(Error::InvalidResponse)
        ));
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
#[tokio::test]
async fn transport_and_timeouts() {
    let status_reply = b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nsecret-body".to_vec();
    assert!(matches!(
        run(status_reply, 100, 100).await,
        Err(Error::HttpStatus { status: 403 })
    ));
    let (l, url) = listener().await;
    drop(l);
    assert!(matches!(
        client(&url, "key", WATCH, 10)
            .get_sandbox_entrypoint_logs("id", 10)
            .await,
        Err(Error::Transport)
    ));
    let (l, url) = listener().await;
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\npartial",
        )
        .await
        .unwrap();
        drop(s);
        timeout(WATCH, released).await.unwrap().unwrap();
        no_more(&l).await;
    });
    assert!(matches!(
        client(&url, "key", WATCH, 100)
            .get_sandbox_entrypoint_logs("id", 100)
            .await,
        Err(Error::Transport)
    ));
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    for body in [false, true] {
        let (l, url) = listener().await;
        let (observed, mut chunks) = mpsc::unbounded_channel();
        let mut c = client(&url, "key", Duration::from_millis(700), 100);
        c.test_body_chunk_observer = Some(observed);
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            if body {
                s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\nx",
                )
                .await
                .unwrap();
                timeout(WATCH, chunks.recv()).await.unwrap().unwrap();
            }
            let mut b = [0];
            let _ = timeout(WATCH, s.read(&mut b)).await.unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            no_more(&l).await;
        });
        assert!(matches!(
            timeout(WATCH, c.get_sandbox_entrypoint_logs("id", 100))
                .await
                .unwrap(),
            Err(Error::Timeout)
        ));
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
#[tokio::test]
async fn cancellation_closes_request_and_observed_body() {
    for body in [false, true] {
        let (l, url) = listener().await;
        let (seen, ready) = oneshot::channel();
        let (observed, mut chunks) = mpsc::unbounded_channel();
        let mut c = client(&url, "key", WATCH, 100);
        c.test_body_chunk_observer = Some(observed);
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            if body {
                s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\nx",
                )
                .await
                .unwrap();
                timeout(WATCH, chunks.recv()).await.unwrap().unwrap();
            }
            seen.send(()).unwrap();
            let mut b = [0];
            match timeout(WATCH, s.read(&mut b)).await.unwrap() {
                Ok(0) => {}
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
                other => panic!("unexpected peer closure result: {other:?}"),
            }
            timeout(WATCH, released).await.unwrap().unwrap();
            no_more(&l).await;
        });
        let operation = tokio::spawn(async move { c.get_sandbox_entrypoint_logs("id", 100).await });
        timeout(WATCH, ready).await.unwrap().unwrap();
        operation.abort();
        assert!(operation.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
