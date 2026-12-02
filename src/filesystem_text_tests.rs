use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let u = format!("http://{}/base", l.local_addr().unwrap());
    (l, u)
}
fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "secret-token".into(),
        expires_at: "expiry".into(),
    }
}
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..p]).unwrap();
            let len = h
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find_map(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= p + 4 + len {
                return (h.into(), data[p + 4..p + 4 + len].to_vec());
            }
        }
    }
}
fn header<'a>(h: &'a str, name: &str) -> &'a str {
    h.lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
        .unwrap()
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}
async fn exchange(
    response: Vec<u8>,
    write: Option<(&str, &str)>,
    cap: usize,
) -> (Result<Option<FileText>, Error>, String, Vec<u8>) {
    let (l, u) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&response).await.unwrap();
        assert!(timeout(Duration::from_millis(20), l.accept())
            .await
            .is_err());
        req
    });
    let f = fs(u);
    let result = if let Some((p, c)) = write {
        f.write_text(p, c).await.map(|()| None)
    } else {
        f.read_text("/a 雪", cap).await.map(Some)
    };
    let (h, b) = task.await.unwrap();
    (result, h, b)
}
fn multipart<'a>(h: &str, b: &'a [u8]) -> (String, String, &'a [u8]) {
    let boundary = header(h, "content-type")
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap();
    let data = b
        .strip_prefix(format!("--{boundary}\r\n").as_bytes())
        .unwrap();
    let p = data.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = std::str::from_utf8(&data[..p]).unwrap();
    assert_eq!(headers.lines().count(), 2);
    let name = header(headers, "content-disposition")
        .strip_prefix("form-data; name=\"file\"; filename=\"")
        .unwrap()
        .strip_suffix('"')
        .unwrap()
        .to_owned();
    let mime = header(headers, "content-type").to_owned();
    let content = &data[p + 4..];
    let end = format!("\r\n--{boundary}--\r\n");
    let content = content.strip_suffix(end.as_bytes()).unwrap();
    assert!(!content
        .windows(boundary.len() + 4)
        .any(|w| w == format!("\r\n--{boundary}").as_bytes()));
    (name, mime, content)
}
#[tokio::test]
async fn exact_reads_and_redaction() {
    for text in ["", "ASCII", "雪😀e\u{301}", "\u{feff}a\r\n\0"] {
        let (r, h, b) = exchange(
            response(
                200,
                "Content-Type: application/octet-stream\r\n",
                text.as_bytes(),
            ),
            None,
            1024,
        )
        .await;
        let t = r.unwrap().unwrap();
        assert_eq!(t.expose_text(), text);
        assert_eq!(format!("{t:?}"), "FileText([REDACTED])");
        assert!(b.is_empty());
        assert!(h.starts_with("GET /base/files/download?path=%2Fa%20%E9%9B%AA HTTP/1.1"));
        assert_eq!(header(&h, "authorization"), "Bearer secret-token");
        assert_eq!(header(&h, "accept"), "application/octet-stream");
        assert_eq!(header(&h, "accept-encoding"), "identity");
        assert_eq!(header(&h, "x-daytona-source"), "sdk-rust");
    }
    for bytes in [
        &b"\xe2\x82"[..],
        &b"\xc0\xaf"[..],
        &b"\xed\xa0\x80"[..],
        &b"private-bytes\xff"[..],
    ] {
        let (r, _, _) = exchange(
            response(200, "Content-Type: application/octet-stream\r\n", bytes),
            None,
            1024,
        )
        .await;
        let e = r.unwrap_err();
        assert!(matches!(e, Error::InvalidResponse));
        let s = format!("{e:?} {e}");
        for secret in ["private-bytes", "secret-token", "/a"] {
            assert!(!s.contains(secret));
        }
    }
}
#[tokio::test]
async fn read_byte_caps_and_headers() {
    let text = format!("{}é", "a".repeat(1_048_574));
    let (r, _, _) = exchange(
        response(
            200,
            "Content-Type: application/octet-stream\r\n",
            text.as_bytes(),
        ),
        None,
        1_048_576,
    )
    .await;
    assert_eq!(r.unwrap().unwrap().expose_text(), text);
    let over = format!("{text}x");
    let (r, _, _) = exchange(
        response(
            200,
            "Content-Type: application/octet-stream\r\n",
            over.as_bytes(),
        ),
        None,
        1_048_576,
    )
    .await;
    assert!(matches!(r, Err(Error::ResponseTooLarge)));
    let (r, _, _) = exchange(
        response(
            200,
            "Content-Type: application/octet-stream\r\n",
            "é".as_bytes(),
        ),
        None,
        1,
    )
    .await;
    assert!(matches!(r, Err(Error::ResponseTooLarge)));
    for headers in [
        "Content-Type: text/plain\r\n",
        "Content-Type: application/octet-stream\r\nContent-Encoding: gzip\r\n",
    ] {
        let (r, _, _) = exchange(response(200, headers, b"hello"), None, 10).await;
        assert!(matches!(r, Err(Error::InvalidResponse)));
    }
}
#[tokio::test]
async fn exact_writes() {
    for (path, text, name, mime) in [
        ("/", "", "file", "application/octet-stream"),
        ("/x.txt", "雪😀\u{feff}\r\n\0\u{1b}", "x.txt", "text/plain"),
        (
            "/a\"\\.txt",
            "x\r\n--daytona-boundary-0\r\ny",
            "a%22\\\\.txt",
            "text/plain",
        ),
    ] {
        let (r, h, b) = exchange(response(204, "", b""), Some((path, text)), 0).await;
        r.unwrap();
        assert!(h.starts_with(&format!(
            "POST /base/files/upload?path={} HTTP/1.1",
            encode_sandbox_id(path)
        )));
        assert_eq!(header(&h, "authorization"), "Bearer secret-token");
        assert_eq!(header(&h, "accept-encoding"), "identity");
        let (n, m, p) = multipart(&h, &b);
        assert_eq!((n.as_str(), m.as_str(), p), (name, mime, text.as_bytes()));
    }
    let text = format!("{}é", "x".repeat(1_048_574));
    let (r, h, b) = exchange(response(200, "", b""), Some(("/big", &text)), 0).await;
    r.unwrap();
    assert_eq!(multipart(&h, &b).2, text.as_bytes());
}
fn assert_redacted(error: &Error, secrets: &[&str]) {
    for formatted in [format!("{error}"), format!("{error:?}")] {
        for secret in secrets {
            assert!(
                !formatted.contains(secret),
                "error exposed a sensitive marker"
            );
        }
    }
}

#[tokio::test]
async fn validation_no_io_and_ack() {
    let (l, u) = listener().await;
    let f = fs(u);
    let large = format!("{}é", "x".repeat(1_048_575));
    for (p, c) in [
        ("bad-path-marker", 0),
        ("/valid-path-marker", 0),
        ("/valid-path-marker", 1_048_577),
    ] {
        let e = f.read_text(p, c).await.unwrap_err();
        assert!(matches!(e, Error::InvalidConfig));
        assert_redacted(&e, &[p, "secret-token", &f.endpoint]);
    }
    let large = format!("content-marker{large}");
    for p in ["bad-path-marker", "/valid-path-marker"] {
        let e = f.write_text(p, &large).await.unwrap_err();
        assert!(matches!(e, Error::InvalidConfig));
        assert_redacted(&e, &[p, "content-marker", "secret-token", &f.endpoint]);
    }
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
    for (status, headers, body, expected_status) in [
        (200, "Content-Type: application/json\r\n", &b"{"[..], false),
        (403, "Content-Type: application/json\r\n", &b"{"[..], true),
    ] {
        let (r, _, _) = exchange(
            response(status, headers, body),
            Some(("/path", "secret-content")),
            0,
        )
        .await;
        let e = r.unwrap_err();
        if expected_status {
            assert!(matches!(e, Error::HttpStatus { status: 403 }));
        } else {
            assert!(matches!(e, Error::InvalidResponse));
        }
        let s = format!("{e:?} {e}");
        assert!(!s.contains("secret"));
        assert!(!s.contains("/path"));
    }
}

#[tokio::test]
async fn actual_prepared_isolation_for_both_text_methods() {
    let (platform, platform_url) = listener().await;
    let (one, one_url) = listener().await;
    let (two, two_url) = listener().await;
    let p = tokio::spawn(async move {
        let detail = |url: &str| serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url});
        let token = |secret: &str, op: &str| serde_json::json!({"access_token":secret,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":[op],"ports":[]});
        for value in [
            detail(&one_url),
            token("exec-secret", "toolbox:exec"),
            detail(&one_url),
            token("fs-one", "toolbox:fs"),
            detail(&two_url),
            token("fs-two", "toolbox:fs"),
        ] {
            let (mut s, _) = platform.accept().await.unwrap();
            let (h, _) = request(&mut s).await;
            assert_eq!(header(&h, "authorization"), "Bearer platform-secret");
            s.write_all(&response(
                200,
                "Content-Type: application/json\r\n",
                value.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        assert!(timeout(Duration::from_millis(250), platform.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let _exec = client.prepare_toolbox("id").await.unwrap();
    let a = client.prepare_filesystem("id").await.unwrap();
    let b = client.prepare_filesystem("id").await.unwrap();
    let serve = |l: TcpListener, token: &'static str, other: &'static str| {
        tokio::spawn(async move {
            for method in ["GET", "POST"] {
                let (mut s, _) = l.accept().await.unwrap();
                let (h, body) = request(&mut s).await;
                let route = if method == "GET" {
                    "download"
                } else {
                    "upload"
                };
                assert!(h.starts_with(&format!(
                    "{method} /base/id/files/{route}?path=%2Fx HTTP/1.1"
                )));
                assert_eq!(header(&h, "authorization"), format!("Bearer {token}"));
                for x in [other, "platform-secret", "exec-secret"] {
                    assert!(!h.contains(x));
                }
                if method == "POST" {
                    assert_eq!(multipart(&h, &body).2, b"hello");
                }
                let headers = if method == "GET" {
                    "Content-Type: application/octet-stream\r\n"
                } else {
                    ""
                };
                s.write_all(&response(200, headers, b"hello"))
                    .await
                    .unwrap();
            }
            assert!(timeout(Duration::from_millis(150), l.accept())
                .await
                .is_err());
        })
    };
    let t1 = serve(one, "fs-one", "fs-two");
    let t2 = serve(two, "fs-two", "fs-one");
    for f in [&a, &b] {
        assert_eq!(f.read_text("/x", 10).await.unwrap().expose_text(), "hello");
        f.write_text("/x", "hello").await.unwrap();
    }
    t1.await.unwrap();
    t2.await.unwrap();
    p.await.unwrap();
}

#[tokio::test]
async fn cancellation_and_timeout_after_observed_request() {
    for write in [false, true] {
        for cancel in [false, true] {
            let (l, u) = listener().await;
            let f = fs(u);
            let (tx, rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let (h, _) = request(&mut s).await;
                assert!(h.starts_with(if write {
                    "POST /base/files/upload?"
                } else {
                    "GET /base/files/download?"
                }));
                tx.send(()).unwrap();
                assert!(timeout(Duration::from_millis(180), l.accept())
                    .await
                    .is_err());
            });
            let call = tokio::spawn(async move {
                if write {
                    if cancel {
                        f.write_text("/secret-path", "secret-content").await
                    } else {
                        f.write_text_inner(
                            "/secret-path",
                            "secret-content",
                            Duration::from_millis(90),
                        )
                        .await
                    }
                } else if cancel {
                    f.read_text("/secret-path", 100).await.map(|_| ())
                } else {
                    f.read_text_inner("/secret-path", 100, Duration::from_millis(90))
                        .await
                        .map(|_| ())
                }
            });
            rx.await.unwrap();
            if cancel {
                call.abort();
                assert!(call.await.unwrap_err().is_cancelled());
            } else {
                let e = call.await.unwrap().unwrap_err();
                assert!(matches!(e, Error::Timeout));
                assert!(!format!("{e:?} {e}").contains("secret"));
            }
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn streaming_caps_compression_and_first_poll() {
    use std::{future::Future, io::Write, task::Poll};
    let (l, u) = listener().await;
    let f = fs(u);
    let huge = "x".repeat(1_048_577);
    // Enable the thread-local trace only around a single manual poll; no await
    // can migrate the future while observation is enabled.
    for (path, cap, expected) in [
        ("bad-secret-path", 0, vec!["read path"]),
        ("/valid-secret-path", 0, vec!["read path", "read limit"]),
    ] {
        let mut read = Box::pin(f.read_text(path, cap));
        let (result, trace) = std::future::poll_fn(|cx| {
            filesystem::VALIDATION_TRACE.with(|t| *t.borrow_mut() = Some(Vec::new()));
            let result = read.as_mut().poll(cx);
            let trace = filesystem::VALIDATION_TRACE.with(|t| t.borrow_mut().take().unwrap());
            Poll::Ready((result, trace))
        })
        .await;
        let Poll::Ready(Err(e)) = result else {
            panic!("expected immediate invalid config")
        };
        assert!(matches!(e, Error::InvalidConfig));
        assert_eq!(trace, expected);
        assert_redacted(&e, &[path, "secret-token", &f.endpoint]);
    }
    for (path, expected) in [
        ("bad-secret-path", vec!["write path"]),
        ("/valid-secret-path", vec!["write path", "write limit"]),
    ] {
        let mut write = Box::pin(f.write_text(path, &huge));
        let (result, trace) = std::future::poll_fn(|cx| {
            filesystem::VALIDATION_TRACE.with(|t| *t.borrow_mut() = Some(Vec::new()));
            let result = write.as_mut().poll(cx);
            let trace = filesystem::VALIDATION_TRACE.with(|t| t.borrow_mut().take().unwrap());
            Poll::Ready((result, trace))
        })
        .await;
        let Poll::Ready(Err(e)) = result else {
            panic!("expected immediate invalid config")
        };
        assert!(matches!(e, Error::InvalidConfig));
        assert_eq!(trace, expected);
        assert_redacted(&e, &[path, "secret-token", &f.endpoint]);
    }
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(b"secret returned text").unwrap();
    let bytes = gzip.finish().unwrap();
    let (r, _, _) = exchange(
        response(
            200,
            "Content-Type: application/octet-stream\r\nContent-Encoding: gzip\r\n",
            &bytes,
        ),
        None,
        1000,
    )
    .await;
    assert!(matches!(r, Err(Error::InvalidResponse)));
    for (write, size) in [
        (false, 1_048_576),
        (false, 1_048_577),
        (true, 65_536),
        (true, 65_537),
    ] {
        let (l, u) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = request(&mut s).await;
            let ct = if write {
                "text/plain"
            } else {
                "application/octet-stream"
            };
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            let chunk = vec![b'x'; 4096];
            let mut left = size;
            while left > 0 {
                let n = left.min(chunk.len());
                if s.write_all(format!("{n:x}\r\n").as_bytes()).await.is_err() {
                    break;
                }
                if s.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                if s.write_all(b"\r\n").await.is_err() {
                    break;
                }
                left -= n;
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
            assert!(timeout(Duration::from_millis(20), l.accept())
                .await
                .is_err());
        });
        let f = fs(u);
        let result = if write {
            f.write_text("/x", "content").await
        } else {
            f.read_text("/x", 1_048_576).await.map(|_| ())
        };
        if size == if write { 65_536 } else { 1_048_576 } {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        server.await.unwrap();
    }
}
