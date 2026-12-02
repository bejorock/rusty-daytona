use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/base", l.local_addr().unwrap());
    (l, url)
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
            let len: usize = h
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find_map(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().unwrap())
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
    let mut out = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
async fn exchange(
    mode: usize,
    path: &str,
    content: &str,
    reply: Vec<u8>,
) -> (Result<(), Error>, String, Vec<u8>) {
    let (l, u) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let req = request(&mut s).await;
        let _ = s.write_all(&reply).await;
        assert!(timeout(Duration::from_millis(20), l.accept())
            .await
            .is_err());
        req
    });
    let f = fs(u);
    let r = match mode {
        0 => f.write_bytes(path, content.as_bytes()).await,
        1 => {
            f.write_bytes_with_atomic(path, content.as_bytes(), false)
                .await
        }
        2 => {
            f.write_bytes_with_atomic(path, content.as_bytes(), true)
                .await
        }
        3 => f.write_text(path, content).await,
        4 => f.write_text_with_atomic(path, content, false).await,
        _ => f.write_text_with_atomic(path, content, true).await,
    };
    let (h, b) = task.await.unwrap();
    (r, h, b)
}
fn part<'a>(h: &str, b: &'a [u8]) -> (String, String, &'a [u8]) {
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
        .to_string();
    let mime = header(headers, "content-type").to_string();
    let body = data[p + 4..]
        .strip_suffix(format!("\r\n--{boundary}--\r\n").as_bytes())
        .unwrap();
    assert!(!body
        .windows(boundary.len() + 4)
        .any(|w| w == format!("\r\n--{boundary}").as_bytes()));
    (name, mime, body)
}
#[tokio::test]
async fn six_wires_are_identical_except_atomic_query() {
    for (path, encoded, name, mime) in [
        ("/", "%2F", "file", "application/octet-stream"),
        (
            "/雪\"\\\r\n\0?#&.txt",
            "%2F%E9%9B%AA%22%5C%0D%0A%00%3F%23%26.txt",
            "雪%22\\\\%0D%0A%00?#&.txt",
            "text/plain",
        ),
    ] {
        let content = "\u{feff}雪😀\r\n\0\r\n--daytona-boundary-0\r\n";
        let mut baseline = None;
        for mode in 0..6 {
            let (r, h, b) = exchange(mode, path, content, response(204, "", b"")).await;
            r.unwrap();
            let target = format!(
                "POST /base/files/upload?path={}{} HTTP/1.1",
                encoded,
                if mode == 2 || mode == 5 {
                    "&atomic=true"
                } else {
                    ""
                }
            );
            assert_eq!(h.lines().next().unwrap(), target);
            assert_eq!(header(&h, "authorization"), "Bearer secret-token");
            assert_eq!(header(&h, "accept"), "application/json");
            assert_eq!(header(&h, "accept-encoding"), "identity");
            assert_eq!(header(&h, "x-daytona-source"), "sdk-rust");
            assert_eq!(
                header(&h, "x-daytona-sdk-version"),
                env!("CARGO_PKG_VERSION")
            );
            assert_eq!(
                header(&h, "user-agent"),
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION"))
            );
            let (n, m, p) = part(&h, &b);
            assert_eq!(
                (n.as_str(), m.as_str(), p),
                (name, mime, content.as_bytes())
            );
            let normalized = h
                .lines()
                .skip(1)
                .filter(|line| !line.to_ascii_lowercase().starts_with("host:"))
                .collect::<Vec<_>>()
                .join("\r\n");
            if let Some((old_headers, old_body)) = &baseline {
                assert_eq!((&normalized, &b), (old_headers, old_body));
            } else {
                baseline = Some((normalized, b));
            }
        }
    }
}
#[tokio::test]
async fn boundary_and_first_poll_validation() {
    use std::{future::Future, task::Poll};
    for mode in [2, 5] {
        for text in [String::new(), format!("{}é", "a".repeat(1_048_574))] {
            let (r, h, b) = exchange(mode, "/a.txt", &text, response(200, "", b"")).await;
            r.unwrap();
            assert_eq!(part(&h, &b).2, text.as_bytes());
        }
    }
    let (l, u) = listener().await;
    let f = fs(u);
    let huge = format!("{}é", "a".repeat(1_048_575));
    for atomic in [false, true] {
        for text in [false, true] {
            for (path, content, expected) in [
                ("bad", huge.as_str(), vec!["write path"]),
                ("bad", "ok", vec!["write path"]),
                ("/ok", huge.as_str(), vec!["write path", "write limit"]),
            ] {
                let mut future: std::pin::Pin<Box<dyn Future<Output = Result<(), Error>> + '_>> =
                    if text {
                        Box::pin(f.write_text_with_atomic(path, content, atomic))
                    } else {
                        Box::pin(f.write_bytes_with_atomic(path, content.as_bytes(), atomic))
                    };
                let (result, trace) = std::future::poll_fn(|cx| {
                    filesystem::VALIDATION_TRACE.with(|t| *t.borrow_mut() = Some(Vec::new()));
                    let r = future.as_mut().poll(cx);
                    let t = filesystem::VALIDATION_TRACE.with(|t| t.borrow_mut().take().unwrap());
                    Poll::Ready((r, t))
                })
                .await;
                let Poll::Ready(Err(e)) = result else {
                    panic!("expected first-poll validation error")
                };
                assert!(matches!(e, Error::InvalidConfig));
                for secret in [path, "secret-token", &f.endpoint] {
                    assert!(!format!("{e} {e:?}").contains(secret));
                }
                assert_eq!(trace, expected);
            }
        }
    }
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn errors_and_acknowledgements() {
    for mode in [2, 5] {
        for (status,headers,body,expected) in [
            (200,"Content-Type: application/json\r\n",&b""[..],0), (200,"Content-Type: application/json\r\n",&b"{\"x\":1}"[..],0),
            (200,"Content-Type: text/plain\r\n",&b"{bad"[..],0), (200,"Content-Type: application/problem+json\r\n",&b"{"[..],1),
            (200,"Content-Type: application/json\r\n",&b"{\"x\":1,\"x\":2}"[..],1), (200,"Content-Type: application/json\r\n",&b"{} {}"[..],1),
            (200,"Content-Encoding: gzip\r\n",&b"secret-body"[..],1), (200,"Content-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",&b"opaque"[..],0),
            (409,"Content-Type: application/json\r\nContent-Encoding: gzip\r\nX-Secret: header-marker\r\n",&b"secret-body"[..],409),
            (401,"",&b"secret-body"[..],401), (403,"",&b"secret-body"[..],403), (404,"",&b"secret-body"[..],404), (302,"Location: http://127.0.0.1:1/\r\n",&b""[..],302),
        ] {
            let (r,_,_) = exchange(mode,"/secret-path", "secret-content", response(status,headers,body)).await;
            match expected { 0 => assert!(r.is_ok()), 1 => assert!(matches!(r,Err(Error::InvalidResponse))), s => assert!(matches!(r,Err(Error::HttpStatus {status}) if status == s)) }
            if let Err(e) = r { for x in ["secret-path","secret-content","secret-token","secret-body","header-marker"] { assert!(!format!("{e:?} {e}").contains(x)); } }
        }
    }
}
#[tokio::test]
async fn cancellation_and_timeout_observe_real_posts() {
    for text in [false, true] {
        for cancel in [false, true] {
            let (l, u) = listener().await;
            let f = fs(u);
            let (tx, rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let (h, _) = request(&mut s).await;
                assert!(h.starts_with("POST /base/files/upload?path=%2Fx&atomic=true "));
                tx.send(()).unwrap();
                assert!(timeout(Duration::from_millis(180), l.accept())
                    .await
                    .is_err());
            });
            let call = tokio::spawn(async move {
                if text {
                    if cancel {
                        f.write_text_with_atomic("/x", "value", true).await
                    } else {
                        f.write_text_with_atomic_inner(
                            "/x",
                            "value",
                            true,
                            Duration::from_millis(90),
                        )
                        .await
                    }
                } else if cancel {
                    f.write_bytes_with_atomic("/x", b"value", true).await
                } else {
                    f.write_bytes_with_atomic_inner("/x", b"value", true, Duration::from_millis(90))
                        .await
                }
            });
            rx.await.unwrap();
            if cancel {
                call.abort();
                assert!(call.await.unwrap_err().is_cancelled());
            } else {
                assert!(matches!(call.await.unwrap(), Err(Error::Timeout)));
            }
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn independently_prepared_filesystems_for_both_methods() {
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
        assert!(timeout(Duration::from_millis(400), platform.accept())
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
    for f in [&a, &b] {
        let d = format!("{f:?}");
        for x in ["fs-one", "fs-two", "platform-secret", "127.0.0.1"] {
            assert!(!d.contains(x));
        }
    }
    let serve = |l: TcpListener, token: &'static str, other: &'static str| {
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = l.accept().await.unwrap();
                let (h, b) = request(&mut s).await;
                assert!(h.starts_with("POST /base/id/files/upload?path=%2Fx&atomic=true HTTP/1.1"));
                assert_eq!(header(&h, "authorization"), format!("Bearer {token}"));
                for x in [other, "platform-secret", "exec-secret"] {
                    assert!(!h.contains(x));
                }
                assert_eq!(part(&h, &b).2, b"hello");
                s.write_all(&response(204, "", b"")).await.unwrap();
            }
            assert!(timeout(Duration::from_millis(200), l.accept())
                .await
                .is_err());
        })
    };
    let t1 = serve(one, "fs-one", "fs-two");
    let t2 = serve(two, "fs-two", "fs-one");
    for f in [&a, &b] {
        f.write_bytes_with_atomic("/x", b"hello", true)
            .await
            .unwrap();
        f.write_text_with_atomic("/x", "hello", true).await.unwrap();
    }
    t1.await.unwrap();
    t2.await.unwrap();
    p.await.unwrap();
}

#[tokio::test]
async fn compressed_ack_and_streamed_caps_for_new_helpers() {
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(b"sensitive response").unwrap();
    let gzip = gzip.finish().unwrap();
    for mode in [2, 5] {
        let (r, _, _) = exchange(
            mode,
            "/x",
            "hello",
            response(200, "Content-Encoding: gzip\r\n", &gzip),
        )
        .await;
        assert!(matches!(r, Err(Error::InvalidResponse)));
        for json in [false, true] {
            for size in [65_536, 65_537] {
                let (l, u) = listener().await;
                let server = tokio::spawn(async move {
                    let (mut s, _) = l.accept().await.unwrap();
                    let _ = request(&mut s).await;
                    let ct = if json {
                        "application/json"
                    } else {
                        "text/plain"
                    };
                    s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    let mut data = vec![b' '; size];
                    if json {
                        data[0] = b'0';
                    }
                    for chunk in data.chunks(4096) {
                        if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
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
                    assert!(timeout(Duration::from_millis(20), l.accept())
                        .await
                        .is_err());
                });
                let f = fs(u);
                let r = if mode == 2 {
                    f.write_bytes_with_atomic("/x", b"hello", true).await
                } else {
                    f.write_text_with_atomic("/x", "hello", true).await
                };
                if size == 65_536 {
                    assert!(r.is_ok());
                } else {
                    assert!(matches!(r, Err(Error::ResponseTooLarge)));
                }
                server.await.unwrap();
            }
        }
    }
}

// Chunked framing takes precedence over the deliberately misleading length.
// Both helpers must enforce the cap on the actual aggregate stream.
#[tokio::test]
async fn misleading_content_length_stream_caps_both_atomic_helpers() {
    for text in [false, true] {
        for json in [false, true] {
            for size in [65_536, 65_537] {
                let (l, u) = listener().await;
                let server = tokio::spawn(async move {
                    let (mut s, _) = l.accept().await.unwrap();
                    let (h, body) = request(&mut s).await;
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "POST /base/files/upload?path=%2Fx&atomic=true HTTP/1.1"
                    );
                    assert_eq!(part(&h, &body).2, b"hello");
                    let ct = if json {
                        "application/json"
                    } else {
                        "text/plain"
                    };
                    s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    let mut data = vec![b' '; size];
                    if json {
                        data[0] = b'0';
                    }
                    for chunk in data.chunks(4096) {
                        if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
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
                    assert!(timeout(Duration::from_millis(20), l.accept())
                        .await
                        .is_err());
                });
                let f = fs(u);
                let result = if text {
                    f.write_text_with_atomic("/x", "hello", true).await
                } else {
                    f.write_bytes_with_atomic("/x", b"hello", true).await
                };
                if size == 65_536 {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(result, Err(Error::ResponseTooLarge)));
                }
                server.await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn observed_remote_effect_then_disconnect_or_stalled_status() {
    for text in [false, true] {
        for status in [0, 409, 401, 403, 404] {
            let (l, u) = listener().await;
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let (h, b) = request(&mut s).await;
                assert!(h.starts_with("POST /base/files/upload?path=%2Feffect&atomic=true "));
                assert_eq!(part(&h, &b).2, b"marker"); // server has received the entire mutation request
                if status != 0 {
                    s.write_all(format!("HTTP/1.1 {status} X\r\nContent-Length: 9999999\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    assert!(timeout(Duration::from_millis(150), l.accept())
                        .await
                        .is_err());
                } else {
                    drop(s);
                    assert!(timeout(Duration::from_millis(150), l.accept())
                        .await
                        .is_err());
                }
            });
            let f = fs(u);
            let result = if text {
                f.write_text_with_atomic("/effect", "marker", true).await
            } else {
                f.write_bytes_with_atomic("/effect", b"marker", true).await
            };
            if status == 0 {
                assert!(matches!(result, Err(Error::Transport)));
            } else {
                assert!(matches!(result, Err(Error::HttpStatus { status: s }) if s == status));
            }
            let e = result.unwrap_err();
            for secret in ["/effect", "marker", "secret-token", f.endpoint.as_str()] {
                assert!(!format!("{e} {e:?}").contains(secret));
            }
            server.await.unwrap();
        }
    }
}
