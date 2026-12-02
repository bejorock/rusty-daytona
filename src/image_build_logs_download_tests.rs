use super::*;
use crate::DaytonaConfig;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(100);

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", l.local_addr().unwrap());
    (l, origin)
}
fn client(origin: &str, key: &str, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(origin.into()),
        },
        WATCH,
        cap,
    )
    .unwrap()
}
fn url(origin: &str) -> ImageBuildLogsUrl {
    ImageBuildLogsUrl::from_test_url(
        reqwest::Url::parse(&format!("{origin}/build-logs/images/image-id")).unwrap(),
    )
}
async fn no_more(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}
async fn request(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 1024];
    loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if data.ends_with(b"\r\n\r\n") {
            break;
        }
        assert!(data.len() < 16384);
    }
    String::from_utf8(data).unwrap()
}
fn response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
async fn run(reply: Vec<u8>, cap: usize, max: usize) -> Result<ImageBuildLogs, Error> {
    let (l, origin) = listener().await;
    let c = client(&origin, "key-sentinel", cap);
    let u = url(&origin);
    let (release, held) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(&reply).await.unwrap();
        timeout(WATCH, held).await.unwrap().unwrap();
        no_more(&l).await;
        drop(s);
    });
    let result = timeout(WATCH, c.download_image_build_logs(&u, &origin, max))
        .await
        .unwrap();
    if let Err(e) = &result {
        for text in [format!("{e:?}"), e.to_string()] {
            for secret in ["key-sentinel", "image-id", "body-sentinel", &origin] {
                assert!(!text.contains(secret));
            }
        }
    }
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn distinct_origins_crossed_clients_and_isolated_wire() {
    let (p1, platform1) = listener().await;
    let (p2, platform2) = listener().await;
    let (l1, origin1) = listener().await;
    let (l2, origin2) = listener().await;
    let c1 = client(&platform1, "platform-key-one", 100);
    let c2 = client(&platform2, "platform-key-two", 100);
    let u1 = url(&origin1);
    let u2 = url(&origin2);
    assert_eq!(
        u1.expose_url(),
        format!("{origin1}/build-logs/images/image-id")
    );
    assert!(!format!("{u1:?}").contains(&origin1));
    assert!(!format!("{u1:?}").contains("image-id"));
    let (release1, held1) = oneshot::channel();
    let (release2, held2) = oneshot::channel();
    async fn serve(l: TcpListener, held: oneshot::Receiver<()>) -> Vec<String> {
        let mut requests = Vec::new();
        let mut sockets = Vec::new();
        for _ in 0..2 {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            requests.push(request(&mut s).await);
            s.write_all(&response(
                "200 OK",
                "Content-Type: text/plain\r\n",
                b"body-sentinel",
            ))
            .await
            .unwrap();
            sockets.push(s);
        }
        timeout(WATCH, held).await.unwrap().unwrap();
        no_more(&l).await;
        drop(sockets);
        requests
    }
    let t1 = tokio::spawn(serve(l1, held1));
    let t2 = tokio::spawn(serve(l2, held2));
    for (c, u, origin) in [
        (&c1, &u1, &origin1),
        (&c2, &u2, &origin2),
        (&c1, &u2, &origin2),
        (&c2, &u1, &origin1),
    ] {
        let logs = timeout(WATCH, c.download_image_build_logs(u, origin, 100))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(logs.expose_text(), "body-sentinel");
        assert_eq!(format!("{logs:?}"), "ImageBuildLogs([REDACTED])");
    }
    no_more(&p1).await;
    no_more(&p2).await;
    release1.send(()).unwrap();
    release2.send(()).unwrap();
    for (task, origin) in [(t1, origin1), (t2, origin2)] {
        for req in timeout(WATCH, task).await.unwrap().unwrap() {
            assert!(req.starts_with(
                "GET /build-logs/images/image-id?follow=false&format=text HTTP/1.1\r\n"
            ));
            assert!(req.ends_with("\r\n\r\n"));
            let lower = req.to_ascii_lowercase();
            assert!(lower.contains("\r\naccept: text/plain\r\n"));
            assert!(lower.contains("\r\naccept-encoding: identity\r\n"));
            assert!(lower.contains(&format!(
                "\r\nhost: {}\r\n",
                origin.trim_start_matches("http://")
            )));
            for forbidden in [
                "authorization:",
                "cookie:",
                "referer:",
                "x-daytona",
                "platform-key",
                "content-length:",
                "transfer-encoding:",
            ] {
                assert!(!lower.contains(forbidden), "{forbidden}");
            }
        }
    }
}

#[tokio::test]
async fn preflight_validation_and_order() {
    let (l, origin) = listener().await;
    let c = client(&origin, "key-sentinel", 0);
    let u = url(&origin);
    let mut trace = Vec::new();
    assert_eq!(
        preflight(&u, "invalid", 0, |x| trace.push(x)),
        Err(Error::InvalidConfig)
    );
    assert_eq!(trace, ["origin"]);
    trace.clear();
    assert_eq!(
        preflight(&u, &origin, 0, |x| trace.push(x)),
        Err(Error::InvalidConfig)
    );
    assert_eq!(trace, ["origin", "max_bytes"]);
    let secret_origin = format!("{origin}/origin-preflight-sentinel");
    let error = c
        .download_image_build_logs(&u, &secret_origin, 0)
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [
            &origin,
            &secret_origin,
            "origin-preflight-sentinel",
            "key-sentinel",
            "image-id",
            "body-sentinel",
        ] {
            assert!(!text.contains(secret));
        }
    }
    for bad in [
        "",
        "//127.0.0.1",
        "http://",
        "http://localhost",
        "http://127.1",
        "http://127.0.0.2",
        "http://[0:0:0:0:0:0:0:1]",
        "http://127.0.0.1:bad",
        "http://127.0.0.1:65536",
        "https://@host",
        "https://user:pass@host",
        "https://host/./",
        "https://host/../",
        "https://host/%2e",
        "https://host/path",
        "https://host?",
        "https://host#",
        "https://host/a",
        "https://host\\x",
        "https://host ",
        "https://host\u{1}",
        "https://host\u{7f}",
        "ftp://host",
    ] {
        assert!(trusted_origin(bad).is_err(), "{bad:?}");
        assert!(matches!(
            c.download_image_build_logs(&u, bad, 0).await,
            Err(Error::InvalidConfig)
        ));
    }
    for good in [
        "http://127.0.0.1",
        "http://127.0.0.1:80/",
        "http://[::1]",
        "http://[::1]:80/",
        "https://example.test",
        "https://EXAMPLE.test:443/",
    ] {
        assert!(trusted_origin(good).is_ok(), "{good}");
    }
    assert_eq!(
        trusted_origin("https://EXAMPLE.test:443/")
            .unwrap()
            .origin(),
        trusted_origin("https://example.test").unwrap().origin()
    );
    let long = format!("https://{}.test", "a".repeat(4096 - 13));
    assert_eq!(long.len(), 4096);
    assert!(trusted_origin(&long).is_ok());
    assert!(trusted_origin(&(long + "a")).is_err());
    for bad in [
        format!("{origin}/path"),
        "http://127.0.0.1:1".into(),
        "https://127.0.0.1".into(),
        "http://[::1]".into(),
    ] {
        assert!(matches!(
            c.download_image_build_logs(&u, &bad, 1).await,
            Err(Error::InvalidConfig)
        ));
    }
    for n in [0, 2_097_153, usize::MAX] {
        assert!(matches!(
            c.download_image_build_logs(&u, &origin, n).await,
            Err(Error::InvalidConfig)
        ));
    }
    for n in [1, 2_097_152] {
        assert!(preflight(&u, &origin, n, |_| {}).is_ok());
    }
    no_more(&l).await;
}

#[tokio::test]
async fn status_first_and_no_redirect() {
    let (location, location_origin) = listener().await;
    for code in [
        "302 Found",
        "401 Unauthorized",
        "403 Forbidden",
        "404 Not Found",
        "500 Error",
    ] {
        let r = response(code, &format!("Location: {location_origin}/secret\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n"), b"body-sentinel");
        let result = run(r, 100, 100).await;
        assert!(
            matches!(result, Err(Error::HttpStatus { status }) if status == code[..3].parse::<u16>().unwrap())
        );
        no_more(&location).await;
    }
}

#[tokio::test]
async fn strict_media_and_encoding() {
    for headers in ["Content-Type: text/plain\r\n", "Content-Type: TeXt/PlAiN; charset=\"utf-8\"; x=token\r\nContent-Encoding:  IdEnTiTy \t\r\n"] {
        assert_eq!(run(response("200 OK", headers, b"ok"), 10, 10).await.unwrap().expose_text(), "ok");
    }
    for headers in [
        "",
        "Content-Type: text/html\r\n",
        "Content-Type: text/plain; bad\r\n",
        "Content-Type: text/plain\r\nContent-Type: text/plain\r\n",
        "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
        "Content-Type: text/plain\r\nContent-Encoding: \r\n",
        "Content-Type: text/plain\r\nContent-Encoding: identity, identity\r\n",
        "Content-Type: text/plain\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
        "Content-Type: text/plain\r\nContent-Encoding: identity, gzip\r\n",
    ] {
        assert!(
            matches!(
                run(response("200 OK", headers, b"body-sentinel"), 100, 100).await,
                Err(Error::InvalidResponse)
            ),
            "{headers:?}"
        );
    }
    // Valid gzip encoding of "hello", not merely arbitrary bytes labeled gzip.
    let gzip = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9,
        0x07, 0x00, 0x86, 0xa6, 0x10, 0x36, 0x05, 0x00, 0x00, 0x00,
    ];
    assert!(matches!(
        run(
            response(
                "200 OK",
                "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
                &gzip
            ),
            100,
            100
        )
        .await,
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn bounds_and_whole_body_lossy_decode() {
    for (bytes, cap, max, success) in [
        (b"1234".as_slice(), 4, 4, true),
        (b"12345".as_slice(), 4, 10, false),
        (b"".as_slice(), 1, 1, true),
    ] {
        let result = run(
            response("200 OK", "Content-Type: text/plain\r\n", bytes),
            cap,
            max,
        )
        .await;
        if success {
            assert_eq!(result.unwrap().expose_text().as_bytes(), bytes);
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
    let data = vec![b'x'; 2_097_152];
    assert_eq!(
        run(
            response("200 OK", "Content-Type: text/plain\r\n", &data),
            data.len(),
            data.len()
        )
        .await
        .unwrap()
        .expose_text()
        .len(),
        data.len()
    );
    let mut too_big = data;
    too_big.push(b'y');
    assert!(matches!(
        run(
            response("200 OK", "Content-Type: text/plain\r\n", &too_big),
            2_097_153,
            2_097_152
        )
        .await,
        Err(Error::ResponseTooLarge)
    ));
    let mut chunked =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
            .to_vec();
    for piece in [&b"\xef\xbb\xbf\0\n\xe2"[..], &b"\x82\xac\xff\xe2"[..]] {
        chunked.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        chunked.extend_from_slice(piece);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let expected = String::from_utf8_lossy(b"\xef\xbb\xbf\0\n\xe2\x82\xac\xff\xe2").into_owned();
    assert_eq!(
        run(chunked, 100, 100).await.unwrap().expose_text(),
        expected
    );
}

async fn phase(cancel: bool) {
    let (l, origin) = listener().await;
    let mut c = client(&origin, "key-sentinel", 100);
    let u = url(&origin);
    let (observer, mut observed) = mpsc::unbounded_channel();
    c.test_body_chunk_observer = Some(observer);
    let (ready, ready_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\nbody-sentinel").await.unwrap();
        ready.send(()).unwrap();
        let mut b = [0; 1];
        match timeout(WATCH, s.read(&mut b)).await.unwrap() {
            Ok(0) => (),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
            other => panic!("expected closed socket: {other:?}"),
        }
        no_more(&l).await;
        drop(s);
    });
    let saved_origin = origin.clone();
    let mut task = tokio::spawn(async move {
        c.download_image_build_logs_with_timeout(
            &u,
            &origin,
            100,
            if cancel {
                WATCH
            } else {
                Duration::from_millis(500)
            },
        )
        .await
    });
    timeout(WATCH, ready_rx).await.unwrap().unwrap();
    tokio::select! { n = observed.recv() => assert!(n.unwrap() > 0), r = &mut task => panic!("body did not arrive: {r:?}"), _ = tokio::time::sleep(WATCH) => panic!("body watchdog") }
    if cancel {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    } else {
        let e = timeout(WATCH, task).await.unwrap().unwrap().unwrap_err();
        assert_eq!(e, Error::Timeout);
        for text in [format!("{e:?}"), e.to_string()] {
            for secret in [&saved_origin, "key-sentinel", "image-id", "body-sentinel"] {
                assert!(!text.contains(secret));
            }
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}
#[tokio::test]
async fn body_cancel_and_deadline() {
    phase(true).await;
    phase(false).await;
}

#[tokio::test]
async fn close_delimited_actual_bytes_and_transport_failure() {
    for (body, max, expected) in [
        (b"abcd".as_slice(), 4, true),
        (b"abcde".as_slice(), 4, false),
    ] {
        let (l, origin) = listener().await;
        let c = client(&origin, "key-sentinel", 100);
        let u = url(&origin);
        let body = body.to_vec();
        let (release, held) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            s.write_all(&body).await.unwrap();
            s.shutdown().await.unwrap();
            timeout(WATCH, held).await.unwrap().unwrap();
            no_more(&l).await;
            drop(s);
        });
        let r = timeout(WATCH, c.download_image_build_logs(&u, &origin, max))
            .await
            .unwrap();
        if expected {
            assert_eq!(r.unwrap().expose_text(), "abcd");
        } else {
            assert!(matches!(r, Err(Error::ResponseTooLarge)));
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
    let (l, origin) = listener().await;
    let c = client(&origin, "key-sentinel", 100);
    let u = url(&origin);
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 50\r\n\r\nbody-sentinel").await.unwrap();
        s.shutdown().await.unwrap();
        no_more(&l).await;
    });
    let e = timeout(WATCH, c.download_image_build_logs(&u, &origin, 100))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(e, Error::Transport);
    for text in [format!("{e:?}"), e.to_string()] {
        for secret in [&origin, "key-sentinel", "image-id", "body-sentinel"] {
            assert!(!text.contains(secret));
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn chunked_aggregate_limits() {
    for (max, ok) in [(6, true), (5, false)] {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n".to_vec();
        let result = run(wire, 100, max).await;
        if ok {
            assert_eq!(result.unwrap().expose_text(), "abcdef");
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
}

#[tokio::test]
async fn lengthless_streams_at_both_effective_limits() {
    for chunked in [false, true] {
        for (client_cap, max) in [(2_097_153, 2_097_152), (4096, 2_097_152)] {
            let cap = client_cap.min(max);
            for extra in [0, 1] {
                let (l, origin) = listener().await;
                let c = client(&origin, "key-sentinel", client_cap);
                let u = url(&origin);
                let (release, held) = oneshot::channel();
                let server = tokio::spawn(async move {
                    let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                    request(&mut s).await;
                    let headers = if chunked {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                    };
                    let mut wire = headers.as_bytes().to_vec();
                    let body = vec![b'x'; cap + extra];
                    if chunked {
                        for part in body.chunks(8192) {
                            wire.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                            wire.extend_from_slice(part);
                            wire.extend_from_slice(b"\r\n");
                        }
                        wire.extend_from_slice(b"0\r\n\r\n");
                    } else {
                        wire.extend_from_slice(&body);
                    }
                    // A client may close early on overflow; that is a valid outcome.
                    let _ = timeout(WATCH, s.write_all(&wire)).await.unwrap();
                    if !chunked {
                        let _ = timeout(WATCH, s.shutdown()).await.unwrap();
                    }
                    timeout(WATCH, held).await.unwrap().unwrap();
                    no_more(&l).await;
                    drop(s);
                });
                let r = timeout(WATCH, c.download_image_build_logs(&u, &origin, max))
                    .await
                    .unwrap();
                if extra == 0 {
                    let result = r.unwrap();
                    assert_eq!(result.expose_text().as_bytes(), vec![b'x'; cap]);
                } else {
                    assert!(matches!(r, Err(Error::ResponseTooLarge)));
                }
                release.send(()).unwrap();
                timeout(WATCH, server).await.unwrap().unwrap();
            }
        }
    }
}
