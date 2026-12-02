use super::*;
use std::{future::Future, io::Write, task::Poll};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const EMPTY: &[u8] = b"--b--\r\n";
const MIME: &str = "Content-Type: multipart/form-data; boundary=b\r\n";

fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "bearer-secret".into(),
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
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..pos]).unwrap();
            let len = h
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find_map(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= pos + 4 + len {
                return (h.to_owned(), data[pos + 4..pos + 4 + len].to_vec());
            }
        }
    }
}

fn header<'a>(h: &'a str, name: &str) -> Option<&'a str> {
    h.lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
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

async fn serve(
    reply: Vec<u8>,
) -> (
    PreparedFilesystem,
    tokio::task::JoinHandle<(String, Vec<u8>)>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!(
        "http://{}/prefix-secret",
        listener.local_addr().unwrap()
    ));
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let req = request(&mut s).await;
        let _ = s.write_all(&reply).await;
        assert!(timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err());
        req
    });
    (f, task)
}

#[tokio::test]
async fn one_post_exact_paths_headers_and_empty_status() {
    for paths in [
        vec![],
        vec!["/".into(), "/é\0\r\n\"\\?x".into(), "/".into()],
    ] {
        let (f, server) = serve(response(200, MIME, EMPTY)).await;
        let result = f.read_many(&paths, 1024).await.unwrap();
        assert!(result.files().is_empty() && result.errors().is_empty());
        let (h, body) = server.await.unwrap();
        assert_eq!(
            h.lines().next().unwrap(),
            "POST /prefix-secret/files/bulk-download HTTP/1.1"
        );
        for (name, value) in [
            ("authorization", "Bearer bearer-secret"),
            ("content-type", "application/json"),
            ("accept", "multipart/form-data"),
            ("accept-encoding", "identity"),
            ("x-daytona-source", "sdk-rust"),
            ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
            (
                "user-agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            ),
        ] {
            assert_eq!(header(&h, name), Some(value));
        }
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"paths": paths})
        );
    }
    let (f, server) = serve(response(400, "", b"")).await;
    assert!(matches!(
        f.read_many(&[], 1024).await,
        Err(Error::HttpStatus { status: 400 })
    ));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&server.await.unwrap().1).unwrap(),
        serde_json::json!({"paths":[]})
    );
}

#[tokio::test]
async fn first_poll_preflight_and_exact_request_bounds() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let mut invalid = vec!["/".to_string(); 257];
    invalid[256] = "relative-secret".into();
    for (paths, cap, expected) in [
        (invalid.clone(), 0, vec!["bulk read limit"]),
        (invalid, 1, vec!["bulk read limit", "bulk read paths"]),
        (
            vec!["/".to_string(); 257],
            1,
            vec!["bulk read limit", "bulk read paths", "bulk read count"],
        ),
        (
            vec![format!("/{}", "x".repeat(1_000_000))],
            1,
            vec![
                "bulk read limit",
                "bulk read paths",
                "bulk read count",
                "bulk read serialized",
            ],
        ),
        (vec![], 1_048_577, vec!["bulk read limit"]),
    ] {
        VALIDATION_TRACE.with(|t| *t.borrow_mut() = Some(Vec::new()));
        let mut fut = Box::pin(f.read_many(&paths, cap));
        let result = std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
            Poll::Ready(r) => Poll::Ready(r),
            Poll::Pending => panic!("invalid input reached I/O"),
        })
        .await;
        assert!(matches!(result, Err(Error::InvalidConfig)));
        assert_eq!(
            VALIDATION_TRACE.with(|t| t.borrow_mut().take().unwrap()),
            expected
        );
    }
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
    for paths in [
        vec!["/".to_owned(); 256],
        vec![format!("/{}\n", "x".repeat(65_519))],
    ] {
        let (f, server) = serve(response(200, MIME, EMPTY)).await;
        f.read_many(&paths, 1_048_576).await.unwrap();
        let (_, body) = server.await.unwrap();
        if paths.len() == 1 {
            assert_eq!(body.len(), 65_536);
        }
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"paths":paths})
        );
    }
    let oversized = vec![format!("/{}\n", "x".repeat(65_520))];
    assert_eq!(
        serde_json::to_vec(&serde_json::json!({"paths": oversized}))
            .unwrap()
            .len(),
        65_537
    );
    assert!(matches!(
        f.read_many(&oversized, 100).await,
        Err(Error::InvalidConfig)
    ));
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn non_success_status_wins_without_reading_or_retrying() {
    for status in [302, 400, 401, 403, 404, 422] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let f = fs(format!("http://{}", listener.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 9999999\r\nLocation: /redirect-secret\r\n\r\n").as_bytes()).await.unwrap();
            assert!(timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err());
        });
        assert!(
            matches!(timeout(Duration::from_millis(150), f.read_many(&[], 1)).await.unwrap(), Err(Error::HttpStatus { status: s }) if s == status)
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn success_media_encoding_checked_before_body_cap() {
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(EMPTY).unwrap();
    let gzip = gzip.finish().unwrap();
    for (headers, body) in [
        ("", EMPTY),
        ("Content-Type: application/json\r\n", EMPTY),
        ("Content-Type: multipart/form-data\r\n", EMPTY),
        ("Content-Type: multipart/form-data; boundary=b; boundary=c\r\n", EMPTY),
        ("Content-Type: multipart/form-data; boundary=b\r\nContent-Type: multipart/form-data; boundary=b\r\n", EMPTY),
        ("Content-Type: multipart/form-data; boundary=\"unterminated\r\n", EMPTY),
        ("Content-Type: multipart/form-data; boundary=b\r\nContent-Encoding: gzip\r\n", gzip.as_slice()),
        ("Content-Type: multipart/form-data; boundary=b\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n", gzip.as_slice()),
        ("Content-Type: multipart/form-data; boundary=b\r\nContent-Encoding: identity, gzip\r\n", gzip.as_slice()),
    ] {
        let (f, server) = serve(response(200, headers, body)).await;
        assert!(matches!(f.read_many(&[], 1).await, Err(Error::InvalidResponse)), "{headers}");
        server.await.unwrap();
    }
    let (f, server) = serve(response(200, "Content-Type: Multipart/Form-Data; Boundary=\"b\"\r\nContent-Encoding: Identity\r\nContent-Encoding: identity\r\n", EMPTY)).await;
    f.read_many(&[], EMPTY.len()).await.unwrap();
    server.await.unwrap();
}

fn chunked(body: &[u8], extra: &str) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\n{MIME}{extra}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    for chunk in body.chunks(7) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

#[tokio::test]
async fn actual_body_cap_includes_framing_for_chunked_close_and_misleading_length() {
    let body = b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"secret\"\r\n\r\npayload\r\n--b--\r\n";
    for cap in [body.len() - 1, body.len()] {
        for reply in [chunked(body, ""), {
            let mut r = format!("HTTP/1.1 200 OK\r\n{MIME}Connection: close\r\n\r\n").into_bytes();
            r.extend_from_slice(body);
            r
        }] {
            let (f, server) = serve(reply).await;
            let result = f.read_many(&[], cap).await;
            if cap == body.len() {
                assert_eq!(result.unwrap().files()[0].expose_bytes(), b"payload");
            } else {
                assert!(matches!(result, Err(Error::ResponseTooLarge)));
            }
            server.await.unwrap();
        }
    }
    let (f, server) = serve(chunked(body, "Content-Length: 1\r\n")).await;
    let r = f.read_many(&[], body.len() - 1).await;
    assert!(matches!(r, Err(Error::ResponseTooLarge | Error::Transport)));
    server.await.unwrap();
}

#[tokio::test]
async fn independent_preparations_are_isolated_and_no_read_refresh() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let one = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let two = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let one_url = format!("http://{}/one", one.local_addr().unwrap());
    let two_url = format!("http://{}/two", two.local_addr().unwrap());
    let prep = tokio::spawn(async move {
        let detail = |url: &str| serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url});
        let token = |secret: &str, op: &str| serde_json::json!({"access_token":secret,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":[op],"ports":[]});
        for reply in [
            detail(&one_url),
            token("exec-secret", "toolbox:exec"),
            detail(&one_url),
            token("fs-one-secret", "toolbox:fs"),
            detail(&two_url),
            token("fs-two-secret", "toolbox:fs"),
        ] {
            let (mut s, _) = platform.accept().await.unwrap();
            let (h, _) = request(&mut s).await;
            assert_eq!(header(&h, "authorization"), Some("Bearer platform-secret"));
            s.write_all(&response(
                200,
                "Content-Type: application/json\r\n",
                reply.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        assert!(timeout(Duration::from_millis(300), platform.accept())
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
    let server =
        |listener: TcpListener, prefix: &'static str, bearer: &'static str, other: &'static str| {
            tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let (h, body) = request(&mut s).await;
                assert_eq!(
                    h.lines().next().unwrap(),
                    format!("POST /{prefix}/id/files/bulk-download HTTP/1.1")
                );
                assert_eq!(header(&h, "authorization"), Some(bearer));
                for secret in ["platform-secret", "exec-secret", other] {
                    assert!(!h.contains(secret));
                    assert!(!String::from_utf8_lossy(&body).contains(secret));
                }
                s.write_all(&response(200, MIME, EMPTY)).await.unwrap();
                assert!(timeout(Duration::from_millis(200), listener.accept())
                    .await
                    .is_err());
            })
        };
    let s1 = server(one, "one", "Bearer fs-one-secret", "fs-two-secret");
    let s2 = server(two, "two", "Bearer fs-two-secret", "fs-one-secret");
    a.read_many(&[], 100).await.unwrap();
    b.read_many(&[], 100).await.unwrap();
    s1.await.unwrap();
    s2.await.unwrap();
    prep.await.unwrap();
}

#[tokio::test]
async fn observed_cancellation_and_production_timeout() {
    for cancel in [false, true] {
        for headers in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let f = fs(format!(
                "http://{}/endpoint-secret",
                listener.local_addr().unwrap()
            ));
            let (tx, rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                request(&mut s).await;
                if headers {
                    s.write_all(
                        format!("HTTP/1.1 200 OK\r\n{MIME}Content-Length: 100\r\n\r\n--b")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
                }
                tx.send(()).unwrap();
                assert!(timeout(Duration::from_millis(300), listener.accept())
                    .await
                    .is_err());
            });
            let call = tokio::spawn(async move {
                if cancel {
                    f.read_many(&["/path-secret".into()], 100).await
                } else {
                    f.read_many_inner(&["/path-secret".into()], 100, Duration::from_millis(100))
                        .await
                }
            });
            rx.await.unwrap();
            if cancel {
                call.abort();
                assert!(call.await.unwrap_err().is_cancelled());
            } else {
                let err = call.await.unwrap().unwrap_err();
                assert_eq!(err, Error::Timeout);
                assert_redacted(&format!("{err:?} {err}"));
            }
            server.await.unwrap();
        }
    }
}

fn assert_redacted(text: &str) {
    for marker in [
        "path-secret",
        "payload-secret",
        "endpoint-secret",
        "bearer-secret",
        "header-secret",
        "message-secret",
        "code-secret",
        "source-secret",
        "987654321",
    ] {
        assert!(!text.contains(marker), "leaked marker {marker}");
    }
}

#[tokio::test]
async fn result_and_actual_errors_redact_all_data() {
    let body = b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"path-secret987654321\"\r\n\r\npayload-secret\r\n--b\r\nContent-Disposition: form-data; name=\"error\"\r\n\r\n{\"path\":\"path-secret\",\"message\":\"message-secret\",\"code\":\"code-secret\",\"source\":\"source-secret\"}\r\n--b--\r\n";
    let (f, server) = serve(response(200, MIME, body)).await;
    let result = f.read_many(&["/path-secret".into()], 4096).await.unwrap();
    assert_eq!(result.files()[0].path(), "path-secret987654321");
    assert_eq!(result.files()[0].expose_bytes(), b"payload-secret");
    assert_eq!(result.errors()[0].path(), "path-secret");
    assert_eq!(result.errors()[0].message(), "message-secret");
    assert_eq!(result.errors()[0].code(), Some("code-secret"));
    assert_eq!(result.errors()[0].source(), Some("source-secret"));
    for text in [
        format!("{result:?}"),
        format!("{:?}", result.files()[0]),
        format!("{:?}", result.errors()[0]),
        format!("{f:?}"),
    ] {
        assert_redacted(&text);
        assert!(!text.contains('1'));
    }
    server.await.unwrap();
    let err = f.read_many(&["path-secret".into()], 0).await.unwrap_err();
    assert_redacted(&format!("{err:?} {err}"));
    for (headers, bytes, cap) in [
        (
            "Content-Type: header-secret\r\n",
            b"payload-secret".as_slice(),
            1024,
        ),
        (MIME, body.as_slice(), 1),
    ] {
        let (f, server) = serve(response(200, headers, bytes)).await;
        let err = f
            .read_many(&["/path-secret".into()], cap)
            .await
            .unwrap_err();
        assert_redacted(&format!("{err:?} {err} {f:?}"));
        server.await.unwrap();
    }
}
