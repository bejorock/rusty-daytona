//! Offline loopback tests for the explicit create operation. No remote effects are inferred.
use super::*;
use serde_json::{json, Value};
use std::{future::Future, task::Poll};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "secret-platform-key";
const NAME: &str = "secret-name";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item() -> Value {
    json!({"id":" secret-id ","name":"secret-returned-name","status":"secret-future-status","type":"secret-future-type","created_at":"2024-02-29t23:59:59.123456789+23:59","updated_at":"2020-01-02T03:04:05.001Z","options":{"token":"secret-optional"}})
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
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
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let n = timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        assert!(bytes.len() <= 70000);
        if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let headers = String::from_utf8(bytes[..split].to_vec()).unwrap();
    let len = headers
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while bytes.len() - split < len {
        let n = timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        assert!(bytes.len() <= 70000);
    }
    assert_eq!(bytes.len() - split, len);
    (headers, bytes[split..].to_vec())
}
async fn peer_closed(s: &mut TcpStream) {
    let mut buf = [0; 1];
    match timeout(Duration::from_secs(3), s.read(&mut buf))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected close: {other:?}"),
    }
}
fn safe(err: &Error, url: &str) {
    for s in [format!("{err:?}"), format!("{err}")] {
        assert!(!s.contains("secret"), "{s}");
        assert!(!s.contains(url), "{s}");
    }
}
async fn one(wire: Vec<u8>, cap: usize) -> Result<VolumeSummary, Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let (headers, body) = request(&mut s).await;
        assert!(headers.starts_with("POST /volumes HTTP/1.1\r\n"));
        assert_eq!(body, br#"{"name":"secret-name"}"#);
        let _ = s.write_all(&wire).await;
        no_extra(&l).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), cap).unwrap();
    let result = client
        .create_volume(NAME, CreateVolumeOptions::default())
        .await;
    if let Err(err) = &result {
        safe(err, &url);
    }
    server.await.unwrap();
    result
}
async fn body(body: &[u8]) -> Result<VolumeSummary, Error> {
    one(
        response(201, "Content-Type: application/json\r\n", body),
        1_000_000,
    )
    .await
}
async fn value(v: Value) -> Result<VolumeSummary, Error> {
    body(v.to_string().as_bytes()).await
}

#[tokio::test]
async fn wire_options_and_independent_clients() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), "secret-key-one")).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "secret-key-two")).unwrap();
    let server1 = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..5 {
            let (mut s, _) = l1.accept().await.unwrap();
            requests.push(request(&mut s).await);
            s.write_all(&response(
                201,
                "Content-Type: application/json\r\n",
                item().to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        no_extra(&l1).await;
        requests
    });
    let server2 = tokio::spawn(async move {
        let (mut s, _) = l2.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&response(
            200,
            "Content-Type: application/json\r\n",
            item().to_string().as_bytes(),
        ))
        .await
        .unwrap();
        no_extra(&l2).await;
        req
    });
    let name = " 雪\"\\\n\u{1} ";
    let (a, b) = tokio::join!(
        c1.create_volume(name, CreateVolumeOptions::default()),
        c2.create_volume("second", CreateVolumeOptions::default())
    );
    assert_eq!(a.unwrap().expose_id(), " secret-id ");
    assert_eq!(b.unwrap().expose_id(), " secret-id ");
    for options in [
        CreateVolumeOptions {
            volume_type: Some(VolumeCreateType::Disk),
            size_gib: None,
        },
        CreateVolumeOptions {
            volume_type: Some(VolumeCreateType::Bucket),
            size_gib: None,
        },
        CreateVolumeOptions {
            volume_type: None,
            size_gib: Some(1),
        },
        CreateVolumeOptions {
            volume_type: Some(VolumeCreateType::Bucket),
            size_gib: Some(i32::MAX as u32),
        },
    ] {
        c1.create_volume(name, options).await.unwrap();
    }
    let reqs = server1.await.unwrap();
    let expected = [
        "{\"name\":\" 雪\\\"\\\\\\n\\u0001 \"}",
        "{\"name\":\" 雪\\\"\\\\\\n\\u0001 \",\"type\":\"disk\"}",
        "{\"name\":\" 雪\\\"\\\\\\n\\u0001 \",\"type\":\"bucket\"}",
        "{\"name\":\" 雪\\\"\\\\\\n\\u0001 \",\"size_gib\":1}",
        "{\"name\":\" 雪\\\"\\\\\\n\\u0001 \",\"type\":\"bucket\",\"size_gib\":2147483647}",
    ];
    for ((headers, body), expected) in reqs.iter().zip(expected) {
        assert!(headers.starts_with("POST /prefix/volumes HTTP/1.1\r\n"));
        assert_eq!(body, expected.as_bytes());
        assert_eq!(serde_json::from_slice::<Value>(body).unwrap()["name"], name);
        let h = headers.to_ascii_lowercase();
        for header in [
            "authorization: bearer secret-key-one".to_string(),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(h.contains(&format!("\r\n{header}\r\n")), "{header}");
        }
        assert!(!h.contains("idempotency"));
        assert!(!h.contains("secret-key-two"));
    }
    let (h, b) = server2.await.unwrap();
    assert!(h.starts_with("POST /other/volumes HTTP/1.1\r\n"));
    assert!(h
        .to_ascii_lowercase()
        .contains("\r\nauthorization: bearer secret-key-two\r\n"));
    assert!(!h.contains("secret-key-one"));
    assert_eq!(b, br#"{"name":"second"}"#);
}

#[tokio::test]
async fn first_poll_preflight_and_serialized_request_cap() {
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    for (name, size) in [
        ("", None),
        (" \t\n\r", None),
        ("\u{1c}\u{1d}\u{1e}\u{1f}", None),
        ("\u{a0}\u{2003}", None),
        (NAME, Some(0)),
        (NAME, Some(i32::MAX as u32 + 1)),
        ("\u{1c}", Some(0)),
    ] {
        let mut fut = Box::pin(c.create_volume(
            name,
            CreateVolumeOptions {
                volume_type: None,
                size_gib: size,
            },
        ));
        let result = std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
            Poll::Ready(r) => Poll::Ready(r),
            Poll::Pending => panic!("preflight was not ready on first poll"),
        })
        .await;
        let err = result.unwrap_err();
        assert_eq!(err, Error::InvalidConfig);
        safe(&err, &url);
    }
    // Each newline becomes two serialized bytes; raw name length is not the cap.
    let exact = format!("x{}", "\n".repeat(32762)); // 11 + 1 + 2*32762 = 65536
    let over = format!("{exact}x");
    let huge = format!("x{}", "\n".repeat(1_000_000));
    for name in [&over, &huge] {
        let mut fut = Box::pin(c.create_volume(name, CreateVolumeOptions::default()));
        let err = std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
            Poll::Ready(r) => Poll::Ready(r.unwrap_err()),
            Poll::Pending => panic!("oversized request initiated I/O"),
        })
        .await;
        assert_eq!(err, Error::InvalidConfig);
        safe(&err, &url);
    }
    no_extra(&l).await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let (_, b) = request(&mut s).await;
        assert_eq!(b.len(), 65536);
        assert_eq!(serde_json::from_slice::<Value>(&b).unwrap()["name"], exact);
        s.write_all(&response(
            201,
            "Content-Type: application/json\r\n",
            item().to_string().as_bytes(),
        ))
        .await
        .unwrap();
        no_extra(&l).await;
    });
    let name = format!("x{}", "\n".repeat(32762));
    c.create_volume(&name, CreateVolumeOptions::default())
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn projection_and_create_only_id_validation() {
    let r = value(item()).await.unwrap();
    assert_eq!(r.expose_id(), " secret-id ");
    assert_eq!(r.expose_name(), "secret-returned-name");
    assert_eq!(r.expose_status(), "secret-future-status");
    assert_eq!(r.expose_volume_type(), "secret-future-type");
    assert_eq!(r.expose_created_at(), "2024-02-29t23:59:59.123456789+23:59");
    assert_eq!(r.expose_updated_at(), "2020-01-02T03:04:05.001Z");
    assert!(!format!("{r:?}").contains("secret"));
    for id in ["", " \t\n", "\u{1c}\u{1d}\u{1e}\u{1f}", "\u{a0}\u{2003}"] {
        let mut v = item();
        v["id"] = json!(id);
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    let mut v = item();
    for k in ["name", "status", "type"] {
        v[k] = json!("");
    }
    let r = value(v).await.unwrap();
    assert_eq!(
        (r.expose_name(), r.expose_status(), r.expose_volume_type()),
        ("", "", "")
    );
    for root in [json!(null), json!([]), json!({}), json!({"volume":item()})] {
        assert_eq!(value(root).await.unwrap_err(), Error::InvalidResponse);
    }
    for k in ["id", "name", "status", "type", "created_at", "updated_at"] {
        for bad in [None, Some(json!(null)), Some(json!(123))] {
            let mut v = item();
            if let Some(bad) = bad {
                v[k] = bad;
            } else {
                v.as_object_mut().unwrap().remove(k);
            }
            assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse, "{k}");
        }
    }
    for k in ["created_at", "updated_at"] {
        for timestamp in [
            "",
            "2024-02-30T00:00:00Z",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:60Z",
        ] {
            let mut v = item();
            v[k] = json!(timestamp);
            assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
        }
    }
    // The create-only rule must not change existing get or list projection.
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for path in ["/volumes/ref", "/volumes/ref?id_only=true", "/volumes"] {
            let (mut s, _) = l.accept().await.unwrap();
            let (headers, _) = request(&mut s).await;
            assert!(headers.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
            let mut v = item();
            v["id"] = json!("\u{1c}");
            let payload = if path == "/volumes" {
                json!({"volumes":[v]})
            } else {
                v
            };
            s.write_all(&response(
                200,
                "Content-Type: application/json\r\n",
                payload.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        no_extra(&l).await;
    });
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    assert_eq!(c.get_volume("ref").await.unwrap().expose_id(), "\u{1c}");
    assert_eq!(
        c.get_volume_by_id("ref").await.unwrap().expose_id(),
        "\u{1c}"
    );
    assert_eq!(
        c.list_volumes(ListVolumesOptions::default())
            .await
            .unwrap()
            .expose_items()[0]
            .expose_id(),
        "\u{1c}"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn strict_media_encoding_and_json() {
    let valid = item().to_string();
    for h in [
        "Content-Type: application/json\r\n",
        "Content-Type: application/problem+json; charset=utf-8\r\n",
        "Content-Type: application/json\r\nContent-Encoding: IdEnTiTy\r\n",
    ] {
        for status in [200, 201, 202] {
            assert!(one(response(status, h, valid.as_bytes()), 65536)
                .await
                .is_ok());
        }
    }
    for h in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(one(response(201, h, valid.as_bytes()), 65536).await.unwrap_err(), Error::InvalidResponse, "{h}");
    }
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(valid.as_bytes()).unwrap();
    assert_eq!(
        one(
            response(
                201,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &enc.finish().unwrap()
            ),
            65536
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
    let prefix = valid.strip_suffix('}').unwrap();
    for suffix in [
        ",\"ignored\":{\"x\":1,\"x\":2}}",
        ",\"ignored\":[1,]}",
        ",\"ignored\":1e9999}",
        "} trailing",
    ] {
        assert_eq!(
            body(format!("{prefix}{suffix}").as_bytes())
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut invalid = format!("{prefix},\"ignored\":\"").into_bytes();
    invalid.extend_from_slice(b"\xff\"}");
    assert_eq!(body(&invalid).await.unwrap_err(), Error::InvalidResponse);
}

async fn chunked(size: usize, cap: usize, length: Option<usize>) -> Result<VolumeSummary, Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        let extra = length
            .map(|n| format!("Content-Length: {n}\r\n"))
            .unwrap_or_default();
        s.write_all(format!("HTTP/1.1 201 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{extra}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut payload = item().to_string().into_bytes();
        assert!(payload.len() <= size);
        payload.resize(size, b' ');
        for chunk in payload.chunks(1024) {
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
            tokio::task::yield_now().await;
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
        no_extra(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), cap).unwrap();
    let result = c.create_volume(NAME, CreateVolumeOptions::default()).await;
    if let Err(e) = &result {
        safe(e, &url);
    }
    server.await.unwrap();
    result
}

#[tokio::test]
async fn actual_streamed_response_cap() {
    assert!(chunked(65536, 1_000_000, None).await.is_ok());
    assert_eq!(
        chunked(65537, 1_000_000, None).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    assert!(chunked(512, 512, Some(999999)).await.is_ok());
    assert_eq!(
        chunked(513, 512, Some(1)).await.unwrap_err(),
        Error::ResponseTooLarge
    );
}

#[tokio::test]
async fn status_first_redirect_and_lookup_do_not_follow_up() {
    let (dest, dest_url) = listener().await;
    let (origin, url) = listener().await;
    let server = tokio::spawn(async move {
        for status in [409, 403, 302] {
            let (mut s, _) = origin.accept().await.unwrap();
            let (headers, _) = request(&mut s).await;
            assert!(headers.starts_with("POST /volumes HTTP/1.1\r\n"));
            s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {dest_url}/secret\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nContent-Length: 500\r\n\r\n").as_bytes()).await.unwrap();
            peer_closed(&mut s).await;
        }
        for path in ["/volumes/ref", "/volumes/ref?id_only=true"] {
            let (mut s, _) = origin.accept().await.unwrap();
            let (headers, b) = request(&mut s).await;
            assert!(headers.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
            assert!(b.is_empty());
            s.write_all(&response(
                404,
                "Content-Type: text/plain\r\n",
                b"secret-body",
            ))
            .await
            .unwrap();
        }
        no_extra(&origin).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65536).unwrap();
    for status in [409, 403, 302] {
        let err = timeout(
            Duration::from_millis(500),
            c.create_volume(NAME, CreateVolumeOptions::default()),
        )
        .await
        .expect("status blocked on body")
        .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
        safe(&err, &url);
    }
    assert_eq!(
        c.get_volume("ref").await.unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
    assert_eq!(
        c.get_volume_by_id("ref").await.unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
    server.await.unwrap();
    no_extra(&dest).await;
}

#[tokio::test]
async fn timeout_and_cancellation_after_observed_request() {
    for partial in [false, true] {
        for cancel in [false, true] {
            let (l, url) = listener().await;
            let c = DaytonaClient::build(
                config(&url, KEY),
                if cancel {
                    Duration::from_secs(3)
                } else {
                    Duration::from_millis(200)
                },
                65536,
            )
            .unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let (headers, _) = request(&mut s).await;
                assert!(headers.starts_with("POST /volumes HTTP/1.1\r\n"));
                if partial {
                    s.write_all(b"HTTP/1.1 201 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"secret-body\":").await.unwrap();
                }
                tx.send(()).unwrap();
                peer_closed(&mut s).await;
                no_extra(&l).await;
            });
            let task =
                tokio::spawn(
                    async move { c.create_volume(NAME, CreateVolumeOptions::default()).await },
                );
            rx.await.unwrap();
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                let e = timeout(Duration::from_secs(3), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_err();
                assert_eq!(e, Error::Timeout);
                safe(&e, &url);
            }
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn transport_error_is_sanitized() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        drop(s);
        no_extra(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65536).unwrap();
    let e = c
        .create_volume(NAME, CreateVolumeOptions::default())
        .await
        .unwrap_err();
    assert_eq!(e, Error::Transport);
    safe(&e, &url);
    server.await.unwrap();
}
