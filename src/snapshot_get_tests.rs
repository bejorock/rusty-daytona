use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "secret-platform-key";
const REFERENCE: &str = "secret-reference";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item() -> Value {
    json!({"id":"secret-returned-id", "name":"secret-name", "status":"secret-future-status", "region_id":"secret-region", "kind":"secret-future-kind", "class":"secret-future-class", "region_ids":["secret-r2","secret-r1","secret-r2"], "created_at":"2024-02-29t23:59:59.123456789+23:59", "updated_at":"2020-01-02T03:04:05.001Z"})
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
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
    let mut data = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if data.windows(4).any(|x| x == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(data).unwrap()
}
async fn peer_closed(s: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(Duration::from_secs(2), s.read(&mut b))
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
async fn one(wire: Vec<u8>, cap: usize) -> Result<SnapshotSummary, Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("GET /snapshots/secret-reference HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        no_extra(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), cap).unwrap();
    let result = c.get_snapshot(REFERENCE).await;
    server.await.unwrap();
    result
}
async fn body(b: &[u8]) -> Result<SnapshotSummary, Error> {
    one(
        reply(200, "Content-Type: application/json\r\n", b),
        1_000_000,
    )
    .await
}
async fn value(v: Value) -> Result<SnapshotSummary, Error> {
    body(v.to_string().as_bytes()).await
}

#[tokio::test]
async fn preflight_encoding_headers_and_independent_clients() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), "secret-key-one")).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "secret-key-two")).unwrap();
    for reference in [
        "search",
        "",
        " ",
        "\t\n\r",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{a0}\u{2003}",
        ".",
        "..",
    ] {
        assert_eq!(
            c1.get_snapshot(reference).await.unwrap_err(),
            Error::InvalidConfig
        );
    }
    no_extra(&l1).await;
    no_extra(&l2).await;
    assert_eq!(
        DaytonaClient::new(config(&u1, "")).unwrap_err(),
        Error::InvalidConfig
    );
    assert_eq!(
        DaytonaClient::new(config("invalid://localhost", KEY)).unwrap_err(),
        Error::InvalidConfig
    );
    let server1 = tokio::spawn(async move {
        let mut reqs = Vec::new();
        for _ in 0..4 {
            let (mut s, _) = l1.accept().await.unwrap();
            reqs.push(request(&mut s).await);
            s.write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                item().to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        no_extra(&l1).await;
        reqs
    });
    let server2 = tokio::spawn(async move {
        let (mut s, _) = l2.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&reply(
            200,
            "Content-Type: application/json\r\n",
            item().to_string().as_bytes(),
        ))
        .await
        .unwrap();
        no_extra(&l2).await;
        req
    });
    for reference in ["Search", " a+/?#雪 ", "...", " x "] {
        let result = c1.get_snapshot(reference).await.unwrap();
        assert_eq!(result.expose_id(), "secret-returned-id");
    }
    c2.get_snapshot("independent").await.unwrap();
    for (req, path) in server1.await.unwrap().iter().zip([
        "/prefix/snapshots/Search",
        "/prefix/snapshots/%20a%2B%2F%3F%23%E9%9B%AA%20",
        "/prefix/snapshots/...",
        "/prefix/snapshots/%20x%20",
    ]) {
        assert!(
            req.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
            "{req}"
        );
        let lower = req.to_ascii_lowercase();
        for header in [
            "authorization: bearer secret-key-one".to_string(),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{header}\r\n")), "{header}");
        }
        assert!(req.ends_with("\r\n\r\n"));
        assert!(!lower.contains("secret-key-two"));
        assert!(!lower.contains("transfer-encoding:"));
        for line in lower.lines() {
            if let Some(length) = line.strip_prefix("content-length:") {
                assert_eq!(length.trim(), "0");
            }
        }
    }
    let req = server2.await.unwrap();
    assert!(req.starts_with("GET /other/snapshots/independent HTTP/1.1\r\n"));
    assert!(req
        .to_ascii_lowercase()
        .contains("\r\nauthorization: bearer secret-key-two\r\n"));
    assert!(!req.contains("secret-key-one"));
}

#[tokio::test]
async fn complete_projection_and_discarded_optional_details() {
    let mut v = item();
    v["bytes"] = json!({"unexpected": true});
    v["memory_bytes"] = json!([false]);
    v["error"] = json!(3);
    v["sandbox_id"] = json!(null);
    let r = value(v).await.unwrap();
    assert_eq!(r.expose_id(), "secret-returned-id");
    assert_eq!(r.expose_name(), "secret-name");
    assert_eq!(r.expose_status(), "secret-future-status");
    assert_eq!(r.expose_region_id(), "secret-region");
    assert_eq!(r.expose_kind(), "secret-future-kind");
    assert_eq!(r.expose_sandbox_class(), "secret-future-class");
    assert_eq!(
        r.expose_region_ids(),
        ["secret-r2", "secret-r1", "secret-r2"]
    );
    assert_eq!(r.expose_created_at(), "2024-02-29t23:59:59.123456789+23:59");
    assert_eq!(r.expose_updated_at(), "2020-01-02T03:04:05.001Z");
    assert!(!format!("{r:?}").contains("secret"));
    let mut empty = item();
    for k in ["id", "name", "status", "region_id", "kind", "class"] {
        empty[k] = json!("");
    }
    empty["region_ids"] = json!(["", ""]);
    assert!(value(empty).await.is_ok());
}

#[tokio::test]
async fn required_field_root_and_timestamp_validation() {
    for v in [
        json!(null),
        json!([]),
        json!({}),
        json!({"snapshot": item()}),
    ] {
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    for k in [
        "id",
        "name",
        "status",
        "region_id",
        "kind",
        "class",
        "created_at",
        "updated_at",
        "region_ids",
    ] {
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
    for regions in [json!("str"), json!(["ok", null]), json!([1])] {
        let mut v = item();
        v["region_ids"] = regions;
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    for field in ["created_at", "updated_at"] {
        for stamp in [
            "",
            "2024-02-30T00:00:00Z",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:60Z",
        ] {
            let mut v = item();
            v[field] = json!(stamp);
            assert_eq!(
                value(v).await.unwrap_err(),
                Error::InvalidResponse,
                "{field}: {stamp}"
            );
        }
    }
}

#[tokio::test]
async fn strict_json_and_response_headers() {
    let valid = item().to_string();
    let prefix = valid.strip_suffix('}').unwrap();
    for suffix in [
        ",\"ignored\":{\"x\":1,\"x\":2}}",
        ",\"error\":{\"nested\":{\"x\":1,\"x\":2}}}",
        ",\"ignored\":1e9999}",
        ",\"ignored\":[1,]}",
        "} trailing",
    ] {
        assert_eq!(
            body(format!("{prefix}{suffix}").as_bytes())
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut invalid_utf8 = format!("{prefix},\"ignored\":\"").into_bytes();
    invalid_utf8.extend_from_slice(b"\xff\"}");
    assert_eq!(
        body(&invalid_utf8).await.unwrap_err(),
        Error::InvalidResponse
    );
    for h in [
        "Content-Type: application/json\r\n",
        "Content-Type: application/problem+json; charset=utf-8\r\n",
        "Content-Type: application/json\r\nContent-Encoding: IdEnTiTy\r\n",
    ] {
        assert!(
            one(reply(200, h, valid.as_bytes()), 65536).await.is_ok(),
            "{h}"
        );
    }
    for h in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(one(reply(200, h, valid.as_bytes()), 65536).await.unwrap_err(), Error::InvalidResponse, "{h}");
    }
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(valid.as_bytes()).unwrap();
    let compressed = encoder.finish().unwrap();
    assert_eq!(
        one(
            reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &compressed
            ),
            65536
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
    // Invalid headers must be rejected before waiting for an incomplete body.
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n")
            .await
            .unwrap();
        peer_closed(&mut s).await;
        no_extra(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    assert_eq!(
        timeout(Duration::from_millis(200), c.get_snapshot(REFERENCE))
            .await
            .unwrap()
            .unwrap_err(),
        Error::InvalidResponse
    );
    server.await.unwrap();
}

async fn chunked(size: usize, cap: usize, length: Option<usize>) -> Result<SnapshotSummary, Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        let extra = length
            .map(|n| format!("Content-Length: {n}\r\n"))
            .unwrap_or_default();
        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{extra}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut payload = item().to_string().into_bytes();
        assert!(size >= payload.len());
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
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), cap).unwrap();
    let result = c.get_snapshot(REFERENCE).await;
    server.await.unwrap();
    result
}

#[tokio::test]
async fn actual_streamed_body_limits() {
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
async fn status_before_stalled_body_no_redirect_or_followup() {
    let (dest, dest_url) = listener().await;
    let (origin, url) = listener().await;
    let server = tokio::spawn(async move {
        for status in [302, 404, 501] {
            let (mut s, _) = origin.accept().await.unwrap();
            assert!(request(&mut s)
                .await
                .starts_with("GET /snapshots/secret-reference HTTP/1.1\r\n"));
            s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {dest_url}/secret\r\nContent-Length: 500\r\n\r\n").as_bytes()).await.unwrap();
            peer_closed(&mut s).await;
        }
        no_extra(&origin).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    for status in [302, 404, 501] {
        let err = timeout(Duration::from_millis(250), c.get_snapshot(REFERENCE))
            .await
            .expect("status must precede body")
            .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
    }
    server.await.unwrap();
    no_extra(&dest).await;
}

#[tokio::test]
async fn real_timeout_and_cancel_close_received_request() {
    for cancel in [false, true] {
        let (l, url) = listener().await;
        let c = DaytonaClient::build(
            config(&url, KEY),
            if cancel {
                Duration::from_secs(3)
            } else {
                Duration::from_millis(150)
            },
            65536,
        )
        .unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            assert!(request(&mut s)
                .await
                .starts_with("GET /snapshots/secret-reference HTTP/1.1\r\n"));
            tx.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        let task = tokio::spawn(async move { c.get_snapshot(REFERENCE).await });
        rx.await.unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let err = timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(err, Error::Timeout);
            for text in [format!("{err:?}"), format!("{err}")] {
                assert!(!text.contains("secret"));
                assert!(!text.contains(&url));
            }
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn actual_error_and_client_debug_surfaces_are_redacted() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for wire in [
            reply(
                403,
                "Content-Type: application/json\r\n",
                br#"{"secret-server-data":"secret-detail"}"#,
            ),
            reply(
                200,
                "Content-Type: application/json\r\n",
                br#"{"secret-server-data": invalid}"#,
            ),
        ] {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(&wire).await.unwrap();
        }
        no_extra(&l).await;
    });
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    let debug = format!("{c:?}");
    assert!(!debug.contains(KEY));
    assert!(!debug.contains(&url));
    for expected in [Error::HttpStatus { status: 403 }, Error::InvalidResponse] {
        let err = c.get_snapshot(REFERENCE).await.unwrap_err();
        assert_eq!(err, expected);
        for text in [format!("{err:?}"), format!("{err}")] {
            assert!(!text.contains("secret"));
            assert!(!text.contains(&url));
        }
    }
    server.await.unwrap();
}

#[tokio::test]
async fn timeout_and_cancel_after_partial_success_body() {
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
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"secret-body\":").await.unwrap();
            tx.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        let task = tokio::spawn(async move { c.get_snapshot(REFERENCE).await });
        rx.await.unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let err = timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(err, Error::Timeout);
            for text in [format!("{err:?}"), format!("{err}")] {
                assert!(!text.contains("secret"));
                assert!(!text.contains(&url));
            }
        }
        server.await.unwrap();
    }
}
