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
    json!({"id":"secret-returned-id", "name":"secret-name", "status":"secret-future-status", "region_id":"secret-region", "origin":"secret-future-origin", "class":"secret-future-class", "retention":"idle", "region_ids":["secret-r2","", "secret-r2"], "created_at":"2024-02-29t23:59:59.123456789+23:59", "updated_at":"2020-01-02T03:04:05.001Z", "format_version":-3, "anonymous":true, "format_outdated":false, "platform":true, "default":false, "deprecated":true})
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
async fn one(wire: Vec<u8>, cap: usize) -> Result<ImageSummary, Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("GET /images/secret-reference HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        no_extra(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), cap).unwrap();
    let result = c.get_image(REFERENCE).await;
    server.await.unwrap();
    result
}
async fn body(b: &[u8]) -> Result<ImageSummary, Error> {
    one(
        reply(200, "Content-Type: application/json\r\n", b),
        1_000_000,
    )
    .await
}
async fn value(v: Value) -> Result<ImageSummary, Error> {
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
            c1.get_image(reference).await.unwrap_err(),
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
        for _ in 0..6 {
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
    for reference in [
        "Search",
        "SEARCH",
        " search ",
        " a+/%?#雪\u{1} ",
        "...",
        " x ",
    ] {
        let result = c1.get_image(reference).await.unwrap();
        assert_eq!(result.expose_id(), "secret-returned-id");
    }
    c2.get_image("independent").await.unwrap();
    for (req, path) in server1.await.unwrap().iter().zip([
        "/prefix/images/Search",
        "/prefix/images/SEARCH",
        "/prefix/images/%20search%20",
        "/prefix/images/%20a%2B%2F%25%3F%23%E9%9B%AA%01%20",
        "/prefix/images/...",
        "/prefix/images/%20x%20",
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
    assert!(req.starts_with("GET /other/images/independent HTTP/1.1\r\n"));
    assert!(req
        .to_ascii_lowercase()
        .contains("\r\nauthorization: bearer secret-key-two\r\n"));
    assert!(!req.contains("secret-key-one"));
}

#[tokio::test]
async fn complete_projection_and_discarded_optional_details() {
    let mut v = item();
    for k in [
        "source",
        "imported_from",
        "bytes",
        "disk_mib",
        "error",
        "expires_at",
        "layer_count",
    ] {
        v[k] = json!({"invalid_domain_shape": [false, null]});
    }
    let r = value(v).await.unwrap();
    assert_eq!(r.expose_id(), "secret-returned-id");
    assert_eq!(r.expose_name(), Some("secret-name"));
    assert_eq!(r.expose_status(), "secret-future-status");
    assert_eq!(r.expose_region_id(), "secret-region");
    assert_eq!(r.expose_origin(), "secret-future-origin");
    assert_eq!(r.expose_retention(), "idle");
    assert_eq!(r.expose_sandbox_class(), "secret-future-class");
    assert_eq!(r.expose_region_ids(), ["secret-r2", "", "secret-r2"]);
    assert_eq!(r.expose_created_at(), "2024-02-29t23:59:59.123456789+23:59");
    assert_eq!(r.expose_updated_at(), "2020-01-02T03:04:05.001Z");
    assert_eq!(r.format_version(), -3);
    assert!(r.is_anonymous());
    assert!(!r.is_format_outdated());
    assert!(r.is_platform());
    assert!(!r.is_default());
    assert!(r.is_deprecated());
    let debug = format!("{r:?}");
    for secret in ["secret", "idle", "2024", "-3"] {
        assert!(!debug.contains(secret));
    }
    let mut empty = item();
    for k in ["id", "name", "status", "origin", "region_id", "class"] {
        empty[k] = json!("");
    }
    empty["region_ids"] = json!(["", ""]);
    let e = value(empty).await.unwrap();
    assert_eq!(e.expose_name(), Some(""));
    assert_eq!(e.expose_status(), "");
    for name in [
        None,
        Some(json!(null)),
        Some(json!("")),
        Some(json!("secret-name")),
    ] {
        let mut v = item();
        match name {
            Some(ref n) => v["name"] = n.clone(),
            None => {
                v.as_object_mut().unwrap().remove("name");
            }
        }
        let result = value(v).await.unwrap();
        assert_eq!(result.expose_name(), name.as_ref().and_then(Value::as_str));
    }
    for bad in [json!(1), json!(false), json!([]), json!({})] {
        let mut v = item();
        v["name"] = bad;
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    for retention in ["permanent", "idle", "unknown_default_open_api"] {
        let mut v = item();
        v["retention"] = json!(retention);
        assert_eq!(value(v).await.unwrap().expose_retention(), retention);
    }
    for retention in ["", "future", "IDLE"] {
        let mut v = item();
        v["retention"] = json!(retention);
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    let mut without_name = item();
    without_name.as_object_mut().unwrap().remove("name");
    let a = value(without_name).await.unwrap();
    let b = value(item()).await.unwrap();
    assert_eq!(
        format!("{a:?}"),
        format!("{b:?}"),
        "Debug must hide presence"
    );
}

#[tokio::test]
async fn required_field_root_and_timestamp_validation() {
    for v in [json!(null), json!([]), json!({}), json!({"image": item()})] {
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    for k in [
        "id",
        "status",
        "region_id",
        "origin",
        "class",
        "retention",
        "created_at",
        "updated_at",
        "region_ids",
        "format_version",
        "anonymous",
        "format_outdated",
        "platform",
        "default",
        "deprecated",
    ] {
        let wrong = if [
            "anonymous",
            "format_outdated",
            "platform",
            "default",
            "deprecated",
        ]
        .contains(&k)
        {
            json!("true")
        } else {
            json!(false)
        };
        for bad in [None, Some(json!(null)), Some(wrong)] {
            let mut v = item();
            if let Some(bad) = bad {
                v[k] = bad;
            } else {
                v.as_object_mut().unwrap().remove(k);
            }
            assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse, "{k}");
        }
    }
    for regions in [
        json!("str"),
        json!(["ok", null]),
        json!([1]),
        json!([false]),
        json!([{}]),
        json!([[]]),
    ] {
        let mut v = item();
        v["region_ids"] = regions;
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    for (field, alias) in [("class", "sandbox_class"), ("default", "is_default")] {
        let mut v = item();
        let original = v.as_object_mut().unwrap().remove(field).unwrap();
        v[alias] = original;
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
    let too_deep = format!(
        "{prefix},\"ignored\":{}0{} }}",
        "[".repeat(128),
        "]".repeat(128)
    );
    assert_eq!(
        body(too_deep.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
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
        timeout(Duration::from_millis(200), c.get_image(REFERENCE))
            .await
            .unwrap()
            .unwrap_err(),
        Error::InvalidResponse
    );
    server.await.unwrap();
}

async fn chunked(size: usize, cap: usize, length: Option<usize>) -> Result<ImageSummary, Error> {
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
    let result = c.get_image(REFERENCE).await;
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
                .starts_with("GET /images/secret-reference HTTP/1.1\r\n"));
            s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {dest_url}/secret\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 500\r\n\r\n").as_bytes()).await.unwrap();
            peer_closed(&mut s).await;
        }
        no_extra(&origin).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    for status in [302, 404, 501] {
        let err = timeout(Duration::from_millis(250), c.get_image(REFERENCE))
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
                .starts_with("GET /images/secret-reference HTTP/1.1\r\n"));
            tx.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        let task = tokio::spawn(async move { c.get_image(REFERENCE).await });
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
        let err = c.get_image(REFERENCE).await.unwrap_err();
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
        let task = tokio::spawn(async move { c.get_image(REFERENCE).await });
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

async fn page_body(raw: &[u8]) -> Result<ImageSearchPage, Error> {
    let (l, url) = listener().await;
    let wire = reply(200, "Content-Type: application/json\r\n", raw);
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("GET /images/search?anonymous=false HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        no_extra(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 1_000_000).unwrap();
    let result = c.list_images(Default::default()).await;
    server.await.unwrap();
    result
}

fn with_version(token: &str) -> String {
    item().to_string().replace(
        "\"format_version\":-3",
        &format!("\"format_version\":{token}"),
    )
}

#[tokio::test]
async fn lexical_i32_for_detail_and_page() {
    for (token, expected) in [
        ("-0", Some(0)),
        ("0", Some(0)),
        ("-1", Some(-1)),
        ("42", Some(42)),
        ("-2147483648", Some(i32::MIN)),
        ("2147483647", Some(i32::MAX)),
        ("-2147483649", None),
        ("2147483648", None),
        ("1.0", None),
        ("-0.0", None),
        ("1.5", None),
        ("1e0", None),
        ("\"1\"", None),
        ("true", None),
        ("null", None),
    ] {
        let raw = with_version(token);
        let detail = body(raw.as_bytes()).await;
        let page = page_body(format!("{{\"images\":[{raw}]}}").as_bytes()).await;
        match expected {
            Some(n) => {
                assert_eq!(detail.unwrap().format_version(), n, "detail {token}");
                assert_eq!(
                    page.unwrap().expose_items()[0].format_version(),
                    n,
                    "page {token}"
                );
            }
            None => {
                assert_eq!(
                    detail.unwrap_err(),
                    Error::InvalidResponse,
                    "detail {token}"
                );
                assert_eq!(page.unwrap_err(), Error::InvalidResponse, "page {token}");
            }
        }
    }
    let raw = with_version("-0");
    let raw = raw.strip_suffix('}').unwrap();
    let nested = format!(
        "{raw},\"ignored\":{{\"format_version\":1.0}},\"array\":[{{\"format_version\":1e0}}]}}"
    );
    assert_eq!(body(nested.as_bytes()).await.unwrap().format_version(), 0);
    let page = format!(
        "{{\"images\":[{nested}],\"format_version\":1.0,\"other\":[{{\"format_version\":1e0}}]}}"
    );
    assert_eq!(
        page_body(page.as_bytes()).await.unwrap().expose_items()[0].format_version(),
        0
    );
}

#[tokio::test]
async fn page_cursors_count_projection_and_structural_precedence() {
    let raw = item().to_string();
    for (cursor, expected) in [
        ("", None),
        (",\"next_cursor\":null", None),
        (",\"next_cursor\":\"\"", Some("")),
        (",\"next_cursor\":\"secret-cursor\"", Some("secret-cursor")),
        (",\"nextCursor\":\"ignored\"", None),
    ] {
        let page = format!("{{\"images\":[{raw},{raw}]{cursor}}}");
        let result = page_body(page.as_bytes()).await.unwrap();
        assert_eq!(result.expose_next_cursor(), expected);
        assert_eq!(result.expose_items().len(), 2);
        assert_eq!(result.expose_items()[0].expose_id(), "secret-returned-id");
        assert_eq!(
            result.expose_items()[1].expose_region_ids(),
            ["secret-r2", "", "secret-r2"]
        );
    }
    for page in [
        "null",
        "{}",
        "{\"images\":null}",
        "{\"images\":{}}",
        "{\"images\":[],\"next_cursor\":42}",
        "{\"images\":[null]}",
    ] {
        assert_eq!(
            page_body(page.as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    let with_cursor = format!(
        "{},\"cursor\":{{\"any\":[false,null]}}}}",
        raw.strip_suffix('}').unwrap()
    );
    assert!(
        page_body(format!("{{\"images\":[{with_cursor}]}}").as_bytes())
            .await
            .is_ok()
    );
    let compact = json!({"id":"i","status":"s","class":"c","origin":"o","retention":"idle","region_id":"r","created_at":"2020-01-01T00:00:00Z","updated_at":"2020-01-01T00:00:00Z","format_version":0,"anonymous":false,"format_outdated":false,"platform":false,"default":false,"deprecated":false,"region_ids":[]}).to_string();
    let items = vec![compact.as_str(); 200].join(",");
    assert_eq!(
        page_body(format!("{{\"images\":[{items}]}}").as_bytes())
            .await
            .unwrap()
            .expose_items()
            .len(),
        200
    );
    let oversized =
        format!("{{\"images\":[{items},{{\"format_version\":1.0}}],\"next_cursor\":false}}");
    assert_eq!(
        page_body(oversized.as_bytes()).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    let malformed = format!("{{\"images\":[{items},{{\"x\":1,\"x\":2}}]}}");
    assert_eq!(
        page_body(malformed.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn list_filters_cursor_limits_and_encoding() {
    let (l, url) = listener().await;
    let c = DaytonaClient::new(config(&format!("{url}/prefix"), KEY)).unwrap();
    for limit in [0, 201, u16::MAX] {
        assert_eq!(
            c.list_images(ListImagesOptions {
                limit: Some(limit),
                ..Default::default()
            })
            .await
            .unwrap_err(),
            Error::InvalidListLimit
        );
    }
    no_extra(&l).await;
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..4 {
            let (mut s, _) = l.accept().await.unwrap();
            requests.push(request(&mut s).await);
            s.write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                br#"{"images":[]}"#,
            ))
            .await
            .unwrap();
        }
        no_extra(&l).await;
        requests
    });
    c.list_images(Default::default()).await.unwrap();
    c.list_images(ListImagesOptions {
        cursor: Some(" +/é%?#"),
        limit: Some(1),
        anonymous: true,
        platform: Some(ImagePlatformFilter::ProjectOnly),
        sandbox_id: Some("s +/雪"),
        name: Some("n +/%"),
    })
    .await
    .unwrap();
    c.list_images(ListImagesOptions {
        cursor: Some(""),
        limit: Some(200),
        anonymous: false,
        platform: Some(ImagePlatformFilter::PlatformOnly),
        sandbox_id: Some(""),
        name: Some(""),
    })
    .await
    .unwrap();
    c.list_images(ListImagesOptions {
        platform: Some(ImagePlatformFilter::Any),
        ..Default::default()
    })
    .await
    .unwrap();
    for (req, target) in server.await.unwrap().iter().zip([
        "/prefix/images/search?anonymous=false",
        "/prefix/images/search?cursor=+%2B%2F%C3%A9%25%3F%23&limit=1&anonymous=true&platform=false&sandbox_id=s+%2B%2F%E9%9B%AA&name=n+%2B%2F%25",
        "/prefix/images/search?cursor=&limit=200&anonymous=false&platform=true&sandbox_id=&name=",
        "/prefix/images/search?anonymous=false&platform=any",
    ]) {
        assert!(req.starts_with(&format!("GET {target} HTTP/1.1\r\n")), "{req}");
        let lower = req.to_ascii_lowercase();
        for header in [format!("authorization: bearer {KEY}"), "accept: application/json".into(), "accept-encoding: identity".into(), "x-daytona-source: sdk-rust".into(), format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")), format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION"))] {
            assert!(lower.contains(&format!("\r\n{header}\r\n")), "{header}");
        }
        assert!(req.ends_with("\r\n\r\n"));
        assert!(!lower.contains("transfer-encoding:"));
        for line in lower.lines() { if let Some(length) = line.strip_prefix("content-length:") { assert_eq!(length.trim(), "0"); } }
    }
}

#[test]
fn image_number_mode_is_scoped_and_prior_parser_is_unchanged() {
    let detail =
        br#"{"format_version":-0,"nested":{"format_version":-0},"other":[{"format_version":-0}]}"#;
    let ordinary = JsonParser::parse(detail).unwrap();
    let image = JsonParser::parse_image(detail, false).unwrap();
    assert_eq!(image["format_version"].as_i64(), Some(0));
    assert_eq!(image["nested"], ordinary["nested"]);
    assert_eq!(image["other"], ordinary["other"]);
    let page = br#"{"images":[{"format_version":-0,"nested":{"format_version":-0}}],"other":[{"format_version":-0}],"format_version":-0}"#;
    let ordinary = JsonParser::parse(page).unwrap();
    let image = JsonParser::parse_image(page, true).unwrap();
    assert_eq!(image["images"][0]["format_version"].as_i64(), Some(0));
    assert_eq!(
        image["images"][0]["nested"],
        ordinary["images"][0]["nested"]
    );
    assert_eq!(image["other"], ordinary["other"]);
    assert_eq!(image["format_version"], ordinary["format_version"]);
    let non_array = br#"{"images":{"format_version":-0}}"#;
    assert_eq!(
        JsonParser::parse_image(non_array, true).unwrap(),
        JsonParser::parse(non_array).unwrap()
    );
}
