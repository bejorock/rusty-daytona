use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "image-secret-key";
const EMPTY: &[u8] = br#"{"images":[]}"#;

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item(id: &str) -> Value {
    json!({"id":id,"name":"secret-name","status":"future-secret-status", "class":"future-secret-class", "origin":"future-secret-origin", "retention":"idle", "region_id":"secret-region", "region_ids":["secret-r2","secret-r1","secret-r2"], "created_at":"2024-02-29t23:59:59.123456789+23:59", "updated_at":"2020-01-02T03:04:05.001Z", "format_version":-7, "anonymous":true, "format_outdated":false, "platform":true, "default":false, "deprecated":true})
}

fn compact_item() -> Value {
    json!({"id":"", "status":"", "class":"", "origin":"", "retention":"idle", "region_id":"", "region_ids":[], "created_at":"2020-01-01T00:00:00Z", "updated_at":"2020-01-01T00:00:00Z", "format_version":0, "anonymous":false, "format_outdated":false, "platform":false, "default":false, "deprecated":false})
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
async fn read_request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(bytes).unwrap()
}
async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(35), listener.accept())
        .await
        .is_err());
}
async fn one(wire: Vec<u8>, max_body: usize) -> Result<ImageSearchPage, Error> {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let req = read_request(&mut socket).await;
        assert!(req.starts_with("GET /images/search?anonymous=false HTTP/1.1\r\n"));
        let _ = socket.write_all(&wire).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), max_body).unwrap();
    let result = c.list_images(Default::default()).await;
    server.await.unwrap();
    result
}
async fn body(body: &[u8]) -> Result<ImageSearchPage, Error> {
    one(
        reply(200, "Content-Type: application/json\r\n", body),
        1_000_000,
    )
    .await
}
async fn value(v: Value) -> Result<ImageSearchPage, Error> {
    body(v.to_string().as_bytes()).await
}

#[tokio::test]
async fn redirect_and_stalled_error_are_status_first() {
    let (destination, dest_url) = listener().await;
    let (origin, url) = listener().await;
    let task = tokio::spawn(async move {
        for status in [302, 403] {
            let (mut s, _) = origin.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {dest_url}/secret\r\nContent-Length: 500\r\n\r\n").as_bytes()).await.unwrap();
            // Hold each incomplete body past the caller's status deadline.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(180)).await;
                drop(s);
            });
        }
        no_extra(&origin).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    for status in [302, 403] {
        let err = timeout(
            Duration::from_millis(120),
            c.list_images(Default::default()),
        )
        .await
        .expect("status must not wait for body")
        .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
    }
    task.await.unwrap();
    no_extra(&destination).await;
}

#[tokio::test]
async fn content_headers_are_strict_and_precede_body() {
    for h in [
        "Content-Type: application/json\r\n",
        "Content-Type: application/problem+json; charset=utf-8\r\n",
        "Content-Type: application/json\r\nContent-Encoding: IdEnTiTy\r\n",
    ] {
        assert!(one(reply(200, h, EMPTY), 65536).await.is_ok(), "{h}");
    }
    for h in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(one(reply(200,h,EMPTY),65536).await.unwrap_err(), Error::InvalidResponse, "{h}");
    }
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    assert_eq!(
        timeout(
            Duration::from_millis(100),
            c.list_images(Default::default())
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::InvalidResponse
    );
    task.await.unwrap();
}

async fn chunked(
    size: usize,
    cap: usize,
    length_header: Option<usize>,
) -> Result<ImageSearchPage, Error> {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        let extra = length_header
            .map(|n| format!("Content-Length: {n}\r\n"))
            .unwrap_or_default();
        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{extra}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut payload = EMPTY.to_vec();
        payload.resize(size, b' ');
        for chunk in payload.chunks(1024) {
            if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await
                .is_err()
            {
                return;
            }
            if s.write_all(chunk).await.is_err() {
                return;
            }
            if s.write_all(b"\r\n").await.is_err() {
                return;
            }
            tokio::task::yield_now().await;
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), cap).unwrap();
    let result = c.list_images(Default::default()).await;
    task.await.unwrap();
    result
}

#[tokio::test]
async fn streamed_aggregate_cap_and_actual_encoded_body() {
    assert!(chunked(65536, 1_000_000, None).await.is_ok());
    assert_eq!(
        chunked(65537, 1_000_000, None).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    assert!(chunked(128, 128, Some(999999)).await.is_ok());
    assert_eq!(
        chunked(129, 128, Some(1)).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(EMPTY).unwrap();
    let zipped = encoder.finish().unwrap();
    assert_eq!(
        one(
            reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &zipped
            ),
            65536
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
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

#[tokio::test]
async fn actual_timeout_and_cancellation_close_the_received_request() {
    for cancel in [false, true] {
        let (l, url) = listener().await;
        let c = DaytonaClient::build(
            config(&url, KEY),
            if cancel {
                Duration::from_secs(3)
            } else {
                Duration::from_millis(100)
            },
            65536,
        )
        .unwrap();
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let req = read_request(&mut s).await;
            assert!(req
                .starts_with("GET /images/search?anonymous=false&name=secret-filter HTTP/1.1\r\n"));
            received_tx.send(()).unwrap();
            peer_closed(&mut s).await;
            no_extra(&l).await;
        });
        let request = tokio::spawn(async move {
            c.list_images(ListImagesOptions {
                name: Some("secret-filter"),
                ..Default::default()
            })
            .await
        });
        received_rx.await.unwrap();
        if cancel {
            request.abort();
            assert!(request.await.unwrap_err().is_cancelled());
        } else {
            let err = timeout(Duration::from_secs(2), request)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(err, Error::Timeout);
            for rendered in [format!("{err:?}"), format!("{err}")] {
                assert!(!rendered.contains("secret"));
                assert!(!rendered.contains(&url));
            }
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn actual_error_surfaces_are_sanitized() {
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
                br#"{"images":[],"secret-server-data": invalid}"#,
            ),
        ] {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(&wire).await.unwrap();
        }
        no_extra(&l).await;
    });
    let c = DaytonaClient::new(config(&url, KEY)).unwrap();
    for expected in [Error::HttpStatus { status: 403 }, Error::InvalidResponse] {
        let err = c
            .list_images(ListImagesOptions {
                name: Some("secret-filter"),
                cursor: Some("secret-cursor"),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err, expected);
        for text in [format!("{err:?}"), format!("{err}")] {
            assert!(!text.contains("secret"));
            assert!(!text.contains(&url));
        }
    }
    server.await.unwrap();
}

async fn detail_body(body: &[u8]) -> Result<ImageSummary, Error> {
    let (l, url) = listener().await;
    let wire = reply(200, "Content-Type: application/json\r\n", body);
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(read_request(&mut s)
            .await
            .starts_with("GET /images/alias HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 1_000_000).unwrap();
    let result = c.get_image("alias").await;
    task.await.unwrap();
    result
}

#[tokio::test]
async fn routes_filters_preflight_isolation_and_fallback() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), "secret-key-one")).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "secret-key-two")).unwrap();
    for limit in [0, 201, u16::MAX] {
        assert_eq!(
            c1.list_images(ListImagesOptions {
                limit: Some(limit),
                ..Default::default()
            })
            .await
            .unwrap_err(),
            Error::InvalidListLimit
        );
    }
    for id in [
        "search",
        "",
        " \t\n",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{a0}\u{2003}",
        ".",
        "..",
    ] {
        assert_eq!(c1.get_image(id).await.unwrap_err(), Error::InvalidConfig);
    }
    assert_eq!(
        DaytonaClient::new(config(&u1, "")).unwrap_err(),
        Error::InvalidConfig
    );
    assert_eq!(
        DaytonaClient::new(config("invalid://localhost", KEY)).unwrap_err(),
        Error::InvalidConfig
    );
    no_extra(&l1).await;
    no_extra(&l2).await;
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for status in [200, 200, 200, 200, 200, 200, 501, 404, 200, 501, 404, 501] {
            let (mut s, _) = l1.accept().await.unwrap();
            requests.push(read_request(&mut s).await);
            let body = if requests.len() == 5 || requests.len() == 6 {
                item("secret-alias-id").to_string().into_bytes()
            } else {
                EMPTY.to_vec()
            };
            s.write_all(&reply(status, "Content-Type: application/json\r\n", &body))
                .await
                .unwrap();
        }
        no_extra(&l1).await;
        requests
    });
    let task2 = tokio::spawn(async move {
        let mut requests = Vec::new();
        for body in [EMPTY.to_vec(), item("other-id").to_string().into_bytes()] {
            let (mut s, _) = l2.accept().await.unwrap();
            requests.push(read_request(&mut s).await);
            s.write_all(&reply(200, "Content-Type: application/json\r\n", &body))
                .await
                .unwrap();
        }
        no_extra(&l2).await;
        requests
    });
    c1.list_images(Default::default()).await.unwrap();
    c1.list_images(ListImagesOptions {
        cursor: Some(" +/é%?&="),
        limit: Some(1),
        anonymous: true,
        platform: Some(ImagePlatformFilter::ProjectOnly),
        sandbox_id: Some("s +/雪%?&="),
        name: Some("n +/é%?&="),
    })
    .await
    .unwrap();
    c1.list_images(ListImagesOptions {
        cursor: Some(""),
        limit: Some(200),
        anonymous: false,
        platform: Some(ImagePlatformFilter::PlatformOnly),
        sandbox_id: Some(""),
        name: Some(""),
    })
    .await
    .unwrap();
    c1.list_images(ListImagesOptions {
        platform: Some(ImagePlatformFilter::Any),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        c1.get_image("Search").await.unwrap().expose_id(),
        "secret-alias-id"
    );
    assert_eq!(
        c1.get_image(" a+/?#雪% ").await.unwrap().expose_id(),
        "secret-alias-id"
    );
    assert_eq!(
        c1.list_images(Default::default()).await.unwrap_err(),
        Error::HttpStatus { status: 501 }
    );
    c1.list_images(Default::default()).await.unwrap();
    for status in [501, 404, 501] {
        assert_eq!(
            c1.list_images(Default::default()).await.unwrap_err(),
            Error::HttpStatus { status }
        );
    }
    c2.list_images(Default::default()).await.unwrap();
    assert_eq!(c2.get_image("other").await.unwrap().expose_id(), "other-id");
    let requests = task.await.unwrap();
    for (req, path) in requests.iter().zip([
        "/prefix/images/search?anonymous=false",
        "/prefix/images/search?cursor=+%2B%2F%C3%A9%25%3F%26%3D&limit=1&anonymous=true&platform=false&sandbox_id=s+%2B%2F%E9%9B%AA%25%3F%26%3D&name=n+%2B%2F%C3%A9%25%3F%26%3D",
        "/prefix/images/search?cursor=&limit=200&anonymous=false&platform=true&sandbox_id=&name=",
        "/prefix/images/search?anonymous=false&platform=any",
        "/prefix/images/Search",
        "/prefix/images/%20a%2B%2F%3F%23%E9%9B%AA%25%20",
        "/prefix/images/search?anonymous=false", "/prefix/images/search?anonymous=false", "/prefix/images?anonymous=false", "/prefix/images?anonymous=false", "/prefix/images?anonymous=false", "/prefix/images?anonymous=false",
    ]) {
        assert!(req.starts_with(&format!("GET {path} HTTP/1.1\r\n")), "{req}");
        let lower = req.to_ascii_lowercase();
        for h in ["authorization: bearer secret-key-one".to_string(), "accept: application/json".into(), "accept-encoding: identity".into(), "x-daytona-source: sdk-rust".into(), format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")), format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION"))] {
            assert!(lower.contains(&format!("\r\n{h}\r\n")), "{h}");
        }
        assert!(req.ends_with("\r\n\r\n"));
        assert!(!lower.contains("transfer-encoding:"));
        assert!(!lower.contains("secret-key-two"));
        for line in lower.lines() { if let Some(n) = line.strip_prefix("content-length:") { assert_eq!(n.trim(), "0"); } }
    }
    let requests = task2.await.unwrap();
    for (r, path) in requests.iter().zip([
        "/other/images/search?anonymous=false",
        "/other/images/other",
    ]) {
        assert!(r.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        assert!(r
            .to_ascii_lowercase()
            .contains("\r\nauthorization: bearer secret-key-two\r\n"));
        assert!(!r.contains("secret-key-one"));
    }
}

#[tokio::test]
async fn complete_projection_and_redaction() {
    let first = item("secret-one");
    let mut second = item("secret-two");
    for key in [
        "bytes",
        "disk_mib",
        "error",
        "expires_at",
        "layer_count",
        "source",
        "imported_from",
        "cursor",
    ] {
        second[key] = json!({"unexpected":[true, 3]});
    }
    let p = value(json!({"images":[first.clone(),second,first.clone()], "next_cursor":"secret-next", "nextCursor":false})).await.unwrap();
    assert_eq!(p.expose_next_cursor(), Some("secret-next"));
    let records = p.expose_items();
    assert_eq!(
        records.iter().map(|r| r.expose_id()).collect::<Vec<_>>(),
        ["secret-one", "secret-two", "secret-one"]
    );
    let r = &records[0];
    assert_eq!(r.expose_name(), Some("secret-name"));
    assert_eq!(r.expose_status(), "future-secret-status");
    assert_eq!(r.expose_sandbox_class(), "future-secret-class");
    assert_eq!(r.expose_origin(), "future-secret-origin");
    assert_eq!(r.expose_retention(), "idle");
    assert_eq!(r.expose_region_id(), "secret-region");
    assert_eq!(
        r.expose_region_ids(),
        ["secret-r2", "secret-r1", "secret-r2"]
    );
    assert_eq!(r.expose_created_at(), "2024-02-29t23:59:59.123456789+23:59");
    assert_eq!(r.expose_updated_at(), "2020-01-02T03:04:05.001Z");
    assert_eq!(r.format_version(), -7);
    assert!(r.is_anonymous());
    assert!(!r.is_format_outdated());
    assert!(r.is_platform());
    assert!(!r.is_default());
    assert!(r.is_deprecated());
    let detail = detail_body(first.to_string().as_bytes()).await.unwrap();
    assert_eq!(detail.expose_id(), "secret-one");
    assert_eq!(detail.expose_name(), Some("secret-name"));
    assert_eq!(detail.expose_status(), "future-secret-status");
    assert_eq!(detail.expose_sandbox_class(), "future-secret-class");
    assert_eq!(detail.expose_origin(), "future-secret-origin");
    assert_eq!(detail.expose_retention(), "idle");
    assert_eq!(detail.expose_region_id(), "secret-region");
    assert_eq!(
        detail.expose_region_ids(),
        ["secret-r2", "secret-r1", "secret-r2"]
    );
    assert_eq!(
        detail.expose_created_at(),
        "2024-02-29t23:59:59.123456789+23:59"
    );
    assert_eq!(detail.expose_updated_at(), "2020-01-02T03:04:05.001Z");
    assert_eq!(detail.format_version(), -7);
    assert!(detail.is_anonymous());
    assert!(!detail.is_format_outdated());
    assert!(detail.is_platform());
    assert!(!detail.is_default());
    assert!(detail.is_deprecated());
    let opt = ListImagesOptions {
        cursor: Some("secret-cursor"),
        limit: Some(173),
        anonymous: true,
        platform: Some(ImagePlatformFilter::Any),
        sandbox_id: Some("secret-sandbox"),
        name: Some("secret-filter"),
    };
    for d in [
        format!("{p:?}"),
        format!("{r:?}"),
        format!("{detail:?}"),
        format!("{opt:?}"),
    ] {
        assert!(!d.contains("secret"), "{d}");
        assert!(!d.contains("173"), "{d}");
        assert!(!d.contains('3'), "{d}");
    }
    for retention in ["permanent", "idle", "unknown_default_open_api"] {
        let mut v = item("");
        v["retention"] = json!(retention);
        for field in ["status", "class", "origin", "region_id"] {
            v[field] = json!("");
        }
        assert_eq!(
            detail_body(v.to_string().as_bytes())
                .await
                .unwrap()
                .expose_retention(),
            retention
        );
    }
    for name in [None, Some(json!(null)), Some(json!(""))] {
        let mut v = item("id");
        if let Some(name) = name {
            v["name"] = name;
        } else {
            v.as_object_mut().unwrap().remove("name");
        }
        let expected = v.get("name").and_then(Value::as_str);
        assert_eq!(
            detail_body(v.to_string().as_bytes())
                .await
                .unwrap()
                .expose_name(),
            expected
        );
    }
}

#[tokio::test]
async fn projection_validation_count_cursor_and_strict_structure() {
    for v in [
        json!(null),
        json!([]),
        json!({}),
        json!({"images":null}),
        json!({"images":{}}),
        json!({"images":[null]}),
        json!({"images":[item("good"),{}]}),
    ] {
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    for k in [
        "id",
        "status",
        "class",
        "origin",
        "retention",
        "region_id",
        "created_at",
        "updated_at",
        "anonymous",
        "format_outdated",
        "platform",
        "default",
        "deprecated",
        "format_version",
        "region_ids",
    ] {
        for bad in [None, Some(json!(null)), Some(json!({}))] {
            let mut v = item("secret-id");
            if let Some(bad) = bad {
                v[k] = bad;
            } else {
                v.as_object_mut().unwrap().remove(k);
            }
            assert_eq!(
                value(json!({"images":[v.clone()]})).await.unwrap_err(),
                Error::InvalidResponse,
                "{k}"
            );
            assert_eq!(
                detail_body(v.to_string().as_bytes()).await.unwrap_err(),
                Error::InvalidResponse,
                "{k}"
            );
        }
    }
    for (field, bad_values) in [
        ("name", vec![json!(true), json!(1), json!([])]),
        (
            "retention",
            vec![json!(""), json!("future"), json!("Permanent")],
        ),
        (
            "region_ids",
            vec![json!("str"), json!(["ok", null]), json!([1])],
        ),
        (
            "created_at",
            vec![
                json!(""),
                json!("2024-02-30T00:00:00Z"),
                json!("2024-01-01T00:00:00"),
                json!("2024-01-01T00:00:00.Z"),
                json!("2024-01-01T00:00:60Z"),
            ],
        ),
        (
            "updated_at",
            vec![
                json!(""),
                json!("2024-02-30T00:00:00Z"),
                json!("2024-01-01T00:00:00"),
            ],
        ),
    ] {
        for bad in bad_values {
            let mut v = item("id");
            v[field] = bad;
            assert_eq!(
                value(json!({"images":[v.clone()]})).await.unwrap_err(),
                Error::InvalidResponse,
                "{field}"
            );
            assert_eq!(
                detail_body(v.to_string().as_bytes()).await.unwrap_err(),
                Error::InvalidResponse,
                "{field}"
            );
        }
    }
    for (cursor, expected) in [
        (None, None),
        (Some(json!(null)), None),
        (Some(json!("")), Some("")),
        (Some(json!("secret-cursor")), Some("secret-cursor")),
    ] {
        let mut v = json!({"images":[], "nextCursor":{"ignored":true}});
        if let Some(cursor) = cursor {
            v["next_cursor"] = cursor;
        }
        assert_eq!(value(v).await.unwrap().expose_next_cursor(), expected);
    }
    for cursor in [json!(0), json!(false), json!([]), json!({})] {
        assert_eq!(
            value(json!({"images":[], "next_cursor":cursor}))
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    assert_eq!(
        value(json!({"images":vec![compact_item();200]}))
            .await
            .unwrap()
            .expose_items()
            .len(),
        200
    );
    let mut many = vec![compact_item(); 201];
    many[0] = json!(null);
    assert_eq!(
        value(json!({"images":many, "next_cursor":false}))
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    let mut many = vec![compact_item(); 201];
    many[0]["format_version"] = json!(1.5);
    assert_eq!(
        value(json!({"images":many, "next_cursor":false}))
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
    let malformed = format!(
        "{{\"images\":{},\"extra\":{{\"x\":1,\"x\":2}}}}",
        json!(vec![compact_item(); 201])
    )
    .into_bytes();
    assert_eq!(body(&malformed).await.unwrap_err(), Error::InvalidResponse);
    for bad in [
        b"{\"images\":[],\"extra\":{\"x\":1,\"x\":2}}".as_slice(),
        b"{\"images\":[],\"images\":[]}",
        b"{\"images\":[],\"extra\":1e9999}",
        b"{\"images\":[]} trailing",
        b"{\"images\":[],\"extra\":[1,]}",
        b"{\"images\":[],\"extra\":\"\xff\"}",
    ] {
        assert_eq!(body(bad).await.unwrap_err(), Error::InvalidResponse);
    }
    let deeply_nested = format!(
        "{{\"images\":[],\"ignored\":{}0{}}}",
        "[".repeat(200),
        "]".repeat(200)
    );
    assert_eq!(
        body(deeply_nested.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn raw_integer_tokens_identical_for_page_and_detail() {
    let template = item("id")
        .to_string()
        .replace("\"format_version\":-7", "\"format_version\":TOKEN");
    assert!(template.contains("TOKEN"));
    for (token, expected) in [
        ("-0", Some(0)),
        ("0", Some(0)),
        ("-2147483648", Some(i32::MIN)),
        ("2147483647", Some(i32::MAX)),
        ("-17", Some(-17)),
        ("17", Some(17)),
        ("-2147483649", None),
        ("2147483648", None),
        ("1.0", None),
        ("-0.0", None),
        ("1e0", None),
        ("1E+0", None),
        ("\"1\"", None),
        ("true", None),
        ("null", None),
    ] {
        let detail = template.replace("TOKEN", token);
        let page = format!("{{\"images\":[{detail}]}}");
        match expected {
            Some(n) => {
                assert_eq!(
                    detail_body(detail.as_bytes())
                        .await
                        .unwrap()
                        .format_version(),
                    n,
                    "{token}"
                );
                assert_eq!(
                    body(page.as_bytes()).await.unwrap().expose_items()[0].format_version(),
                    n,
                    "{token}"
                );
            }
            None => {
                assert_eq!(
                    detail_body(detail.as_bytes()).await.unwrap_err(),
                    Error::InvalidResponse,
                    "{token}"
                );
                assert_eq!(
                    body(page.as_bytes()).await.unwrap_err(),
                    Error::InvalidResponse,
                    "{token}"
                );
            }
        }
    }
    let nested = format!("{{\"images\":[{}],\"ignored\":{{\"format_version\":1.0}},\"other\":[{{\"format_version\":1e0}}]}}", item("id"));
    assert_eq!(
        body(nested.as_bytes()).await.unwrap().expose_items()[0].format_version(),
        -7
    );
}
