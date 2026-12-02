use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-list-key";
const JSON: &str = "Content-Type: application/json\r\n";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item(name: &str) -> Value {
    json!({"name":name,"allowed_domains":["a.example","", "a.example"],"description":"description-sentinel", "created_at":"2024-02-29T12:34:56.123+05:30", "updated_at":"2023-01-02T03:04:05z", "value":"unexpected-value-sentinel"})
}
fn envelope(items: Vec<Value>) -> Value {
    json!({"secrets":items})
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
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    while !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(bytes).unwrap()
}
async fn no_more(l: &TcpListener) {
    assert!(timeout(Duration::from_millis(50), l.accept())
        .await
        .is_err());
}
async fn one(wire: Vec<u8>, max_body: usize) -> Result<SecretMetadataPage, Error> {
    let (l, url) = listener().await;
    let (completed, observe) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("GET /secrets HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        // Retain the listener until parsing and projection have completed.
        observe.await.unwrap();
        no_more(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), max_body).unwrap();
    let result = c.list_secrets(ListSecretsOptions::default()).await;
    completed.send(()).unwrap();
    task.await.unwrap();
    result
}
async fn body(bytes: &[u8]) -> Result<SecretMetadataPage, Error> {
    one(response(200, JSON, bytes), 100_000).await
}
async fn value(v: Value) -> Result<SecretMetadataPage, Error> {
    body(v.to_string().as_bytes()).await
}
fn check_item(v: &SecretMetadata, name: &str) {
    assert_eq!(v.expose_name(), name);
    assert_eq!(v.expose_allowed_domains(), &["a.example", "", "a.example"]);
    assert_eq!(v.expose_description(), Some("description-sentinel"));
    assert_eq!(v.expose_created_at(), "2024-02-29T12:34:56.123+05:30");
    assert_eq!(v.expose_updated_at(), "2023-01-02T03:04:05z");
}

#[tokio::test]
async fn wire_order_encoding_headers_and_isolation() {
    let (a, ua) = listener().await;
    let (b, ub) = listener().await;
    let ta = tokio::spawn(async move {
        for path in [
            "/prefix/secrets",
            "/prefix/secrets?cursor=&limit=1",
            "/prefix/secrets?cursor=a+b%2B%2F%E9%9B%AA&limit=200",
        ] {
            let (mut s, _) = a.accept().await.unwrap();
            let req = request(&mut s).await;
            assert!(
                req.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
                "{req}"
            );
            let lower = req.to_ascii_lowercase();
            for header in [
                "authorization: bearer first-synthetic-key\r\n",
                "accept: application/json\r\n",
                "accept-encoding: identity\r\n",
                "x-daytona-source: sdk-rust\r\n",
            ] {
                assert!(lower.contains(header));
            }
            assert!(lower.contains(&format!(
                "x-daytona-sdk-version: {}\r\n",
                env!("CARGO_PKG_VERSION")
            )));
            assert!(lower.contains(&format!(
                "user-agent: sdk-rust/{}\r\n",
                env!("CARGO_PKG_VERSION")
            )));
            assert!(req.ends_with("\r\n\r\n"));
            assert!(!lower.contains("content-length:"));
            s.write_all(&response(200, JSON, br#"{"secrets":[]}"#))
                .await
                .unwrap();
        }
        no_more(&a).await;
    });
    let tb = tokio::spawn(async move {
        let (mut s, _) = b.accept().await.unwrap();
        let req = request(&mut s).await;
        assert!(req.starts_with("GET /other/secrets HTTP/1.1\r\n"));
        assert!(req
            .to_ascii_lowercase()
            .contains("authorization: bearer second-synthetic-key\r\n"));
        s.write_all(&response(200, JSON, br#"{"secrets":[]}"#))
            .await
            .unwrap();
        no_more(&b).await;
    });
    let ca = DaytonaClient::build(
        config(&format!("{ua}/prefix/"), "first-synthetic-key"),
        Duration::from_secs(3),
        65536,
    )
    .unwrap();
    let cb = DaytonaClient::build(
        config(&format!("{ub}/other"), "second-synthetic-key"),
        Duration::from_secs(3),
        65536,
    )
    .unwrap();
    for opts in [
        ListSecretsOptions::default(),
        ListSecretsOptions {
            cursor: Some(""),
            limit: Some(1),
        },
        ListSecretsOptions {
            cursor: Some("a b+/雪"),
            limit: Some(200),
        },
    ] {
        assert!(ca
            .list_secrets(opts)
            .await
            .unwrap()
            .expose_items()
            .is_empty());
    }
    cb.list_secrets(ListSecretsOptions::default())
        .await
        .unwrap();
    ta.await.unwrap();
    tb.await.unwrap();
}

#[tokio::test]
async fn invalid_limits_fail_before_network_and_debug_is_invariant() {
    let (l, url) = listener().await;
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65536).unwrap();
    for limit in [0, 201, u16::MAX] {
        let opt = ListSecretsOptions {
            cursor: Some("cursor-sentinel"),
            limit: Some(limit),
        };
        assert_eq!(
            format!("{opt:?}"),
            format!("{:?}", ListSecretsOptions::default())
        );
        let e = c.list_secrets(opt).await.unwrap_err();
        assert_eq!(e, Error::InvalidListLimit);
        assert!(!format!("{e:?} {e}").contains("cursor-sentinel"));
    }
    no_more(&l).await;
}

#[tokio::test]
async fn projection_cursor_order_duplicates_and_redaction() {
    let root = json!({"secrets":[item("first-name"), item("second-name"),item("second-name")], "next_cursor":"cursor-sentinel", "extra":{"value":"nested-sentinel"}});
    let page = value(root).await.unwrap();
    assert_eq!(page.expose_next_cursor(), Some("cursor-sentinel"));
    assert_eq!(page.expose_items().len(), 3);
    for (v, name) in page
        .expose_items()
        .iter()
        .zip(["first-name", "second-name", "second-name"])
    {
        check_item(v, name);
    }
    let empty = value(json!({"secrets":[]})).await.unwrap();
    assert_eq!(format!("{page:?}"), format!("{empty:?}"));
    assert_eq!(
        format!("{:?}", page.expose_items()[0]),
        format!("{:?}", page.expose_items()[1])
    );
    for s in [
        "cursor-sentinel",
        "first-name",
        "description-sentinel",
        "unexpected-value-sentinel",
        "2024-02-29",
        "a.example",
    ] {
        assert!(!format!("{page:?} {:?}", page.expose_items()[0]).contains(s));
    }
    for (extra, expected) in [
        (json!({}), None),
        (json!({"next_cursor":null}), None),
        (json!({"next_cursor":""}), Some("")),
        (json!({"next_cursor":"  +/雪"}), Some("  +/雪")),
        (json!({"nextCursor":"ignored"}), None),
    ] {
        let mut v = envelope(vec![]);
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert_eq!(value(v).await.unwrap().expose_next_cursor(), expected);
    }
}

#[tokio::test]
async fn envelope_and_shared_projection_fail_whole_page() {
    for v in [
        json!(null),
        json!([]),
        json!({}),
        json!({"secrets":null}),
        json!({"secrets":{}}),
        json!({"secrets":[null]}),
        json!({"secrets":[[]]}),
        json!({"secrets":[],"next_cursor":1}),
        json!({"secrets":[],"next_cursor":false}),
    ] {
        assert_eq!(value(v).await.unwrap_err(), Error::InvalidResponse);
    }
    for field in ["name", "allowed_domains", "created_at", "updated_at"] {
        for variant in 0..3 {
            let mut bad = item("bad");
            match variant {
                0 => {
                    bad.as_object_mut().unwrap().remove(field);
                }
                1 => bad[field] = Value::Null,
                _ => bad[field] = json!(false),
            }
            let e = value(envelope(vec![item("good"), bad, item("also-good")]))
                .await
                .unwrap_err();
            assert_eq!(e, Error::InvalidResponse, "{field} {variant}");
            for s in ["bad", "good", "unexpected-value-sentinel", KEY] {
                assert!(!format!("{e:?} {e}").contains(s));
            }
        }
    }
    for (field, bad) in [
        ("allowed_domains", json!(["ok", null])),
        ("description", json!(1)),
        ("created_at", json!("2023-02-29T00:00:00Z")),
        ("updated_at", json!("2024-01-01T00:00:00")),
        ("updated_at", json!("2024-01-01T00:00:00.Z")),
    ] {
        let mut v = item("bad");
        v[field] = bad;
        assert_eq!(
            value(envelope(vec![item("good"), v])).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut v = item("empty");
    v.as_object_mut().unwrap().remove("description");
    let mut w = item("null");
    w["description"] = Value::Null;
    let mut x = item("empty-description");
    x["description"] = json!("");
    let page = value(envelope(vec![v, w, x])).await.unwrap();
    assert_eq!(
        page.expose_items()
            .iter()
            .map(|i| i.expose_description())
            .collect::<Vec<_>>(),
        vec![None, None, Some("")]
    );
}

#[tokio::test]
async fn item_count_before_cursor_and_projection() {
    let items: Vec<_> = (0..200).map(|i| item(&format!("name-{i}"))).collect();
    let text = envelope(items.clone()).to_string();
    assert!(text.len() < 65536);
    let page = body(text.as_bytes()).await.unwrap();
    assert_eq!(page.expose_items().len(), 200);
    for (i, v) in page.expose_items().iter().enumerate() {
        check_item(v, &format!("name-{i}"));
    }
    let mut over = items;
    over.push(item("name-200"));
    let mut root = envelope(over.clone());
    root["next_cursor"] = json!(false);
    assert!(root.to_string().len() < 65536);
    assert_eq!(value(root).await.unwrap_err(), Error::ResponseTooLarge);
    over[0]["created_at"] = json!("invalid");
    let root = envelope(over);
    assert!(root.to_string().len() < 65536);
    assert_eq!(value(root).await.unwrap_err(), Error::ResponseTooLarge);
}

#[tokio::test]
async fn media_encoding_and_strict_json() {
    let valid = envelope(vec![item("valid")]).to_string();
    for headers in [
        JSON,
        "Content-Type: application/problem+json; charset=utf-8\r\n",
        "Content-Type: application/json\r\nContent-Encoding:  IdEnTiTy \r\n",
    ] {
        assert!(one(response(200, headers, valid.as_bytes()), 65536)
            .await
            .is_ok());
    }
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(one(response(200, headers, valid.as_bytes()), 65536).await.unwrap_err(), Error::InvalidResponse, "{headers}");
    }
    // Genuine gzip bytes, not JSON carrying only a misleading encoding label.
    use std::io::Write;
    let mut compressor = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    compressor.write_all(valid.as_bytes()).unwrap();
    let compressed = compressor.finish().unwrap();
    assert_eq!(
        one(
            response(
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
    for bad in [
        &b"\xff"[..],
        &b"{\"secrets\":[]} trailing"[..],
        &b"{\"secrets\":[],\"ignored\":{\"a\":1,\"a\":2}}"[..],
        &b"{\"secrets\":[{\"name\":\"x\",\"name\":\"y\"}]}"[..],
    ] {
        assert_eq!(body(bad).await.unwrap_err(), Error::InvalidResponse);
    }
}

#[tokio::test]
async fn streamed_actual_byte_limits_and_smaller_cap() {
    for (size, cap, success, chunked) in [
        (65536, 100_000, true, false),
        (65537, 100_000, false, false),
        (1024, 1024, true, true),
        (1025, 1024, false, true),
    ] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            let mut bytes = envelope(vec![item("boundary")]).to_string().into_bytes();
            assert!(bytes.len() < size);
            bytes.resize(size, b' ');
            if chunked {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n").await.unwrap();
                let middle = bytes.len() / 2;
                for part in [&bytes[..middle], &bytes[middle..]] {
                    let _ = s
                        .write_all(format!("{:x}\r\n", part.len()).as_bytes())
                        .await;
                    let _ = s.write_all(part).await;
                    let _ = s.write_all(b"\r\n").await;
                }
                let _ = s.write_all(b"0\r\n\r\n").await;
            } else {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n").await.unwrap();
                let middle = bytes.len() / 2;
                let _ = s.write_all(&bytes[..middle]).await;
                let _ = s.write_all(&bytes[middle..]).await;
            }
            drop(s);
            no_more(&l).await;
        });
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), cap).unwrap();
        let result = c.list_secrets(ListSecretsOptions::default()).await;
        if success {
            check_item(&result.unwrap().expose_items()[0], "boundary");
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn status_precedes_headers_and_stalled_body_and_redirect_is_not_followed() {
    let (origin, url) = listener().await;
    let (target, target_url) = listener().await;
    let (completed, observe) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for status in [302, 404] {
            let (mut s, _) = origin.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {target_url}/destination\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 99999\r\n\r\n").as_bytes()).await.unwrap();
            let mut byte = [0];
            let closed = timeout(Duration::from_secs(3), s.read(&mut byte))
                .await
                .unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
        }
        observe.await.unwrap();
        no_more(&origin).await;
        no_more(&target).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), 65536).unwrap();
    for status in [302, 404] {
        let e = timeout(
            Duration::from_secs(2),
            c.list_secrets(ListSecretsOptions {
                cursor: Some("cursor-sentinel"),
                limit: None,
            }),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        for s in [KEY, url.as_str(), "cursor-sentinel", "destination"] {
            assert!(!format!("{e:?} {e}").contains(s));
        }
    }
    completed.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn in_flight_cancellation_and_timeout_are_observed() {
    for cancel in [true, false] {
        let (l, url) = listener().await;
        let (sent, seen) = tokio::sync::oneshot::channel();
        let (completed, observe) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999\r\n\r\n{").await.unwrap();
            sent.send(()).unwrap();
            let mut byte = [0];
            let closed = timeout(Duration::from_secs(20), s.read(&mut byte))
                .await
                .unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
            observe.await.unwrap();
            no_more(&l).await;
        });
        // Leave eight seconds for request receipt before the ten-second deadline;
        // receipt is explicitly acknowledged before cancellation or timeout.
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(10), 65536).unwrap();
        let call = tokio::spawn(async move {
            c.list_secrets(ListSecretsOptions {
                cursor: Some("cursor-sentinel"),
                limit: None,
            })
            .await
        });
        timeout(Duration::from_secs(8), seen)
            .await
            .unwrap()
            .unwrap();
        if cancel {
            call.abort();
            assert!(call.await.unwrap_err().is_cancelled());
        } else {
            let e = call.await.unwrap().unwrap_err();
            assert_eq!(e, Error::Timeout);
            for s in [KEY, url.as_str(), "cursor-sentinel"] {
                assert!(!format!("{e:?} {e}").contains(s));
            }
        }
        completed.send(()).unwrap();
        server.await.unwrap();
    }
}
