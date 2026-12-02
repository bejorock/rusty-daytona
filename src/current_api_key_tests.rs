use super::*;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-key-private";
const MEDIA: &str = "Content-Type: application/json\r\n";
const OBSERVE: Duration = Duration::from_millis(100);

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn request(s: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut b = [0; 2048];
    loop {
        let n = timeout(Duration::from_secs(5), s.read(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&b[..n]);
        if data.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(data).unwrap()
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}
fn minimal() -> Value {
    json!({"id":"id-private", "name":"name-private", "project_id":"project-private",
        "project_permissions":["read", "", "未知", "read"], "created_at":"2024-02-29t23:59:59.123456789012z",
        "context":{"org_id":"../not-uuid", "org_name":"org-private", "project_name":"project-name-private"}, "sync_to_v0":false})
}
fn full() -> Value {
    let mut v = minimal();
    let m = v.as_object_mut().unwrap();
    for (key, value) in [
        ("created_by", "creator-private"),
        ("key_prefix", "prefix-private"),
        ("key_suffix", "suffix-private"),
        ("service_account_id", "account-id-private"),
        ("service_account_name", "account-name-private"),
        ("imported_from", "import-private"),
        ("expires_at", "2020-02-29T00:00:00+23:59"),
        ("last_used_at", "0001-01-01t00:00:00.00000000001z"),
        ("revoked_at", "2000-02-29T23:59:59-10:30"),
        ("token", "token-private"),
        ("extra", "extra-private"),
    ] {
        m.insert(key.into(), json!(value));
    }
    m.get_mut("context")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), json!("context-extra-private"));
    v
}
async fn run(wire: Vec<u8>, cap: usize) -> Result<ProjectApiKey, Error> {
    let (l, url) = listener().await;
    let (done, observed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        assert!(request(&mut s)
            .await
            .starts_with("GET /prefix/api-keys/current HTTP/1.1\r\n"));
        let _ = s.write_all(&wire).await;
        observed.await.unwrap();
        assert!(timeout(OBSERVE, l.accept()).await.is_err());
    });
    let c = DaytonaClient::build(
        config(&format!("{url}/prefix"), KEY),
        Duration::from_secs(5),
        cap,
    )
    .unwrap();
    let result = c.current_api_key().await;
    done.send(()).unwrap();
    server.await.unwrap();
    result
}
async fn body(raw: &[u8]) -> Result<ProjectApiKey, Error> {
    run(response(200, MEDIA, raw), 100_000).await
}
async fn value(v: &Value) -> Result<ProjectApiKey, Error> {
    body(&serde_json::to_vec(v).unwrap()).await
}
fn invalid(result: Result<ProjectApiKey, Error>) {
    assert!(matches!(result, Err(Error::InvalidResponse)));
}

#[tokio::test]
async fn exact_wire_isolation_and_fresh_reads() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix"), KEY)).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "synthetic-other-private")).unwrap();
    async fn serve(l: TcpListener, names: Vec<&'static str>) -> Vec<String> {
        let mut requests = Vec::new();
        for name in names {
            let (mut s, _) = timeout(Duration::from_secs(5), l.accept())
                .await
                .unwrap()
                .unwrap();
            requests.push(request(&mut s).await);
            let mut v = minimal();
            v["name"] = json!(name);
            s.write_all(&response(200, MEDIA, &serde_json::to_vec(&v).unwrap()))
                .await
                .unwrap();
        }
        assert!(timeout(OBSERVE, l.accept()).await.is_err());
        requests
    }
    let s1 = tokio::spawn(serve(l1, vec!["first", "second"]));
    let s2 = tokio::spawn(serve(l2, vec!["other"]));
    assert_eq!(c1.current_api_key().await.unwrap().expose_name(), "first");
    assert_eq!(c1.current_api_key().await.unwrap().expose_name(), "second");
    assert_eq!(c2.current_api_key().await.unwrap().expose_name(), "other");
    let requests1 = s1.await.unwrap();
    let requests2 = s2.await.unwrap();
    for (requests, path, key, other) in [
        (
            &requests1,
            "/prefix/api-keys/current",
            KEY,
            "synthetic-other-private",
        ),
        (
            &requests2,
            "/other/api-keys/current",
            "synthetic-other-private",
            KEY,
        ),
    ] {
        for req in requests {
            assert!(req.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
            let lower = req.to_ascii_lowercase();
            for header in [
                format!("authorization: bearer {key}"),
                "accept: application/json".into(),
                "accept-encoding: identity".into(),
                "x-daytona-source: sdk-rust".into(),
                format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
                format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
            ] {
                assert!(lower.contains(&format!("\r\n{header}\r\n")), "{header}");
            }
            assert!(!lower.contains(other));
            assert!(req.ends_with("\r\n\r\n"));
            assert!(!lower.contains("transfer-encoding:"));
            for line in lower.lines() {
                if let Some(n) = line.strip_prefix("content-length:") {
                    assert_eq!(n.trim(), "0");
                }
            }
        }
    }
}

#[tokio::test]
async fn full_projection_optional_presence_and_privacy() {
    let k = value(&full()).await.unwrap();
    assert_eq!(k.expose_id(), "id-private");
    assert_eq!(k.expose_name(), "name-private");
    assert_eq!(k.expose_project_id(), "project-private");
    assert_eq!(k.expose_project_permissions(), ["read", "", "未知", "read"]);
    assert_eq!(k.expose_created_at(), "2024-02-29t23:59:59.123456789012z");
    assert_eq!(k.context().expose_org_id(), "../not-uuid");
    assert_eq!(k.context().expose_org_name(), "org-private");
    assert_eq!(k.context().expose_project_name(), "project-name-private");
    assert_eq!(k.expose_created_by(), Some("creator-private"));
    assert_eq!(k.expose_expires_at(), Some("2020-02-29T00:00:00+23:59"));
    assert_eq!(
        k.expose_last_used_at(),
        Some("0001-01-01t00:00:00.00000000001z")
    );
    assert_eq!(k.expose_revoked_at(), Some("2000-02-29T23:59:59-10:30"));
    assert_eq!(k.expose_key_prefix(), Some("prefix-private"));
    assert_eq!(k.expose_key_suffix(), Some("suffix-private"));
    assert_eq!(k.expose_service_account_id(), Some("account-id-private"));
    assert_eq!(
        k.expose_service_account_name(),
        Some("account-name-private")
    );
    let rich_debug = format!("{k:?}");
    let context_debug = format!("{:?}", k.context());
    let mut empty = minimal();
    for key in ["id", "name", "project_id"] {
        empty[key] = json!("");
    }
    empty["context"] = json!({"org_id":"", "org_name":"", "project_name":""});
    empty["project_permissions"] = json!([]);
    let e = value(&empty).await.unwrap();
    assert_eq!(rich_debug, format!("{e:?}"));
    assert_eq!(context_debug, format!("{:?}", e.context()));
    assert_eq!(e.expose_id(), "");
    assert_eq!(e.context().expose_org_id(), "");
    for sentinel in [
        "private", "未知", "read", "Some", "None", "token", "extra", "4",
    ] {
        assert!(!rich_debug.contains(sentinel));
        assert!(!context_debug.contains(sentinel));
    }
    for nulls in [false, true] {
        let mut v = minimal();
        if nulls {
            for key in [
                "created_by",
                "expires_at",
                "last_used_at",
                "revoked_at",
                "key_prefix",
                "key_suffix",
                "service_account_id",
                "service_account_name",
                "imported_from",
            ] {
                v[key] = Value::Null;
            }
        }
        let k = value(&v).await.unwrap();
        for item in [
            k.expose_created_by(),
            k.expose_expires_at(),
            k.expose_last_used_at(),
            k.expose_revoked_at(),
            k.expose_key_prefix(),
            k.expose_key_suffix(),
            k.expose_service_account_id(),
            k.expose_service_account_name(),
        ] {
            assert_eq!(item, None);
        }
    }
    for b in [false, true] {
        let mut v = minimal();
        v["sync_to_v0"] = json!(b);
        value(&v).await.unwrap();
    }
}

#[tokio::test]
async fn required_and_optional_shape_validation() {
    for field in [
        "id",
        "name",
        "project_id",
        "project_permissions",
        "created_at",
        "context",
        "sync_to_v0",
    ] {
        for mode in 0..3 {
            let mut v = minimal();
            if mode == 0 {
                v.as_object_mut().unwrap().remove(field);
            } else {
                v[field] = if mode == 1 { Value::Null } else { json!(42) };
            }
            invalid(value(&v).await);
        }
    }
    for field in ["org_id", "org_name", "project_name"] {
        for mode in 0..3 {
            let mut v = minimal();
            let m = v["context"].as_object_mut().unwrap();
            if mode == 0 {
                m.remove(field);
            } else {
                m.insert(
                    field.into(),
                    if mode == 1 { Value::Null } else { json!(42) },
                );
            }
            invalid(value(&v).await);
        }
    }
    for field in [
        "created_by",
        "key_prefix",
        "key_suffix",
        "service_account_id",
        "service_account_name",
        "imported_from",
        "expires_at",
        "last_used_at",
        "revoked_at",
    ] {
        let mut v = minimal();
        v[field] = json!(42);
        invalid(value(&v).await);
    }
    let mut v = minimal();
    v["project_permissions"] = json!(["valid", 1]);
    invalid(value(&v).await);
    invalid(value(&json!({"id":"only"})).await);
    invalid(value(&json!([])).await);
}

#[tokio::test]
async fn permission_slot_limit_and_precedence() {
    for n in [0, 1024] {
        let expected: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
        let mut v = minimal();
        v["project_permissions"] = json!(expected);
        let encoded = serde_json::to_vec(&v).unwrap();
        assert!(encoded.len() < 65_536);
        assert_eq!(
            body(&encoded).await.unwrap().expose_project_permissions(),
            expected
        );
    }
    for invalid_fields in [false, true] {
        let mut slots = vec![json!("x"); 1025];
        let mut v = minimal();
        if invalid_fields {
            slots[0] = json!(1);
            v["id"] = Value::Null;
        }
        v["project_permissions"] = json!(slots);
        let encoded = serde_json::to_vec(&v).unwrap();
        assert!(encoded.len() < 65_536);
        assert!(matches!(body(&encoded).await, Err(Error::ResponseTooLarge)));
    }
}

#[tokio::test]
async fn each_timestamp_validates_and_preserves_text() {
    for field in ["created_at", "expires_at", "last_used_at", "revoked_at"] {
        for text in [
            "2024-02-29t23:59:59.123456789012345z",
            "2000-02-29T00:00:00+23:59",
            "0001-01-01T00:00:00-23:59",
        ] {
            let mut v = minimal();
            v[field] = json!(text);
            let k = value(&v).await.unwrap();
            let got = match field {
                "created_at" => Some(k.expose_created_at()),
                "expires_at" => k.expose_expires_at(),
                "last_used_at" => k.expose_last_used_at(),
                _ => k.expose_revoked_at(),
            };
            assert_eq!(got, Some(text));
        }
        for text in [
            "2023-02-29T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00+24:00",
        ] {
            let mut v = minimal();
            v[field] = json!(text);
            invalid(value(&v).await);
        }
    }
}

#[tokio::test]
async fn strict_transport_and_actual_body_limits() {
    let good = serde_json::to_vec(&minimal()).unwrap();
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json; =bad\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n"] {
        invalid(run(response(200, headers, &good), 100_000).await);
    }
    // Real compressed bytes are refused before decompression.
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&good).unwrap();
    invalid(
        run(
            response(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &encoder.finish().unwrap(),
            ),
            100_000,
        )
        .await,
    );
    // Each malformed wire body is otherwise a complete valid key projection.
    body(&good).await.unwrap();
    let mut with_ignored = minimal();
    with_ignored["ignored"] = json!("wire-sentinel");
    let template = serde_json::to_vec(&with_ignored).unwrap();
    let marker = b"wire-sentinel";
    let pos = template
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap();
    let mut invalid_utf8 = template.clone();
    invalid_utf8[pos] = 0xff;
    let mut trailing = good.clone();
    trailing.extend_from_slice(b" {}");
    let mut duplicate = minimal();
    duplicate["ignored"] = json!({"a":"duplicate-sentinel"});
    let duplicate = duplicate
        .to_string()
        .replace("\"a\":\"duplicate-sentinel\"", "\"a\":1,\"a\":2");
    for raw in [&invalid_utf8[..], &trailing, duplicate.as_bytes()] {
        invalid(body(raw).await);
    }
    let mut v = minimal();
    v["padding"] = json!("");
    let template = serde_json::to_vec(&v).unwrap();
    for size in [65_536, 65_537] {
        v["padding"] = json!("x".repeat(size - template.len()));
        let raw = serde_json::to_vec(&v).unwrap();
        assert_eq!(raw.len(), size);
        let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for part in raw.chunks(8192) {
            wire.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            wire.extend_from_slice(part);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let result = run(wire, 100_000).await;
        if size == 65_536 {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
    assert!(matches!(
        run(response(200, MEDIA, &good), good.len() - 1).await,
        Err(Error::ResponseTooLarge)
    ));
    let mut chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    chunked.extend_from_slice(format!("{:x}\r\n", good.len()).as_bytes());
    chunked.extend_from_slice(&good);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    run(chunked, 100_000).await.unwrap();
}

fn redacted(err: &Error, url: &str) {
    for rendered in [format!("{err:?}"), format!("{err}")] {
        for secret in [
            KEY,
            url,
            "token-private",
            "name-private",
            "header-private",
            "body-private",
        ] {
            assert!(!rendered.contains(secret));
        }
    }
}

#[tokio::test]
async fn status_first_redirect_and_error_redaction() {
    let (source, url) = listener().await;
    let (target, target_url) = listener().await;
    let (done, observed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = source.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {target_url}/token-private\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 9999\r\nX-Secret: header-private\r\n\r\nbody-private").as_bytes()).await.unwrap();
        observed.await.unwrap();
        assert!(timeout(OBSERVE, source.accept()).await.is_err());
        assert!(timeout(OBSERVE, target.accept()).await.is_err());
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(5), 100_000).unwrap();
    let err = timeout(Duration::from_secs(2), c.current_api_key())
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(err, Error::HttpStatus { status: 302 }));
    redacted(&err, &url);
    done.send(()).unwrap();
    server.await.unwrap();
    for result in [
        body(b"body-private").await,
        run(
            response(200, MEDIA, &serde_json::to_vec(&full()).unwrap()),
            1,
        )
        .await,
    ] {
        let err = result.unwrap_err();
        redacted(&err, "http://127.0.0.1");
    }
    let (l, url) = listener().await;
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(5), 100_000).unwrap();
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        drop(s);
        assert!(timeout(OBSERVE, l.accept()).await.is_err());
    });
    let err = c.current_api_key().await.unwrap_err();
    assert!(matches!(err, Error::Transport));
    redacted(&err, &url);
    server.await.unwrap();
}

#[tokio::test]
async fn observed_inflight_cancellation_and_timeout() {
    for cancel in [true, false] {
        let (l, url) = listener().await;
        let (received, receipt) = tokio::sync::oneshot::channel();
        let (finished, finish) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            received.send(()).unwrap();
            let mut b = [0; 1];
            let closed = timeout(Duration::from_secs(5), s.read(&mut b))
                .await
                .unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
            finish.await.unwrap();
            assert!(timeout(OBSERVE, l.accept()).await.is_err());
        });
        let duration = if cancel {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(2)
        };
        let c = DaytonaClient::build(config(&url, KEY), duration, 100_000).unwrap();
        let task = tokio::spawn(async move { c.current_api_key().await });
        timeout(Duration::from_secs(5), receipt)
            .await
            .unwrap()
            .unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let err = timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert!(matches!(err, Error::Timeout));
            redacted(&err, &url);
        }
        finished.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn unpolled_future_does_not_initiate_a_request() {
    let (l, url) = listener().await;
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(5), 100_000).unwrap();
    let future = c.current_api_key();
    assert!(timeout(OBSERVE, l.accept()).await.is_err());
    drop(future);
    assert!(timeout(OBSERVE, l.accept()).await.is_err());
}
