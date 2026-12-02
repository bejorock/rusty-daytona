use super::*;
use serde_json::{json, Value};
use std::future::Future;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "secret-platform-key";
const REF: &str = "secret-reference";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item() -> Value {
    json!({"id":"secret-returned-id", "name":"secret-name", "status":"secret-future-status", "type":"secret-future-type", "created_at":"2024-02-29t23:59:59.123456789+23:59", "updated_at":"2020-01-02T03:04:05.001Z"})
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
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
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = timeout(Duration::from_secs(2), s.read(&mut buf))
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
async fn get(c: &DaytonaClient, id_only: bool, reference: &str) -> Result<VolumeSummary, Error> {
    if id_only {
        c.get_volume_by_id(reference).await
    } else {
        c.get_volume(reference).await
    }
}
fn safe(err: &Error, url: &str) {
    for text in [format!("{err:?}"), format!("{err}")] {
        assert!(!text.contains("secret"), "{text}");
        assert!(!text.contains(url), "{text}");
    }
}
async fn one(id_only: bool, wire: Vec<u8>, cap: usize) -> Result<VolumeSummary, Error> {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let req = request(&mut s).await;
        let query = if id_only { "?id_only=true" } else { "" };
        assert!(req.starts_with(&format!("GET /volumes/{REF}{query} HTTP/1.1\r\n")));
        let _ = s.write_all(&wire).await;
        no_extra(&l).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), cap).unwrap();
    let result = get(&c, id_only, REF).await;
    if let Err(err) = &result {
        safe(err, &url);
    }
    server.await.unwrap();
    result
}
async fn body(id_only: bool, body: &[u8]) -> Result<VolumeSummary, Error> {
    one(
        id_only,
        reply(200, "Content-Type: application/json\r\n", body),
        1_000_000,
    )
    .await
}
async fn value(id_only: bool, value: Value) -> Result<VolumeSummary, Error> {
    body(id_only, value.to_string().as_bytes()).await
}

#[tokio::test]
async fn wire_preflight_and_independent_configuration() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), "secret-key-one")).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "secret-key-two")).unwrap();
    for mode in [false, true] {
        for reference in [
            "",
            " ",
            "\t\n\r",
            "\u{1c}\u{1d}\u{1e}\u{1f}",
            "\u{a0}\u{2003}",
            ".",
            "..",
        ] {
            // A first poll must complete locally rather than initiating an asynchronous connect.
            let mut fut = Box::pin(get(&c1, mode, reference));
            let result = std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
                std::task::Poll::Ready(result) => std::task::Poll::Ready(result),
                std::task::Poll::Pending => {
                    panic!("invalid reference was not rejected on first poll")
                }
            })
            .await;
            let err = result.unwrap_err();
            assert_eq!(err, Error::InvalidConfig);
            safe(&err, &u1);
        }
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
    let (first, second) = tokio::join!(
        c1.get_volume(" a+/%?#雪\u{1} "),
        c2.get_volume_by_id("arbitrary-not-uuid")
    );
    assert_eq!(first.unwrap().expose_id(), "secret-returned-id");
    assert_eq!(second.unwrap().expose_id(), "secret-returned-id");
    for reference in ["search", "..."] {
        assert_eq!(
            c1.get_volume(reference).await.unwrap().expose_id(),
            "secret-returned-id"
        );
    }
    for reference in [" a+/%?#雪\u{1} ", "search", "..."] {
        assert_eq!(
            c1.get_volume_by_id(reference).await.unwrap().expose_id(),
            "secret-returned-id"
        );
    }
    for (req, path) in server1.await.unwrap().iter().zip([
        "/prefix/volumes/%20a%2B%2F%25%3F%23%E9%9B%AA%01%20",
        "/prefix/volumes/search",
        "/prefix/volumes/...",
        "/prefix/volumes/%20a%2B%2F%25%3F%23%E9%9B%AA%01%20?id_only=true",
        "/prefix/volumes/search?id_only=true",
        "/prefix/volumes/...?id_only=true",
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
    assert!(req.starts_with("GET /other/volumes/arbitrary-not-uuid?id_only=true HTTP/1.1\r\n"));
    assert!(req
        .to_ascii_lowercase()
        .contains("\r\nauthorization: bearer secret-key-two\r\n"));
    assert!(!req.contains("secret-key-one"));
}

#[tokio::test]
async fn projection_and_required_validation() {
    for mode in [false, true] {
        let mut v = item();
        v["error"] = json!(123);
        v["imported_from"] = json!([false]);
        v["last_used_at"] = json!({});
        v["options"] = json!({"credential_name":"secret-optional-sentinel"});
        v["size_gib"] = json!("wrong");
        v["used_bytes"] = json!([]);
        v["used_bytes_at"] = json!(false);
        let r = value(mode, v).await.unwrap();
        assert_eq!(r.expose_id(), "secret-returned-id");
        assert_eq!(r.expose_name(), "secret-name");
        assert_eq!(r.expose_status(), "secret-future-status");
        assert_eq!(r.expose_volume_type(), "secret-future-type");
        assert_eq!(r.expose_created_at(), "2024-02-29t23:59:59.123456789+23:59");
        assert_eq!(r.expose_updated_at(), "2020-01-02T03:04:05.001Z");
        assert!(!format!("{r:?}").contains("secret"));
        let mut empty = item();
        for k in ["id", "name", "status", "type"] {
            empty[k] = json!("");
        }
        let r = value(mode, empty).await.unwrap();
        assert_eq!(
            (
                r.expose_id(),
                r.expose_name(),
                r.expose_status(),
                r.expose_volume_type()
            ),
            ("", "", "", "")
        );
        for v in [json!(null), json!([]), json!({}), json!({"volume": item()})] {
            assert_eq!(value(mode, v).await.unwrap_err(), Error::InvalidResponse);
        }
        for k in ["id", "name", "status", "type", "created_at", "updated_at"] {
            for bad in [None, Some(json!(null)), Some(json!(123))] {
                let mut v = item();
                if let Some(bad) = bad {
                    v[k] = bad;
                } else {
                    v.as_object_mut().unwrap().remove(k);
                }
                assert_eq!(
                    value(mode, v).await.unwrap_err(),
                    Error::InvalidResponse,
                    "{k}"
                );
            }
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
                    value(mode, v).await.unwrap_err(),
                    Error::InvalidResponse,
                    "{field}: {stamp}"
                );
            }
        }
    }
}

#[tokio::test]
async fn strict_json_and_media() {
    let valid = item().to_string();
    let prefix = valid.strip_suffix('}').unwrap();
    for mode in [false, true] {
        for suffix in [
            ",\"ignored\":{\"x\":1,\"x\":2}}",
            ",\"options\":{\"nested\":{\"x\":1,\"x\":2}}}",
            ",\"ignored\":1e9999}",
            ",\"ignored\":[1,]}",
            "} trailing",
        ] {
            assert_eq!(
                body(mode, format!("{prefix}{suffix}").as_bytes())
                    .await
                    .unwrap_err(),
                Error::InvalidResponse
            );
        }
        let mut invalid_utf8 = format!("{prefix},\"ignored\":\"").into_bytes();
        invalid_utf8.extend_from_slice(b"\xff\"}");
        assert_eq!(
            body(mode, &invalid_utf8).await.unwrap_err(),
            Error::InvalidResponse
        );
        let nested = format!(
            "{prefix},\"ignored\":{}0{}}}",
            "[".repeat(300),
            "]".repeat(300)
        );
        assert_eq!(
            body(mode, nested.as_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
        for h in [
            "Content-Type: application/json\r\n",
            "Content-Type: application/problem+json; charset=utf-8\r\n",
            "Content-Type: application/json\r\nContent-Encoding: IdEnTiTy\r\n",
        ] {
            assert!(
                one(mode, reply(200, h, valid.as_bytes()), 65536)
                    .await
                    .is_ok(),
                "{h}"
            );
        }
        for h in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
            assert_eq!(one(mode, reply(200, h, valid.as_bytes()), 65536).await.unwrap_err(), Error::InvalidResponse, "{h}");
        }
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(valid.as_bytes()).unwrap();
        let compressed = encoder.finish().unwrap();
        assert_eq!(
            one(
                mode,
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
    }
}

async fn chunked(
    mode: bool,
    size: usize,
    cap: usize,
    length: Option<usize>,
) -> Result<VolumeSummary, Error> {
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
    let result = get(&c, mode, REF).await;
    if let Err(err) = &result {
        safe(err, &url);
    }
    server.await.unwrap();
    result
}

#[tokio::test]
async fn actual_streamed_limits() {
    for mode in [false, true] {
        assert!(chunked(mode, 65536, 1_000_000, None).await.is_ok());
        assert_eq!(
            chunked(mode, 65537, 1_000_000, None).await.unwrap_err(),
            Error::ResponseTooLarge
        );
        assert!(chunked(mode, 512, 512, Some(999999)).await.is_ok());
        assert_eq!(
            chunked(mode, 513, 512, Some(1)).await.unwrap_err(),
            Error::ResponseTooLarge
        );
    }
}

#[tokio::test]
async fn status_first_and_no_redirect_or_followup() {
    let (dest, dest_url) = listener().await;
    let (origin, url) = listener().await;
    let server = tokio::spawn(async move {
        for mode in [false, true] {
            for status in [400, 404, 302] {
                let (mut s, _) = origin.accept().await.unwrap();
                let query = if mode { "?id_only=true" } else { "" };
                assert!(request(&mut s)
                    .await
                    .starts_with(&format!("GET /volumes/{REF}{query} HTTP/1.1\r\n")));
                s.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {dest_url}/secret\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 500\r\n\r\n").as_bytes()).await.unwrap();
                peer_closed(&mut s).await;
            }
        }
        no_extra(&origin).await;
    });
    let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    for mode in [false, true] {
        for status in [400, 404, 302] {
            let err = timeout(Duration::from_millis(300), get(&c, mode, REF))
                .await
                .expect("status must precede stalled body")
                .unwrap_err();
            assert_eq!(err, Error::HttpStatus { status });
            safe(&err, &url);
        }
    }
    server.await.unwrap();
    no_extra(&dest).await;
}

#[tokio::test]
async fn timeout_and_cancellation_after_observed_request_and_body() {
    for mode in [false, true] {
        for partial_body in [false, true] {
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
                    let query = if mode { "?id_only=true" } else { "" };
                    assert!(request(&mut s)
                        .await
                        .starts_with(&format!("GET /volumes/{REF}{query} HTTP/1.1\r\n")));
                    if partial_body {
                        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"secret-body\":").await.unwrap();
                    }
                    tx.send(()).unwrap();
                    peer_closed(&mut s).await;
                    no_extra(&l).await;
                });
                let task = tokio::spawn(async move { get(&c, mode, REF).await });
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
                    safe(&err, &url);
                }
                server.await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn transport_errors_are_sanitized() {
    for mode in [false, true] {
        let (l, url) = listener().await;
        let c = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            // An invalid HTTP response provokes a deterministic protocol error.
            s.write_all(b"NOT HTTP secret-server-data\r\n\r\n")
                .await
                .unwrap();
            drop(s);
            no_extra(&l).await;
        });
        let err = get(&c, mode, REF).await.unwrap_err();
        assert_eq!(err, Error::Transport);
        safe(&err, &url);
        server.await.unwrap();
    }
}
