use super::*;
use crate::secret_metadata::{parse_secret_metadata, SecretMetadata};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-platform-key";
const JSON: &str = "Content-Type: application/json\r\n";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
fn item() -> Value {
    json!({"name":"synthetic-name", "allowed_domains":["雪\n", "", "雪\n"], "description":"synthetic-description\u{0001}", "created_at":"2024-02-29t23:59:59.123456789+23:59", "updated_at":"2020-01-02T03:04:05.001z", "value":{"nested":["synthetic-discarded-value", null]}, "extra": {"arbitrary": [false, 17]}})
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(60), listener.accept())
        .await
        .is_err());
}
async fn request(stream: &mut TcpStream) -> String {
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
async fn peer_closed(stream: &mut TcpStream) {
    let mut byte = [0];
    match timeout(Duration::from_secs(20), stream.read(&mut byte))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        x => panic!("expected peer close: {x:?}"),
    }
}
async fn one(wire: Vec<u8>, cap: usize) -> Result<SecretMetadata, Error> {
    let (listener, url) = listener().await;
    let (completed, observe) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(request(&mut stream)
            .await
            .starts_with("GET /secrets/ref HTTP/1.1\r\n"));
        let _ = stream.write_all(&wire).await;
        observe.await.unwrap();
        no_extra(&listener).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), cap).unwrap();
    let result = client.get_secret("ref").await;
    completed.send(()).unwrap();
    server.await.unwrap();
    result
}
async fn body(body: &[u8]) -> Result<SecretMetadata, Error> {
    one(reply(200, JSON, body), 1_000_000).await
}

#[tokio::test]
async fn path_preflight_headers_and_client_isolation() {
    let (l1, u1) = listener().await;
    let (l2, u2) = listener().await;
    let c1 = DaytonaClient::new(config(&format!("{u1}/prefix///"), "synthetic-key-one")).unwrap();
    let c2 = DaytonaClient::new(config(&format!("{u2}/other"), "synthetic-key-two")).unwrap();
    for name in [
        "",
        " \t\r\n",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{a0}\u{2003}",
        ".",
        "..",
    ] {
        let error = c1.get_secret(name).await.unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        assert!(!format!("{error:?} {error}").contains("synthetic-key-one"));
    }
    no_extra(&l1).await;
    no_extra(&l2).await;
    let (completed1, observe1) = tokio::sync::oneshot::channel();
    let (completed2, observe2) = tokio::sync::oneshot::channel();
    let server1 = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..5 {
            let (mut stream, _) = l1.accept().await.unwrap();
            requests.push(request(&mut stream).await);
            stream
                .write_all(&reply(200, JSON, item().to_string().as_bytes()))
                .await
                .unwrap();
        }
        observe1.await.unwrap();
        no_extra(&l1).await;
        requests
    });
    let server2 = tokio::spawn(async move {
        let (mut stream, _) = l2.accept().await.unwrap();
        let req = request(&mut stream).await;
        stream
            .write_all(&reply(200, JSON, item().to_string().as_bytes()))
            .await
            .unwrap();
        observe2.await.unwrap();
        no_extra(&l2).await;
        req
    });
    for name in [" a+/%?#雪\u{1} ", ".x", "...", " . ", "\u{1c}x\u{1f}"] {
        assert_eq!(
            c1.get_secret(name).await.unwrap().expose_name(),
            "synthetic-name"
        );
    }
    completed1.send(()).unwrap();
    c2.get_secret("second").await.unwrap();
    completed2.send(()).unwrap();
    for (req, path) in server1.await.unwrap().iter().zip([
        "/prefix/secrets/%20a%2B%2F%25%3F%23%E9%9B%AA%01%20",
        "/prefix/secrets/.x",
        "/prefix/secrets/...",
        "/prefix/secrets/%20.%20",
        "/prefix/secrets/%1Cx%1F",
    ]) {
        assert!(req.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        let lower = req.to_ascii_lowercase();
        for h in [
            "authorization: bearer synthetic-key-one".to_string(),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(&format!("\r\n{h}\r\n")));
        }
        assert!(req.ends_with("\r\n\r\n"));
        assert!(!lower.contains("synthetic-key-two"));
        assert!(!lower.contains("transfer-encoding:"));
        for line in lower.lines() {
            if let Some(n) = line.strip_prefix("content-length:") {
                assert_eq!(n.trim(), "0");
            }
        }
    }
    let req = server2.await.unwrap();
    assert!(req.starts_with("GET /other/secrets/second HTTP/1.1\r\n"));
    assert!(req
        .to_ascii_lowercase()
        .contains("\r\nauthorization: bearer synthetic-key-two\r\n"));
    assert!(!req.contains("synthetic-key-one"));
}

#[tokio::test]
async fn projection_validation_and_redaction() {
    let result = body(item().to_string().as_bytes()).await.unwrap();
    assert_eq!(result.expose_name(), "synthetic-name");
    assert_eq!(result.expose_allowed_domains(), ["雪\n", "", "雪\n"]);
    assert_eq!(
        result.expose_description(),
        Some("synthetic-description\u{1}")
    );
    assert_eq!(
        result.expose_created_at(),
        "2024-02-29t23:59:59.123456789+23:59"
    );
    assert_eq!(result.expose_updated_at(), "2020-01-02T03:04:05.001z");
    let debug = format!("{result:?}");
    for text in ["synthetic", "雪", "2024", "2020"] {
        assert!(!debug.contains(text));
    }
    for description in [
        None,
        Some(json!(null)),
        Some(json!("")),
        Some(json!("distinct")),
    ] {
        let mut v = item();
        v["name"] = json!("");
        v["allowed_domains"] = json!([]);
        match &description {
            Some(d) => v["description"] = d.clone(),
            None => {
                v.as_object_mut().unwrap().remove("description");
            }
        }
        let other = parse_secret_metadata(v).unwrap();
        assert_eq!(other.expose_name(), "");
        assert!(other.expose_allowed_domains().is_empty());
        assert_eq!(
            other.expose_description(),
            description.as_ref().and_then(Value::as_str)
        );
        assert_eq!(debug, format!("{other:?}"));
    }
    for root in [json!(null), json!([]), json!({"secret": item()})] {
        assert_eq!(
            parse_secret_metadata(root).unwrap_err(),
            Error::InvalidResponse
        );
    }
    for field in ["name", "allowed_domains", "created_at", "updated_at"] {
        for bad in [None, Some(json!(null)), Some(json!(false))] {
            let mut v = item();
            match bad {
                Some(x) => v[field] = x,
                None => {
                    v.as_object_mut().unwrap().remove(field);
                }
            }
            assert_eq!(
                parse_secret_metadata(v).unwrap_err(),
                Error::InvalidResponse,
                "{field}"
            );
        }
    }
    for bad in [
        json!("not-array"),
        json!(["ok", null]),
        json!([1]),
        json!([false]),
        json!([{}]),
        json!([[]]),
    ] {
        let mut v = item();
        v["allowed_domains"] = bad;
        assert_eq!(
            parse_secret_metadata(v).unwrap_err(),
            Error::InvalidResponse
        );
    }
    for bad in [json!(1), json!(false), json!([]), json!({})] {
        let mut v = item();
        v["description"] = bad;
        assert_eq!(
            parse_secret_metadata(v).unwrap_err(),
            Error::InvalidResponse
        );
    }
    for field in ["created_at", "updated_at"] {
        for stamp in [
            "",
            "2024-02-30T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:00:60Z",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00+24:00",
            "2024-01-01T00:00:00+00:60",
        ] {
            let mut v = item();
            v[field] = json!(stamp);
            assert_eq!(
                parse_secret_metadata(v).unwrap_err(),
                Error::InvalidResponse
            );
        }
    }
    let mut bad = item();
    bad["description"] = json!({"synthetic-hostile-response":KEY});
    let err = body(bad.to_string().as_bytes()).await.unwrap_err();
    for secret in [
        KEY,
        "synthetic-hostile-response",
        "synthetic-name",
        "synthetic-description",
    ] {
        assert!(!format!("{err:?} {err}").contains(secret));
    }
}

#[tokio::test]
async fn strict_json_and_headers() {
    let valid = item().to_string();
    let prefix = valid.strip_suffix('}').unwrap();
    for suffix in [
        ",\"ignored\":{\"x\":1,\"x\":2}}",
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
    let deep = format!(
        "{prefix},\"ignored\":{}0{}}}",
        "[".repeat(128),
        "]".repeat(128)
    );
    assert_eq!(
        body(deep.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    let mut invalid_utf8 = format!("{prefix},\"ignored\":\"").into_bytes();
    invalid_utf8.extend_from_slice(b"\xff\"}");
    assert_eq!(
        body(&invalid_utf8).await.unwrap_err(),
        Error::InvalidResponse
    );
    for headers in [
        JSON,
        "Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: IdEnTiTy\r\n",
    ] {
        assert!(one(reply(200, headers, valid.as_bytes()), 65536)
            .await
            .is_ok());
    }
    for headers in ["", "Content-Type: text/json\r\n", "Content-Type: application/json; charset=\"unterminated\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(one(reply(200, headers, valid.as_bytes()), 65536).await.unwrap_err(), Error::InvalidResponse);
    }
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(valid.as_bytes()).unwrap();
    assert_eq!(
        one(
            reply(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                &gzip.finish().unwrap()
            ),
            65536
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
}

async fn chunked(
    size: usize,
    cap: usize,
    declared: Option<usize>,
) -> Result<SecretMetadata, Error> {
    let (listener, url) = listener().await;
    let (completed, observe) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        request(&mut stream).await;
        let length = declared
            .map(|n| format!("Content-Length: {n}\r\n"))
            .unwrap_or_default();
        stream.write_all(format!("HTTP/1.1 200 OK\r\n{JSON}Transfer-Encoding: chunked\r\n{length}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
        let base = item().to_string();
        let prefix = base.strip_suffix('}').unwrap();
        let start = format!("{prefix},\"padding\":\"");
        let end = "\"}";
        let payload = format!("{start}{}{end}", "x".repeat(size - start.len() - end.len()));
        assert_eq!(payload.len(), size);
        for chunk in payload.as_bytes().chunks(1024) {
            if stream
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await
                .is_err()
            {
                break;
            }
            if stream.write_all(chunk).await.is_err() {
                break;
            }
            if stream.write_all(b"\r\n").await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
        observe.await.unwrap();
        no_extra(&listener).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(3), cap).unwrap();
    let result = client.get_secret("ref").await;
    completed.send(()).unwrap();
    server.await.unwrap();
    result
}

#[tokio::test]
async fn bounded_actual_streamed_body() {
    assert!(chunked(65536, 1_000_000, None).await.is_ok());
    assert_eq!(
        chunked(65537, 1_000_000, None).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    assert!(chunked(1024, 1024, Some(1_000_000)).await.is_ok());
    assert_eq!(
        chunked(1025, 1024, Some(1_000_000)).await.unwrap_err(),
        Error::ResponseTooLarge
    );
}

#[tokio::test]
async fn status_first_and_no_redirect_followup() {
    let (redirect_listener, redirect_url) = listener().await;
    let (listener, url) = listener().await;
    let (completed, observe) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for status in [404, 302] {
            let (mut stream, _) = listener.accept().await.unwrap();
            request(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {redirect_url}/synthetic-hostile-endpoint\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n").as_bytes()).await.unwrap();
            peer_closed(&mut stream).await;
        }
        observe.await.unwrap();
        no_extra(&listener).await;
        no_extra(&redirect_listener).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    for status in [404, 302] {
        let error = timeout(
            Duration::from_secs(1),
            client.get_secret("synthetic-hostile-name"),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        for secret in [
            KEY,
            "synthetic-hostile-name",
            "synthetic-hostile-endpoint",
            &url,
        ] {
            assert!(!format!("{error:?} {error}").contains(secret));
        }
    }
    completed.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn network_timeout_and_observed_inflight_cancellation() {
    let (closed, url) = listener().await;
    drop(closed);
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(2), 65536).unwrap();
    let err = client
        .get_secret("synthetic-hostile-name")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Transport | Error::Timeout));
    for secret in [KEY, "synthetic-hostile-name", &url] {
        assert!(!format!("{err:?} {err}").contains(secret));
    }

    for body_phase in [false, true] {
        let (listener, url) = listener().await;
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let (completed, observe) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            request(&mut stream).await;
            if body_phase {
                stream
                    .write_all(
                        format!("HTTP/1.1 200 OK\r\n{JSON}Content-Length: 1000\r\n\r\n{{")
                            .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
            observed_tx.send(()).unwrap();
            peer_closed(&mut stream).await;
            observe.await.unwrap();
            no_extra(&listener).await;
        });
        let client =
            DaytonaClient::build(config(&url, KEY), Duration::from_secs(10), 65536).unwrap();
        let task = tokio::spawn(async move { client.get_secret("ref").await });
        timeout(Duration::from_secs(8), observed_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(task.await.unwrap().unwrap_err(), Error::Timeout);
        completed.send(()).unwrap();
        server.await.unwrap();
    }
    let (listener, url) = listener().await;
    let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
    let (completed, observe) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        request(&mut stream).await;
        observed_tx.send(()).unwrap();
        peer_closed(&mut stream).await;
        observe.await.unwrap();
        no_extra(&listener).await;
    });
    let client = DaytonaClient::build(config(&url, KEY), Duration::from_secs(10), 65536).unwrap();
    let task = tokio::spawn(async move { client.get_secret("ref").await });
    observed_rx.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    completed.send(()).unwrap();
    server.await.unwrap();
}
