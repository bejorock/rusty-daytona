use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(3);
const KEY: &str = "synthetic-key-sentinel";
const ID: &str = "image-sentinel";

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
fn client(base: &str, key: &str, cap: usize, deadline: Duration) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(base.into()),
        },
        deadline,
        cap,
    )
    .unwrap()
}
async fn read_request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = timeout(WAIT, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.windows(4).any(|v| v == b"\r\n\r\n") {
            break;
        }
    }
    let end = bytes.windows(4).position(|v| v == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(bytes.len(), end, "unexpected request body");
    let request = String::from_utf8(bytes).unwrap();
    for line in request.lines().skip(1) {
        let lower = line.to_ascii_lowercase();
        assert!(!lower.starts_with("transfer-encoding:"));
        if let Some(value) = lower.strip_prefix("content-length:") {
            assert_eq!(value.trim(), "0");
        }
    }
    let mut extra = [0; 1];
    assert!(
        timeout(Duration::from_millis(25), s.read(&mut extra))
            .await
            .is_err(),
        "delayed request body or premature close"
    );
    request
}
async fn no_extra(l: &TcpListener) {
    assert!(timeout(Duration::from_millis(25), l.accept())
        .await
        .is_err());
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
async fn run(id: &str, wire: Vec<u8>, cap: usize) -> (Result<ImageBuildLogsUrl, Error>, String) {
    let (platform, base) = listener().await;
    let (target, _) = listener().await;
    let c = client(&base, KEY, cap, WAIT);
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WAIT, platform.accept()).await.unwrap().unwrap();
        let request = read_request(&mut s).await;
        timeout(WAIT, s.write_all(&wire)).await.unwrap().unwrap();
        (platform, s, request)
    });
    let result = timeout(WAIT, c.discover_image_build_logs(id))
        .await
        .unwrap();
    let (platform, _socket, request) = timeout(WAIT, server).await.unwrap().unwrap();
    no_extra(&platform).await;
    no_extra(&target).await;
    (result, request)
}
fn json_response(url: &str) -> Vec<u8> {
    response(
        200,
        "Content-Type: application/json\r\n",
        serde_json::json!({"url":url,"extra":{"ok":true}})
            .to_string()
            .as_bytes(),
    )
}
fn check_redacted(e: &Error, secrets: &[&str]) {
    for text in [e.to_string(), format!("{e:?}")] {
        for secret in secrets {
            assert!(!text.contains(secret), "leaked sentinel");
        }
    }
}

#[tokio::test]
async fn wire_headers_ids_and_preflight() {
    let url = format!("https://example.invalid/build-logs/images/{ID}");
    let (result, req) = run(ID, json_response(&url), 65536).await;
    let result = result.unwrap();
    assert_eq!(result.expose_url(), url);
    assert_eq!(result.parsed_url().as_str(), url);
    assert_eq!(format!("{result:?}"), "ImageBuildLogsUrl([REDACTED])");
    assert!(req.starts_with("GET /images/image-sentinel/build-logs-url HTTP/1.1\r\n"));
    assert!(req.ends_with("\r\n\r\n"));
    let lower = req.to_ascii_lowercase();
    for h in [
        format!("authorization: bearer {KEY}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.contains(&h.to_ascii_lowercase()), "{h}");
    }
    assert!(!lower.contains("content-type:"));
    assert!(!lower.contains("transfer-encoding:"));
    let (result, req) = run(" a/;?#%雪", json_response(&url), 65536).await;
    assert!(matches!(result, Err(Error::InvalidResponse)));
    assert!(req.starts_with("GET /images/%20a%2F%3B%3F%23%25%E9%9B%AA/build-logs-url HTTP/1.1\r\n"));
    let (l, base) = listener().await;
    let c = client(&base, "second-key", 65536, WAIT);
    for id in ["", " \u{2003}\t", ".", ".."] {
        assert!(matches!(
            c.discover_image_build_logs(id).await,
            Err(Error::InvalidSandboxId)
        ));
    }
    no_extra(&l).await;
}

#[test]
fn identity_matrix() {
    let canonical = "aabbccdd-1122-3344-5566-abcdefabcdef";
    let compact = "AABBCCDD112233445566ABCDEFABCDEF";
    for other in [
        compact,
        "urn:uuid:AABBCCDD112233445566ABCDEFABCDEF",
        "{aabbccdd-1122-3344-5566-abcdefabcdef}",
    ] {
        assert!(same_image_id(canonical, other));
    }
    for bad in [
        "URN:UUID:AABBCCDD112233445566ABCDEFABCDEF",
        "urn:uuid:{aabbccdd-1122-3344-5566-abcdefabcdef}",
        "{{aabbccdd-1122-3344-5566-abcdefabcdef}}",
        "aabbccdd1122-3344-5566-abcdefabcdef",
        "aabbccdd-1122-3344-5566-abcdefabcdeg",
        "aabbccdd-1122-3344-5566-abcdefabcdee",
        "base58",
    ] {
        assert!(!same_image_id(canonical, bad), "{bad}");
    }
    assert!(same_image_id("base58", "base58"));
    assert!(!same_image_id("name", "other"));
}

#[test]
fn strict_url_matrix_and_boundaries() {
    let good = [
        "https://EXAMPLE.invalid:443/build-logs/images/image-sentinel",
        "https://bücher.invalid/build-logs/images/image-sentinel",
        "http://127.0.0.1:80/build-logs/images/image-sentinel",
        "http://[::1]:1234/build-logs/images/image-sentinel",
    ];
    for url in good {
        assert_eq!(validate_url(url, ID).unwrap().expose_url(), url);
    }
    let bad = [
        "",
        "//example.invalid/build-logs/images/image-sentinel",
        "ftp://example.invalid/build-logs/images/image-sentinel",
        "https:///build-logs/images/image-sentinel",
        "https://@example.invalid/build-logs/images/image-sentinel",
        "https://u:p@example.invalid/build-logs/images/image-sentinel",
        "https://example.invalid:99999/build-logs/images/image-sentinel",
        "https://example.invalid:bad/build-logs/images/image-sentinel",
        "https://[::1/build-logs/images/image-sentinel",
        "http://localhost/build-logs/images/image-sentinel",
        "http://127.1/build-logs/images/image-sentinel",
        "http://2130706433/build-logs/images/image-sentinel",
        "http://127.0.0.2/build-logs/images/image-sentinel",
        "https://example.invalid/build-logs/images/image-sentinel?",
        "https://example.invalid/build-logs/images/image-sentinel#",
        "https://example.invalid/build-logs/images/image-sentinel/",
        "https://example.invalid/prefix/build-logs/images/image-sentinel",
        "https://example.invalid/build-logs/sandboxes/image-sentinel",
        "https://example.invalid/build-logs/images/other",
        "https://example.invalid/build-logs/images/%69mage-sentinel",
        "https://example.invalid/build-logs/images/../image-sentinel",
        "https://example.invalid",
        "https://example.invalid/build-logs/images/雪",
        "https://example.invalid/build-logs/images/image sentinel",
        "https://example.invalid/build-logs/images/image\u{7f}sentinel",
        "https://example.invalid/build-logs/images/image\\sentinel",
        "https://example.invalid/build-logs/images/image\u{1}sentinel",
    ];
    for url in bad {
        assert!(
            matches!(validate_url(url, ID), Err(Error::InvalidResponse)),
            "{url:?}"
        );
    }
    let prefix = "https://example.invalid/build-logs/images/";
    let id = "x".repeat(4096 - prefix.len());
    assert!(validate_url(&format!("{prefix}{id}"), &id).is_ok());
    assert!(validate_url(&format!("{prefix}{id}x"), &format!("{id}x")).is_err());
    assert!(validate_url(&format!("{prefix}{id}é"), &format!("{id}é")).is_err());
}

#[tokio::test]
async fn real_identity_and_rejected_target() {
    let (target, target_url) = listener().await;
    let canonical = "aabbccdd-1122-3344-5566-abcdefabcdef";
    let compact = "AABBCCDD112233445566ABCDEFABCDEF";
    let url = format!("{target_url}/build-logs/images/{compact}");
    let (r, _) = run(&format!("urn:uuid:{canonical}"), json_response(&url), 65536).await;
    assert_eq!(r.unwrap().expose_url(), url);
    let bad = format!("{target_url}/build-logs/images/wrong");
    let (r, _) = run(ID, json_response(&bad), 65536).await;
    assert!(matches!(r, Err(Error::InvalidResponse)));
    no_extra(&target).await;
}

#[tokio::test]
async fn response_status_decode_and_limits() {
    for status in [301, 400, 401, 403, 404, 429, 503] {
        let (r, _) = run(
            ID,
            response(
                status,
                "Location: http://127.0.0.1:1/\r\n",
                b"body-sentinel",
            ),
            65536,
        )
        .await;
        let e = r.err().unwrap();
        assert_eq!(e, Error::HttpStatus { status });
        check_redacted(&e, &[KEY, ID, "body-sentinel"]);
    }
    let bodies: &[&[u8]] = &[
        b"{}",
        b"{\"url\":null}",
        b"{\"url\":3}",
        b"[]",
        b"{} trailing",
        b"\xff",
    ];
    for body in bodies {
        let (r, _) = run(
            ID,
            response(200, "Content-Type: application/json\r\n", body),
            65536,
        )
        .await;
        let e = r.err().unwrap();
        assert_eq!(e, Error::InvalidResponse);
        check_redacted(&e, &[KEY, ID, "body-sentinel"]);
    }
    let valid_url = format!("https://example.invalid/build-logs/images/{ID}");
    for body in [
        format!(r#"{{"url":"{valid_url}","url":"{valid_url}"}}"#),
        format!(r#"{{"url":"{valid_url}","extra":{{"a":1,"a":2}}}}"#),
    ] {
        let (r, _) = run(
            ID,
            response(200, "Content-Type: application/json\r\n", body.as_bytes()),
            65536,
        )
        .await;
        assert!(matches!(r, Err(Error::InvalidResponse)));
    }
    let body = serde_json::json!({"url":format!("https://example.invalid/build-logs/images/{ID}")})
        .to_string();
    for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: text/plain\r\n", "Content-Type: application/json; broken\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n"] {
        let (r, _) = run(ID, response(200, headers, body.as_bytes()), 65536).await;
        assert!(matches!(r, Err(Error::InvalidResponse)), "{headers}");
    }
    for (cap, len, success) in [
        (65536, 65536, true),
        (65536, 65537, false),
        (256, 256, true),
        (256, 257, false),
    ] {
        let mut padded = body.clone().into_bytes();
        padded.resize(len, b' ');
        // Chunked framing checks the accumulated body rather than a declared length.
        let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for part in padded.chunks(8192) {
            wire.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            wire.extend_from_slice(part);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let (r, _) = run(ID, wire, cap).await;
        if success {
            assert!(r.is_ok());
        } else {
            assert!(matches!(r, Err(Error::ResponseTooLarge)));
        }
    }
}

async fn peer_closed(s: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(WAIT, s.read(&mut b)).await.unwrap() {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected close: {other:?}"),
    }
}

#[tokio::test]
async fn body_timeout_and_cancellation_observe_chunk() {
    for cancel in [false, true] {
        let (l, base) = listener().await;
        let (target, _) = listener().await;
        let mut c = client(
            &base,
            KEY,
            65536,
            Duration::from_millis(if cancel { 2000 } else { 350 }),
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        c.test_body_chunk_observer = Some(tx);
        let task = tokio::spawn(async move { c.discover_image_build_logs(ID).await });
        let (mut s, _) = timeout(WAIT, l.accept()).await.unwrap().unwrap();
        let _ = read_request(&mut s).await;
        timeout(WAIT, s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"url\":\"")).await.unwrap().unwrap();
        assert!(timeout(WAIT, rx.recv()).await.unwrap().unwrap() > 0);
        if cancel {
            task.abort();
            assert!(timeout(WAIT, task)
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled());
        } else {
            let e = timeout(WAIT, task).await.unwrap().unwrap().err().unwrap();
            assert_eq!(e, Error::Timeout);
            check_redacted(&e, &[ID, KEY]);
        }
        peer_closed(&mut s).await;
        no_extra(&l).await;
        no_extra(&target).await;
    }
}

#[tokio::test]
async fn header_timeout_is_sanitized() {
    let (l, base) = listener().await;
    let c = client(&base, KEY, 65536, Duration::from_millis(200));
    let task = tokio::spawn(async move { c.discover_image_build_logs(ID).await });
    let (mut s, _) = timeout(WAIT, l.accept()).await.unwrap().unwrap();
    let _ = read_request(&mut s).await;
    let e = timeout(WAIT, task).await.unwrap().unwrap().err().unwrap();
    assert_eq!(e, Error::Timeout);
    check_redacted(&e, &[KEY, ID, &base]);
    peer_closed(&mut s).await;
    no_extra(&l).await;
}

#[tokio::test]
async fn independent_clients_and_real_url_variants() {
    let (a, abase) = listener().await;
    let (b, bbase) = listener().await;
    let (target, target_base) = listener().await;
    let ca = client(&format!("{abase}/prefix"), "key-alpha", 65536, WAIT);
    let cb = client(&bbase, "key-beta", 65536, WAIT);
    let url_a = "https://BÜCHER.invalid:443/build-logs/images/image-sentinel".to_owned();
    let url_b = format!("{target_base}/build-logs/images/{ID}");
    let wa = json_response(&url_a);
    let wb = json_response(&url_b);
    let sa = tokio::spawn(async move {
        let (mut s, _) = timeout(WAIT, a.accept()).await.unwrap().unwrap();
        let req = read_request(&mut s).await;
        timeout(WAIT, s.write_all(&wa)).await.unwrap().unwrap();
        (a, s, req)
    });
    let sb = tokio::spawn(async move {
        let (mut s, _) = timeout(WAIT, b.accept()).await.unwrap().unwrap();
        let req = read_request(&mut s).await;
        timeout(WAIT, s.write_all(&wb)).await.unwrap().unwrap();
        (b, s, req)
    });
    let (ra, rb) = tokio::join!(
        ca.discover_image_build_logs(ID),
        cb.discover_image_build_logs(ID)
    );
    assert_eq!(ra.unwrap().expose_url(), url_a);
    assert_eq!(rb.unwrap().expose_url(), url_b);
    let (a, _asock, areq) = timeout(WAIT, sa).await.unwrap().unwrap();
    let (b, _bsock, breq) = timeout(WAIT, sb).await.unwrap().unwrap();
    assert!(areq.starts_with("GET /prefix/images/image-sentinel/build-logs-url HTTP/1.1\r\n"));
    assert!(breq.starts_with("GET /images/image-sentinel/build-logs-url HTTP/1.1\r\n"));
    assert!(areq.contains("Bearer key-alpha"));
    assert!(!areq.contains("key-beta"));
    assert!(breq.contains("Bearer key-beta"));
    assert!(!breq.contains("key-alpha"));
    no_extra(&a).await;
    no_extra(&b).await;
    no_extra(&target).await;
}

#[tokio::test]
async fn invalid_url_and_transport_are_sanitized() {
    let (target, target_base) = listener().await;
    let secret_url = format!("{target_base}/build-logs/images/wrong-url-secret");
    let (result, _) = run(ID, json_response(&secret_url), 65536).await;
    let error = result.err().unwrap();
    assert_eq!(error, Error::InvalidResponse);
    check_redacted(
        &error,
        &[ID, KEY, &secret_url, "wrong-url-secret", &target_base],
    );
    no_extra(&target).await;
    let (l, base) = listener().await;
    let c = client(&base, KEY, 65536, WAIT);
    let task = tokio::spawn(async move { c.discover_image_build_logs(ID).await });
    let (mut socket, _) = timeout(WAIT, l.accept()).await.unwrap().unwrap();
    let _ = read_request(&mut socket).await;
    timeout(WAIT, socket.write_all(b"not an HTTP response\r\n\r\n"))
        .await
        .unwrap()
        .unwrap();
    timeout(WAIT, socket.shutdown()).await.unwrap().unwrap();
    let error = timeout(WAIT, task).await.unwrap().unwrap().err().unwrap();
    assert_eq!(error, Error::Transport);
    check_redacted(&error, &[ID, KEY, &base, "not an HTTP response"]);
    no_extra(&l).await;
}

#[tokio::test]
async fn real_url_acceptance_and_strict_extras() {
    let candidates = [
        format!("https://Example.invalid:443/build-logs/images/{ID}"),
        format!("https://bücher.invalid/build-logs/images/{ID}"),
        format!("http://127.0.0.1:80/build-logs/images/{ID}"),
        format!("http://[::1]:80/build-logs/images/{ID}"),
    ];
    for url in candidates {
        let (result, _) = run(ID, json_response(&url), 65536).await;
        let value = result.unwrap();
        assert_eq!(value.expose_url(), url);
        assert_eq!(format!("{value:?}"), "ImageBuildLogsUrl([REDACTED])");
        assert_eq!(value.parsed_url(), &reqwest::Url::parse(&url).unwrap());
    }
    let url = format!("https://example.invalid/build-logs/images/{ID}");
    let body = format!(
        "{{\"url\":\"{url}\",\"extra\":{}0{}}}",
        "[".repeat(140),
        "]".repeat(140)
    );
    let (result, _) = run(
        ID,
        response(200, "Content-Type: application/json\r\n", body.as_bytes()),
        65536,
    )
    .await;
    assert!(matches!(result, Err(Error::InvalidResponse)));
    let (result, _) = run(
        ID,
        response(
            200,
            "Content-Type: application/problem+json; charset=utf-8\r\n",
            serde_json::json!({"url":url}).to_string().as_bytes(),
        ),
        65536,
    )
    .await;
    assert!(result.is_ok());
}

#[test]
fn test_only_constructor_preserves_url() {
    let url = reqwest::Url::parse("http://127.0.0.1/build-logs/images/test").unwrap();
    let value = ImageBuildLogsUrl::from_test_url(url.clone());
    assert_eq!(value.expose_url(), url.as_str());
    assert_eq!(value.parsed_url(), &url);
}

#[tokio::test]
async fn public_target_is_never_contacted_and_redirect_is_not_followed() {
    let (target, origin) = listener().await;
    let good = format!("{origin}/build-logs/images/{ID}");
    let authority = origin.trim_start_matches("http://");
    let variants = [
        (good.clone(), true),
        (format!("http://@{authority}/build-logs/images/{ID}"), false),
        (
            format!("http://user:pass@{authority}/build-logs/images/{ID}"),
            false,
        ),
        (format!("{origin}/build-logs/images/../{ID}"), false),
        (format!("{origin}/build-logs/images/wrong"), false),
    ];
    for (url, accepted) in variants {
        let (r, _) = run(ID, json_response(&url), 65536).await;
        assert_eq!(r.is_ok(), accepted, "{url}");
        no_extra(&target).await;
    }
    let wire = response(302, &format!("Location: {good}\r\n"), b"invalid");
    let (r, _) = run(ID, wire, 65536).await;
    assert!(matches!(r, Err(Error::HttpStatus { status: 302 })));
    no_extra(&target).await;
}

#[tokio::test]
async fn public_length_and_uuid_boundaries() {
    let prefix = "https://example.invalid/build-logs/images/";
    let id = "x".repeat(4096 - prefix.len());
    for extra in [0, 1] {
        let requested = format!("{id}{}", "x".repeat(extra));
        let url = format!("{prefix}{requested}");
        let (r, _) = run(&requested, json_response(&url), 65536).await;
        if extra == 0 {
            assert_eq!(r.unwrap().expose_url(), url);
        } else {
            assert!(matches!(r, Err(Error::InvalidResponse)));
        }
    }
    // The non-ASCII character is in the authority, not the path, so no path
    // normalization can mask an incorrect character-count limit.
    let prefix = "https://é.invalid/build-logs/images/";
    let id = "a".repeat(4096 - prefix.len());
    let url = format!("{prefix}{id}");
    assert_eq!(url.len(), 4096);
    let (r, _) = run(&id, json_response(&url), 65536).await;
    assert_eq!(r.unwrap().expose_url(), url);
    let longer_id = format!("{id}a");
    let longer = format!("{prefix}{longer_id}");
    assert_eq!(longer.len(), 4097);
    assert_eq!(longer.chars().count(), 4096);
    let (r, _) = run(&longer_id, json_response(&longer), 65536).await;
    assert!(matches!(r, Err(Error::InvalidResponse)));
    let canonical = "aabbccdd-1122-3344-5566-abcdefabcdef";
    for actual in [canonical, "AABBCCDD112233445566ABCDEFABCDEF"] {
        let url = format!("https://example.invalid/build-logs/images/{actual}");
        let (r, _) = run(canonical, json_response(&url), 65536).await;
        let value = r.unwrap();
        assert_eq!(value.expose_url(), url);
        assert_eq!(value.parsed_url(), &reqwest::Url::parse(&url).unwrap());
    }
}
