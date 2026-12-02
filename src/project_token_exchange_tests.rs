use super::{Error, ProjectTokenAuth};
use serde_json::{json, Value};
use std::{collections::HashMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-jwt-sensitive";
const PROJECT: &str = " project-秘密\n\t\u{0001} ";
const ACCESS: &str = "synthetic-access-sensitive";
const WATCHDOG: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(150);

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WATCHDOG, listener.accept())
        .await
        .expect("accept watchdog")
        .unwrap()
        .0
}

struct Request {
    start: String,
    headers: HashMap<String, Vec<String>>,
    body: Vec<u8>,
}

async fn request(stream: &mut TcpStream) -> Request {
    timeout(WATCHDOG, async {
        let mut bytes = Vec::new();
        let header_end = loop {
            let mut chunk = [0; 4096];
            let n = stream.read(&mut chunk).await.unwrap();
            assert_ne!(n, 0, "EOF before request headers");
            bytes.extend_from_slice(&chunk[..n]);
            assert!(bytes.len() <= 131_072, "request fixture limit");
            if let Some(pos) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers_text = std::str::from_utf8(&bytes[..header_end]).unwrap();
        let mut lines = headers_text.split("\r\n");
        let start = lines.next().unwrap().to_owned();
        let mut headers: HashMap<String, Vec<String>> = HashMap::new();
        for line in lines.filter(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').unwrap();
            headers
                .entry(name.to_ascii_lowercase())
                .or_default()
                .push(value.trim().to_owned());
        }
        let length: usize = headers["content-length"][0].parse().unwrap();
        assert!(length <= 65_536);
        while bytes.len() < header_end + length {
            let mut chunk = [0; 4096];
            let n = stream.read(&mut chunk).await.unwrap();
            assert_ne!(n, 0, "EOF before request body");
            bytes.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(bytes.len(), header_end + length);
        Request {
            start,
            headers,
            body: bytes[header_end..].to_vec(),
        }
    })
    .await
    .expect("request watchdog")
}

async fn reply(stream: &mut TcpStream, status: u16, headers: &str, body: &[u8]) {
    let mut wire = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    timeout(WATCHDOG, stream.write_all(&wire))
        .await
        .expect("write watchdog")
        .unwrap();
}

fn assert_redacted(text: &str, secrets: &[&str]) {
    for secret in secrets {
        assert!(
            !text.contains(secret),
            "sensitive value in formatted output"
        );
    }
}

#[tokio::test]
async fn wire_literal_inputs_headers_cache_and_redaction() {
    let (listener, url) = listener().await;
    let configured = format!("{url}/proxy/v2///");
    let provider = ProjectTokenAuth::new(&configured, JWT, PROJECT).unwrap();
    assert_redacted(&format!("{provider:?}"), &[JWT, PROJECT, &configured]);
    // A constructor must not contact the endpoint.
    assert!(timeout(QUIET, listener.accept()).await.is_err());
    let server = tokio::spawn(async move {
        let mut stream = accept(&listener).await;
        let captured = request(&mut stream).await;
        let body = format!("{{\"access_token\":\"{ACCESS}\",\"expires_in\":120}}");
        reply(
            &mut stream,
            200,
            "Content-Type: application/json\r\n",
            body.as_bytes(),
        )
        .await;
        assert!(timeout(QUIET, listener.accept()).await.is_err());
        captured
    });
    let token = timeout(WATCHDOG, provider.get_token())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(token.expose_access_token(), ACCESS);
    let cached = timeout(WATCHDOG, provider.clone().get_token())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cached.expose_access_token(), ACCESS);
    for rendered in [
        format!("{provider:?}"),
        format!("{token:?}"),
        format!("{cached:?}"),
    ] {
        assert_redacted(&rendered, &[JWT, PROJECT, ACCESS, &configured]);
    }
    let captured = timeout(WATCHDOG, server).await.unwrap().unwrap();
    assert_eq!(captured.start, "POST /proxy/v2/auth/token HTTP/1.1");
    for (key, value) in [
        ("authorization", format!("Bearer {JWT}")),
        ("content-type", "application/json".to_owned()),
        ("accept", "application/json".to_owned()),
        ("accept-encoding", "identity".to_owned()),
        ("x-daytona-source", "sdk-rust".to_owned()),
        (
            "x-daytona-sdk-version",
            env!("CARGO_PKG_VERSION").to_owned(),
        ),
        (
            "user-agent",
            format!("sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(captured.headers.get(key), Some(&vec![value]), "{key}");
    }
    for name in captured.headers.keys() {
        assert!(!name.contains("api-key") && !name.contains("api_key"));
    }
    let body: Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(
        body,
        json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": JWT,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "project_id": PROJECT,
        })
    );
    // Compact JSON, including the control characters, must remain valid and literal after decoding.
    assert!(!captured.body.contains(&b'\n'));
}

#[test]
fn constructor_rejects_invalid_inputs_without_exposing_them() {
    let invalid_urls = [
        "",
        "HTTP://example.test",
        "https://",
        "http:///path",
        "ftp://example.test",
        "https://@example.test",
        "https://user@example.test",
        "https://x@y@example.test",
        "https://example.test?",
        "https://example.test?q=private",
        "https://example.test#",
        "https://example.test#private",
        "https://example.test/a b",
        "https://example.test/\n",
        "https://example.test\\path",
        "https://example.test:bad",
        "https://example.test/proxy/..",
        "https://example.test/proxy/.",
        "https://example.test/proxy/%2e%2e",
        "https://example.test/proxy/.%2E/child",
        "https://example.test/proxy/%2e./child",
        "https://[::1",
        "http://localhost",
        "http://example.test",
        "http://192.0.2.1",
        "http://[2001:db8::1]",
    ];
    for url in invalid_urls {
        let result = ProjectTokenAuth::new(url, JWT, PROJECT);
        assert!(
            matches!(result, Err(Error::InvalidConfig)),
            "URL accepted: {url:?}"
        );
        let error = result.err().unwrap();
        assert_redacted(&format!("{error:?} {error}"), &[JWT, PROJECT]);
        if !url.is_empty() {
            assert_redacted(&format!("{error:?} {error}"), &[url]);
        }
    }
    for url in [
        "https://example.test/proxy///",
        "http://127.0.0.1:1234/prefix",
        "http://[::1]:1234/prefix",
    ] {
        assert!(ProjectTokenAuth::new(url, JWT, PROJECT).is_ok());
    }
    for jwt in [
        "",
        "has space",
        "has\ttab",
        "has\nnewline",
        "café",
        "\u{007f}",
    ] {
        assert!(matches!(
            ProjectTokenAuth::new("https://example.test", jwt, PROJECT),
            Err(Error::InvalidConfig)
        ));
    }
    assert!(matches!(
        ProjectTokenAuth::new("https://example.test", JWT, ""),
        Err(Error::InvalidConfig)
    ));
    assert!(ProjectTokenAuth::new("https://example.test", JWT, " \n\0秘密").is_ok());
    // Multiple invalid values still produce the single sanitized configuration error.
    let error =
        ProjectTokenAuth::new("https://private-host.test?secret", "private jwt", "").unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    assert_redacted(
        &format!("{error:?} {error}"),
        &["private-host", "private jwt", "secret"],
    );
}

#[tokio::test]
async fn dot_segment_prefixes_are_rejected_and_safe_prefix_reaches_wire() {
    let (listener, url) = listener().await;
    for path in ["/proxy/..", "/proxy/%2e%2e", "/proxy/%2E.", "/proxy/."] {
        assert!(matches!(
            ProjectTokenAuth::new(&format!("{url}{path}"), JWT, PROJECT),
            Err(Error::InvalidConfig)
        ));
    }
    assert!(timeout(QUIET, listener.accept()).await.is_err());
    let provider = ProjectTokenAuth::new(&format!("{url}/proxy/%2efoo"), JWT, PROJECT).unwrap();
    let server = tokio::spawn(async move {
        let mut stream = accept(&listener).await;
        let captured = request(&mut stream).await;
        reply(
            &mut stream,
            200,
            "Content-Type: application/json\r\n",
            br#"{"access_token":"safe","expires_in":120}"#,
        )
        .await;
        captured
    });
    timeout(WATCHDOG, provider.get_token())
        .await
        .unwrap()
        .unwrap();
    let captured = timeout(WATCHDOG, server).await.unwrap().unwrap();
    assert_eq!(captured.start, "POST /proxy/%2efoo/auth/token HTTP/1.1");
}

#[test]
fn constructor_bounds_serialized_bytes_including_escapes() {
    let base_project = "\n";
    let base = serde_json::to_vec(&json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": JWT,
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "project_id": base_project,
    }))
    .unwrap()
    .len();
    let exact = format!("{base_project}{}", "a".repeat(65_536 - base));
    let over = format!("{exact}a");
    let encoded_len = |project: &str| {
        serde_json::to_vec(&json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": JWT,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "project_id": project,
        }))
        .unwrap()
        .len()
    };
    assert_eq!(encoded_len(&exact), 65_536);
    assert_eq!(encoded_len(&over), 65_537);
    assert!(ProjectTokenAuth::new("https://example.test", JWT, &exact).is_ok());
    assert!(matches!(
        ProjectTokenAuth::new("https://example.test", JWT, &over),
        Err(Error::InvalidConfig)
    ));
}

#[tokio::test]
async fn redirects_are_status_errors_and_never_followed() {
    let (origin, origin_url) = listener().await;
    let (destination, destination_url) = listener().await;
    let provider = ProjectTokenAuth::new(&origin_url, JWT, PROJECT).unwrap();
    let server = tokio::spawn(async move {
        let mut stream = accept(&origin).await;
        let _ = request(&mut stream).await;
        reply(
            &mut stream,
            302,
            &format!("Location: {destination_url}/stolen\r\n"),
            b"private response",
        )
        .await;
        assert!(timeout(QUIET, origin.accept()).await.is_err());
        assert!(timeout(QUIET, destination.accept()).await.is_err());
    });
    let error = timeout(WATCHDOG, provider.get_token())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 302 });
    assert_redacted(
        &format!("{error:?} {error}"),
        &[JWT, PROJECT, &origin_url, "private response"],
    );
    timeout(WATCHDOG, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn status_is_returned_without_reading_stalled_body_or_retrying() {
    for status in [401, 503] {
        let (listener, url) = listener().await;
        let provider =
            ProjectTokenAuth::new_with_timeout_for_test(&url, JWT, PROJECT, Duration::from_secs(2))
                .unwrap();
        let (release, hold) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut stream = accept(&listener).await;
            let _ = request(&mut stream).await;
            let head = format!("HTTP/1.1 {status} Test\r\nContent-Length: 1000\r\nContent-Type: application/json\r\n\r\nprivate response");
            timeout(WATCHDOG, stream.write_all(head.as_bytes()))
                .await
                .unwrap()
                .unwrap();
            // Keep the response body incomplete until the result was received.
            timeout(WATCHDOG, hold).await.unwrap().unwrap();
            assert!(timeout(QUIET, listener.accept()).await.is_err());
        });
        let result = timeout(Duration::from_secs(1), provider.get_token())
            .await
            .expect("status must precede body read");
        let error = result.unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        assert_redacted(
            &format!("{error:?} {error}"),
            &[JWT, PROJECT, &url, "private response"],
        );
        release.send(()).unwrap();
        timeout(WATCHDOG, server).await.unwrap().unwrap();
    }
}
