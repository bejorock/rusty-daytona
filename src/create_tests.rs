use super::*;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some("api-secret".into()),
        api_url: Some(url.into()),
    }
}
fn request(source: SandboxCreateSource, key: &str) -> CreateSandboxRequest {
    CreateSandboxRequest {
        source,
        idempotency_key: key.into(),
    }
}
fn default_request() -> CreateSandboxRequest {
    request(SandboxCreateSource::DefaultImage, "caller-key")
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn read_request(s: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    let mut end = None;
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if end.is_none() {
            if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = std::str::from_utf8(&data[..i]).unwrap();
                let len: usize = header
                    .lines()
                    .find_map(|line| {
                        let (key, val) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| val.trim().parse().unwrap())
                    })
                    .unwrap();
                end = Some(i + 4 + len);
            }
        }
        if end.is_some_and(|n| data.len() >= n) {
            return data;
        }
    }
}
fn reply(status: u16, typ: Option<&str>, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    )
    .into_bytes();
    if let Some(typ) = typ {
        r.extend_from_slice(format!("Content-Type: {typ}\r\n").as_bytes());
    }
    r.extend_from_slice(b"\r\n");
    r.extend_from_slice(body);
    r
}
async fn serve_once(response: Vec<u8>) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let data = read_request(&mut s).await;
        s.write_all(&response).await.unwrap();
        drop(s);
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
        data
    });
    (url, task)
}
async fn response_result(
    status: u16,
    typ: Option<&str>,
    body: &[u8],
    cap: usize,
) -> Result<SandboxCreateAccepted, Error> {
    let (url, task) = serve_once(reply(status, typ, body)).await;
    let client = DaytonaClient::build(config(&url), Duration::from_secs(2), cap).unwrap();
    let result = client.request_sandbox_create(default_request()).await;
    task.await.unwrap();
    result
}
#[tokio::test]
async fn routes_headers_bodies_and_one_request() {
    for (source, route, expected) in [
        (
            SandboxCreateSource::DefaultImage,
            "/prefix/sandboxes",
            json!({"wait_seconds":0}),
        ),
        (
            SandboxCreateSource::Snapshot("\u{1c} \u{1f}雪 snapshot\u{1e} ".into()),
            "/prefix/sandboxes/from-snapshot",
            json!({"snapshot":"雪 snapshot","wait_seconds":0}),
        ),
    ] {
        let body = br#"{"id":"abc","name":"n","status":"running","access_token":"token-secret","toolbox_proxy_url":"url-secret","wait_cap_seconds":0,"extra":"body-secret"}"#;
        let (url, task) = serve_once(reply(202, Some("application/json"), body)).await;
        let client = DaytonaClient::new(config(&format!("{url}/prefix/"))).unwrap();
        let req = request(source, "key with spaces");
        let debug = format!("{req:?}");
        assert!(!debug.contains("key with spaces") && !debug.contains("雪 snapshot"));
        let result = client.request_sandbox_create(req).await.unwrap();
        assert_eq!(result.id, "abc");
        assert_eq!(result.name.as_deref(), Some("n"));
        assert_eq!(result.status.as_deref(), Some("running"));
        assert_eq!(result.state, SandboxState::Started);
        let debug = format!("{result:?}");
        for secret in [
            "token-secret",
            "url-secret",
            "body-secret",
            "api-secret",
            "key with spaces",
            "雪 snapshot",
        ] {
            assert!(!debug.contains(secret));
        }
        let bytes = task.await.unwrap();
        let split = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = std::str::from_utf8(&bytes[..split])
            .unwrap()
            .to_ascii_lowercase();
        assert!(headers.starts_with(&format!("post {route} http/1.1\r\n")));
        for header in [
            "authorization: bearer api-secret".to_owned(),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "idempotency-key: key with spaces".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(headers.lines().any(|line| line == header));
        }
        assert!(!headers.contains("region"));
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes[split + 4..]).unwrap(),
            expected
        );
    }
}
#[tokio::test]
async fn local_validation_and_precedence() {
    let (l, url) = listener().await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    for (source, key, expected) in [
        (
            SandboxCreateSource::Snapshot(" \u{1c}\u{1f}".into()),
            "bad\n",
            Error::InvalidCreateSource,
        ),
        (
            SandboxCreateSource::DefaultImage,
            "",
            Error::InvalidIdempotencyKey,
        ),
        (
            SandboxCreateSource::DefaultImage,
            " ",
            Error::InvalidIdempotencyKey,
        ),
        (
            SandboxCreateSource::DefaultImage,
            " key",
            Error::InvalidIdempotencyKey,
        ),
        (
            SandboxCreateSource::DefaultImage,
            "key ",
            Error::InvalidIdempotencyKey,
        ),
        (
            SandboxCreateSource::DefaultImage,
            "a\tb",
            Error::InvalidIdempotencyKey,
        ),
        (
            SandboxCreateSource::DefaultImage,
            "é",
            Error::InvalidIdempotencyKey,
        ),
        (
            SandboxCreateSource::DefaultImage,
            "a\u{7f}b",
            Error::InvalidIdempotencyKey,
        ),
    ] {
        let err = client
            .request_sandbox_create(request(source, key))
            .await
            .unwrap_err();
        assert_eq!(err, expected);
        assert!(!format!("{err:?} {err}").contains("api-secret"));
    }
    assert!(timeout(Duration::from_millis(80), l.accept())
        .await
        .is_err());
    let long = "x".repeat(1024);
    let (url, task) = serve_once(reply(202, Some("application/json"), br#"{"id":"x"}"#)).await;
    DaytonaClient::new(config(&url))
        .unwrap()
        .request_sandbox_create(request(SandboxCreateSource::DefaultImage, &long))
        .await
        .unwrap();
    let data = task.await.unwrap();
    assert!(String::from_utf8(data)
        .unwrap()
        .contains(&format!("idempotency-key: {long}\r\n")));
}
#[tokio::test]
async fn acknowledgment_shape_and_states() {
    for (status, expected) in [
        ("queued", SandboxState::Queued),
        ("pending", SandboxState::Creating),
        ("assigned", SandboxState::Creating),
        ("booting", SandboxState::Starting),
        ("running", SandboxState::Started),
        ("pausing", SandboxState::Pausing),
        ("paused", SandboxState::Paused),
        ("stopping", SandboxState::Stopping),
        ("stopped", SandboxState::Stopped),
        ("deleting", SandboxState::Destroying),
        ("deleted", SandboxState::Destroyed),
        ("failed", SandboxState::Error),
        ("lost", SandboxState::Error),
        ("Running", SandboxState::Unknown),
        ("future", SandboxState::Unknown),
    ] {
        let body = json!({"id":" x/y ","status":status,"name":5,"access_token":null}).to_string();
        let got = response_result(
            201,
            Some("Application/Problem+JSON; charset=utf-8"),
            body.as_bytes(),
            10000,
        )
        .await
        .unwrap();
        assert_eq!(got.id, " x/y ");
        assert_eq!(got.name, None);
        assert_eq!(got.status.as_deref(), Some(status));
        assert_eq!(got.state, expected);
    }
    for body in [
        br#"{"id":"x"}"#.as_slice(),
        br#"{"id":"x","name":null,"status":null}"#,
        br#"{"id":"x","name":{},"status":42}"#,
    ] {
        let got = response_result(202, Some("application/json"), body, 10000)
            .await
            .unwrap();
        assert_eq!(
            (got.name, got.status, got.state),
            (None, None, SandboxState::Unknown)
        );
    }
    for body in [
        br#"{}"#.as_slice(),
        br#"{"id":1}"#,
        br#"{"id":" \u001c"}"#,
        br#"{"id":"."}"#,
        br#"{"id":".."}"#,
        b"[]",
    ] {
        assert_eq!(
            response_result(202, Some("application/json"), body, 10000)
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
}
#[tokio::test]
async fn malformed_and_bounded_responses() {
    let deep = format!(
        "{{\"id\":\"x\",\"other\":{}0{}}}",
        "[".repeat(128),
        "]".repeat(128)
    );
    for body in [
        b"\xff".as_slice(),
        b"{",
        br#"{"id":"x","id":"y"}"#,
        br#"{"id":"x","n":1e9999}"#,
        br#"{"id":"x","n":NaN}"#,
        deep.as_bytes(),
    ] {
        assert_eq!(
            response_result(202, Some("application/json"), body, 10000)
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    for typ in [
        None,
        Some("text/json"),
        Some("application/+json"),
        Some("application/json@bad"),
    ] {
        assert_eq!(
            response_result(202, typ, br#"{"id":"x"}"#, 100)
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    let body = br#"{"id":"x"}"#;
    assert!(
        response_result(202, Some("application/json"), body, body.len())
            .await
            .is_ok()
    );
    assert_eq!(
        response_result(202, Some("application/json"), body, body.len() - 1)
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
}
#[tokio::test]
async fn statuses_no_redirect_or_retry_and_error_redaction() {
    for code in [300, 307, 308, 400, 401, 403, 404, 409, 413, 429, 503] {
        let (l, url) = listener().await;
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {code} X\r\nLocation: /elsewhere\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbody-secret").as_bytes()).await.unwrap();
            drop(s);
            assert!(timeout(Duration::from_millis(100), l.accept())
                .await
                .is_err());
        });
        let err = DaytonaClient::new(config(&url))
            .unwrap()
            .request_sandbox_create(default_request())
            .await
            .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status: code });
        for secret in ["body-secret", "api-secret", "caller-key", &url] {
            assert!(!format!("{err:?} {err}").contains(secret));
        }
        task.await.unwrap();
    }
}
#[tokio::test]
async fn disconnect_timeout_and_cancel_never_retry() {
    for mode in 0..3 {
        let (l, url) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            tx.send(()).unwrap();
            if mode != 0 {
                sleep(Duration::from_millis(180)).await;
            }
            drop(s);
            assert!(timeout(Duration::from_millis(120), l.accept())
                .await
                .is_err());
        });
        let client = DaytonaClient::build(config(&url), Duration::from_millis(60), 1000).unwrap();
        let mut call = Box::pin(client.request_sandbox_create(default_request()));
        tokio::select! { _ = rx => {}, result = &mut call => panic!("completed before receipt: {result:?}") }
        if mode == 2 {
            drop(call);
        } else {
            let err = call.await.unwrap_err();
            assert_eq!(
                err,
                if mode == 0 {
                    Error::Transport
                } else {
                    Error::Timeout
                }
            );
        }
        task.await.unwrap();
    }
}
#[tokio::test]
async fn truncated_stream_is_transport_error() {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 202 X\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"id\":").await.unwrap();
    });
    assert_eq!(
        DaytonaClient::new(config(&url))
            .unwrap()
            .request_sandbox_create(default_request())
            .await
            .unwrap_err(),
        Error::Transport
    );
    task.await.unwrap();
}

#[tokio::test]
async fn streamed_limit_and_explicit_second_call() {
    for cap in [10, 9] {
        let (l, url) = listener().await;
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(b"HTTP/1.1 202 X\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\n{\"id\"\r\n5\r\n:\"x\"}\r\n0\r\n\r\n").await.unwrap();
        });
        let result = DaytonaClient::build(config(&url), Duration::from_secs(2), cap)
            .unwrap()
            .request_sandbox_create(default_request())
            .await;
        if cap == 10 {
            assert_eq!(result.unwrap().id, "x");
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
        task.await.unwrap();
    }
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _) = l.accept().await.unwrap();
            let req = read_request(&mut s).await;
            assert!(String::from_utf8(req)
                .unwrap()
                .contains("idempotency-key: caller-key\r\n"));
            s.write_all(&reply(202, Some("application/json"), br#"{"id":"x"}"#))
                .await
                .unwrap();
        }
        assert!(timeout(Duration::from_millis(80), l.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(config(&url)).unwrap();
    client
        .request_sandbox_create(default_request())
        .await
        .unwrap();
    client
        .request_sandbox_create(default_request())
        .await
        .unwrap();
    task.await.unwrap();
}
