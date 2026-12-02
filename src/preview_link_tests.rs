use crate::{
    preview_link::PreviewLink,
    sandbox_inline_build_test_support::{idle, read_request, reply, server},
    Error,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const ID: &str = "secret id/?雪";
const PATH: &str = "/inline-build/sandboxes/secret%20id%2F%3F%E9%9B%AA/ports/8080";
const ENDPOINT: &str = "http://endpoint.invalid/secret-url";
const ROUTE: &str = "http://route.invalid/secret-route";
const JSON: &str = "Content-Type: application/json\r\n";

fn endpoint(public: bool, port: u16) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"port":port,"public":public,"url":ENDPOINT,"created_at":"2024-02-29T00:00:00Z","extra":true})).unwrap()
}
fn request(headers: &str, body: &[u8], method: &str, path: &str, expected_body: Option<&str>) {
    assert!(
        headers.starts_with(&format!("{method} {path} HTTP/1.1\r\n")),
        "{headers}"
    );
    let lower = headers.to_ascii_lowercase();
    for header in [
        "authorization: bearer sandbox-build-test-token",
        "accept: application/json",
        "accept-encoding: identity",
        "x-daytona-source: sdk-rust",
        &format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        &format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(
            lower.lines().any(|line| line.trim_end() == header),
            "missing header {header}"
        );
    }
    if let Some(expected) = expected_body {
        assert!(lower
            .lines()
            .any(|s| s.trim_end() == "content-type: application/json"));
        assert_eq!(body, expected.as_bytes());
    } else {
        assert!(!lower.contains("content-type:"));
        assert!(body.is_empty());
    }
}

#[tokio::test]
async fn preview_link_public_only() {
    let (client, listener) = server().await;
    let task = tokio::spawn(async move {
        let (h, b, s) = read_request(&listener).await;
        request(&h, &b, "GET", PATH, None);
        reply(s, 200, JSON, &endpoint(true, 8080)).await;
        idle(&listener).await;
    });
    let link = client.get_preview_link(ID, 8080).await.unwrap();
    assert_eq!(link.expose_url(), ENDPOINT);
    assert_eq!(link.expose_token(), "");
    assert_eq!(link.expires_at_unix_millis(), None);
    assert_eq!(format!("{link:?}"), "PreviewLink([REDACTED])");
    task.await.unwrap();
}

async fn sequence(missing: bool, route_url: &str, token: &str) -> PreviewLink {
    let (client, listener) = server().await;
    let result =
        serde_json::to_vec(&serde_json::json!({"url":route_url,"token":token,"extra":1})).unwrap();
    let task = tokio::spawn(async move {
        let (h, b, s) = read_request(&listener).await;
        request(&h, &b, "GET", PATH, None);
        if missing {
            reply(s, 404, "Content-Encoding: gzip\r\n", b"secret diagnostic").await;
            let (h, b, s) = read_request(&listener).await;
            request(&h, &b, "PUT", PATH, Some("{\"public\":false}"));
            reply(s, 200, JSON, &endpoint(false, 8080)).await;
        } else {
            reply(s, 200, JSON, &endpoint(false, 8080)).await;
        }
        let (h, b, s) = read_request(&listener).await;
        request(&h, &b, "POST", &format!("{PATH}/preview-url"), None);
        reply(s, 200, JSON, &result).await;
        idle(&listener).await;
    });
    let link = client.get_preview_link(ID, 8080).await.unwrap();
    task.await.unwrap();
    link
}

#[tokio::test]
async fn preview_link_private_sequences_and_redaction() {
    let link = sequence(false, ROUTE, "opaque-secret").await;
    assert_eq!(link.expose_url(), ROUTE);
    assert_eq!(link.expose_token(), "opaque-secret");
    assert_eq!(link.expires_at_unix_millis(), None);
    assert_eq!(format!("{link:?}"), "PreviewLink([REDACTED])");
    let link = sequence(true, "", "").await;
    assert_eq!(link.expose_url(), ENDPOINT);
    assert_eq!(link.expose_token(), "");
    assert_eq!(link.expires_at_unix_millis(), None);
}

// Encodes test JSON without relying on an additional dependency.
fn b64(bytes: &[u8]) -> String {
    const ALPH: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let x = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(ALPH[((x >> 18) & 63) as usize] as char);
        out.push(ALPH[((x >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPH[((x >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPH[(x & 63) as usize] as char);
        }
    }
    out
}
fn jwt(body: &[u8]) -> String {
    format!("a.{}.b", b64(body))
}

#[tokio::test]
async fn preview_link_advisory_tokens_preserved() {
    let cases: Vec<(String, Option<i64>)> = vec![
        (jwt(br#"{"exp":1.2345}"#), Some(1234)),
        (jwt(br#"{"exp":0.0001}"#), Some(0)),
        (jwt(br#"{"exp":253402300799.999}"#), Some(253402300799999)),
        (jwt(br#"{"exp":253402300800}"#), None),
        (jwt(br#"{"exp":0}"#), None),
        (jwt(br#"{"exp":-1}"#), None),
        (jwt(br#"{"exp":true}"#), None),
        (jwt(br#"{"exp":"1"}"#), None),
        (jwt(br#"{}"#), None),
        (jwt(br#"{"exp":1,"exp":2}"#), None),
        (jwt(br#"{"exp":1} trailing"#), None),
        (jwt(br#"[1]"#), None),
        (jwt(br#"{"exp":1e400}"#), None),
        (jwt(br#"{"exp":NaN}"#), None),
        (jwt(br#"{"exp":Infinity}"#), None),
        (
            jwt(format!(
                "{{\"exp\":1,\"nested\":{}0{}}}",
                "[".repeat(130),
                "]".repeat(130)
            )
            .as_bytes()),
            None,
        ),
        (jwt(&[0xff]), None),
        ("a.e31.b".into(), None),
        ("a..b".into(), None),
        ("a.e30=.b".into(), None),
        ("a.e30.b.c".into(), None),
        ("a.e30.b+".into(), None),
        ("opaque".into(), None),
    ];
    for (token, expiry) in cases {
        let link = sequence(false, "", &token).await;
        assert_eq!(link.expose_token(), token);
        assert_eq!(link.expires_at_unix_millis(), expiry);
        assert_eq!(format!("{link:?}"), "PreviewLink([REDACTED])");
    }
}

#[tokio::test]
async fn preview_link_preflight_order() {
    let (client, listener) = server().await;
    for port in [0, 2280, 2281, 22220] {
        assert!(matches!(
            client.get_preview_link("..", port).await,
            Err(Error::InvalidConfig)
        ));
    }
    assert!(matches!(
        client.get_preview_link("..", 8080).await,
        Err(Error::InvalidSandboxId)
    ));
    idle(&listener).await;
}

#[tokio::test]
async fn preview_link_initial_errors_never_fall_through() {
    for (status, headers, body) in [
        (302,"Location: http://127.0.0.1:1/\r\n",b"secret".as_slice()),
        (500,"Content-Encoding: gzip\r\n",b"secret".as_slice()),
        (200,JSON,b"{\"port\":8080}".as_slice()),
        (200,"Content-Type: text/plain\r\n",b"{}".as_slice()),
        (200,JSON,b"{\"port\":8081,\"public\":true,\"url\":\"secret\",\"created_at\":\"2024-01-01T00:00:00Z\"}".as_slice()),
        (200,JSON,b"{\"port\":8080,\"port\":8080}".as_slice()),
    ] {
        let (client,listener) = server().await;
        let task = tokio::spawn(async move {
            let (h,b,s) = read_request(&listener).await;
            request(&h,&b,"GET",PATH,None);
            reply(s,status,headers,body).await;
            idle(&listener).await;
        });
        let err = client.get_preview_link(ID,8080).await.unwrap_err();
        if status != 200 { assert!(matches!(err,Error::HttpStatus {status: s} if s == status)); }
        else { assert!(matches!(err,Error::InvalidResponse)); }
        let text = format!("{err:?} {err}");
        for secret in [ID,"sandbox-build-test-token","secret"] { assert!(!text.contains(secret)); }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn preview_link_later_errors_and_public_fallback() {
    for mode in 0..4 {
        let (client, listener) = server().await;
        let task = tokio::spawn(async move {
            let (_, _, s) = read_request(&listener).await;
            if mode < 3 {
                reply(s, 404, "", b"").await;
                let (h, b, s) = read_request(&listener).await;
                request(&h, &b, "PUT", PATH, Some("{\"public\":false}"));
                match mode {
                    0 => reply(s, 404, "", b"secret").await,
                    1 => reply(s, 200, JSON, &endpoint(false, 8081)).await,
                    _ => reply(s, 200, JSON, &endpoint(true, 8080)).await,
                }
            } else {
                reply(s, 200, JSON, &endpoint(false, 8080)).await;
                let (h, b, s) = read_request(&listener).await;
                request(&h, &b, "POST", &format!("{PATH}/preview-url"), None);
                reply(s, 404, "", b"secret").await;
            }
            idle(&listener).await;
        });
        let result = client.get_preview_link(ID, 8080).await;
        match mode {
            0 | 3 => assert!(matches!(result, Err(Error::HttpStatus { status: 404 }))),
            1 | 2 => assert!(matches!(result, Err(Error::InvalidResponse))),
            _ => unreachable!(),
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn preview_link_cancel_after_accepted_phase() {
    for phase in 0..3 {
        let (client, listener) = server().await;
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (_, _, mut s) = read_request(&listener).await;
            if phase > 0 {
                if phase == 1 {
                    reply(s, 404, "", b"").await;
                    let (_, _, next) = read_request(&listener).await;
                    s = next;
                } else {
                    reply(s, 200, JSON, &endpoint(false, 8080)).await;
                    let (_, _, next) = read_request(&listener).await;
                    s = next;
                }
            }
            ready_tx.send(()).unwrap();
            let mut buf = [0; 1];
            let observed = timeout(Duration::from_secs(3), s.read(&mut buf))
                .await
                .unwrap();
            assert!(matches!(observed, Ok(0) | Err(_)));
            idle(&listener).await;
        });
        let call = tokio::spawn(async move { client.get_preview_link(ID, 8080).await });
        timeout(Duration::from_secs(3), ready_rx)
            .await
            .unwrap()
            .unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        task.await.unwrap();
    }
}

#[tokio::test]
async fn preview_link_initial_404_stalled_body_is_not_read() {
    let (client, listener) = server().await;
    let task = tokio::spawn(async move {
        let (_, _, mut s) = read_request(&listener).await;
        s.write_all(
            b"HTTP/1.1 404 Test\r\nContent-Length: 99999\r\nContent-Encoding: gzip\r\n\r\n",
        )
        .await
        .unwrap();
        let (h, b, next) = read_request(&listener).await;
        request(&h, &b, "PUT", PATH, Some("{\"public\":false}"));
        reply(next, 200, JSON, &endpoint(false, 8080)).await;
        let (h, b, next) = read_request(&listener).await;
        request(&h, &b, "POST", &format!("{PATH}/preview-url"), None);
        reply(next, 200, JSON, br#"{"url":"","token":""}"#).await;
        idle(&listener).await;
    });
    let link = timeout(Duration::from_secs(2), client.get_preview_link(ID, 8080))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(link.expose_token(), "");
    task.await.unwrap();
}

#[tokio::test]
async fn preview_link_route_projection_failures() {
    let bad: &[&[u8]] = &[
        br#"{}"#,
        br#"{"url":null,"token":"x"}"#,
        br#"{"url":"x","token":true}"#,
        br#"{"url":"x","token":"t","token":"s"}"#,
        br#"{"url":"x","token":"s"} {}"#,
        br#"[]"#,
    ];
    for body in bad {
        let body = body.to_vec();
        let (client, listener) = server().await;
        let task = tokio::spawn(async move {
            let (_, _, s) = read_request(&listener).await;
            reply(s, 200, JSON, &endpoint(false, 8080)).await;
            let (_, _, s) = read_request(&listener).await;
            reply(s, 200, JSON, &body).await;
            idle(&listener).await;
        });
        assert!(matches!(
            client.get_preview_link(ID, 8080).await,
            Err(Error::InvalidResponse)
        ));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn preview_link_chunk_limits_actual_stream() {
    for (size, expected) in [(65_536, true), (65_537, false)] {
        let (client, listener) = server().await;
        let task = tokio::spawn(async move {
            let (_, _, s) = read_request(&listener).await;
            reply(s, 200, JSON, &endpoint(false, 8080)).await;
            let (_, _, mut s) = read_request(&listener).await;
            let prefix = br#"{"url":"","token":""#;
            let suffix = br#""}"#;
            let mut body = prefix.to_vec();
            body.extend(std::iter::repeat_n(
                b'x',
                size - prefix.len() - suffix.len(),
            ));
            body.extend_from_slice(suffix);
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",body.len());
            s.write_all(head.as_bytes()).await.unwrap();
            s.write_all(&body).await.unwrap();
            s.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            idle(&listener).await;
        });
        let result = client.get_preview_link(ID, 8080).await;
        if expected {
            assert_eq!(
                result.unwrap().expose_token().len(),
                size - br#"{"url":"","token":""#.len() - br#""}"#.len()
            );
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        task.await.unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn preview_link_cancel_after_response_chunk() {
    let (client, listener) = server().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| {
        assert!(slot.borrow_mut().replace(tx).is_none());
    });
    let task = tokio::spawn(async move {
        let (_, _, mut s) = read_request(&listener).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n").await.unwrap();
        let mut buf = [0; 1];
        assert!(matches!(
            timeout(Duration::from_secs(3), s.read(&mut buf))
                .await
                .unwrap(),
            Ok(0) | Err(_)
        ));
        idle(&listener).await;
    });
    let call = tokio::spawn(async move { client.get_preview_link(ID, 8080).await });
    timeout(Duration::from_secs(3), rx).await.unwrap().unwrap();
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    task.await.unwrap();
}

#[tokio::test]
async fn preview_link_small_response_cap_and_invalid_encoding() {
    for encoding in [false, true] {
        let (original, listener) = server().await;
        let _ = original;
        let base = format!("http://{}/inline-build", listener.local_addr().unwrap());
        let client = crate::DaytonaClient::build(
            crate::DaytonaConfig {
                api_key: Some("sandbox-build-test-token".into()),
                api_url: Some(base),
            },
            Duration::from_secs(3),
            256,
        )
        .unwrap();
        let task = tokio::spawn(async move {
            let (_, _, s) = read_request(&listener).await;
            reply(s, 200, JSON, &endpoint(false, 8080)).await;
            let (_, _, s) = read_request(&listener).await;
            if encoding {
                reply(
                    s,
                    200,
                    "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                    br#"{"url":"x","token":"t"}"#,
                )
                .await;
            } else {
                let body = format!("{{\"url\":\"\",\"token\":\"{}\"}}", "x".repeat(300));
                reply(s, 200, JSON, body.as_bytes()).await;
            }
            idle(&listener).await;
        });
        let error = client.get_preview_link(ID, 8080).await.unwrap_err();
        if encoding {
            assert!(matches!(error, Error::InvalidResponse));
        } else {
            assert!(matches!(error, Error::ResponseTooLarge));
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn preview_link_timeout_is_per_request() {
    let (_, listener) = server().await;
    let base = format!("http://{}/inline-build", listener.local_addr().unwrap());
    let client = crate::DaytonaClient::build(
        crate::DaytonaConfig {
            api_key: Some("sandbox-build-test-token".into()),
            api_url: Some(base),
        },
        Duration::from_millis(1000),
        65_536,
    )
    .unwrap();
    let task = tokio::spawn(async move {
        let (_, _, s) = read_request(&listener).await;
        tokio::time::sleep(Duration::from_millis(650)).await;
        reply(s, 200, JSON, &endpoint(false, 8080)).await;
        let (_, _, s) = read_request(&listener).await;
        tokio::time::sleep(Duration::from_millis(650)).await;
        reply(s, 200, JSON, br#"{"url":"","token":"opaque"}"#).await;
        idle(&listener).await;
    });
    let started = tokio::time::Instant::now();
    let link = timeout(Duration::from_secs(5), client.get_preview_link(ID, 8080))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(link.expose_token(), "opaque");
    assert!(started.elapsed() > Duration::from_secs(1));
    task.await.unwrap();
}

#[tokio::test]
async fn preview_link_endpoint_strict_shape() {
    let cases: &[&[u8]] = &[
        br#"{"port":8080,"url":"u","created_at":"2024-01-01T00:00:00Z"}"#,
        br#"{"port":8080,"public":1,"url":"u","created_at":"2024-01-01T00:00:00Z"}"#,
        br#"{"port":"8080","public":true,"url":"u","created_at":"2024-01-01T00:00:00Z"}"#,
        br#"{"port":8080,"public":true,"url":null,"created_at":"2024-01-01T00:00:00Z"}"#,
        br#"{"port":8080,"public":true,"url":"u","created_at":"2023-02-29T00:00:00Z"}"#,
        br#"{"port":8080,"public":true,"url":"u","created_at":"2024-01-01T00:00:00Z"} {}"#,
    ];
    for &body in cases {
        let (client, listener) = server().await;
        let task = tokio::spawn(async move {
            let (_, _, s) = read_request(&listener).await;
            reply(s, 200, JSON, body).await;
            idle(&listener).await;
        });
        assert!(matches!(
            client.get_preview_link(ID, 8080).await,
            Err(Error::InvalidResponse)
        ));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn preview_link_error_status_does_not_read_stalled_body() {
    let (client, listener) = server().await;
    let task = tokio::spawn(async move {
        let (_, _, mut s) = read_request(&listener).await;
        s.write_all(
            b"HTTP/1.1 503 Test\r\nContent-Length: 99999\r\nContent-Encoding: gzip\r\n\r\nsecret",
        )
        .await
        .unwrap();
        let mut byte = [0];
        assert!(matches!(
            timeout(Duration::from_secs(3), s.read(&mut byte))
                .await
                .unwrap(),
            Ok(0) | Err(_)
        ));
        idle(&listener).await;
    });
    let error = timeout(Duration::from_secs(2), client.get_preview_link(ID, 8080))
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(error, Error::HttpStatus { status: 503 }));
    assert!(!format!("{error:?} {error}").contains("secret"));
    task.await.unwrap();
}
