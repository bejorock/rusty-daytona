use crate::sandbox_inline_build_test_support::{idle, read_request, reply, server};
use crate::{DaytonaClient, DaytonaConfig, Error, SignedPreviewLink};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const KEY: &str = "sandbox-build-test-token";
const ID: &str = "id-secret /%雪";
const URL: &str = "https://url-secret.invalid/path";
const TOKEN: &str = "token-secret-sentinel";
const DATE: &str = "2024-02-29T12:34:56.123+05:30";
const JSON_TYPE: &str = "Content-Type: application/json\r\n";

fn config(listener: &TcpListener, duration: Duration, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(format!(
                "http://{}/inline-build",
                listener.local_addr().unwrap()
            )),
        },
        duration,
        cap,
    )
    .unwrap()
}

fn body(url: &str, token: &str, date: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"url":url,"token":token,"expires_at":date,"extra":{"data":[true,null]}})).unwrap()
}

fn sanitized(error: &Error) {
    for text in [format!("{error}"), format!("{error:?}")] {
        for secret in [KEY, ID, URL, TOKEN, DATE, "response-secret-sentinel"] {
            assert!(!text.contains(secret));
        }
    }
}

async fn single(
    status: u16,
    headers: &str,
    bytes: Vec<u8>,
    cap: usize,
) -> Result<SignedPreviewLink, Error> {
    let (_, listener) = server().await;
    let client = config(&listener, Duration::from_secs(2), cap);
    let headers = headers.to_owned();
    let task = tokio::spawn(async move {
        let (head, payload, stream) = read_request(&listener).await;
        assert!(head.starts_with("POST /inline-build/sandboxes/id-secret%20%2F%25%E9%9B%AA/ports/8080/signed-preview-urls HTTP/1.1\r\n"));
        assert_eq!(payload, b"{}");
        reply(stream, status, &headers, &bytes).await;
        idle(&listener).await;
    });
    let result = timeout(
        Duration::from_secs(4),
        client.create_signed_preview_link(ID, 8080, None),
    )
    .await
    .unwrap();
    task.await.unwrap();
    if let Err(ref e) = result {
        sanitized(e);
    }
    result
}

#[tokio::test]
async fn signed_preview_wire_ttl_and_redaction() {
    let (client, listener) = server().await;
    let task = tokio::spawn(async move {
        for expected in [
            "{}",
            "{\"expires_in_seconds\":1}",
            "{\"expires_in_seconds\":604801}",
            "{\"expires_in_seconds\":9223372036854775807}",
        ] {
            let (head, payload, stream) = read_request(&listener).await;
            assert!(head.starts_with("POST /inline-build/sandboxes/id-secret%20%2F%25%E9%9B%AA/ports/65535/signed-preview-urls HTTP/1.1\r\n"));
            let lower = head.to_ascii_lowercase();
            for h in [
                "authorization: bearer sandbox-build-test-token",
                "accept: application/json",
                "accept-encoding: identity",
                "x-daytona-source: sdk-rust",
                "content-type: application/json",
            ] {
                assert!(lower.contains(h), "missing {h}");
            }
            assert!(lower.contains(&format!(
                "x-daytona-sdk-version: {}",
                env!("CARGO_PKG_VERSION")
            )));
            assert!(lower.contains(&format!(
                "user-agent: sdk-rust/{}",
                env!("CARGO_PKG_VERSION")
            )));
            assert_eq!(payload, expected.as_bytes());
            reply(stream, 201, JSON_TYPE, &body(URL, TOKEN, DATE)).await;
        }
        idle(&listener).await;
    });
    for ttl in [None, Some(1), Some(604_801), Some(i64::MAX)] {
        let link = client
            .create_signed_preview_link(ID, 65535, ttl)
            .await
            .unwrap();
        assert_eq!(link.expose_url(), URL);
        assert_eq!(link.expose_token(), TOKEN);
        assert_eq!(link.expose_expires_at(), DATE);
        assert_eq!(format!("{link:?}"), "SignedPreviewLink([REDACTED])");
    }
    task.await.unwrap();
}

#[tokio::test]
async fn signed_preview_preflight_precedence_no_io() {
    let (client, listener) = server().await;
    for port in [0, 2280, 2281, 22220] {
        assert_eq!(
            client
                .create_signed_preview_link(".", port, Some(-1))
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    assert_eq!(
        client
            .create_signed_preview_link(".", 1, Some(0))
            .await
            .unwrap_err(),
        Error::InvalidSandboxId
    );
    for ttl in [0, -1, i64::MIN] {
        assert_eq!(
            client
                .create_signed_preview_link(ID, 1, Some(ttl))
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    idle(&listener).await;
}

#[tokio::test]
async fn signed_preview_projection_and_strict_json() {
    for (url, token, date) in [
        ("", "", "2024-02-29T00:00:00Z"),
        (URL, TOKEN, DATE),
        (URL, TOKEN, "2020-01-01t23:59:59.000z"),
    ] {
        let link = single(200, JSON_TYPE, body(url, token, date), 65_536)
            .await
            .unwrap();
        assert_eq!(
            (
                link.expose_url(),
                link.expose_token(),
                link.expose_expires_at()
            ),
            (url, token, date)
        );
        assert_eq!(format!("{link:?}"), "SignedPreviewLink([REDACTED])");
    }
    let invalid = [
        "null",
        "[]",
        "{}",
        "{\"url\":null,\"token\":\"x\",\"expires_at\":\"2024-01-01T00:00:00Z\"}",
        "{\"url\":42,\"token\":\"x\",\"expires_at\":\"2024-01-01T00:00:00Z\"}",
        "{\"url\":\"x\",\"token\":null,\"expires_at\":\"2024-01-01T00:00:00Z\"}",
        "{\"url\":\"x\",\"token\":4,\"expires_at\":\"2024-01-01T00:00:00Z\"}",
        "{\"url\":\"x\",\"token\":\"x\",\"expires_at\":null}",
        "{\"url\":\"x\",\"token\":\"x\",\"expires_at\":4}",
        "{\"url\":\"x\",\"token\":\"x\"}",
        "{\"token\":\"x\",\"expires_at\":\"2024-01-01T00:00:00Z\"}",
        "{\"url\":\"x\",\"expires_at\":\"2024-01-01T00:00:00Z\"}",
        "{\"url\":\"x\",\"url\":\"x\",\"token\":\"x\",\"expires_at\":\"2024-01-01T00:00:00Z\"}",
        "{\"url\":\"x\"} trailing response-secret-sentinel",
        "{",
    ];
    for json in invalid {
        assert_eq!(
            single(200, JSON_TYPE, json.as_bytes().to_vec(), 65_536)
                .await
                .unwrap_err(),
            Error::InvalidResponse,
            "fixture {json}"
        );
    }
    for date in [
        "2024-01-01T00:00:00",
        "2024-01-01T00:00:00+24:00",
        "2024-01-01T00:00:00+01:60",
        "2023-02-29T00:00:00Z",
        "2024-01-01T00:00:60Z",
        "2024-01-01T00:00:00.Z",
        "2024-01-01T00:00:00.1.2Z",
    ] {
        assert_eq!(
            single(200, JSON_TYPE, body(URL, TOKEN, date), 65_536)
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
}

#[tokio::test]
async fn signed_preview_headers_and_status() {
    for headers in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json; broken\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n",
    ] {
        assert_eq!(
            single(200, headers, body(URL, TOKEN, DATE), 65_536)
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    for headers in [
        "Content-Type: application/json\r\nContent-Encoding: identity\r\n",
        "Content-Type: application/problem+json\r\n",
    ] {
        assert!(single(200, headers, body(URL, TOKEN, DATE), 65_536)
            .await
            .is_ok());
    }
    for status in [300, 301, 404, 409, 500] {
        assert_eq!(
            single(
                status,
                "Content-Type: garbage\r\nContent-Encoding: gzip\r\n",
                b"response-secret-sentinel".to_vec(),
                4
            )
            .await
            .unwrap_err(),
            Error::HttpStatus { status }
        );
    }
}

async fn chunked_body(size: usize, cap: usize) -> Result<SignedPreviewLink, Error> {
    let (_, listener) = server().await;
    let client = config(&listener, Duration::from_secs(2), cap);
    let mut content = body(URL, TOKEN, DATE);
    assert!(content.len() <= size);
    content.resize(size, b' ');
    let task = tokio::spawn(async move {
        let (_, _, mut stream) = read_request(&listener).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
        for chunk in content.chunks(997) {
            let header = format!("{:x}\r\n", chunk.len());
            if stream.write_all(header.as_bytes()).await.is_err() {
                break;
            }
            if stream.write_all(chunk).await.is_err() {
                break;
            }
            if stream.write_all(b"\r\n").await.is_err() {
                break;
            }
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
        idle(&listener).await;
    });
    let result = client.create_signed_preview_link(ID, 8080, None).await;
    task.await.unwrap();
    result
}

#[tokio::test]
async fn signed_preview_streamed_caps() {
    for cap in [512, 100_000] {
        let limit = cap.min(65_536);
        assert!(chunked_body(limit, cap).await.is_ok());
        assert_eq!(
            chunked_body(limit + 1, cap).await.unwrap_err(),
            Error::ResponseTooLarge
        );
    }
}

#[tokio::test]
async fn signed_preview_status_first_stalled_body_and_redirect() {
    let (client, listener) = server().await;
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("http://{}/redirect-target", other.local_addr().unwrap());
    let (sent, seen) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (_, _, mut stream) = read_request(&listener).await;
        let headers = format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 10000\r\n\r\n");
        stream.write_all(headers.as_bytes()).await.unwrap();
        let _ = sent.send(());
        let _ = released.await;
        idle(&listener).await;
        idle(&other).await;
    });
    let operation = client.create_signed_preview_link(ID, 8080, None);
    tokio::pin!(operation);
    let error = tokio::select! {
        result = &mut operation => result.unwrap_err(),
        _ = seen => timeout(Duration::from_secs(1), &mut operation).await.unwrap().unwrap_err(),
    };
    assert_eq!(error, Error::HttpStatus { status: 302 });
    sanitized(&error);
    let _ = release.send(());
    task.await.unwrap();
}

#[tokio::test]
async fn signed_preview_cancellation_and_timeout_after_observed_post() {
    for cancel in [true, false] {
        let (_, listener) = server().await;
        let client = config(
            &listener,
            Duration::from_millis(if cancel { 3000 } else { 150 }),
            65_536,
        );
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (head, payload, mut stream) = read_request(&listener).await;
            assert!(head.starts_with("POST "));
            assert_eq!(payload, b"{}");
            observed_tx.send(()).unwrap();
            let mut byte = [0u8; 1];
            let closed = timeout(Duration::from_secs(3), stream.read(&mut byte))
                .await
                .unwrap();
            assert!(
                matches!(closed, Ok(0) | Err(_)),
                "unexpected additional data"
            );
            idle(&listener).await;
        });
        let mut future = Box::pin(client.create_signed_preview_link(ID, 8080, None));
        tokio::select! {
            result = &mut future => panic!("operation completed before observation: {result:?}"),
            observed = observed_rx => observed.unwrap(),
        }
        if cancel {
            drop(future);
        } else {
            let error = timeout(Duration::from_secs(2), &mut future)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error, Error::Timeout);
            sanitized(&error);
            drop(future);
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn signed_preview_truncated_body_is_sanitized_transport_error() {
    let (client, listener) = server().await;
    let task = tokio::spawn(async move {
        let (_, _, mut stream) = read_request(&listener).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\nresponse-secret-sentinel").await.unwrap();
        stream.shutdown().await.unwrap();
        idle(&listener).await;
    });
    let error = client
        .create_signed_preview_link(ID, 8080, None)
        .await
        .unwrap_err();
    assert_eq!(error, Error::Transport);
    sanitized(&error);
    task.await.unwrap();
}

#[tokio::test]
async fn signed_preview_declared_oversize_waits_for_actual_bytes() {
    let (_, listener) = server().await;
    let client = config(&listener, Duration::from_millis(300), 512);
    let (sent, received) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (_, _, mut stream) = read_request(&listener).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 65537\r\nConnection: close\r\n\r\n{").await.unwrap();
        sent.send(()).unwrap();
        let mut buf = [0; 1];
        let _ = timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .unwrap();
        idle(&listener).await;
    });
    let operation = client.create_signed_preview_link(ID, 8080, None);
    tokio::pin!(operation);
    tokio::select! {
        result = &mut operation => panic!("completed before sent signal: {result:?}"),
        result = received => result.unwrap(),
    }
    let error = timeout(Duration::from_secs(3), &mut operation)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::Timeout);
    sanitized(&error);
    task.await.unwrap();
}
