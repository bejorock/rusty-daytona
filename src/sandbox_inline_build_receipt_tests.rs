//! First-stage receipt fixtures. Detailed JSON grammar/depth coverage is inherited
//! from the shared strict decoder fixtures in `resource_json`, not reimplemented here.

use crate::{
    sandbox_inline_build_test_support::{idle, read_request, reply, server},
    DaytonaClient, DaytonaConfig, Error, ImageBuilder, InlineSandboxBuildAccepted,
    InlineSandboxBuildOptions,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "caller-secret-key";

fn builder() -> ImageBuilder {
    ImageBuilder::from_dockerfile("FROM alpine\nRUN echo dockerfile-secret").unwrap()
}

fn check_request(head: &str) {
    assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
    let head = head.to_ascii_lowercase();
    assert!(head.contains("authorization: bearer sandbox-build-test-token\r\n"));
    assert!(!head.contains("idempotency-key:"));
    assert!(!head.contains("x-daytona-region:"));
}

async fn exchange(
    status: u16,
    headers: &str,
    body: &[u8],
) -> Result<InlineSandboxBuildAccepted, Error> {
    let (client, listener) = server().await;
    let builder = builder();
    let operation =
        client.request_inline_sandbox_build(&builder, InlineSandboxBuildOptions::default(), KEY);
    let peer = async {
        let (head, _, stream) = read_request(&listener).await;
        check_request(&head);
        reply(stream, status, headers, body).await;
    };
    let (result, ()) = timeout(WATCH, async { tokio::join!(operation, peer) })
        .await
        .unwrap();
    idle(&listener).await;
    result
}

#[tokio::test]
async fn exact_receipt_and_private_ignored_data() {
    for id in ["雪/a?punctuation#x", "img_quoted\"\\id", "local"] {
        let body = serde_json::json!({
            "id": id,
            "status": {"irrelevant": true},
            "token": "server-token-secret",
            "extra": [1, {"name": "server-extra-secret"}]
        });
        let accepted = exchange(
            202,
            "Content-Type: application/json\r\n",
            &serde_json::to_vec(&body).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(accepted.expose_image_id(), id);
        let debug = format!("{accepted:?}");
        assert_eq!(debug, "InlineSandboxBuildAccepted([REDACTED])");
        for secret in [
            id,
            KEY,
            "server-token-secret",
            "server-extra-secret",
            "dockerfile-secret",
            "sandbox-build-test-token",
        ] {
            assert!(!debug.contains(secret));
        }
    }
}

#[tokio::test]
async fn rejects_unsafe_ids_shapes_and_duplicate_ignored_fields() {
    for body in [
        r#"[]"#,
        r#"null"#,
        r#"{}"#,
        r#"{"id":null}"#,
        r#"{"id":17}"#,
        r#"{"id":""}"#,
        r#"{"id":"\u001c\u2003"}"#,
        r#"{"id":"."}"#,
        r#"{"id":".."}"#,
        r#"{"id":"search"}"#,
        r#"{"id":" search"}"#,
        r#"{"id":"image\u2003"}"#,
        r#"{"id":"\u001cimage"}"#,
        r#"{"id":"valid","extra":{"duplicate":1,"duplicate":2}}"#,
        r#"{"id":"valid","id":"valid"}"#,
        r#"{"id":"valid"} trailing"#,
    ] {
        let error = exchange(202, "Content-Type: application/json\r\n", body.as_bytes())
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidResponse, "body {body}");
        let surface = format!("{error:?} {error}");
        for secret in [KEY, "sandbox-build-test-token", "dockerfile-secret"] {
            assert!(!surface.contains(secret));
        }
    }
}

#[tokio::test]
async fn rejects_bad_media_and_encoding() {
    for headers in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json;\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
    ] {
        assert_eq!(
            exchange(202, headers, br#"{"id":"valid"}"#)
                .await
                .unwrap_err(),
            Error::InvalidResponse,
            "headers {headers:?}"
        );
    }
}

#[tokio::test]
async fn status_first_does_not_wait_for_stalled_body_or_replay() {
    let (client, listener) = server().await;
    let builder = builder();
    let operation =
        client.request_inline_sandbox_build(&builder, InlineSandboxBuildOptions::default(), KEY);
    let peer = async {
        let (head, _, mut stream) = read_request(&listener).await;
        check_request(&head);
        stream.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 100000\r\nContent-Type: text/plain\r\n\r\nserver-secret").await.unwrap();
        let mut buf = [0; 1];
        let closed = timeout(WATCH, stream.read(&mut buf)).await.unwrap();
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "body reader remained open"
        );
    };
    let (result, ()) = timeout(WATCH, async { tokio::join!(operation, peer) })
        .await
        .unwrap();
    let error = result.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 409 });
    let surface = format!("{error:?} {error}");
    for secret in [
        KEY,
        "server-secret",
        "sandbox-build-test-token",
        "dockerfile-secret",
    ] {
        assert!(!surface.contains(secret));
    }
    idle(&listener).await;
}

fn bounded_body(size: usize) -> Vec<u8> {
    let prefix = b"{\"id\":\"exact-id\",\"padding\":\"";
    let mut body = prefix.to_vec();
    body.extend(std::iter::repeat_n(b'x', size - prefix.len() - 2));
    body.extend_from_slice(b"\"}");
    assert_eq!(body.len(), size);
    body
}

#[tokio::test]
async fn streamed_aggregate_cap_and_configured_cap() {
    for (size, cap, ok) in [
        (65_536, 65_536, true),
        (65_537, 65_536, false),
        (100, 100, true),
        (101, 100, false),
    ] {
        let (_, listener) = server().await;
        let client = DaytonaClient::build(
            DaytonaConfig {
                api_key: Some("sandbox-build-test-token".into()),
                api_url: Some(format!(
                    "http://{}/inline-build",
                    listener.local_addr().unwrap()
                )),
            },
            WATCH,
            cap,
        )
        .unwrap();
        let builder = builder();
        let body = bounded_body(size);
        let operation = client.request_inline_sandbox_build(
            &builder,
            InlineSandboxBuildOptions::default(),
            KEY,
        );
        let peer = async {
            let (head, _, mut stream) = read_request(&listener).await;
            check_request(&head);
            stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            for chunk in body.chunks(4096) {
                let mut frame = format!("{:x}\r\n", chunk.len()).into_bytes();
                frame.extend_from_slice(chunk);
                frame.extend_from_slice(b"\r\n");
                if stream.write_all(&frame).await.is_err() {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
            let _ = stream.shutdown().await;
        };
        let (result, ()) = timeout(WATCH, async { tokio::join!(operation, peer) })
            .await
            .unwrap();
        if ok {
            assert_eq!(result.unwrap().expose_image_id(), "exact-id");
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
        idle(&listener).await;
    }
}

#[tokio::test]
async fn cancellation_after_observed_response_chunk_does_not_create_get_or_replay() {
    let (mut client, listener) = server().await;
    let (observed, mut chunks) = tokio::sync::mpsc::unbounded_channel();
    client.test_body_chunk_observer = Some(observed);
    let builder = builder();
    let mut operation = Box::pin(client.request_inline_sandbox_build(
        &builder,
        InlineSandboxBuildOptions::default(),
        KEY,
    ));
    let (sent, received) = tokio::sync::oneshot::channel();
    let peer = async {
        let (head, _, mut stream) = read_request(&listener).await;
        check_request(&head);
        stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"id\":").await.unwrap();
        sent.send(()).unwrap();
        let mut buf = [0; 1];
        let closed = timeout(WATCH, stream.read(&mut buf)).await.unwrap();
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "cancelled response connection stayed open"
        );
    };
    let caller = async {
        tokio::select! {
            result = &mut operation => panic!("completed before request observed: {result:?}"),
            result = received => result.unwrap(),
        }
        tokio::select! {
            result = &mut operation => panic!("completed before body observed: {result:?}"),
            chunk = timeout(WATCH, chunks.recv()) => assert!(chunk.unwrap().is_some_and(|n| n > 0)),
        }
        drop(operation);
    };
    timeout(WATCH, async { tokio::join!(caller, peer) })
        .await
        .unwrap();
    idle(&listener).await;
}
