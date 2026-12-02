use super::*;
use crate::{
    sandbox_macos_create_test_support::{assert_idle, capture, capture_raw, idle_client},
    SandboxState,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[tokio::test]
async fn combined_wire_and_projection() {
    let options = MacosSandboxCreateOptions {
        reservation: Some("new"),
        persistent: Some(false),
        auto_renew: Some(false),
    };
    let (result, captured) = capture("\u{1c}\u{2003}mac 雪\u{1f}", options, "mock key", 202).await;
    let accepted = result.unwrap();
    assert_eq!(accepted.id, "macos-mock-id");
    assert_eq!(accepted.name.as_deref(), Some("macos-mock-name"));
    assert_eq!(accepted.status.as_deref(), Some("running"));
    assert_eq!(accepted.state, SandboxState::Started);
    let debug = format!("{accepted:?}");
    assert!(debug.contains("macos-mock-id"));
    assert!(!debug.contains("discard-mock-token"));
    assert!(!debug.contains("discard-mock-metadata"));
    let headers = captured.headers.to_ascii_lowercase();
    assert!(headers.starts_with("post /macos-create/sandboxes/macos http/1.1\r\n"));
    for header in [
        "authorization: bearer macos-mock-token\r\n",
        "accept: application/json\r\n",
        "accept-encoding: identity\r\n",
        "x-daytona-source: sdk-rust\r\n",
        "content-type: application/json\r\n",
        "idempotency-key: mock key\r\n",
    ] {
        assert!(headers.contains(header));
    }
    assert!(headers.contains(&format!(
        "x-daytona-sdk-version: {}\r\n",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(headers.contains(&format!(
        "user-agent: sdk-rust/{}\r\n",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(!headers.contains("x-daytona-region:"));
    let value: serde_json::Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"image":"mac 雪", "wait_seconds":0, "reservation":"new", "persistent":false, "auto_renew":false})
    );
}

#[tokio::test]
async fn options_debug_and_errors_redacted() {
    let empty = MacosSandboxCreateOptions::default();
    let populated = MacosSandboxCreateOptions {
        reservation: Some("sensitive-reservation"),
        persistent: Some(true),
        auto_renew: Some(false),
    };
    for options in [empty, populated.clone(), populated] {
        assert_eq!(
            format!("{options:?}"),
            "MacosSandboxCreateOptions([REDACTED])"
        );
    }
    let (client, listener) = idle_client().await;
    for key in ["", " leading", "trailing ", "bad\nkey", "é"] {
        let error = client
            .request_macos_sandbox_create("image", Default::default(), key)
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidIdempotencyKey);
        let displayed = format!("{error:?} {error}");
        assert!(!displayed.contains("macos-mock-token"));
        assert_idle(&listener).await;
    }
    let (result, _) = capture("image", Default::default(), "mock key", 403).await;
    let error = result.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 403 });
    let text = format!("{error:?} {error}");
    for secret in [
        "macos-mock-token",
        "discard-mock-token",
        "deceptive-id",
        "mock key",
    ] {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn exact_bounded_body_accounts_for_utf8_and_escaping() {
    // The serialized base includes a multibyte character, quote and backslash.
    let prefix = "雪\"\\";
    let base = serde_json::to_vec(
        &serde_json::json!({"image": "img", "wait_seconds": 0, "reservation": prefix}),
    )
    .unwrap()
    .len();
    let exact = format!("{prefix}{}", "x".repeat(65_536 - base));
    let (result, captured) = capture(
        "img",
        MacosSandboxCreateOptions {
            reservation: Some(&exact),
            ..Default::default()
        },
        "key",
        202,
    )
    .await;
    assert!(result.is_ok());
    assert_eq!(captured.body.len(), 65_536);
    let body: serde_json::Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body["reservation"].as_str(), Some(exact.as_str()));
    let oversized = format!("{exact}x");
    let (client, listener) = idle_client().await;
    let err = client
        .request_macos_sandbox_create(
            "img",
            MacosSandboxCreateOptions {
                reservation: Some(&oversized),
                ..Default::default()
            },
            "key",
        )
        .await
        .unwrap_err();
    assert_eq!(err, Error::InvalidConfig);
    assert_idle(&listener).await;
    let huge = "z".repeat(2_000_000);
    let err = client
        .request_macos_sandbox_create(&huge, Default::default(), "key")
        .await
        .unwrap_err();
    assert_eq!(err, Error::InvalidConfig);
    assert_idle(&listener).await;
}

#[tokio::test]
async fn representative_inherited_response_rejections() {
    // Full shared transport coverage remains in sandbox_registered_image_create_tests.rs.
    for (headers, body) in [
        ("Content-Type: application/json\r\n", "not-json"),
        ("Content-Type: text/plain\r\n", "{\"id\":\"id\"}"),
        (
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            "{\"id\":\"id\"}",
        ),
        ("Content-Type: application/json\r\n", "{\"id\":\".\"}"),
    ] {
        let wire = format!("HTTP/1.1 202 Accepted\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let (result, _) = capture_raw("image", Default::default(), "key", wire.as_bytes()).await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
    }
}

#[tokio::test]
async fn status_error_does_not_wait_for_body() {
    timeout(Duration::from_secs(10), async {
        let (client, listener) = idle_client().await;
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            receive_complete(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json, text/plain\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Encoding: identity\r\nContent-Length: 99999\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            // Retain the incomplete body and socket until the request has returned.
            stream
        };
        let request = client.request_macos_sandbox_create("image", Default::default(), "key");
        let (stream, result) = tokio::join!(server, request);
        assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 403 });
        assert_idle(&listener).await;
        drop(stream);
    })
    .await
    .expect("status-first watchdog");
}

#[tokio::test]
async fn competing_preflights_with_oversized_inputs() {
    let (client, listener) = idle_client().await;
    let huge = "x".repeat(100_000);
    let bad_pair = MacosSandboxCreateOptions {
        reservation: Some("NEW"),
        auto_renew: Some(false),
        ..Default::default()
    };
    for (image, options, key, expected) in [
        (
            " \u{1c}",
            bad_pair.clone(),
            " bad",
            Error::InvalidCreateSource,
        ),
        (
            " \u{1c}",
            MacosSandboxCreateOptions {
                reservation: Some(&huge),
                auto_renew: Some(false),
                ..Default::default()
            },
            " bad",
            Error::InvalidCreateSource,
        ),
        (huge.as_str(), bad_pair, " bad", Error::InvalidConfig),
        (
            huge.as_str(),
            MacosSandboxCreateOptions {
                reservation: Some("new"),
                auto_renew: Some(false),
                ..Default::default()
            },
            " bad",
            Error::InvalidIdempotencyKey,
        ),
        (
            huge.as_str(),
            MacosSandboxCreateOptions {
                reservation: Some("new"),
                auto_renew: Some(false),
                ..Default::default()
            },
            "key",
            Error::InvalidConfig,
        ),
    ] {
        assert_eq!(
            client
                .request_macos_sandbox_create(image, options, key)
                .await
                .unwrap_err(),
            expected
        );
        assert_idle(&listener).await;
    }
}

#[test]
fn writer_refuses_oversized_chunks_without_growing() {
    let mut writer = LimitedBody(Vec::new());
    writer.write_all(&vec![b'x'; 65_530]).unwrap();
    assert!(writer.write_all(&vec![b'y'; 2_000_000]).is_err());
    assert_eq!(writer.0.len(), 65_530);
    writer.write_all(b"123456").unwrap();
    assert_eq!(writer.0.len(), 65_536);
    assert!(writer.write_all(b"x").is_err());
    assert_eq!(writer.0.len(), 65_536);
}

#[tokio::test]
async fn escaped_multibyte_image_boundary() {
    let prefix = "雪\"\\";
    let base = serde_json::to_vec(&serde_json::json!({"image":prefix,"wait_seconds":0}))
        .unwrap()
        .len();
    let image = format!("{prefix}{}", "x".repeat(65_536 - base));
    let (result, captured) = capture(&image, Default::default(), "key", 202).await;
    assert!(result.is_ok());
    assert_eq!(captured.body.len(), 65_536);
    let body: serde_json::Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body["image"].as_str(), Some(image.as_str()));
    let (client, listener) = idle_client().await;
    assert_eq!(
        client
            .request_macos_sandbox_create(&format!("{image}x"), Default::default(), "key")
            .await
            .unwrap_err(),
        Error::InvalidConfig
    );
    assert_idle(&listener).await;
}

#[tokio::test]
async fn macos_response_projection_and_media_matrix() {
    for (body, status, name) in [
        (r#"{"id":"x"}"#, None, None),
        (r#"{"id":"x","name":3,"status":5}"#, None, None),
        (
            r#"{"id":"x","status":"Running","name":"n"}"#,
            Some("Running"),
            Some("n"),
        ),
        (r#"{"id":"x","status":"future"}"#, Some("future"), None),
    ] {
        let wire = format!("HTTP/1.1 202 OK\r\nContent-Type: application/problem+json\r\nContent-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let (result, _) = capture_raw("image", Default::default(), "key", wire.as_bytes()).await;
        let result = result.unwrap();
        assert_eq!(result.state, SandboxState::Unknown);
        assert_eq!(result.status.as_deref(), status);
        assert_eq!(result.name.as_deref(), name);
    }
    for body in [
        "{}",
        r#"{"id":3}"#,
        r#"{"id":" \u001c"}"#,
        r#"{"id":".."}"#,
        "[]",
        r#"{"id":"x","id":"y"}"#,
    ] {
        let wire = format!("HTTP/1.1 202 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let (result, _) = capture_raw("image", Default::default(), "key", wire.as_bytes()).await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
    }
    for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json, text/plain\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        let body = r#"{"id":"x"}"#;
        let wire = format!("HTTP/1.1 202 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let (result, _) = capture_raw("image", Default::default(), "key", wire.as_bytes()).await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
    }
}

async fn receive_complete(stream: &mut tokio::net::TcpStream) {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        assert!(data.len() < 10_000);
        if let Some(end) = data
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|n| n + 4)
        {
            let headers = std::str::from_utf8(&data[..end]).unwrap();
            assert!(headers.starts_with("POST /macos-create/sandboxes/macos HTTP/1.1\r\n"));
            let length: usize = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().unwrap())
                })
                .unwrap();
            if data.len() >= end + length {
                break;
            }
        }
    }
}

#[tokio::test]
async fn streamed_response_cap_and_media_precedence() {
    use tokio::sync::{mpsc, oneshot};
    for (cap, media, expected) in [
        (10, "application/json", None),
        (9, "application/json", Some(Error::ResponseTooLarge)),
        (9, "text/plain", Some(Error::ResponseTooLarge)),
        (10, "text/plain", Some(Error::InvalidResponse)),
    ] {
        timeout(Duration::from_secs(10), async {
            let (mut client, listener) = idle_client().await;
            client.max_body = cap;
            let (observed, mut chunks) = mpsc::unbounded_channel();
            client.test_body_chunk_observer = Some(observed);
            let (release, wait) = oneshot::channel();
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                receive_complete(&mut stream).await;
                stream.write_all(format!("HTTP/1.1 202 OK\r\nContent-Type: {media}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\n{{\"id\"\r\n").as_bytes()).await.unwrap();
                wait.await.unwrap();
                stream.write_all(b"5\r\n:\"x\"}\r\n0\r\n\r\n").await.unwrap();
            };
            let request = async {
                let mut call = Box::pin(client.request_macos_sandbox_create("image", Default::default(), "key"));
                let mut first = 0;
                while first < 5 {
                    tokio::select! {
                        result = &mut call => panic!("early response: {result:?}"),
                        n = chunks.recv() => first += n.unwrap(),
                    }
                }
                assert_eq!(first, 5);
                release.send(()).unwrap();
                let result = call.await;
                match expected { None => assert_eq!(result.unwrap().id, "x"), Some(error) => assert_eq!(result.unwrap_err(), error) }
            };
            tokio::join!(server, request);
            assert_idle(&listener).await;
        }).await.expect("stream watchdog");
    }
}

#[tokio::test]
async fn observed_transmission_cancellation_has_no_followup() {
    use tokio::sync::oneshot;
    timeout(Duration::from_secs(10), async {
        let (client, listener) = idle_client().await;
        let (sent, ready) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            receive_complete(&mut stream).await;
            sent.send(()).unwrap();
            wait.await.unwrap();
            let mut buf = [0; 1];
            assert!(matches!(stream.read(&mut buf).await, Ok(0) | Err(_)));
        };
        let request = async {
            let mut call =
                Box::pin(client.request_macos_sandbox_create("image", Default::default(), "key"));
            tokio::select! {
                result = &mut call => panic!("premature completion: {result:?}"),
                result = ready => result.unwrap(),
            }
            drop(call);
            release.send(()).unwrap();
        };
        tokio::join!(server, request);
        assert_idle(&listener).await;
    })
    .await
    .expect("cancellation watchdog");
}

#[tokio::test]
async fn redirect_is_not_followed_and_broken_connection_is_transport() {
    timeout(Duration::from_secs(10), async {
        let (client, listener) = idle_client().await;
        let destination = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            receive_complete(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/elsewhere\r\nContent-Length: 0\r\n\r\n", destination.local_addr().unwrap()).as_bytes()).await.unwrap();
        };
        let request = client.request_macos_sandbox_create("image", Default::default(), "key");
        let (_, result) = tokio::join!(server, request);
        assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 307 });
        assert_idle(&listener).await;
        assert_idle(&destination).await;
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            receive_complete(&mut stream).await;
        };
        let request = client.request_macos_sandbox_create("image", Default::default(), "key");
        let (_, result) = tokio::join!(server, request);
        assert_eq!(result.unwrap_err(), Error::Transport);
        assert_idle(&listener).await;
    }).await.expect("transport watchdog");
}

#[tokio::test]
async fn renewal_precedes_serialization_when_both_return_invalid_config() {
    let (client, listener) = idle_client().await;
    let huge = "x".repeat(100_000);
    for (reservation, expected) in [
        ("NEW", vec!["renewal"]),
        ("new", vec!["renewal", "serialization"]),
    ] {
        PREFLIGHT_TRACE.with(|trace| trace.borrow_mut().clear());
        let error = client
            .request_macos_sandbox_create(
                &huge,
                MacosSandboxCreateOptions {
                    reservation: Some(reservation),
                    auto_renew: Some(false),
                    ..Default::default()
                },
                "key",
            )
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        assert_eq!(
            PREFLIGHT_TRACE.with(|trace| trace.borrow().clone()),
            expected
        );
        assert_idle(&listener).await;
    }
}

#[tokio::test]
async fn observed_request_reaches_client_timeout_without_followup() {
    use tokio::sync::oneshot;
    timeout(Duration::from_secs(10), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = DaytonaClient::build(
            crate::DaytonaConfig {
                api_key: Some("macos-mock-token".into()),
                api_url: Some(format!(
                    "http://{}/macos-create",
                    listener.local_addr().unwrap()
                )),
            },
            Duration::from_millis(500),
            65_536,
        )
        .unwrap();
        let (sent, ready) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            receive_complete(&mut stream).await;
            sent.send(()).unwrap();
            // Keep the response stalled until the client's own deadline fires.
            wait.await.unwrap();
            let mut buf = [0; 1];
            assert!(matches!(stream.read(&mut buf).await, Ok(0) | Err(_)));
        };
        let request = async {
            let mut call =
                Box::pin(client.request_macos_sandbox_create("image", Default::default(), "key"));
            tokio::select! {
                result = &mut call => panic!("completed before complete POST observed: {result:?}"),
                result = ready => result.unwrap(),
            }
            assert_eq!(call.await.unwrap_err(), Error::Timeout);
            release.send(()).unwrap();
        };
        tokio::join!(server, request);
        assert_idle(&listener).await;
    })
    .await
    .expect("client timeout watchdog");
}
