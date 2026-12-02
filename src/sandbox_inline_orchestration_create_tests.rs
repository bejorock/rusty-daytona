//! Loopback observations of the inline-build orchestration's mutation stages.
//! An acknowledgement is not proof of remote readiness or rollback.

use crate::{
    sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server},
    Error, ImageBuilder, InlineSandboxBuildOptions, InlineSandboxCreateFailure,
    InlineSandboxCreatePhase, SandboxCreateCpuArchitecture, SandboxState, WaitImageOptions,
};
use std::{error::Error as StdError, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::TcpStream,
    time::{sleep_until, timeout, Instant},
};

const WATCH: Duration = Duration::from_secs(8);
const JSON: &str = "Content-Type: application/json\r\n";
const ID: &str = "image /one?%雪";
const PATH: &str = "/inline-build/images/image%20%2Fone%3F%25%E9%9B%AA";
const KEY: &str = "fixture-create-secret";

fn builder() -> ImageBuilder {
    ImageBuilder::from_dockerfile("FROM alpine\nRUN echo fixture-builder-secret").unwrap()
}

fn wait() -> WaitImageOptions {
    WaitImageOptions {
        timeout: Duration::from_secs(2),
        poll_interval: Duration::from_millis(200),
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn platform_headers(head: &str) {
    assert_eq!(
        header(head, "authorization"),
        Some("Bearer sandbox-build-test-token")
    );
    assert_eq!(header(head, "accept"), Some("application/json"));
    assert_eq!(header(head, "accept-encoding"), Some("identity"));
    assert_eq!(header(head, "x-daytona-source"), Some("sdk-rust"));
    assert_eq!(
        header(head, "x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        header(head, "user-agent"),
        Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
    );
}

async fn build_ack(listener: &tokio::net::TcpListener) -> Instant {
    let (head, _, stream) = read_request(listener).await;
    assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
    let body = serde_json::json!({"id": ID}).to_string();
    reply(stream, 202, JSON, body.as_bytes()).await;
    Instant::now()
}

async fn ready(listener: &tokio::net::TcpListener) {
    let (head, body, stream) = read_request(listener).await;
    assert!(head.starts_with(&format!("GET {PATH} HTTP/1.1\r\n")));
    assert!(body.is_empty());
    reply(stream, 200, JSON, &image_json(ID, "ready")).await;
}

async fn peer_closed(stream: &mut TcpStream) {
    let mut buf = [0];
    match timeout(WATCH, stream.read(&mut buf)).await.unwrap() {
        Ok(0) => (),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected EOF or reset, got {other:?}"),
    }
}

#[tokio::test]
async fn actual_three_stage_wire_preserves_selected_and_absent_options() {
    for selected in [true, false] {
        let (client, listener) = server().await;
        let builder = builder();
        let options = InlineSandboxBuildOptions {
            region: selected.then_some("eu region"),
            cpu_arch: selected.then_some(SandboxCreateCpuArchitecture::Arm64),
            idle_expiry_seconds: selected.then_some(123),
        };
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(
                client.create_sandbox_from_inline_build(&builder, options, KEY, wait()),
                async {
                    let (head, body, stream) = read_request(&listener).await;
                    assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
                    platform_headers(&head);
                    assert_eq!(header(&head, "content-type"), Some("application/json"));
                    assert_eq!(header(&head, "idempotency-key"), None);
                    assert_eq!(header(&head, "x-daytona-region"), None);
                    let dockerfile = builder.to_dockerfile();
                    assert!(dockerfile.ends_with('\n'));
                    let mut expected = format!("{{\"dockerfile\":{}", serde_json::to_string(&dockerfile).unwrap());
                    if selected { expected.push_str(",\"region_id\":\"eu region\",\"cpu_arch\":\"arm64\",\"idle_expiry_seconds\":123"); }
                    expected.push('}');
                    assert_eq!(body, expected.as_bytes());
                    let response = serde_json::json!({"id": ID}).to_string();
                    reply(stream, 202, JSON, response.as_bytes()).await;
                    let (head, body, stream) = read_request(&listener).await;
                    assert!(head.starts_with(&format!("GET {PATH} HTTP/1.1\r\n")));
                    platform_headers(&head);
                    assert!(body.is_empty());
                    assert_eq!(header(&head, "idempotency-key"), None);
                    assert_eq!(header(&head, "x-daytona-region"), None);
                    reply(stream, 200, JSON, &image_json(ID, "ready")).await;
                    let (head, body, stream) = read_request(&listener).await;
                    assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                    platform_headers(&head);
                    assert_eq!(header(&head, "content-type"), Some("application/json"));
                    assert_eq!(header(&head, "idempotency-key"), Some(KEY));
                    assert_eq!(header(&head, "x-daytona-region"), selected.then_some("eu region"));
                    let mut expected = format!("{{\"image\":{},\"wait_seconds\":0", serde_json::to_string(ID).unwrap());
                    if selected { expected.push_str(",\"region_id\":\"eu region\",\"cpu_arch\":\"arm64\""); }
                    expected.push('}');
                    assert_eq!(body, expected.as_bytes());
                    reply(stream, 202, JSON, br#"{"id":"sandbox-ack","name":"name","status":"running"}"#).await;
                }
            )
        }).await.unwrap();
        let accepted = result.unwrap();
        assert_eq!(accepted.id, "sandbox-ack");
        assert_eq!(accepted.name.as_deref(), Some("name"));
        assert_eq!(accepted.status.as_deref(), Some("running"));
        assert_eq!(accepted.state, SandboxState::Started);
        idle(&listener).await;
    }
}

#[tokio::test]
async fn create_rejection_or_lost_ack_preserves_receipt_id_without_retry() {
    for mode in 0..4 {
        let (client, listener) = server().await;
        let builder = builder();
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(
                client.create_sandbox_from_inline_build(&builder, Default::default(), KEY, wait()),
                async {
                    build_ack(&listener).await;
                    ready(&listener).await;
                    let (head, body, stream) = read_request(&listener).await;
                    assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                    assert_eq!(header(&head, "idempotency-key"), Some(KEY));
                    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(value, serde_json::json!({"image":ID,"wait_seconds":0}));
                    match mode {
                        0 => reply(stream, 403, JSON, b"fixture-server-secret").await,
                        1 => reply(stream, 202, JSON, b"fixture-server-secret").await,
                        2 => reply(stream, 302, "Location: /inline-build/sandboxes\r\n", b"").await,
                        _ => drop(stream),
                    }
                }
            )
        })
        .await
        .unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.phase(), InlineSandboxCreatePhase::SandboxSubmission);
        assert_eq!(error.expose_image_id(), Some(ID));
        match error.failure() {
            InlineSandboxCreateFailure::Request(actual) => match mode {
                0 => assert_eq!(*actual, Error::HttpStatus { status: 403 }),
                1 => assert_eq!(*actual, Error::InvalidResponse),
                2 => assert_eq!(*actual, Error::HttpStatus { status: 302 }),
                _ => assert_eq!(*actual, Error::Transport),
            },
            other => panic!("unexpected failure: {other:?}"),
        }
        assert!(error.source().is_some());
        for output in [format!("{error:?}"), format!("{error}")] {
            for secret in [
                ID,
                KEY,
                "fixture-builder-secret",
                "fixture-server-secret",
                "sandbox-build-test-token",
                "inline-build",
            ] {
                assert!(!output.contains(secret));
            }
        }
        idle(&listener).await;
    }
}

#[tokio::test]
async fn lost_build_ack_is_submission_error_without_id_or_followup() {
    let (client, listener) = server().await;
    let builder = builder();
    let (result, ()) = timeout(WATCH, async {
        tokio::join!(
            client.create_sandbox_from_inline_build(&builder, Default::default(), KEY, wait()),
            async {
                let (head, _, stream) = read_request(&listener).await;
                assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
                drop(stream);
            }
        )
    })
    .await
    .unwrap();
    let error = result.unwrap_err();
    assert_eq!(error.phase(), InlineSandboxCreatePhase::BuildSubmission);
    assert!(matches!(
        error.failure(),
        InlineSandboxCreateFailure::Request(Error::Transport)
    ));
    assert_eq!(error.expose_image_id(), None);
    assert!(timeout(Duration::from_millis(450), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn create_ack_can_arrive_after_settlement_budget() {
    let (client, listener) = server().await;
    let builder = builder();
    let wait = WaitImageOptions {
        timeout: Duration::from_millis(500),
        poll_interval: Duration::from_millis(200),
    };
    let (result, ()) = timeout(WATCH, async {
        tokio::join!(
            client.create_sandbox_from_inline_build(&builder, Default::default(), KEY, wait),
            async {
                let ack_at = build_ack(&listener).await;
                ready(&listener).await;
                let (head, _, stream) = read_request(&listener).await;
                assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                // Start this delay only after the actual create request has arrived.
                sleep_until(ack_at + wait.timeout + Duration::from_millis(350)).await;
                assert!(Instant::now() > ack_at + wait.timeout);
                reply(stream, 202, JSON, br#"{"id":"late-success"}"#).await;
            }
        )
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap().id, "late-success");
    idle(&listener).await;
}

#[tokio::test]
async fn cancellation_after_observed_build_or_create_mutation_has_no_followup() {
    for cancel_create in [false, true] {
        let (client, listener) = server().await;
        let builder = builder();
        let mut future = Box::pin(client.create_sandbox_from_inline_build(
            &builder,
            Default::default(),
            KEY,
            wait(),
        ));
        let mut stream = timeout(WATCH, async {
            tokio::select! {
                result = &mut future => panic!("future finished before mutation observed: {result:?}"),
                stream = async {
                    if cancel_create {
                        build_ack(&listener).await;
                        ready(&listener).await;
                    }
                    let (head, _, stream) = read_request(&listener).await;
                    let path = if cancel_create { "/inline-build/sandboxes" } else { "/inline-build/images" };
                    assert!(head.starts_with(&format!("POST {path} HTTP/1.1\r\n")));
                    stream
                } => stream,
            }
        }).await.unwrap();
        drop(future);
        peer_closed(&mut stream).await;
        drop(stream);
        // Longer than the polling interval to observe possible retry or cleanup.
        assert!(timeout(Duration::from_millis(450), listener.accept())
            .await
            .is_err());
    }
}

#[tokio::test]
async fn independent_clients_and_keys_remain_on_their_own_wire() {
    let (a, listener_a) = server().await;
    let (b, listener_b) = server().await;
    let builder = builder();
    let (result_a, result_b, ()) = timeout(WATCH, async {
        tokio::join!(
            a.create_sandbox_from_inline_build(&builder, Default::default(), "key-a", wait()),
            b.create_sandbox_from_inline_build(&builder, Default::default(), "key-b", wait()),
            async {
                let ((), ()) = tokio::join!(
                    async {
                        build_ack(&listener_a).await;
                        ready(&listener_a).await;
                        let (head, _, stream) = read_request(&listener_a).await;
                        assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                        assert_eq!(header(&head, "idempotency-key"), Some("key-a"));
                        reply(stream, 202, JSON, br#"{"id":"ack-a"}"#).await;
                    },
                    async {
                        build_ack(&listener_b).await;
                        ready(&listener_b).await;
                        let (head, _, stream) = read_request(&listener_b).await;
                        assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                        assert_eq!(header(&head, "idempotency-key"), Some("key-b"));
                        reply(stream, 202, JSON, br#"{"id":"ack-b"}"#).await;
                    },
                );
            }
        )
    })
    .await
    .unwrap();
    assert_eq!(result_a.unwrap().id, "ack-a");
    assert_eq!(result_b.unwrap().id, "ack-b");
    idle(&listener_a).await;
    idle(&listener_b).await;
}
