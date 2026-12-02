//! Loopback observations of terminal build outcomes, identity, and redaction.

use crate::{
    sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server},
    Error, ImageBuilder, InlineSandboxBuildOptions, InlineSandboxCreateError,
    InlineSandboxCreateFailure, InlineSandboxCreatePhase, WaitImageOptions,
};
use std::{error::Error as StdError, time::Duration};
use tokio::{net::TcpListener, time::timeout};

const WATCH: Duration = Duration::from_secs(8);
const JSON: &str = "Content-Type: application/json\r\n";
const ID: &str = "private-image-sentinel";
const OTHER_ID: &str = "different-image-sentinel";
const KEY: &str = "private-key-sentinel";
const REGION: &str = "private-region-sentinel";
const DOCKER: &str = "private-docker-sentinel";
const SERVER_TEXT: &str = "private-server-failure-sentinel";

fn options() -> WaitImageOptions {
    WaitImageOptions {
        timeout: Duration::from_secs(3),
        poll_interval: Duration::from_millis(200),
    }
}

fn check_redacted(error: &InlineSandboxCreateError) {
    let mut rendered = format!("{error:?}\n{error}");
    let mut source = error.source();
    while let Some(cause) = source {
        rendered.push_str(&format!("\n{cause:?}\n{cause}"));
        source = cause.source();
    }
    for secret in [
        ID,
        OTHER_ID,
        KEY,
        REGION,
        DOCKER,
        SERVER_TEXT,
        "sandbox-build-test-token",
    ] {
        assert!(!rendered.contains(secret), "error surface exposed {secret}");
    }
}

async fn build_reply(listener: &TcpListener) {
    let (head, body, stream) = read_request(listener).await;
    assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(body["dockerfile"].as_str().unwrap().contains(DOCKER));
    assert_eq!(body["region_id"], REGION);
    reply(
        stream,
        202,
        JSON,
        serde_json::json!({"id": ID}).to_string().as_bytes(),
    )
    .await;
}

async fn get_reply(listener: &TcpListener, id: &str, status: &str) {
    let (head, body, stream) = read_request(listener).await;
    assert!(head.starts_with("GET /inline-build/images/private-image-sentinel HTTP/1.1\r\n"));
    assert!(body.is_empty());
    let mut image: serde_json::Value = serde_json::from_slice(&image_json(id, status)).unwrap();
    image["error"] = SERVER_TEXT.into();
    reply(stream, 200, JSON, image.to_string().as_bytes()).await;
}

#[tokio::test]
async fn terminal_identity_precedes_failure_classification_and_typed_failures_are_redacted() {
    let mut phase_display = None;
    for (returned_id, status) in [
        (ID, "failed"),
        (ID, "error"),
        (OTHER_ID, "ready"),
        (OTHER_ID, "failed"),
        (OTHER_ID, "error"),
    ] {
        let (client, listener) = server().await;
        let builder =
            ImageBuilder::from_dockerfile(&format!("FROM alpine\nRUN echo {DOCKER}")).unwrap();
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(
                client.create_sandbox_from_inline_build(
                    &builder,
                    InlineSandboxBuildOptions {
                        region: Some(REGION),
                        ..Default::default()
                    },
                    KEY,
                    options(),
                ),
                async {
                    build_reply(&listener).await;
                    get_reply(&listener, returned_id, status).await;
                    idle(&listener).await;
                }
            )
        })
        .await
        .expect("orchestration watchdog elapsed");
        let error = result.unwrap_err();
        assert_eq!(error.phase(), InlineSandboxCreatePhase::BuildSettlement);
        assert_eq!(error.expose_image_id(), Some(ID));
        if returned_id != ID {
            assert!(matches!(
                error.failure(),
                InlineSandboxCreateFailure::Request(Error::InvalidResponse)
            ));
            let source = error
                .source()
                .expect("request errors expose sanitized source");
            assert!(source
                .downcast_ref::<Error>()
                .is_some_and(|e| *e == Error::InvalidResponse));
            assert!(source.source().is_none());
        } else {
            match status {
                "failed" => assert!(matches!(
                    error.failure(),
                    InlineSandboxCreateFailure::BuildFailed
                )),
                "error" => assert!(matches!(
                    error.failure(),
                    InlineSandboxCreateFailure::BuildError
                )),
                _ => unreachable!(),
            }
            assert!(error.source().is_none());
        }
        check_redacted(&error);
        let display = error.to_string();
        if let Some(expected) = &phase_display {
            assert_eq!(&display, expected, "display must be static per phase");
        } else {
            phase_display = Some(display);
        }
    }
}

#[tokio::test]
async fn mismatched_nonterminal_and_case_variant_do_not_authorize_creation() {
    let (client, listener) = server().await;
    let builder =
        ImageBuilder::from_dockerfile(&format!("FROM alpine\nRUN echo {DOCKER}")).unwrap();
    let (result, ()) = timeout(WATCH, async {
        tokio::join!(
            client.create_sandbox_from_inline_build(
                &builder,
                InlineSandboxBuildOptions {
                    region: Some(REGION),
                    ..Default::default()
                },
                KEY,
                options(),
            ),
            async {
                build_reply(&listener).await;
                // A differently cased status is not terminal, even with a different ID.
                get_reply(&listener, OTHER_ID, "Ready").await;
                get_reply(&listener, ID, "failed").await;
                idle(&listener).await;
            }
        )
    })
    .await
    .expect("orchestration watchdog elapsed");
    let error = result.unwrap_err();
    assert_eq!(error.phase(), InlineSandboxCreatePhase::BuildSettlement);
    assert_eq!(error.expose_image_id(), Some(ID));
    assert!(matches!(
        error.failure(),
        InlineSandboxCreateFailure::BuildFailed
    ));
    assert!(error.source().is_none());
    check_redacted(&error);
}

#[tokio::test]
async fn server_http_error_retains_sanitized_request_source_and_original_id() {
    let (client, listener) = server().await;
    let builder =
        ImageBuilder::from_dockerfile(&format!("FROM alpine\nRUN echo {DOCKER}")).unwrap();
    let (result, ()) = timeout(WATCH, async {
        tokio::join!(
            client.create_sandbox_from_inline_build(
                &builder,
                InlineSandboxBuildOptions {
                    region: Some(REGION),
                    ..Default::default()
                },
                KEY,
                options(),
            ),
            async {
                build_reply(&listener).await;
                let (head, body, stream) = read_request(&listener).await;
                assert!(head
                    .starts_with("GET /inline-build/images/private-image-sentinel HTTP/1.1\r\n"));
                assert!(body.is_empty());
                reply(stream, 408, JSON, SERVER_TEXT.as_bytes()).await;
                idle(&listener).await;
            }
        )
    })
    .await
    .expect("orchestration watchdog elapsed");
    let error = result.unwrap_err();
    assert_eq!(error.phase(), InlineSandboxCreatePhase::BuildSettlement);
    assert_eq!(error.expose_image_id(), Some(ID));
    assert!(matches!(
        error.failure(),
        InlineSandboxCreateFailure::Request(Error::HttpStatus { status: 408 })
    ));
    let source = error.source().expect("request error has source");
    assert_eq!(
        source.downcast_ref::<Error>(),
        Some(&Error::HttpStatus { status: 408 })
    );
    assert!(source.source().is_none());
    check_redacted(&error);
}
