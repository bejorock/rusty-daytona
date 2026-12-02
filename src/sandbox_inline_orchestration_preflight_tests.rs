//! First-poll validation and build-submission phase, using synthetic loopback only.

use crate::{
    sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server},
    Error, ImageBuilder, InlineSandboxBuildOptions, InlineSandboxCreateError,
    InlineSandboxCreateFailure, InlineSandboxCreatePhase, WaitImageOptions,
};
use std::{error::Error as StdError, time::Duration};
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "synthetic-private-key";
const REGION: &str = "synthetic-private-region";
const IMAGE_ID: &str = "synthetic-private-image";
const BODY_SECRET: &str = "synthetic-private-server-body";

fn valid_wait() -> WaitImageOptions {
    WaitImageOptions::default()
}

fn assert_request(
    error: &InlineSandboxCreateError,
    phase: InlineSandboxCreatePhase,
    expected: Error,
) {
    assert_eq!(error.phase(), phase);
    assert!(
        matches!(error.failure(), InlineSandboxCreateFailure::Request(actual) if *actual == expected)
    );
    assert_eq!(error.expose_image_id(), None);
    let source = StdError::source(error).expect("request failure must preserve its source");
    assert!(source.downcast_ref::<Error>().is_some());
    for rendered in [
        format!("{error:?}"),
        format!("{error}"),
        format!("{source}"),
        format!("{source:?}"),
    ] {
        for secret in [
            KEY,
            REGION,
            IMAGE_ID,
            BODY_SECRET,
            "synthetic-private-registry",
            "synthetic-private-dockerfile",
            "sandbox-build-test-token",
        ] {
            assert!(
                !rendered.contains(secret),
                "error leaked a synthetic secret"
            );
        }
    }
}

#[tokio::test]
async fn invalid_waits_win_all_staged_checks_without_network() {
    let (client, listener) = server().await;
    let registry = ImageBuilder::from_registry("synthetic-private-registry").unwrap();
    let large = ImageBuilder::from_dockerfile(&format!(
        "FROM synthetic-private-dockerfile\n# {}",
        "x".repeat(65_495)
    ))
    .unwrap();
    let invalid_options = InlineSandboxBuildOptions {
        region: Some(" synthetic-private-region "),
        idle_expiry_seconds: Some(0),
        ..Default::default()
    };
    let invalid_waits = [
        WaitImageOptions {
            timeout: Duration::from_nanos(999_999),
            poll_interval: Duration::from_millis(200),
        },
        WaitImageOptions {
            timeout: Duration::from_secs(24 * 60 * 60) + Duration::from_nanos(1),
            poll_interval: Duration::from_millis(200),
        },
        WaitImageOptions {
            timeout: Duration::from_secs(1),
            poll_interval: Duration::from_nanos(199_999_999),
        },
        WaitImageOptions {
            timeout: Duration::from_secs(1),
            poll_interval: Duration::from_secs(60) + Duration::from_nanos(1),
        },
        WaitImageOptions {
            timeout: Duration::ZERO,
            poll_interval: Duration::ZERO,
        },
    ];
    for wait in invalid_waits {
        for builder in [&registry, &large] {
            let error = timeout(
                WATCH,
                client.create_sandbox_from_inline_build(
                    builder,
                    invalid_options.clone(),
                    " synthetic-private-key ",
                    wait,
                ),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_request(
                &error,
                InlineSandboxCreatePhase::Preflight,
                Error::InvalidWaitOptions,
            );
        }
    }
    idle(&listener).await;
}

#[tokio::test]
async fn inclusive_wait_boundaries_reach_build_submission() {
    let builder = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
    for wait in [
        WaitImageOptions {
            timeout: Duration::from_millis(1),
            poll_interval: Duration::from_millis(200),
        },
        WaitImageOptions {
            timeout: Duration::from_secs(24 * 60 * 60),
            poll_interval: Duration::from_secs(60),
        },
        WaitImageOptions {
            timeout: Duration::from_micros(1500),
            poll_interval: Duration::from_micros(200_001),
        },
    ] {
        let (client, listener) = server().await;
        let operation = client.create_sandbox_from_inline_build(
            &builder,
            InlineSandboxBuildOptions::default(),
            KEY,
            wait,
        );
        let peer = async {
            let (head, _, stream) = read_request(&listener).await;
            assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
            reply(
                stream,
                403,
                "Content-Type: application/json\r\n",
                BODY_SECRET.as_bytes(),
            )
            .await;
        };
        let (result, ()) = timeout(WATCH, async { tokio::join!(operation, peer) })
            .await
            .unwrap();
        let error = result.unwrap_err();
        assert_request(
            &error,
            InlineSandboxCreatePhase::BuildSubmission,
            Error::HttpStatus { status: 403 },
        );
        idle(&listener).await;
    }
}

#[tokio::test]
async fn valid_wait_retains_staged_local_validation_order() {
    let (client, listener) = server().await;
    let registry = ImageBuilder::from_registry("synthetic-private-registry").unwrap();
    let large = ImageBuilder::from_dockerfile(&format!(
        "FROM synthetic-private-dockerfile\n# {}",
        "x".repeat(65_495)
    ))
    .unwrap();
    let invalid = InlineSandboxBuildOptions {
        region: Some(" synthetic-private-region "),
        idle_expiry_seconds: Some(0),
        ..Default::default()
    };
    for (builder, options, key, expected) in [
        (
            &registry,
            invalid.clone(),
            " synthetic-private-key ",
            Error::InvalidCreateSource,
        ),
        (
            &large,
            invalid.clone(),
            " synthetic-private-key ",
            Error::InvalidIdempotencyKey,
        ),
        (&large, invalid.clone(), KEY, Error::InvalidRegion),
        (
            &large,
            InlineSandboxBuildOptions {
                region: Some(REGION),
                ..invalid.clone()
            },
            KEY,
            Error::InvalidConfig,
        ),
        (
            &large,
            InlineSandboxBuildOptions::default(),
            KEY,
            Error::ResponseTooLarge,
        ),
    ] {
        let error = timeout(
            WATCH,
            client.create_sandbox_from_inline_build(builder, options, key, valid_wait()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_request(&error, InlineSandboxCreatePhase::BuildSubmission, expected);
    }
    idle(&listener).await;
}

#[tokio::test]
async fn rejected_and_malformed_build_responses_do_not_advance() {
    let builder = ImageBuilder::from_dockerfile("FROM synthetic-private-dockerfile").unwrap();
    for (status, body, expected) in [
        (
            408,
            BODY_SECRET.as_bytes(),
            Error::HttpStatus { status: 408 },
        ),
        (
            403,
            BODY_SECRET.as_bytes(),
            Error::HttpStatus { status: 403 },
        ),
        (202, b"{\"id\":".as_slice(), Error::InvalidResponse),
        (
            202,
            br#"{"id":"search"}"#.as_slice(),
            Error::InvalidResponse,
        ),
    ] {
        let (client, listener) = server().await;
        let operation = client.create_sandbox_from_inline_build(
            &builder,
            InlineSandboxBuildOptions {
                region: Some(REGION),
                ..Default::default()
            },
            KEY,
            valid_wait(),
        );
        let peer = async {
            let (head, _, stream) = read_request(&listener).await;
            assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
            reply(stream, status, "Content-Type: application/json\r\n", body).await;
        };
        let (result, ()) = timeout(WATCH, async { tokio::join!(operation, peer) })
            .await
            .unwrap();
        let error = result.unwrap_err();
        assert_request(&error, InlineSandboxCreatePhase::BuildSubmission, expected);
        idle(&listener).await;
    }
}

#[tokio::test]
async fn terminal_failure_sources_are_absent_and_wrapper_is_redacted() {
    let builder = ImageBuilder::from_dockerfile("FROM synthetic-private-dockerfile").unwrap();
    for status in ["failed", "error"] {
        let (client, listener) = server().await;
        let operation = client.create_sandbox_from_inline_build(
            &builder,
            InlineSandboxBuildOptions {
                region: Some(REGION),
                ..Default::default()
            },
            KEY,
            valid_wait(),
        );
        let peer = async {
            let (head, _, stream) = read_request(&listener).await;
            assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
            let body = format!("{{\"id\":\"{IMAGE_ID}\"}}");
            reply(
                stream,
                202,
                "Content-Type: application/json\r\n",
                body.as_bytes(),
            )
            .await;
            let (head, _, stream) = read_request(&listener).await;
            assert!(
                head.starts_with("GET /inline-build/images/synthetic-private-image HTTP/1.1\r\n")
            );
            let mut json: serde_json::Value =
                serde_json::from_slice(&image_json(IMAGE_ID, status)).unwrap();
            json["error"] = BODY_SECRET.into();
            reply(
                stream,
                200,
                "Content-Type: application/json\r\n",
                &serde_json::to_vec(&json).unwrap(),
            )
            .await;
        };
        let (result, ()) = timeout(WATCH, async { tokio::join!(operation, peer) })
            .await
            .unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.phase(), InlineSandboxCreatePhase::BuildSettlement);
        assert_eq!(error.expose_image_id(), Some(IMAGE_ID));
        assert!(match status {
            "failed" => matches!(error.failure(), InlineSandboxCreateFailure::BuildFailed),
            "error" => matches!(error.failure(), InlineSandboxCreateFailure::BuildError),
            _ => unreachable!(),
        });
        assert!(StdError::source(&error).is_none());
        for text in [format!("{error:?}"), format!("{error}")] {
            for secret in [
                KEY,
                REGION,
                IMAGE_ID,
                BODY_SECRET,
                "synthetic-private-dockerfile",
            ] {
                assert!(!text.contains(secret), "wrapper leaked sensitive content");
            }
        }
        idle(&listener).await;
    }
}
