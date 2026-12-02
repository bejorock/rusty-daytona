//! Spot requests are only requested placement, not evidence of capacity or price.

use crate::{
    sandbox_placement_test_support::capture, Error, LinuxSandboxCreateOptions,
    LinuxSandboxPlacementOptions,
};
use std::time::Duration;
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(10);

#[tokio::test]
async fn spot_omission_and_both_booleans_reach_the_wire_for_both_image_sources() {
    for image in [None, Some("  registered-image  ")] {
        for spot in [None, Some(true), Some(false)] {
            let (result, request) = timeout(
                WATCH,
                capture(
                    image,
                    LinuxSandboxCreateOptions::default(),
                    LinuxSandboxPlacementOptions {
                        spot,
                        ..Default::default()
                    },
                    202,
                ),
            )
            .await
            .expect("bounded mock exchange");
            let accepted = result.expect("synthetic acknowledgement");
            assert!(!crate::python_strip(&accepted.id).is_empty());
            assert_ne!(accepted.id, ".");
            assert_ne!(accepted.id, "..");
            let expected_state = match accepted.status.as_deref() {
                Some("queued") => crate::SandboxState::Queued,
                Some("pending" | "assigned") => crate::SandboxState::Creating,
                Some("booting") => crate::SandboxState::Starting,
                Some("running") => crate::SandboxState::Started,
                Some("pausing") => crate::SandboxState::Pausing,
                Some("paused") => crate::SandboxState::Paused,
                Some("stopping") => crate::SandboxState::Stopping,
                Some("stopped") => crate::SandboxState::Stopped,
                Some("deleting") => crate::SandboxState::Destroying,
                Some("deleted") => crate::SandboxState::Destroyed,
                Some("failed" | "lost") => crate::SandboxState::Error,
                _ => crate::SandboxState::Unknown,
            };
            assert_eq!(accepted.state, expected_state);

            assert!(request
                .headers
                .starts_with("POST /placement/sandboxes HTTP/1.1\r\n"));
            let headers = request.headers.to_ascii_lowercase();
            assert!(headers
                .lines()
                .any(|line| line == "idempotency-key: placement mock key"));
            assert!(headers
                .lines()
                .any(|line| line == "authorization: bearer placement-mock-token"));
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body.get("wait_seconds"), Some(&serde_json::json!(0)));
            match image {
                None => assert!(body.get("image").is_none()),
                Some(_) => assert_eq!(
                    body.get("image"),
                    Some(&serde_json::json!("registered-image"))
                ),
            }
            match spot {
                None => assert!(body.get("spot").is_none()),
                Some(value) => assert_eq!(body.get("spot"), Some(&serde_json::json!(value))),
            }
        }
    }
}

#[tokio::test]
async fn rejected_spot_request_is_status_only_and_not_resubmitted() {
    let (result, request) = timeout(
        WATCH,
        capture(
            Some("registered-image"),
            LinuxSandboxCreateOptions::default(),
            LinuxSandboxPlacementOptions {
                spot: Some(true),
                ..Default::default()
            },
            503,
        ),
    )
    .await
    .expect("bounded mock exchange");
    assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 503 });
    assert!(request
        .headers
        .starts_with("POST /placement/sandboxes HTTP/1.1\r\n"));
    assert!(request
        .headers
        .to_ascii_lowercase()
        .lines()
        .any(|line| line == "idempotency-key: placement mock key"));
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body.get("spot"), Some(&serde_json::json!(true)));
    assert_eq!(
        body.get("image"),
        Some(&serde_json::json!("registered-image"))
    );
    // capture retains the listener and checks a bounded quiet window after the reply.
}
