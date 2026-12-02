//! Synthetic create-time renewal fixtures, not reservation-management or live-service evidence.
use crate::{
    sandbox_macos_create_test_support::{assert_idle, capture, idle_client},
    Error, MacosSandboxCreateOptions,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(10);
const IMAGE: &str = "macos-image-sentinel";
const KEY: &str = "macos-key-sentinel";

#[tokio::test]
async fn supplied_renewal_booleans_are_sent_only_with_exact_new() {
    for renewal in [true, false] {
        let options = MacosSandboxCreateOptions {
            reservation: Some("new"),
            persistent: Some(false),
            auto_renew: Some(renewal),
        };
        let (result, captured) = timeout(WATCH, capture(IMAGE, options, KEY, 202))
            .await
            .expect("capture timed out");
        assert!(
            result.is_ok(),
            "synthetic create acknowledgement: {result:?}"
        );
        assert!(captured
            .headers
            .starts_with("POST /macos-create/sandboxes/macos HTTP/1.1\r\n"));
        let body: Value = serde_json::from_slice(&captured.body).unwrap();
        assert_eq!(
            body,
            json!({"image": IMAGE, "wait_seconds": 0, "reservation": "new", "persistent": false, "auto_renew": renewal})
        );
    }
}

#[tokio::test]
async fn omitted_renewal_does_not_restrict_reservation_and_is_not_sent() {
    for reservation in [None, Some(""), Some(" new "), Some("existing-id-秘密")] {
        let options = MacosSandboxCreateOptions {
            reservation,
            persistent: None,
            auto_renew: None,
        };
        let (result, captured) = timeout(WATCH, capture(IMAGE, options, KEY, 202))
            .await
            .expect("capture timed out");
        assert!(result.is_ok());
        let body: Value = serde_json::from_slice(&captured.body).unwrap();
        let mut expected = json!({"image": IMAGE, "wait_seconds": 0});
        if let Some(reservation) = reservation {
            expected["reservation"] = json!(reservation);
        }
        assert_eq!(body, expected);
    }
}

#[tokio::test]
async fn either_renewal_boolean_requires_literal_new_before_any_io() {
    for renewal in [true, false] {
        for reservation in [
            None,
            Some("New"),
            Some("NEW"),
            Some(" new"),
            Some("new "),
            Some("reservation-secret-sentinel"),
        ] {
            let (client, listener) = idle_client().await;
            let options = MacosSandboxCreateOptions {
                reservation,
                persistent: Some(false),
                auto_renew: Some(renewal),
            };
            let result = timeout(
                WATCH,
                client.request_macos_sandbox_create(IMAGE, options, KEY),
            )
            .await
            .expect("preflight timed out");
            let error = result.unwrap_err();
            assert!(matches!(error, Error::InvalidConfig));
            assert_eq!(format!("{error:?}"), "InvalidConfig");
            assert_eq!(format!("{error}"), "invalid configuration");
            timeout(WATCH, assert_idle(&listener))
                .await
                .expect("idle check timed out");
        }
    }
}

#[tokio::test]
async fn image_validation_precedes_pair_and_pair_precedes_key() {
    for (image, reservation, expected_image_error) in [
        (" \u{1c}\u{2003}", None, true),
        (IMAGE, Some("reservation-secret-sentinel"), false),
    ] {
        let (client, listener) = idle_client().await;
        let options = MacosSandboxCreateOptions {
            reservation,
            persistent: None,
            auto_renew: Some(false),
        };
        let error = timeout(
            WATCH,
            client.request_macos_sandbox_create(image, options, " invalid-key-secret "),
        )
        .await
        .expect("preflight timed out")
        .unwrap_err();
        if expected_image_error {
            assert!(matches!(error, Error::InvalidCreateSource));
            assert_eq!(format!("{error:?}"), "InvalidCreateSource");
            assert_eq!(format!("{error}"), "invalid create source");
        } else {
            assert!(matches!(error, Error::InvalidConfig));
            assert_eq!(format!("{error:?}"), "InvalidConfig");
            assert_eq!(format!("{error}"), "invalid configuration");
        }
        timeout(WATCH, assert_idle(&listener))
            .await
            .expect("idle check timed out");
    }
}

#[test]
fn options_debug_is_fixed_for_empty_populated_and_cloned_values() {
    let empty = MacosSandboxCreateOptions::default();
    let populated = MacosSandboxCreateOptions {
        reservation: Some("reservation-secret-sentinel"),
        persistent: Some(false),
        auto_renew: Some(true),
    };
    for debug in [
        format!("{empty:?}"),
        format!("{:?}", empty.clone()),
        format!("{populated:?}"),
        format!("{:?}", populated.clone()),
    ] {
        assert_eq!(debug, "MacosSandboxCreateOptions([REDACTED])");
    }
}
