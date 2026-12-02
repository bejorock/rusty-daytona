//! Synthetic wire evidence only: an acknowledgement does not establish persistence or durability.
use crate::{
    sandbox_macos_create_test_support::capture, Error, MacosSandboxCreateOptions, SandboxState,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(10);
const IMAGE: &str = "macos-image-sentinel";
const KEY: &str = "macos key sentinel";

fn assert_wire(headers: &str, body: &[u8], expected: &Value) {
    assert!(headers.starts_with("POST /macos-create/sandboxes/macos HTTP/1.1\r\n"));
    let lower = headers.to_ascii_lowercase();
    for required in [
        "authorization: bearer macos-mock-token",
        "accept: application/json",
        "accept-encoding: identity",
        "content-type: application/json",
        "idempotency-key: macos key sentinel",
        "x-daytona-source: sdk-rust",
    ] {
        assert!(lower.lines().any(|line| line == required));
    }
    assert!(lower
        .lines()
        .any(|line| line.starts_with("x-daytona-sdk-version: ")));
    assert!(lower
        .lines()
        .any(|line| line.starts_with("user-agent: sdk-rust/")));
    assert!(!lower
        .lines()
        .any(|line| line.starts_with("x-daytona-region:")));
    let actual: Value = serde_json::from_slice(body).unwrap();
    // Comparing whole objects also excludes class, region and all other first-boot fields.
    assert!(actual == *expected);
}

#[tokio::test]
async fn persistence_values_and_reservation_are_independently_projected_on_wire() {
    let cases = [
        (
            MacosSandboxCreateOptions::default(),
            json!({"image": IMAGE, "wait_seconds": 0}),
        ),
        (
            MacosSandboxCreateOptions {
                persistent: Some(false),
                ..Default::default()
            },
            json!({"image": IMAGE, "wait_seconds": 0, "persistent": false}),
        ),
        (
            MacosSandboxCreateOptions {
                persistent: Some(true),
                ..Default::default()
            },
            json!({"image": IMAGE, "wait_seconds": 0, "persistent": true}),
        ),
        (
            MacosSandboxCreateOptions {
                reservation: Some("reservation-id"),
                persistent: Some(false),
                auto_renew: None,
            },
            json!({"image": IMAGE, "wait_seconds": 0, "reservation": "reservation-id", "persistent": false}),
        ),
        (
            MacosSandboxCreateOptions {
                reservation: Some("reservation-id"),
                persistent: Some(true),
                auto_renew: None,
            },
            json!({"image": IMAGE, "wait_seconds": 0, "reservation": "reservation-id", "persistent": true}),
        ),
        (
            MacosSandboxCreateOptions {
                reservation: Some(""),
                ..Default::default()
            },
            json!({"image": IMAGE, "wait_seconds": 0, "reservation": ""}),
        ),
        (
            MacosSandboxCreateOptions {
                reservation: Some("  "),
                ..Default::default()
            },
            json!({"image": IMAGE, "wait_seconds": 0, "reservation": "  "}),
        ),
        (
            MacosSandboxCreateOptions {
                reservation: Some("é/\"\\\n"),
                ..Default::default()
            },
            json!({"image": IMAGE, "wait_seconds": 0, "reservation": "é/\"\\\n"}),
        ),
        (
            MacosSandboxCreateOptions {
                reservation: Some("new"),
                ..Default::default()
            },
            json!({"image": IMAGE, "wait_seconds": 0, "reservation": "new"}),
        ),
        (
            MacosSandboxCreateOptions {
                reservation: Some("new"),
                persistent: Some(false),
                auto_renew: Some(false),
            },
            json!({"image": IMAGE, "wait_seconds": 0, "reservation": "new", "persistent": false, "auto_renew": false}),
        ),
        (
            MacosSandboxCreateOptions {
                reservation: Some("new"),
                persistent: Some(true),
                auto_renew: Some(true),
            },
            json!({"image": IMAGE, "wait_seconds": 0, "reservation": "new", "persistent": true, "auto_renew": true}),
        ),
    ];
    for (options, expected) in cases {
        let (result, captured) = timeout(
            WATCH,
            capture("\u{2003}macos-image-sentinel\u{1c}", options, KEY, 202),
        )
        .await
        .expect("bounded mock exchange");
        let accepted = result.unwrap();
        assert!(accepted.id == "macos-mock-id");
        assert!(accepted.status.as_deref() == Some("running"));
        assert!(accepted.state == SandboxState::Started);
        assert_wire(&captured.headers, &captured.body, &expected);
    }
}

#[tokio::test]
async fn persistence_options_do_not_change_status_only_failure() {
    let options = MacosSandboxCreateOptions {
        reservation: Some("reservation-sensitive-sentinel"),
        persistent: Some(false),
        auto_renew: None,
    };
    let (result, captured) = timeout(WATCH, capture(IMAGE, options, KEY, 503))
        .await
        .expect("bounded mock exchange");
    assert_wire(
        &captured.headers,
        &captured.body,
        &json!({"image": IMAGE, "wait_seconds": 0, "reservation": "reservation-sensitive-sentinel", "persistent": false}),
    );
    let error = result.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 503 });
    let rendered = format!("{error} {error:?}");
    for secret in [
        IMAGE,
        KEY,
        "reservation-sensitive-sentinel",
        "macos-mock-token",
        "deceptive",
    ] {
        assert!(!rendered.contains(secret));
    }
}

#[test]
fn persistence_options_debug_hides_values_and_presence() {
    let empty = MacosSandboxCreateOptions::default();
    let populated = MacosSandboxCreateOptions {
        reservation: Some("reservation-sensitive-sentinel"),
        persistent: Some(false),
        auto_renew: Some(true),
    };
    assert_eq!(
        format!("{empty:?}"),
        "MacosSandboxCreateOptions([REDACTED])"
    );
    assert_eq!(
        format!("{populated:?}"),
        "MacosSandboxCreateOptions([REDACTED])"
    );
    assert_eq!(
        format!("{:?}", populated.clone()),
        "MacosSandboxCreateOptions([REDACTED])"
    );
}
