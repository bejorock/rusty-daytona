//! Memory-focused finite fixtures for the additive macOS sizing API.
//!
//! Full shared transport and strict-response coverage remains in
//! `sandbox_registered_image_create_tests.rs` and `sandbox_macos_create_image_tests.rs`.
//! These synthetic loopback requests make no claims about live routing or billing.

use crate::{
    sandbox_macos_create_test_support::{assert_idle, idle_client},
    sandbox_macos_sizing_test_support::capture,
    Error, MacosSandboxCreateOptions, MacosSandboxSizingOptions, SandboxState,
};
use serde_json::{json, Value};
use std::{
    future::{poll_fn, Future},
    task::Poll,
};

fn memory(gib: f64) -> MacosSandboxSizingOptions<'static> {
    MacosSandboxSizingOptions {
        memory_gib: Some(gib),
        ..Default::default()
    }
}

fn header_present(headers: &str, expected: &str) -> bool {
    headers
        .lines()
        .any(|line| line.eq_ignore_ascii_case(expected))
}

fn check_common_wire(headers: &str, key: &str) {
    assert!(headers.starts_with("POST /macos-create/sandboxes/macos HTTP/1.1\r\n"));
    for expected in [
        "authorization: Bearer macos-mock-token".to_owned(),
        "accept: application/json".to_owned(),
        "accept-encoding: identity".to_owned(),
        "content-type: application/json".to_owned(),
        "x-daytona-source: sdk-rust".to_owned(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        format!("idempotency-key: {key}"),
    ] {
        assert!(header_present(headers, &expected), "missing {expected}");
    }
}

fn assert_no_region(headers: &str) {
    assert!(!headers
        .lines()
        .any(|line| line.to_ascii_lowercase().starts_with("x-daytona-region:")));
}

fn check_no_invented_sizes(body: &Value) {
    for field in ["memory", "cpu", "cores", "cores_max", "disk", "disk_mib"] {
        assert!(body.get(field).is_none(), "unexpected field {field}");
    }
}

#[tokio::test]
async fn absent_memory_is_omitted_on_the_actual_wire() {
    let (result, captured) = capture(
        "  memory-image  ",
        Default::default(),
        Default::default(),
        "memory key",
    )
    .await;
    let accepted = result.unwrap();
    assert_eq!(accepted.id, "macos-mock-id");
    assert_eq!(accepted.status.as_deref(), Some("running"));
    assert_eq!(accepted.state, SandboxState::Started);
    check_common_wire(&captured.headers, "memory key");
    assert_no_region(&captured.headers);
    let body: Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body, json!({"image":"memory-image", "wait_seconds":0}));
    assert!(body.get("memory_mib").is_none());
    check_no_invented_sizes(&body);
}

#[tokio::test]
async fn exact_whole_mib_values_are_integers_without_other_size_defaults() {
    for (gib, mib) in [
        (4.0, 4096_u64),
        (4097.0 / 1024.0, 4097),
        (2_147_483_647.0 / 1024.0, 2_147_483_647),
    ] {
        let (result, captured) = capture(
            "\u{1c} memory-image \u{1f}",
            Default::default(),
            memory(gib),
            "memory key",
        )
        .await;
        let accepted = result.unwrap();
        assert_eq!(accepted.id, "macos-mock-id");
        assert_eq!(accepted.status.as_deref(), Some("running"));
        assert_eq!(accepted.state, SandboxState::Started);
        check_common_wire(&captured.headers, "memory key");
        assert_no_region(&captured.headers);
        let body: Value = serde_json::from_slice(&captured.body).unwrap();
        assert_eq!(
            body,
            json!({"image":"memory-image", "wait_seconds":0, "memory_mib":mib})
        );
        assert_eq!(body["memory_mib"].as_u64(), Some(mib));
        assert!(!body["memory_mib"].is_f64());
        check_no_invented_sizes(&body);
    }
}

#[tokio::test]
async fn non_integral_out_of_range_and_non_finite_memory_rejects_before_io() {
    let lower = 4.0_f64;
    let upper = 2_147_483_647.0_f64 / 1024.0;
    let interior = 4097.0_f64 / 1024.0;
    // Adjacent positive f64 bit patterns are exact representable neighbors.
    // Both inside and outside each limit must reject, rather than round.
    let invalid = [
        ("lower predecessor", f64::from_bits(lower.to_bits() - 1)),
        ("lower successor", f64::from_bits(lower.to_bits() + 1)),
        ("upper predecessor", f64::from_bits(upper.to_bits() - 1)),
        ("upper successor", f64::from_bits(upper.to_bits() + 1)),
        (
            "interior predecessor",
            f64::from_bits(interior.to_bits() - 1),
        ),
        ("interior successor", f64::from_bits(interior.to_bits() + 1)),
        ("fractional MiB", 4096.5 / 1024.0),
        ("below floor", 4095.0 / 1024.0),
        ("above maximum", 2_147_483_648.0 / 1024.0),
        ("nan", f64::NAN),
        ("positive infinity", f64::INFINITY),
        ("negative infinity", f64::NEG_INFINITY),
        ("negative", -4.0),
        ("positive zero", 0.0),
        ("negative zero", -0.0),
        ("finite multiplication overflow", f64::MAX),
    ];
    let (client, listener) = idle_client().await;
    for (label, gib) in invalid {
        let mut future = Box::pin(client.request_macos_sandbox_create_with_sizing(
            "private-memory-image",
            MacosSandboxCreateOptions {
                reservation: Some("private-memory-reservation"),
                ..Default::default()
            },
            memory(gib),
            "private-memory-key",
        ));
        let result = poll_fn(|cx| match future.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => panic!("{label}: invalid memory did not fail on first poll"),
        })
        .await;
        let error = result.unwrap_err();
        assert_eq!(error, Error::InvalidConfig, "{label}");
        let rendered = format!("{error:?} {error}");
        for secret in [
            "private-memory-image",
            "private-memory-reservation",
            "private-memory-key",
            "macos-mock-token",
        ] {
            assert!(!rendered.contains(secret), "{label} leaked input");
        }
        assert_idle(&listener).await;
    }
}

#[tokio::test]
async fn memory_combines_with_legacy_false_and_region_without_inventing_sizes() {
    for (region, expected_region) in [
        (None, None),
        (Some("\u{1c} \u{2003}"), None),
        (Some("\u{1c} LoCaL \u{2003}"), None),
        (Some("region A"), Some("region A")),
    ] {
        let (result, captured) = capture(
            "image",
            MacosSandboxCreateOptions {
                reservation: Some("new"),
                persistent: Some(false),
                auto_renew: Some(false),
            },
            MacosSandboxSizingOptions {
                memory_gib: Some(4097.0 / 1024.0),
                region,
                ..Default::default()
            },
            "memory key",
        )
        .await;
        assert!(result.is_ok());
        check_common_wire(&captured.headers, "memory key");
        let body: Value = serde_json::from_slice(&captured.body).unwrap();
        let mut expected = json!({
            "image":"image", "wait_seconds":0, "reservation":"new",
            "persistent":false, "auto_renew":false, "memory_mib":4097
        });
        if let Some(region) = expected_region {
            expected["region_id"] = json!(region);
            assert!(header_present(
                &captured.headers,
                &format!("x-daytona-region: {region}")
            ));
        } else {
            assert_no_region(&captured.headers);
        }
        assert_eq!(body, expected);
        check_no_invented_sizes(&body);
    }
}

#[test]
fn sizing_debug_hides_values_and_presence_even_after_clone() {
    let populated = MacosSandboxSizingOptions {
        cpu: Some(4),
        memory_gib: Some(4.0),
        disk_gib: Some(80.0),
        region: Some("private-region"),
    };
    for sizing in [Default::default(), populated.clone(), populated] {
        assert_eq!(
            format!("{sizing:?}"),
            "MacosSandboxSizingOptions([REDACTED])"
        );
    }
}
