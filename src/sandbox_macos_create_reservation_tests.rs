//! Synthetic request-only reservation evidence; no live reservation or purchase is made.

use crate::{
    sandbox_macos_create_test_support::{assert_idle, capture, idle_client},
    Error, MacosSandboxCreateOptions, SandboxState,
};
use std::time::Duration;
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(10);
const KEY: &str = "macos key with spaces";
const TOKEN: &str = "macos-mock-token";

fn options(
    reservation: Option<&str>,
    persistent: Option<bool>,
    auto_renew: Option<bool>,
) -> MacosSandboxCreateOptions<'_> {
    MacosSandboxCreateOptions {
        reservation,
        persistent,
        auto_renew,
    }
}

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn check_wire(headers: &str, body: &[u8]) -> serde_json::Value {
    assert!(headers.starts_with("POST /macos-create/sandboxes/macos HTTP/1.1\r\n"));
    assert_eq!(
        header(headers, "authorization"),
        Some("Bearer macos-mock-token")
    );
    assert_eq!(header(headers, "idempotency-key"), Some(KEY));
    assert_eq!(header(headers, "content-type"), Some("application/json"));
    assert_eq!(header(headers, "x-daytona-region"), None);
    let body: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body["image"], "image-candidate");
    assert_eq!(body["wait_seconds"], 0);
    body
}

#[tokio::test]
async fn opaque_reservations_and_omission_are_sent_exactly() {
    // Omission can still cause organization auto-reserve remotely; these are only wire fixtures.
    for reservation in [
        None,
        Some("new"),
        Some("reservation-synthetic-id"),
        Some(""),
        Some("  "),
        Some("punctuation /?&#\\\""),
        Some("雪-é"),
        Some("New"),
    ] {
        let (result, captured) = timeout(
            WATCH,
            capture(
                " image-candidate ",
                options(reservation, None, None),
                KEY,
                202,
            ),
        )
        .await
        .unwrap();
        let accepted = result.unwrap();
        assert_eq!(accepted.id, "macos-mock-id");
        assert_eq!(accepted.status.as_deref(), Some("running"));
        assert_eq!(accepted.state, SandboxState::Started);
        let body = check_wire(&captured.headers, &captured.body);
        let object = body.as_object().unwrap();
        assert_eq!(object.len(), if reservation.is_some() { 3 } else { 2 });
        match reservation {
            Some(value) => assert_eq!(body["reservation"], value),
            None => assert!(!object.contains_key("reservation")),
        }
        assert!(!object.contains_key("persistent"));
        assert!(!object.contains_key("auto_renew"));
    }
}

#[tokio::test]
async fn new_with_either_renewal_value_and_persistence_are_not_omitted() {
    for (persistent, auto_renew) in [(false, false), (true, true), (true, false), (false, true)] {
        let (result, captured) = timeout(
            WATCH,
            capture(
                "image-candidate",
                options(Some("new"), Some(persistent), Some(auto_renew)),
                KEY,
                202,
            ),
        )
        .await
        .unwrap();
        assert!(result.is_ok());
        let body = check_wire(&captured.headers, &captured.body);
        assert_eq!(body.as_object().unwrap().len(), 5);
        assert_eq!(body["reservation"], "new");
        assert_eq!(body["persistent"], persistent);
        assert_eq!(body["auto_renew"], auto_renew);
    }
    for persistent in [false, true] {
        let (result, captured) = timeout(
            WATCH,
            capture(
                "image-candidate",
                options(None, Some(persistent), None),
                KEY,
                202,
            ),
        )
        .await
        .unwrap();
        assert!(result.is_ok());
        let body = check_wire(&captured.headers, &captured.body);
        assert_eq!(body.as_object().unwrap().len(), 3);
        assert_eq!(body["persistent"], persistent);
        assert!(body.get("reservation").is_none());
        assert!(body.get("auto_renew").is_none());
    }
}

#[tokio::test]
async fn renewal_requires_literal_new_before_key_or_network() {
    let (client, listener) = idle_client().await;
    for reservation in [
        None,
        Some(""),
        Some(" "),
        Some("New"),
        Some(" new"),
        Some("new "),
        Some("reservation-secret"),
        Some("nëw"),
    ] {
        for renewal in [false, true] {
            let error = timeout(
                WATCH,
                client.request_macos_sandbox_create(
                    "image-secret",
                    options(reservation, Some(false), Some(renewal)),
                    " invalid-secret-key ",
                ),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(error, Error::InvalidConfig);
            let text = format!("{error:?} {error}");
            for secret in [
                "image-secret",
                "reservation-secret",
                "invalid-secret-key",
                TOKEN,
            ] {
                assert!(!text.contains(secret));
            }
            timeout(WATCH, assert_idle(&listener)).await.unwrap();
        }
    }
    // Image validation outranks the invalid renewal pairing, and exact new reaches key validation.
    let error = timeout(
        WATCH,
        client.request_macos_sandbox_create(
            "\u{1c} \u{2003}",
            options(Some("New"), None, Some(false)),
            " bad key ",
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::InvalidCreateSource);
    timeout(WATCH, assert_idle(&listener)).await.unwrap();
    let error = timeout(
        WATCH,
        client.request_macos_sandbox_create(
            "image-candidate",
            options(Some("new"), None, Some(false)),
            " bad key ",
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::InvalidIdempotencyKey);
    timeout(WATCH, assert_idle(&listener)).await.unwrap();
}

#[test]
fn options_debug_redacts_values_and_presence() {
    let expected = "MacosSandboxCreateOptions([REDACTED])";
    assert_eq!(
        format!("{:?}", MacosSandboxCreateOptions::default()),
        expected
    );
    assert_eq!(
        format!(
            "{:?}",
            options(Some("reservation-secret"), Some(false), Some(true))
        ),
        expected
    );
}

#[tokio::test]
async fn reservation_service_failures_are_status_only_and_not_retried() {
    for status in [402, 403, 404, 409] {
        let (result, captured) = timeout(
            WATCH,
            capture(
                "image-candidate",
                options(Some("new"), Some(false), Some(false)),
                KEY,
                status,
            ),
        )
        .await
        .unwrap();
        let error = result.unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        let text = format!("{error:?} {error}");
        for secret in ["deceptive-secret", "image-candidate", KEY, TOKEN] {
            assert!(!text.contains(secret));
        }
        let body = check_wire(&captured.headers, &captured.body);
        assert_eq!(body["reservation"], "new");
        assert_eq!(body["persistent"], false);
        assert_eq!(body["auto_renew"], false);
        // capture keeps its listener open and checks that no follow-up is made.
    }
}
