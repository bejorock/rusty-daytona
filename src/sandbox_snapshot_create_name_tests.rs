use crate::{
    sandbox_snapshot_create_test_support::{assert_idle, capture, idle_client, Captured},
    Error, LinuxSnapshotCreateOptions, SandboxCreatePort, SandboxLifecyclePolicyOptions,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(10);

fn check_request(captured: &Captured) -> Value {
    let headers = captured.headers.to_ascii_lowercase();
    assert!(headers.starts_with("post /snapshot-create/sandboxes/from-snapshot http/1.1\r\n"));
    assert!(headers
        .lines()
        .any(|line| line.trim() == "authorization: bearer snapshot-mock-token"));
    serde_json::from_slice(&captured.body).unwrap()
}

fn assert_redacted(error: &Error, secrets: &[&str]) {
    let debug = format!("{error:?}");
    let display = error.to_string();
    for secret in secrets {
        assert!(!debug.contains(secret), "debug leaked a sentinel");
        assert!(!display.contains(secret), "display leaked a sentinel");
    }
}

#[tokio::test]
async fn snapshot_default_body_and_legal_dot_sources() {
    for (source, expected) in [
        ("\u{1c}  snapshot.release.v2\u{2003}", "snapshot.release.v2"),
        (" . ", "."),
        ("\t..\n", ".."),
    ] {
        let (result, captured) = capture(
            source,
            LinuxSnapshotCreateOptions::default(),
            "safe-key",
            202,
        )
        .await;
        assert!(result.is_ok());
        let body = check_request(&captured);
        assert_eq!(body, json!({"snapshot": expected, "wait_seconds": 0}));
        assert_eq!(
            captured.body,
            format!("{{\"snapshot\":\"{expected}\",\"wait_seconds\":0}}").as_bytes()
        );
    }
}

#[tokio::test]
async fn name_stamp_and_reserved_label_combinations() {
    let empty = BTreeMap::new();
    let named = BTreeMap::from([("name".to_owned(), "same name".to_owned())]);
    let reserved = BTreeMap::from([("name".to_owned(), String::new())]);
    for (name, labels, expected) in [
        (None, None, json!({"snapshot":"source", "wait_seconds":0})),
        (
            None,
            Some(&empty),
            json!({"snapshot":"source", "wait_seconds":0}),
        ),
        (
            Some("same name"),
            None,
            json!({"snapshot":"source", "wait_seconds":0, "name":"same name", "labels":{"name":"same name"}}),
        ),
        (
            Some("same name"),
            Some(&empty),
            json!({"snapshot":"source", "wait_seconds":0, "name":"same name", "labels":{"name":"same name"}}),
        ),
        (
            Some("same name"),
            Some(&named),
            json!({"snapshot":"source", "wait_seconds":0, "name":"same name", "labels":{"name":"same name"}}),
        ),
        (
            None,
            Some(&reserved),
            json!({"snapshot":"source", "wait_seconds":0, "labels":{"name":""}}),
        ),
    ] {
        let before = labels.cloned();
        let options = LinuxSnapshotCreateOptions {
            name,
            labels,
            ..Default::default()
        };
        let (result, captured) = capture("source", options, "safe-key", 200).await;
        assert!(result.is_ok());
        assert_eq!(check_request(&captured), expected);
        assert_eq!(labels.cloned(), before);
    }
}

#[tokio::test]
async fn utf8_and_json_escapes_are_preserved_without_mutation() {
    let name = " 雪\"\\\n ";
    let labels = BTreeMap::from([
        (" ".to_owned(), "".to_owned()),
        ("name".to_owned(), name.to_owned()),
        ("鍵".to_owned(), "値\"\\\u{0001}".to_owned()),
    ]);
    let original = labels.clone();
    let options = LinuxSnapshotCreateOptions {
        name: Some(name),
        labels: Some(&labels),
        ..Default::default()
    };
    let (result, captured) = capture("source", options, "safe-key", 202).await;
    assert!(result.is_ok());
    assert_eq!(
        check_request(&captured),
        json!({"snapshot":"source", "wait_seconds":0, "name":name, "labels":{" ":"", "name":name, "鍵":"値\"\\\u{0001}"}})
    );
    assert_eq!(captured.body, "{\"snapshot\":\"source\",\"wait_seconds\":0,\"name\":\" 雪\\\"\\\\\\n \",\"labels\":{\" \":\"\",\"name\":\" 雪\\\"\\\\\\n \",\"鍵\":\"値\\\"\\\\\\u0001\"}}".as_bytes());
    assert_eq!(labels, original);
}

#[tokio::test]
async fn validation_is_local_and_errors_redact_inputs() {
    let (client, listener) = idle_client().await;
    let empty_key_labels = BTreeMap::from([("".to_owned(), "label-secret".to_owned())]);
    let conflicting = BTreeMap::from([("name".to_owned(), "conflict-secret".to_owned())]);
    let conflicting_empty = BTreeMap::from([("name".to_owned(), String::new())]);
    for options in [
        LinuxSnapshotCreateOptions {
            name: Some("\u{1c}\u{2003}\t"),
            ..Default::default()
        },
        LinuxSnapshotCreateOptions {
            labels: Some(&empty_key_labels),
            ..Default::default()
        },
        LinuxSnapshotCreateOptions {
            name: Some("name-secret"),
            labels: Some(&conflicting),
            ..Default::default()
        },
        LinuxSnapshotCreateOptions {
            name: Some("name-secret"),
            labels: Some(&conflicting_empty),
            ..Default::default()
        },
    ] {
        let err = timeout(
            WATCH,
            client.request_linux_sandbox_create_from_snapshot_with_options(
                "snapshot-secret",
                options,
                "key-secret",
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err, Error::InvalidConfig);
        assert_redacted(
            &err,
            &[
                "label-secret",
                "conflict-secret",
                "name-secret",
                "snapshot-secret",
                "key-secret",
                "snapshot-mock-token",
            ],
        );
        assert_idle(&listener).await;
    }
    let invalid_later = LinuxSnapshotCreateOptions {
        name: Some(" \t"),
        labels: Some(&empty_key_labels),
        ..Default::default()
    };
    let err = timeout(
        WATCH,
        client.request_linux_sandbox_create_from_snapshot_with_options(
            "\u{1c}\u{2003}",
            invalid_later,
            " bad-key",
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(err, Error::InvalidCreateSource);
    assert_redacted(&err, &["label-secret", "bad-key", "snapshot-mock-token"]);
    assert_idle(&listener).await;
}

#[tokio::test]
async fn idempotency_lexical_rules_are_local() {
    let (client, listener) = idle_client().await;
    for key in ["", " leading", "trailing ", "bad\nkey", "é"] {
        let err = timeout(
            WATCH,
            client.request_linux_sandbox_create_from_snapshot_with_options(
                "snapshot-secret",
                LinuxSnapshotCreateOptions::default(),
                key,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err, Error::InvalidIdempotencyKey);
        assert_redacted(&err, &["snapshot-secret", "snapshot-mock-token"]);
        assert_idle(&listener).await;
    }
    let (result, captured) = capture(
        "source",
        LinuxSnapshotCreateOptions::default(),
        "interior space",
        202,
    )
    .await;
    assert!(result.is_ok());
    check_request(&captured);
    assert!(captured
        .headers
        .to_ascii_lowercase()
        .lines()
        .any(|line| line.trim() == "idempotency-key: interior space"));
}

#[tokio::test]
async fn error_status_does_not_disclose_request_or_deceptive_body() {
    let labels = BTreeMap::from([
        ("name".to_owned(), "name-secret".to_owned()),
        ("other".to_owned(), "label-secret".to_owned()),
    ]);
    let original = labels.clone();
    let options = LinuxSnapshotCreateOptions {
        name: Some("name-secret"),
        labels: Some(&labels),
        ..Default::default()
    };
    let (result, captured) = capture("snapshot-secret", options, "key-secret", 409).await;
    let error = result.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 409 });
    assert_redacted(
        &error,
        &[
            "name-secret",
            "label-secret",
            "snapshot-secret",
            "key-secret",
            "snapshot-mock-token",
            "snapshot-mock-id",
            "deceptive-secret",
        ],
    );
    assert_eq!(check_request(&captured)["name"], "name-secret");
    assert_eq!(labels, original);
}

#[test]
fn options_debug_redacts_values_and_presence() {
    let labels = BTreeMap::from([(
        "secret-label-key".to_owned(),
        "secret-label-value".to_owned(),
    )]);
    let ports = [SandboxCreatePort::tcp(12345)];
    let default = format!("{:?}", LinuxSnapshotCreateOptions::default());
    let populated = format!(
        "{:?}",
        LinuxSnapshotCreateOptions {
            name: Some("secret-name"),
            labels: Some(&labels),
            region: Some("secret-region"),
            ports: Some(&ports),
            lifecycle_policy: Some(SandboxLifecyclePolicyOptions {
                timeout_seconds: Some(1234567),
                ..Default::default()
            }),
        }
    );
    assert_eq!(default, populated);
    for secret in [
        "secret-name",
        "secret-label-key",
        "secret-label-value",
        "secret-region",
        "12345",
        "1234567",
        "Some",
        "None",
    ] {
        assert!(!populated.contains(secret));
        assert!(!default.contains(secret));
    }
}
