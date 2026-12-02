//! Offline snapshot-create lifecycle fixtures; acknowledgements do not prove policy effects.
use crate::{
    sandbox_snapshot_create_test_support::{assert_idle, capture, idle_client},
    Error, LinuxSnapshotCreateOptions, SandboxLifecycleAction as Action,
    SandboxLifecyclePolicyOptions as Policy, SandboxState,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(10);
const SNAPSHOT: &str = "snapshot-lifecycle-sentinel";
const KEY: &str = "snapshot-key-sentinel";

fn options(policy: Option<Policy>) -> LinuxSnapshotCreateOptions<'static> {
    LinuxSnapshotCreateOptions {
        lifecycle_policy: policy,
        ..Default::default()
    }
}

fn assert_request(headers: &str, body: &[u8], expected: Option<Value>) {
    assert!(headers.starts_with("POST /snapshot-create/sandboxes/from-snapshot HTTP/1.1\r\n"));
    let lower = headers.to_ascii_lowercase();
    assert!(lower
        .lines()
        .any(|line| line == "authorization: bearer snapshot-mock-token"));
    assert!(lower
        .lines()
        .any(|line| line == "idempotency-key: snapshot-key-sentinel"));
    let body: Value = serde_json::from_slice(body).unwrap();
    let mut wanted = json!({"snapshot": SNAPSHOT, "wait_seconds": 0});
    if let Some(policy) = expected {
        wanted["lifecycle_policy"] = policy;
    }
    assert_eq!(body, wanted);
}

#[tokio::test]
async fn policies_are_omitted_or_rendered_exactly_on_snapshot_create() {
    let cases = [
        (None, None),
        (Some(Policy::default()), None),
        (
            Some(Policy {
                on_timeout: Some(Action::Delete),
                ..Default::default()
            }),
            Some(json!({"on_timeout":"delete"})),
        ),
        (
            Some(Policy {
                timeout_seconds: Some(1),
                ..Default::default()
            }),
            Some(json!({"timeout_seconds":1})),
        ),
        (
            Some(Policy {
                timeout_seconds: Some(i64::from(i32::MAX)),
                ..Default::default()
            }),
            Some(json!({"timeout_seconds":2147483647})),
        ),
        (
            Some(Policy {
                idle_expiry_seconds: Some(-1),
                ..Default::default()
            }),
            Some(json!({"idle_expiry_seconds":-1})),
        ),
        (
            Some(Policy {
                idle_expiry_seconds: Some(1),
                on_idle_timeout: Some(Action::Delete),
                ..Default::default()
            }),
            Some(json!({"idle_expiry_seconds":1,"on_idle_timeout":"delete"})),
        ),
        (
            Some(Policy {
                idle_expiry_seconds: Some(i64::from(i32::MAX)),
                on_idle_timeout: Some(Action::Delete),
                ..Default::default()
            }),
            Some(json!({"idle_expiry_seconds":2147483647,"on_idle_timeout":"delete"})),
        ),
        (
            Some(Policy {
                timeout_seconds: Some(7),
                on_timeout: Some(Action::Delete),
                idle_expiry_seconds: Some(2),
                on_idle_timeout: Some(Action::Delete),
            }),
            Some(
                json!({"timeout_seconds":7,"on_timeout":"delete","idle_expiry_seconds":2,"on_idle_timeout":"delete"}),
            ),
        ),
    ];
    for (policy, expected) in cases {
        let (result, captured) = timeout(WATCH, capture(SNAPSHOT, options(policy), KEY, 202))
            .await
            .expect("bounded mock exchange");
        let accepted = result.unwrap();
        assert_eq!(accepted.id, "snapshot-mock-id");
        assert_eq!(accepted.status.as_deref(), Some("running"));
        assert_eq!(accepted.state, SandboxState::Started);
        assert_request(&captured.headers, &captured.body, expected);
    }
}

#[tokio::test]
async fn rejected_policies_are_safe_and_send_no_traffic() {
    let mut cases = Vec::new();
    for n in [0, -1, -2, i64::from(i32::MAX) + 1, i64::MIN] {
        cases.push(Policy {
            timeout_seconds: Some(n),
            ..Default::default()
        });
    }
    for n in [0, -2, i64::from(i32::MAX) + 1, i64::MIN] {
        cases.push(Policy {
            idle_expiry_seconds: Some(n),
            on_idle_timeout: Some(Action::Delete),
            ..Default::default()
        });
    }
    cases.extend([
        Policy {
            idle_expiry_seconds: Some(1),
            ..Default::default()
        },
        Policy {
            on_idle_timeout: Some(Action::Delete),
            ..Default::default()
        },
        Policy {
            idle_expiry_seconds: Some(-1),
            on_idle_timeout: Some(Action::Delete),
            ..Default::default()
        },
    ]);
    for action in [Action::Stop, Action::Pause] {
        cases.push(Policy {
            on_timeout: Some(action),
            ..Default::default()
        });
        cases.push(Policy {
            idle_expiry_seconds: Some(1),
            on_idle_timeout: Some(action),
            ..Default::default()
        });
    }
    let (client, listener) = idle_client().await;
    for policy in cases {
        let result = timeout(
            WATCH,
            client.request_linux_sandbox_create_from_snapshot_with_options(
                SNAPSHOT,
                LinuxSnapshotCreateOptions {
                    name: Some("name-lifecycle-sentinel"),
                    lifecycle_policy: Some(policy),
                    ..Default::default()
                },
                KEY,
            ),
        )
        .await
        .expect("bounded preflight");
        let err = result.unwrap_err();
        assert_eq!(err, Error::InvalidConfig);
        let text = format!("{err} {err:?}");
        for secret in [
            SNAPSHOT,
            KEY,
            "name-lifecycle-sentinel",
            "snapshot-mock-token",
        ] {
            assert!(!text.contains(secret));
        }
        timeout(WATCH, assert_idle(&listener))
            .await
            .expect("bounded no-traffic assertion");
    }
}

#[tokio::test]
async fn status_error_is_sanitized_after_policy_submission() {
    let expected = json!({"on_timeout":"delete"});
    let (result, captured) = timeout(
        WATCH,
        capture(
            SNAPSHOT,
            options(Some(Policy {
                on_timeout: Some(Action::Delete),
                ..Default::default()
            })),
            KEY,
            503,
        ),
    )
    .await
    .expect("bounded mock exchange");
    assert_request(&captured.headers, &captured.body, Some(expected));
    let err = result.unwrap_err();
    assert_eq!(err, Error::HttpStatus { status: 503 });
    let text = format!("{err} {err:?}");
    for secret in [
        SNAPSHOT,
        KEY,
        "snapshot-mock-token",
        "sensitive",
        "deceptive",
    ] {
        assert!(!text.contains(secret));
    }
}
