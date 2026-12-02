//! Synthetic request fixtures for create-only lifecycle validation and projection.
use crate::{
    sandbox_create_lifecycle::create_lifecycle,
    sandbox_create_policies_test_support::capture,
    sandbox_placement_test_support::{assert_idle, idle_client},
    Error, LinuxSandboxCreateOptions, LinuxSandboxCreatePolicies, LinuxSandboxPlacementOptions,
    SandboxLifecycleAction as Action, SandboxLifecyclePolicyOptions as Policy,
    SandboxNetworkPolicyInput, SandboxState,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(10);

fn policies(policy: Option<Policy>) -> LinuxSandboxCreatePolicies<'static> {
    LinuxSandboxCreatePolicies {
        lifecycle_policy: policy,
        ..Default::default()
    }
}

#[test]
fn preflight_omits_empty_and_borrows_valid_policy() {
    assert_eq!(create_lifecycle(None).unwrap(), None);
    let empty = Policy::default();
    assert_eq!(create_lifecycle(Some(&empty)).unwrap(), None);
    let present = Policy {
        on_timeout: Some(Action::Delete),
        ..Default::default()
    };
    assert!(std::ptr::eq(
        create_lifecycle(Some(&present)).unwrap().unwrap(),
        &present
    ));
}

#[tokio::test]
async fn valid_policies_reach_compact_wire_with_exact_fields_and_omissions() {
    let cases = [
        (None, None),
        (Some(Policy::default()), None),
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
                on_timeout: Some(Action::Delete),
                ..Default::default()
            }),
            Some(json!({"on_timeout":"delete"})),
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
        let (result, captured) = timeout(
            WATCH,
            capture(
                None,
                Default::default(),
                Default::default(),
                policies(policy),
                202,
            ),
        )
        .await
        .expect("bounded exchange");
        let accepted = result.unwrap();
        assert_eq!(accepted.id, "policy-mock-id");
        assert_eq!(accepted.status.as_deref(), Some("running"));
        assert_eq!(accepted.state, SandboxState::Started);
        assert!(captured
            .headers
            .starts_with("POST /create-policies/sandboxes HTTP/1.1\r\n"));
        let headers = captured.headers.to_ascii_lowercase();
        assert!(headers
            .lines()
            .any(|line| line == "authorization: bearer policy-mock-token"));
        assert!(headers
            .lines()
            .any(|line| line == "idempotency-key: policy mock key"));
        let body: Value = serde_json::from_slice(&captured.body).unwrap();
        let mut wanted = json!({"wait_seconds":0});
        if let Some(expected) = expected {
            wanted["lifecycle_policy"] = expected;
        }
        assert_eq!(body, wanted);
        let wire = std::str::from_utf8(&captured.body).unwrap();
        let expected_wire = match body.get("lifecycle_policy") {
            None => "{\"wait_seconds\":0}".to_string(),
            Some(value) => {
                // The wire preserves the existing struct field order, including in
                // the all-fields case; compare complete compact bytes below.
                let fields = [
                    "timeout_seconds",
                    "on_timeout",
                    "idle_expiry_seconds",
                    "on_idle_timeout",
                ];
                let encoded = fields
                    .into_iter()
                    .filter_map(|key| value.get(key).map(|v| format!("\"{key}\":{v}")))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("{{\"wait_seconds\":0,\"lifecycle_policy\":{{{encoded}}}}}")
            }
        };
        assert_eq!(wire, expected_wire);
    }
}

#[tokio::test]
async fn invalid_policies_fail_without_io_and_redact_errors() {
    let mut invalid = Vec::new();
    for n in [0, -1, -2, i64::from(i32::MAX) + 1, i64::MIN] {
        invalid.push(Policy {
            timeout_seconds: Some(n),
            ..Default::default()
        });
    }
    for n in [0, -2, i64::from(i32::MAX) + 1, i64::MIN] {
        invalid.push(Policy {
            idle_expiry_seconds: Some(n),
            on_idle_timeout: Some(Action::Delete),
            ..Default::default()
        });
    }
    invalid.extend([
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
        invalid.push(Policy {
            on_timeout: Some(action),
            ..Default::default()
        });
        invalid.push(Policy {
            idle_expiry_seconds: Some(1),
            on_idle_timeout: Some(action),
            ..Default::default()
        });
    }
    let (client, listener) = idle_client().await;
    for policy in invalid {
        let result = timeout(
            WATCH,
            client.request_linux_sandbox_create_with_policies(
                Some("sensitive-image-sentinel"),
                LinuxSandboxCreateOptions {
                    name: Some("sensitive-name-sentinel"),
                    ..Default::default()
                },
                Default::default(),
                policies(Some(policy)),
                "sensitive-key-sentinel",
            ),
        )
        .await
        .expect("bounded preflight");
        let err = result.unwrap_err();
        assert_eq!(err, Error::InvalidConfig);
        let text = format!("{err} {err:?}");
        assert!(!text.contains("sentinel"));
    }
    assert_idle(&listener).await;
}

#[tokio::test]
async fn http_error_is_status_only_and_no_followup() {
    let (result, captured) = timeout(
        WATCH,
        capture(
            Some("registered-image"),
            Default::default(),
            LinuxSandboxPlacementOptions::default(),
            policies(Some(Policy {
                on_timeout: Some(Action::Delete),
                ..Default::default()
            })),
            503,
        ),
    )
    .await
    .expect("bounded exchange");
    let err = result.unwrap_err();
    assert_eq!(err, Error::HttpStatus { status: 503 });
    let text = format!("{err} {err:?}");
    assert!(!text.contains("policy-mock-token"));
    assert!(!text.contains("registered-image"));
    assert!(!text.contains("sensitive"));
    assert!(!text.contains("policy mock key"));
    let body: Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body["image"], "registered-image");
    assert_eq!(body["lifecycle_policy"], json!({"on_timeout":"delete"}));
}

#[test]
fn policies_debug_redacts_presence_and_clone_preserves_contents() {
    let secret_names = ["secret-sentinel"];
    let network = SandboxNetworkPolicyInput {
        allow_domains: Some(Some(vec!["domain-sentinel".into()])),
        ..Default::default()
    };
    let full = LinuxSandboxCreatePolicies {
        network_policy: Some(Some(&network)),
        secrets: Some(&secret_names),
        lifecycle_policy: Some(Policy {
            timeout_seconds: Some(17321),
            on_timeout: Some(Action::Delete),
            ..Default::default()
        }),
    };
    let cloned = full.clone();
    assert_eq!(cloned.secrets, full.secrets);
    assert_eq!(cloned.lifecycle_policy, full.lifecycle_policy);
    assert_eq!(cloned.network_policy, full.network_policy);
    assert_eq!(
        format!("{full:?}"),
        format!("{:?}", LinuxSandboxCreatePolicies::default())
    );
    assert_eq!(format!("{full:?}"), format!("{cloned:?}"));
    let debug = format!("{full:?}");
    for sensitive in [
        "secret-sentinel",
        "domain-sentinel",
        "17321",
        "Delete",
        "Some",
        "None",
    ] {
        assert!(!debug.contains(sensitive));
    }
}
