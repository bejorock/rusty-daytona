//! Network-policy create wire tests use synthetic loopback only.
use crate::{
    sandbox_create_policies_test_support::capture,
    sandbox_placement_test_support::{assert_idle, idle_client},
    Error, LinuxSandboxCreateOptions, LinuxSandboxCreatePolicies, LinuxSandboxPlacementOptions,
    SandboxLifecyclePolicyOptions, SandboxNetworkPolicyInput, SandboxState,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(10);
const KEY: &str = "policy mock key";

fn policies(input: Option<Option<&SandboxNetworkPolicyInput>>) -> LinuxSandboxCreatePolicies<'_> {
    LinuxSandboxCreatePolicies {
        network_policy: input,
        ..Default::default()
    }
}

async fn post(
    p: LinuxSandboxCreatePolicies<'_>,
) -> (
    crate::SandboxCreateAccepted,
    crate::sandbox_create_policies_test_support::Captured,
) {
    let (result, captured) = timeout(
        WATCH,
        capture(None, Default::default(), Default::default(), p, 202),
    )
    .await
    .unwrap();
    (result.unwrap(), captured)
}

fn body(captured: &crate::sandbox_create_policies_test_support::Captured) -> Value {
    serde_json::from_slice(&captured.body).unwrap()
}

fn combined<'a>(
    input: &'a SandboxNetworkPolicyInput,
    secrets: &'a [&'a str],
) -> LinuxSandboxCreatePolicies<'a> {
    LinuxSandboxCreatePolicies {
        secrets: Some(secrets),
        lifecycle_policy: Some(SandboxLifecyclePolicyOptions {
            timeout_seconds: Some(10),
            ..Default::default()
        }),
        network_policy: Some(Some(input)),
    }
}

fn assert_safe(error: &Error) {
    let text = format!("{error:?} {error}");
    for sensitive in [
        "network-secret-雪",
        "policy mock key",
        "policy-mock-token",
        "deceptive",
        "secret-value",
    ] {
        assert!(!text.contains(sensitive));
    }
}

#[tokio::test]
async fn actual_post_distinguishes_outer_and_nested_states() {
    let empty = SandboxNetworkPolicyInput::default();
    for (input, expected) in [
        (None, None),
        (Some(None), Some(json!(null))),
        (Some(Some(&empty)), Some(json!({}))),
    ] {
        let (accepted, captured) = post(policies(input)).await;
        assert_eq!(accepted.id, "policy-mock-id");
        assert_eq!(accepted.status.as_deref(), Some("running"));
        assert_eq!(accepted.state, SandboxState::Started);
        let headers = captured.headers.to_ascii_lowercase();
        assert!(headers.starts_with("post /create-policies/sandboxes http/1.1\r\n"));
        assert!(headers.contains("\r\nauthorization: bearer policy-mock-token\r\n"));
        assert!(headers.contains("\r\nidempotency-key: policy mock key\r\n"));
        assert!(!headers.contains("\r\nif-match:"));
        assert!(!headers.contains("\r\netag:"));
        let value = body(&captured);
        assert_eq!(value["wait_seconds"], 0);
        assert_eq!(value.get("network_policy"), expected.as_ref());
    }
    let inputs = [
        (
            SandboxNetworkPolicyInput {
                block_all: Some(false),
                allow_cidrs: Some(vec![]),
                allow_domains: Some(None),
            },
            json!({"block_all":false,"allow_cidrs":[],"allow_domains":null}),
        ),
        (
            SandboxNetworkPolicyInput {
                block_all: None,
                allow_cidrs: Some(vec![]),
                allow_domains: Some(Some(vec![])),
            },
            json!({"allow_cidrs":[],"allow_domains":[]}),
        ),
        (
            SandboxNetworkPolicyInput {
                block_all: Some(true),
                allow_cidrs: Some(vec!["雪\"\\\n".into(), "雪\"\\\n".into(), "".into()]),
                allow_domains: Some(Some(vec![
                    "  Domain.EXAMPLE ".into(),
                    "域\"名".into(),
                    "  Domain.EXAMPLE ".into(),
                ])),
            },
            json!({"block_all":true,"allow_cidrs":["雪\"\\\n","雪\"\\\n",""],"allow_domains":["  Domain.EXAMPLE ","域\"名","  Domain.EXAMPLE "]}),
        ),
    ];
    for (input, expected) in inputs {
        let (_, captured) = post(policies(Some(Some(&input)))).await;
        assert_eq!(body(&captured)["network_policy"], expected);
    }
}

#[tokio::test]
async fn guard_matrix_is_preflight_and_accepts_only_valid_combinations() {
    let (client, listener) = idle_client().await;
    for block in [None, Some(false), Some(true)] {
        for domains in [
            None,
            Some(None),
            Some(Some(vec![])),
            Some(Some(vec!["network-secret-雪".to_owned()])),
        ] {
            for cidrs in [
                None,
                Some(vec![]),
                Some(vec!["network-secret-雪".to_owned()]),
            ] {
                let has_domains = matches!(domains, Some(Some(_)));
                let has_cidrs = cidrs.as_ref().is_some_and(|v| !v.is_empty());
                let invalid = (block == Some(false) && has_domains)
                    || (has_cidrs && block != Some(true) && !has_domains);
                let input = SandboxNetworkPolicyInput {
                    block_all: block,
                    allow_domains: domains.clone(),
                    allow_cidrs: cidrs,
                };
                if invalid {
                    let error = timeout(
                        WATCH,
                        client.request_linux_sandbox_create_with_policies(
                            None,
                            Default::default(),
                            Default::default(),
                            policies(Some(Some(&input))),
                            KEY,
                        ),
                    )
                    .await
                    .unwrap()
                    .unwrap_err();
                    assert_eq!(error, Error::InvalidConfig);
                    assert_safe(&error);
                    assert_idle(&listener).await;
                } else {
                    let (_, captured) = post(policies(Some(Some(&input)))).await;
                    assert_eq!(
                        body(&captured)["network_policy"],
                        serde_json::to_value(&input).unwrap()
                    );
                }
            }
        }
    }
    let (_, captured) = post(policies(Some(None))).await;
    assert_eq!(body(&captured)["network_policy"], Value::Null);
}

#[tokio::test]
async fn full_compact_cap_counts_policies_escapes_and_secrets() {
    let secrets = ["secret-value"];
    let prefix = "network-secret-雪\"\\\n";
    let mut input = SandboxNetworkPolicyInput {
        block_all: Some(true),
        allow_cidrs: Some(vec![prefix.to_owned()]),
        ..Default::default()
    };
    let (_, first) = post(combined(&input, &secrets)).await;
    assert!(first.body.len() < 65_536);
    input.allow_cidrs.as_mut().unwrap()[0].push_str(&"x".repeat(65_536 - first.body.len()));
    let (_, exact) = post(combined(&input, &secrets)).await;
    assert_eq!(exact.body.len(), 65_536);
    let decoded = body(&exact);
    assert_eq!(decoded["secrets"], json!(["secret-value"]));
    assert_eq!(
        decoded["network_policy"]["allow_cidrs"][0],
        input.allow_cidrs.as_ref().unwrap()[0]
    );
    input.allow_cidrs.as_mut().unwrap()[0].push('x');
    let (client, listener) = idle_client().await;
    let error = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_policies(
            None,
            Default::default(),
            Default::default(),
            combined(&input, &secrets),
            KEY,
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    assert_safe(&error);
    assert_idle(&listener).await;
    // Both the object and the key are invalid, and the body is oversized.
    input.block_all = Some(false);
    input.allow_domains = Some(Some(vec![]));
    let error = timeout(
        WATCH,
        client.request_linux_sandbox_create_with_policies(
            None,
            Default::default(),
            Default::default(),
            combined(&input, &secrets),
            " invalid-key ",
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    assert_safe(&error);
    assert_idle(&listener).await;
}

#[test]
fn policy_debug_hides_values_and_presence() {
    let secrets = ["secret-value"];
    let network = SandboxNetworkPolicyInput {
        block_all: Some(true),
        allow_domains: Some(Some(vec!["network-secret-雪".into()])),
        ..Default::default()
    };
    let full = LinuxSandboxCreatePolicies {
        secrets: Some(&secrets),
        lifecycle_policy: Some(SandboxLifecyclePolicyOptions {
            timeout_seconds: Some(10),
            ..Default::default()
        }),
        network_policy: Some(Some(&network)),
    };
    let expected = format!("{:?}", LinuxSandboxCreatePolicies::default());
    assert_eq!(expected, format!("{full:?}"));
    assert_eq!(expected, format!("{:?}", full.clone()));
    assert_eq!(expected, format!("{:?}", policies(Some(None))));
    for value in [
        "secret-value",
        "network-secret-雪",
        "Some",
        "None",
        "secrets",
        "lifecycle_policy",
        "network_policy",
        "10",
    ] {
        assert!(!expected.contains(value));
    }
}

#[tokio::test]
async fn status_error_is_sanitized_and_has_no_followup() {
    let input = SandboxNetworkPolicyInput::default();
    let (result, captured) = timeout(
        WATCH,
        capture(
            None,
            LinuxSandboxCreateOptions::default(),
            LinuxSandboxPlacementOptions::default(),
            policies(Some(Some(&input))),
            403,
        ),
    )
    .await
    .unwrap();
    let error = result.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 403 });
    assert_safe(&error);
    assert_eq!(body(&captured)["network_policy"], json!({}));
}
