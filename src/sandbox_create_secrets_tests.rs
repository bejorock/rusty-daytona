//! Synthetic first-boot secret-name tests; no secret values or local lookup.

use crate::{
    sandbox_create_policies_test_support::capture,
    sandbox_create_secrets::create_secrets,
    sandbox_placement_test_support::{assert_idle, idle_client},
    Error, LinuxSandboxCreateOptions, LinuxSandboxCreatePolicies, LinuxSandboxPlacementOptions,
    SandboxState,
};
use serde_json::Value;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const KEY: &str = "policy mock key";
const TOKEN: &str = "policy-mock-token";

fn policies<'a>(names: Option<&'a [&'a str]>) -> LinuxSandboxCreatePolicies<'a> {
    LinuxSandboxCreatePolicies {
        secrets: names,
        ..Default::default()
    }
}

fn safe(error: &Error, forbidden: &[&str]) {
    let text = format!("{error:?} {error}");
    for value in forbidden {
        assert!(!text.contains(value), "sensitive value in error");
    }
}

#[test]
fn helper_preserves_borrowed_sequences_and_rejects_only_empty() {
    assert_eq!(create_secrets(None).unwrap(), None);
    let empty: &[&str] = &[];
    assert!(std::ptr::eq(
        create_secrets(Some(empty)).unwrap().unwrap(),
        empty
    ));
    let names = ["dup", "dup", " \t", "雪", "\0\n\"\\"];
    let returned = create_secrets(Some(&names)).unwrap().unwrap();
    assert!(std::ptr::eq(returned, names.as_slice()));
    assert_eq!(returned, names);
    for names in [vec!["", "secret-sentinel"], vec!["secret-sentinel", ""]] {
        let error = create_secrets(Some(&names)).unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        safe(&error, &["secret-sentinel"]);
    }
}

#[test]
fn policy_debug_hides_presence_and_clone_retains_names() {
    let names = ["secret-debug-sentinel", "", "secret-debug-sentinel"];
    let full = policies(Some(&names));
    let cloned = full.clone();
    assert_eq!(cloned.secrets, Some(names.as_slice()));
    let empty: &[&str] = &[];
    let debug = format!("{:?}", policies(None));
    assert_eq!(debug, format!("{full:?}"));
    assert_eq!(debug, format!("{cloned:?}"));
    assert_eq!(debug, format!("{:?}", policies(Some(empty))));
    for forbidden in ["secret-debug-sentinel", "Some", "None", "secrets"] {
        assert!(!debug.contains(forbidden));
    }
}

#[tokio::test]
async fn wire_omits_or_preserves_exact_names_for_both_sources() {
    let empty: &[&str] = &[];
    let names = [
        "duplicate",
        "duplicate",
        " \t",
        "雪🦀",
        "quote\" slash\\ newline\n nul\0 tab\t \u{1f}",
    ];
    for image in [None, Some("registry/image:tag")] {
        for input in [None, Some(empty), Some(names.as_slice())] {
            let (result, captured) = timeout(
                WATCH,
                capture(
                    image,
                    Default::default(),
                    Default::default(),
                    policies(input),
                    202,
                ),
            )
            .await
            .unwrap();
            let accepted = result.unwrap();
            assert_eq!(accepted.id, "policy-mock-id");
            assert_eq!(accepted.state, SandboxState::Started);
            assert!(captured
                .headers
                .starts_with("POST /create-policies/sandboxes HTTP/1.1\r\n"));
            let head = captured.headers.to_ascii_lowercase();
            for header in [
                "authorization: bearer policy-mock-token",
                "idempotency-key: policy mock key",
                "accept: application/json",
                "content-type: application/json",
                "accept-encoding: identity",
                "x-daytona-source: sdk-rust",
                concat!("x-daytona-sdk-version: ", env!("CARGO_PKG_VERSION")),
                concat!("user-agent: sdk-rust/", env!("CARGO_PKG_VERSION")),
            ] {
                assert!(head.contains(header), "missing {header}");
            }
            let body: Value = serde_json::from_slice(&captured.body).unwrap();
            assert_eq!(body["wait_seconds"], 0);
            match image {
                Some(image) => assert_eq!(body["image"], image),
                None => assert!(body.get("image").is_none()),
            }
            match input {
                None => assert!(body.get("secrets").is_none()),
                Some(names) => assert_eq!(body["secrets"], serde_json::json!(names)),
            }
            if input == Some(names.as_slice()) {
                let raw = std::str::from_utf8(&captured.body).unwrap();
                for escaped in [r#"\""#, r#"\\"#, r#"\n"#, r#"\u0000"#, r#"\t"#, r#"\u001f"#] {
                    assert!(raw.contains(escaped));
                }
            }
        }
    }
}

#[tokio::test]
async fn empty_entries_fail_without_io_and_redact_inputs() {
    let (client, listener) = idle_client().await;
    for names in [["", "private-secret-name"], ["private-secret-name", ""]] {
        let error = timeout(
            WATCH,
            client.request_linux_sandbox_create_with_policies(
                None,
                Default::default(),
                Default::default(),
                policies(Some(&names)),
                "private-key-sentinel",
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        safe(
            &error,
            &[
                "private-secret-name",
                "private-key-sentinel",
                "placement-mock-token",
            ],
        );
        timeout(WATCH, assert_idle(&listener)).await.unwrap();
    }
}

#[tokio::test]
async fn compact_secret_body_cap_includes_escaped_and_multibyte_names() {
    let prefix = "cap-secret-雪\"\\\n\0";
    let names = [prefix];
    let (result, captured) = timeout(
        WATCH,
        capture(
            None,
            Default::default(),
            Default::default(),
            policies(Some(&names)),
            202,
        ),
    )
    .await
    .unwrap();
    result.unwrap();
    let mut name = format!("{prefix}{}", "x".repeat(65_536 - captured.body.len()));
    let names = [name.as_str()];
    let (result, captured) = timeout(
        WATCH,
        capture(
            None,
            Default::default(),
            Default::default(),
            policies(Some(&names)),
            202,
        ),
    )
    .await
    .unwrap();
    result.unwrap();
    assert_eq!(captured.body.len(), 65_536);
    let body: Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body["secrets"][0], name);
    name.push('x');
    let names = [name.as_str()];
    let (client, listener) = idle_client().await;
    for (key, expected) in [
        (KEY, Error::InvalidConfig),
        (" bad-key-sentinel ", Error::InvalidIdempotencyKey),
    ] {
        let error = timeout(
            WATCH,
            client.request_linux_sandbox_create_with_policies(
                None,
                Default::default(),
                Default::default(),
                policies(Some(&names)),
                key,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, expected);
        safe(
            &error,
            &[prefix, "bad-key-sentinel", KEY, "placement-mock-token"],
        );
        timeout(WATCH, assert_idle(&listener)).await.unwrap();
    }
}

#[tokio::test]
async fn many_names_have_no_separate_count_limit() {
    let names = vec!["n"; 5_000];
    let (result, captured) = timeout(
        WATCH,
        capture(
            None,
            Default::default(),
            Default::default(),
            policies(Some(&names)),
            202,
        ),
    )
    .await
    .unwrap();
    result.unwrap();
    let body: Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body["secrets"].as_array().unwrap().len(), names.len());
}

#[tokio::test]
async fn rejection_is_status_only_without_retry() {
    let names = ["private-rejection-name"];
    let (result, captured) = timeout(
        WATCH,
        capture(
            Some("registered"),
            Default::default(),
            Default::default(),
            policies(Some(&names)),
            403,
        ),
    )
    .await
    .unwrap();
    let error = result.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 403 });
    safe(&error, &[names[0], KEY, TOKEN, "deceptive"]);
    let body: Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body["secrets"][0], names[0]);
}

#[tokio::test]
async fn malformed_success_is_redacted_and_has_no_followup() {
    let (client, listener) = idle_client().await;
    let names = ["malformed-secret-sentinel"];
    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        let mut buf = [0; 4096];
        let end = loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
            assert!(data.len() < 100_000);
            if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
        };
        let headers = std::str::from_utf8(&data[..end]).unwrap();
        let len: usize = headers
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().unwrap())
            })
            .unwrap();
        while data.len() < end + len {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
            assert!(data.len() < 100_000);
        }
        let body: Value = serde_json::from_slice(&data[end..end + len]).unwrap();
        assert_eq!(body["secrets"][0], names[0]);
        let response = r#"{"id":42,"private-response":"malformed-response-sentinel"}"#;
        stream.write_all(format!("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).as_bytes()).await.unwrap();
    };
    let request = client.request_linux_sandbox_create_with_policies(
        None,
        LinuxSandboxCreateOptions::default(),
        LinuxSandboxPlacementOptions::default(),
        policies(Some(&names)),
        "malformed-key-sentinel",
    );
    let ((), result) = timeout(WATCH, async { tokio::join!(server, request) })
        .await
        .unwrap();
    let error = result.unwrap_err();
    assert_eq!(error, Error::InvalidResponse);
    safe(
        &error,
        &[
            names[0],
            "malformed-key-sentinel",
            "placement-mock-token",
            "malformed-response-sentinel",
        ],
    );
    timeout(WATCH, assert_idle(&listener)).await.unwrap();
}
