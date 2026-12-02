//! Synthetic wire tests for the requested startup user; no host identity is consulted.

use crate::{
    sandbox_placement_test_support::{assert_idle, capture, idle_client},
    Error, LinuxSandboxCreateOptions, LinuxSandboxPlacementOptions, SandboxCreateCpuArchitecture,
};
use serde_json::Value;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const KEY: &str = "placement mock key";
const TOKEN: &str = "placement-mock-token";

fn placement(user: Option<&str>) -> LinuxSandboxPlacementOptions<'_> {
    LinuxSandboxPlacementOptions {
        user,
        ..Default::default()
    }
}

fn assert_safe(error: &Error, secrets: &[&str]) {
    let rendered = format!("{error:?} {error}");
    for secret in secrets {
        assert!(!rendered.contains(secret), "error exposed sensitive input");
    }
}

#[tokio::test]
async fn user_none_empty_and_arbitrary_utf8_are_actual_wire_values() {
    for user in [
        None,
        Some(""),
        Some(" \t "),
        Some("雪☃🦀"),
        Some("quote\" slash\\ newline\n nul\0 tab\t return\r \u{1} \u{1f} ${HOME}"),
    ] {
        let (result, captured) = timeout(
            WATCH,
            capture(
                None,
                LinuxSandboxCreateOptions::default(),
                placement(user),
                202,
            ),
        )
        .await
        .unwrap();
        assert!(result.is_ok());
        assert!(captured
            .headers
            .starts_with("POST /placement/sandboxes HTTP/1.1\r\n"));
        let body: Value = serde_json::from_slice(&captured.body).unwrap();
        match user {
            None => assert!(body.get("user").is_none()),
            Some(value) => assert_eq!(body.get("user").and_then(Value::as_str), Some(value)),
        }
        // Prove the captured representation is compact JSON, not just equivalent JSON.
        assert_eq!(
            serde_json::to_vec(&body).unwrap().len(),
            captured.body.len()
        );
        if user.is_some_and(|s| s.contains('\0')) {
            let text = std::str::from_utf8(&captured.body).unwrap();
            for escaped in [
                r#"\""#,
                r#"\\"#,
                r#"\n"#,
                r#"\u0000"#,
                r#"\t"#,
                r#"\r"#,
                r#"\u0001"#,
                r#"\u001f"#,
            ] {
                assert!(text.contains(escaped), "missing JSON escape {escaped}");
            }
        }
    }
}

#[test]
fn placement_debug_hides_presence_and_clone_retains_user() {
    let none = LinuxSandboxPlacementOptions::default();
    let populated = placement(Some("sensitive-user-presence"));
    let cloned = populated.clone();
    assert_eq!(cloned.user, Some("sensitive-user-presence"));
    let empty = placement(Some(""));
    let debug = format!("{none:?}");
    assert_eq!(debug, format!("{populated:?}"));
    assert_eq!(debug, format!("{empty:?}"));
    assert_eq!(debug, format!("{cloned:?}"));
    for secret in ["sensitive-user-presence", "Some", "None", "user"] {
        assert!(!debug.contains(secret));
    }
}

#[test]
fn placement_clone_and_debug_cover_all_fields_and_presence() {
    use SandboxCreateCpuArchitecture::{Amd64, Arm64};

    let full = LinuxSandboxPlacementOptions {
        spot: Some(true),
        user: Some("private-user"),
        cpu_arch: Some(Amd64),
        cpu_type: Some("private-cpu-type"),
        region: Some("private-region"),
    };
    let cloned = full.clone();
    assert_eq!(cloned.spot, full.spot);
    assert_eq!(cloned.user, full.user);
    assert_eq!(cloned.cpu_arch, full.cpu_arch);
    assert_eq!(cloned.cpu_type, full.cpu_type);
    assert_eq!(cloned.region, full.region);
    let default_debug = format!("{:?}", LinuxSandboxPlacementOptions::default());
    for candidate in [
        full,
        cloned,
        LinuxSandboxPlacementOptions {
            spot: Some(false),
            ..Default::default()
        },
        LinuxSandboxPlacementOptions {
            spot: Some(true),
            ..Default::default()
        },
        LinuxSandboxPlacementOptions {
            cpu_arch: Some(Amd64),
            ..Default::default()
        },
        LinuxSandboxPlacementOptions {
            cpu_arch: Some(Arm64),
            ..Default::default()
        },
        LinuxSandboxPlacementOptions {
            user: Some("private-user"),
            ..Default::default()
        },
        LinuxSandboxPlacementOptions {
            cpu_type: Some("private-cpu-type"),
            ..Default::default()
        },
        LinuxSandboxPlacementOptions {
            region: Some("private-region"),
            ..Default::default()
        },
    ] {
        assert_eq!(format!("{candidate:?}"), default_debug);
    }
    for secret in [
        "private-user",
        "private-cpu-type",
        "private-region",
        "Some",
        "None",
        "true",
        "false",
        "Amd64",
        "Arm64",
    ] {
        assert!(!default_debug.contains(secret));
    }
}

#[tokio::test]
async fn actual_user_body_limit_is_inclusive_and_key_precedes_cap() {
    // Measure the real encoded request, then add single-byte ASCII padding.
    let prefix = "user-cap-雪\"\\\n\0";
    let (result, captured) = timeout(
        WATCH,
        capture(
            None,
            LinuxSandboxCreateOptions::default(),
            placement(Some(prefix)),
            202,
        ),
    )
    .await
    .unwrap();
    assert!(result.is_ok());
    assert!(captured.body.len() < 65_536);
    let mut user = format!("{prefix}{}", "x".repeat(65_536 - captured.body.len()));
    let (result, captured) = timeout(
        WATCH,
        capture(
            None,
            LinuxSandboxCreateOptions::default(),
            placement(Some(&user)),
            202,
        ),
    )
    .await
    .unwrap();
    assert!(result.is_ok());
    assert_eq!(captured.body.len(), 65_536);
    let decoded: Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(decoded["user"].as_str(), Some(user.as_str()));
    user.push('x');
    let (client, listener) = idle_client().await;
    for (key, expected) in [
        (KEY, Error::InvalidConfig),
        (" invalid-secret-key ", Error::InvalidIdempotencyKey),
    ] {
        let error = timeout(
            WATCH,
            client.request_linux_sandbox_create_with_placement(
                None,
                LinuxSandboxCreateOptions::default(),
                placement(Some(&user)),
                key,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, expected);
        assert_safe(&error, &[prefix, "invalid-secret-key", TOKEN, KEY]);
        timeout(WATCH, assert_idle(&listener)).await.unwrap();
    }
}

#[tokio::test]
async fn source_and_name_precede_region_with_user_and_no_traffic() {
    let (client, listener) = idle_client().await;
    let user = "preflight-user-sensitive";
    let bad_region = "region\nsecret";
    for (image, name, expected) in [
        (Some(" \u{2003}"), Some(" "), Error::InvalidCreateSource),
        (None, Some(" \u{2003}"), Error::InvalidConfig),
        (None, None, Error::InvalidRegion),
    ] {
        let error = timeout(
            WATCH,
            client.request_linux_sandbox_create_with_placement(
                image,
                LinuxSandboxCreateOptions {
                    name,
                    ..Default::default()
                },
                LinuxSandboxPlacementOptions {
                    region: Some(bad_region),
                    ..placement(Some(user))
                },
                " invalid-key ",
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, expected);
        assert_safe(&error, &[user, bad_region, "invalid-key", TOKEN]);
        timeout(WATCH, assert_idle(&listener)).await.unwrap();
    }
}

#[tokio::test]
async fn status_error_redacts_user_key_token_and_response_and_does_not_retry() {
    let (client, listener) = idle_client().await;
    let user = "unique-user-secret";
    let key = "unique-key-secret";
    let response_secret = "unique-response-secret";
    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        let end = loop {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&chunk[..n]);
            assert!(bytes.len() < 100_000);
            if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = std::str::from_utf8(&bytes[..end]).unwrap();
        let len: usize = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().unwrap())
            })
            .unwrap();
        while bytes.len() < end + len {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&chunk[..n]);
            assert!(bytes.len() < 100_000);
        }
        let body: Value = serde_json::from_slice(&bytes[end..]).unwrap();
        assert_eq!(body["user"], user);
        let reply = format!("HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_secret}", response_secret.len());
        stream.write_all(reply.as_bytes()).await.unwrap();
    };
    let request = client.request_linux_sandbox_create_with_placement(
        None,
        LinuxSandboxCreateOptions::default(),
        placement(Some(user)),
        key,
    );
    let ((), result) = timeout(WATCH, async { tokio::join!(server, request) })
        .await
        .unwrap();
    let error = result.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 400 });
    assert_safe(&error, &[user, key, TOKEN, response_secret]);
    timeout(WATCH, assert_idle(&listener)).await.unwrap();
}
