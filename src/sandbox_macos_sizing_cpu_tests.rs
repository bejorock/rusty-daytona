use crate::{
    sandbox_macos_create_test_support::{assert_idle, idle_client},
    sandbox_macos_sizing_test_support::capture,
    Error, MacosSandboxCreateOptions, MacosSandboxSizingOptions,
};
use serde_json::{json, Value};
use std::{
    future::{poll_fn, Future},
    task::Poll,
};

// The pinned Python MacosResources.cpu counts physical cores, not a CPU
// capacity promise. Rust's Option<u32> rules out bool, negative and arbitrary
// precision integers at the public type boundary.
#[tokio::test]
async fn omitted_sizing_does_not_invent_cpu_or_other_size_defaults() {
    let (result, captured) = capture(
        "image",
        MacosSandboxCreateOptions::default(),
        MacosSandboxSizingOptions::default(),
        "cpu-key",
    )
    .await;
    assert!(result.is_ok());
    let body: Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body, json!({"image": "image", "wait_seconds": 0}));
    for key in [
        "cores",
        "cpu",
        "cores_max",
        "memory_mib",
        "disk_mib",
        "region_id",
    ] {
        assert!(body.get(key).is_none(), "unexpected {key}");
    }
    assert!(!captured
        .headers
        .lines()
        .any(|line| line.to_ascii_lowercase().starts_with("x-daytona-region:")));
}

#[tokio::test]
async fn physical_core_values_are_exact_decimal_integer_tokens() {
    for cpu in [4_u32, 37, i32::MAX as u32] {
        let (result, captured) = capture(
            "image",
            MacosSandboxCreateOptions::default(),
            MacosSandboxSizingOptions {
                cpu: Some(cpu),
                ..Default::default()
            },
            "cpu-key",
        )
        .await;
        assert!(result.is_ok());
        let body: Value = serde_json::from_slice(&captured.body).unwrap();
        assert_eq!(
            body,
            json!({"image": "image", "wait_seconds": 0, "cores": cpu})
        );
        assert!(body.get("cpu").is_none());
        assert!(body.get("cores_max").is_none());

        // Checking the complete lexical token, not just a JSON numeric value,
        // rejects float notation, exponents, and duplicated cores members.
        let wire = std::str::from_utf8(&captured.body).unwrap();
        let mut occurrences = wire.match_indices("\"cores\":");
        let (offset, prefix) = occurrences.next().expect("missing cores token");
        assert!(occurrences.next().is_none(), "duplicate cores token");
        let tail = &wire[offset + prefix.len()..];
        let end = tail.find([',', '}']).expect("unterminated cores token");
        assert_eq!(&tail[..end], cpu.to_string());
    }
}

#[tokio::test]
async fn invalid_physical_core_counts_fail_locally_before_io() {
    let (client, listener) = idle_client().await;
    for cpu in [0_u32, 3, i32::MAX as u32 + 1, u32::MAX] {
        let mut future = Box::pin(client.request_macos_sandbox_create_with_sizing(
            "image",
            MacosSandboxCreateOptions::default(),
            MacosSandboxSizingOptions {
                cpu: Some(cpu),
                ..Default::default()
            },
            "cpu-key",
        ));
        let result = poll_fn(|cx| match future.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => panic!("invalid core count {cpu} did not fail before I/O"),
        })
        .await;
        assert_eq!(result.unwrap_err(), Error::InvalidConfig);
        assert_idle(&listener).await;
    }
}
