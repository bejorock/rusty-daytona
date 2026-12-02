//! Synthetic disk-sizing comparisons only; no image, model, or capacity lookup.
//!
//! Shared response and transport behavior is covered by the existing macOS create
//! and registered-image create fixtures, not reimplemented here.
use crate::{
    sandbox_macos_create_test_support::{assert_idle, idle_client},
    sandbox_macos_sizing_test_support::capture,
    Error, MacosSandboxCreateOptions, MacosSandboxSizingOptions,
};
use serde_json::{json, Value};
use std::{
    future::{poll_fn, Future},
    task::Poll,
    time::Duration,
};
use tokio::time::timeout;

const IMAGE: &str = "disk-image-sentinel";
const KEY: &str = "disk-key-sentinel";
const WATCH: Duration = Duration::from_secs(10);

#[tokio::test]
async fn disk_omission_and_exact_whole_mib_values_are_sent_without_inferred_sizing() {
    // MiB values are exactly representable as f64 GiB, including the int32 ceiling.
    for (disk_gib, expected) in [
        (None, json!({"image": IMAGE, "wait_seconds": 0})),
        (
            Some(80.0),
            json!({"image": IMAGE, "wait_seconds": 0, "disk_mib": 81920}),
        ),
        (
            Some(81921.0 / 1024.0),
            json!({"image": IMAGE, "wait_seconds": 0, "disk_mib": 81921}),
        ),
        (
            Some(2147483647.0 / 1024.0),
            json!({"image": IMAGE, "wait_seconds": 0, "disk_mib": 2147483647}),
        ),
    ] {
        let (result, request) = timeout(
            WATCH,
            capture(
                IMAGE,
                MacosSandboxCreateOptions::default(),
                MacosSandboxSizingOptions {
                    disk_gib,
                    ..Default::default()
                },
                KEY,
            ),
        )
        .await
        .expect("bounded disk capture");
        result.expect("mock create acknowledgement");
        assert!(request
            .headers
            .starts_with("POST /macos-create/sandboxes/macos HTTP/1.1\r\n"));
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        // Full-object equality also excludes cores, memory_mib, cpu, cores_max,
        // inferred fields and nulls. Capture keeps the listener for follow-ups.
        assert_eq!(body, expected);
    }
}

#[tokio::test]
async fn invalid_disk_values_fail_before_any_connection() {
    let cases = [
        ("one MiB below minimum", 81919.0 / 1024.0),
        ("one MiB above maximum", 2147483648.0 / 1024.0),
        ("fractional MiB", 81920.5 / 1024.0),
        ("NaN", f64::NAN),
        ("positive infinity", f64::INFINITY),
        ("negative infinity", f64::NEG_INFINITY),
        ("negative", -80.0),
        ("positive zero", 0.0),
        ("negative zero", -0.0),
        ("finite multiplication overflow", f64::MAX),
    ];
    let (client, listener) = idle_client().await;
    for (label, disk_gib) in cases {
        timeout(WATCH, async {
            let mut request = Box::pin(client.request_macos_sandbox_create_with_sizing(
                IMAGE,
                MacosSandboxCreateOptions::default(),
                MacosSandboxSizingOptions {
                    disk_gib: Some(disk_gib),
                    ..Default::default()
                },
                KEY,
            ));
            let result = poll_fn(|cx| match request.as_mut().poll(cx) {
                Poll::Ready(result) => Poll::Ready(result),
                Poll::Pending => panic!("{label}: invalid disk did not fail before I/O"),
            })
            .await;
            assert_eq!(result.unwrap_err(), Error::InvalidConfig, "{label}");
            assert_idle(&listener).await;
        })
        .await
        .expect("bounded invalid disk fixture");
    }
}
