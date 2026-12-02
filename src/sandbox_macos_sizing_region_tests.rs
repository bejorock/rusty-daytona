//! Synthetic region selection evidence only; this does not verify service placement.

use crate::{
    sandbox_macos_create_test_support::{assert_idle, idle_client},
    sandbox_macos_sizing_test_support::capture,
    Error, MacosSandboxCreateOptions, MacosSandboxSizingOptions,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(15);
const KEY: &str = "region-fixture-key";
const TOKEN: &str = "macos-mock-token";

fn sizing(region: Option<&str>) -> MacosSandboxSizingOptions<'_> {
    MacosSandboxSizingOptions {
        region,
        ..Default::default()
    }
}

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn body(headers: &str, bytes: &[u8]) -> Value {
    assert!(headers.starts_with("POST /macos-create/sandboxes/macos HTTP/1.1\r\n"));
    assert_eq!(
        header(headers, "authorization"),
        Some("Bearer macos-mock-token")
    );
    assert_eq!(header(headers, "idempotency-key"), Some(KEY));
    serde_json::from_slice(bytes).unwrap()
}

#[tokio::test]
async fn default_region_sentinels_omit_both_field_and_header() {
    // Python's strip includes U+001C..U+001F, beyond Rust's standard trim.
    for region in [
        None,
        Some(""),
        Some(" \t\n\r"),
        Some("\u{1c}\u{1d}\u{1e}\u{1f}\u{2003}\u{0085}"),
        Some("  lOcAl  "),
        Some("\u{2003}\u{1c}LoCaL\u{1f}\t"),
    ] {
        let (result, captured) = timeout(
            WATCH,
            capture(
                " image ",
                MacosSandboxCreateOptions::default(),
                sizing(region),
                KEY,
            ),
        )
        .await
        .unwrap();
        assert!(result.is_ok());
        assert_eq!(
            body(&captured.headers, &captured.body),
            json!({"image":"image", "wait_seconds":0})
        );
        assert_eq!(header(&captured.headers, "x-daytona-region"), None);
    }
}

#[tokio::test]
async fn selected_regions_are_identical_in_body_and_header_without_a_256_byte_cap() {
    let long_region = format!("{} internal {}", "a".repeat(160), "b".repeat(130));
    assert!(long_region.len() > 256);
    for region in [
        "region A",
        "r:!#$%&'*+-.^_`|~ /?=\"\\z",
        long_region.as_str(),
    ] {
        let (result, captured) = timeout(
            WATCH,
            capture(
                "image",
                MacosSandboxCreateOptions::default(),
                sizing(Some(region)),
                KEY,
            ),
        )
        .await
        .unwrap();
        assert!(result.is_ok());
        assert_eq!(
            body(&captured.headers, &captured.body),
            json!({"image":"image", "wait_seconds":0, "region_id":region})
        );
        assert_eq!(header(&captured.headers, "x-daytona-region"), Some(region));
    }
}

#[tokio::test]
async fn invalid_original_regions_fail_before_io_without_disclosure() {
    let (client, listener) = idle_client().await;
    for region in [
        " secret-region",
        "secret-region ",
        "secret\tregion",
        "secret\nregion",
        "secret\u{1c}region",
        "secret\u{7f}region",
        "secret-région",
        "\u{2003}secret-region",
        "locаl",
    ] {
        let error = timeout(
            WATCH,
            client.request_macos_sandbox_create_with_sizing(
                "image",
                MacosSandboxCreateOptions::default(),
                sizing(Some(region)),
                KEY,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::InvalidRegion);
        let rendered = format!("{error:?} {error}");
        for secret in [region, "secret-region", KEY, TOKEN] {
            assert!(!rendered.contains(secret));
        }
        timeout(WATCH, assert_idle(&listener)).await.unwrap();
    }
}

#[tokio::test]
async fn invalid_region_is_after_disk_and_before_key_and_body() {
    let (client, listener) = idle_client().await;
    let large_image = "x".repeat(65_536);
    for (image, region, disk, key, expected) in [
        (
            "image",
            Some(" bad-region"),
            Some(79.0),
            " bad-key",
            Error::InvalidConfig,
        ),
        (
            "image",
            Some(" bad-region"),
            None,
            " bad-key",
            Error::InvalidRegion,
        ),
        (
            large_image.as_str(),
            Some(" bad-region"),
            None,
            KEY,
            Error::InvalidRegion,
        ),
        (
            large_image.as_str(),
            Some("region A"),
            None,
            " bad-key",
            Error::InvalidIdempotencyKey,
        ),
    ] {
        let error = timeout(
            WATCH,
            client.request_macos_sandbox_create_with_sizing(
                image,
                MacosSandboxCreateOptions::default(),
                MacosSandboxSizingOptions {
                    disk_gib: disk,
                    region,
                    ..Default::default()
                },
                key,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, expected);
        timeout(WATCH, assert_idle(&listener)).await.unwrap();
    }
}

#[tokio::test]
async fn selected_region_contributes_to_inclusive_compact_body_limit() {
    // The baseline includes multibyte UTF-8 and JSON escapes; padding adds one
    // serialized byte per character, independent of object field ordering.
    let image = "雪\"\\image";
    let region = "region A";
    let (result, captured) = timeout(
        WATCH,
        capture(
            image,
            MacosSandboxCreateOptions::default(),
            sizing(Some(region)),
            KEY,
        ),
    )
    .await
    .unwrap();
    assert!(result.is_ok());
    assert_eq!(body(&captured.headers, &captured.body)["region_id"], region);
    let padding = 65_536 - captured.body.len();
    let exact = format!("{image}{}", "x".repeat(padding));
    let (result, captured) = timeout(
        WATCH,
        capture(
            &exact,
            MacosSandboxCreateOptions::default(),
            sizing(Some(region)),
            KEY,
        ),
    )
    .await
    .unwrap();
    assert!(result.is_ok());
    assert_eq!(captured.body.len(), 65_536);
    assert_eq!(body(&captured.headers, &captured.body)["image"], exact);
    assert_eq!(header(&captured.headers, "x-daytona-region"), Some(region));

    let (client, listener) = idle_client().await;
    let oversized = format!("{exact}x");
    let error = timeout(
        WATCH,
        client.request_macos_sandbox_create_with_sizing(
            &oversized,
            MacosSandboxCreateOptions::default(),
            sizing(Some(region)),
            KEY,
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    timeout(WATCH, assert_idle(&listener)).await.unwrap();
}
