//! Builder-context preflight must finish before packing or network traffic.
use super::*;
use crate::{DaytonaConfig, ImageBuilder};
use std::{fs, time::Duration};
use tokio::{net::TcpListener, time::timeout};

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "synthetic-preflight-key";
const SECRET: &str = "synthetic-local-secret";

async fn fixture() -> (TcpListener, String, String, DaytonaClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let base = format!("{origin}/prefix");
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(base.clone()),
        },
        WATCH,
        65_536,
    )
    .unwrap();
    (listener, origin, base, client)
}

fn replaced_source() -> (tempfile::TempDir, ImageBuilder) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(SECRET);
    fs::write(&path, b"original-secret-content").unwrap();
    let builder = ImageBuilder::from_dockerfile("FROM alpine")
        .unwrap()
        .add_local_file(&path, "/secret-destination")
        .unwrap();
    // Retain the declared inode so that the replacement cannot reuse it.
    fs::rename(&path, root.path().join("retained-original")).unwrap();
    fs::write(&path, b"replacement-secret-content").unwrap();
    assert_eq!(builder.pack_local_context().unwrap_err(), Error::Transport);
    (root, builder)
}

async fn no_traffic(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err(),
        "unexpected platform connection"
    );
}

fn assert_redacted(error: &Error, origin: &str, base: &str) {
    for text in [format!("{error:?}"), format!("{error}")] {
        for secret in [
            KEY,
            SECRET,
            "secret-content",
            "secret-destination",
            origin,
            base,
        ] {
            assert!(!text.contains(secret), "error leaked sensitive input");
        }
    }
}

#[tokio::test]
async fn no_local_sources_precede_bad_options_and_origin() {
    timeout(WATCH, async {
        let (listener, origin, base, client) = fixture().await;
        let builder = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
        let error = client
            .request_image_build_from_builder_context(
                &builder,
                "not an origin",
                ImageBuildOptions {
                    name: Some(" \u{1c}"),
                    region: Some(" bad"),
                    idle_expiry_seconds: Some(0),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidCreateSource);
        assert_redacted(&error, &origin, &base);
        no_traffic(&listener).await;
    })
    .await
    .expect("outer watchdog expired");
}

#[tokio::test]
async fn invalid_options_and_origin_precede_a_real_pack_failure() {
    timeout(WATCH, async {
        let (_root, builder) = replaced_source();
        let (listener, origin, base, client) = fixture().await;
        // Each case has a broken source and later invalid fields; distinct error
        // variants establish ordering where possible, with the direct pack
        // assertion above ruling out an accidentally successful pack.
        let cases = [
            (
                ImageBuildOptions {
                    name: Some(" \u{1c}"),
                    region: Some(" bad"),
                    idle_expiry_seconds: Some(0),
                    ..Default::default()
                },
                "not an origin",
                Error::InvalidConfig,
            ),
            (
                ImageBuildOptions {
                    name: Some("valid"),
                    region: Some(" bad"),
                    idle_expiry_seconds: Some(0),
                    ..Default::default()
                },
                "not an origin",
                Error::InvalidRegion,
            ),
            (
                ImageBuildOptions {
                    name: Some("valid"),
                    idle_expiry_seconds: Some(0),
                    ..Default::default()
                },
                "not an origin",
                Error::InvalidConfig,
            ),
            (
                ImageBuildOptions {
                    name: Some("valid"),
                    idle_expiry_seconds: Some(1),
                    ..Default::default()
                },
                "not an origin",
                Error::InvalidConfig,
            ),
            (
                ImageBuildOptions {
                    name: Some(" \u{1c}"),
                    ..Default::default()
                },
                origin.as_str(),
                Error::InvalidConfig,
            ),
            (
                ImageBuildOptions {
                    name: Some("valid"),
                    idle_expiry_seconds: Some(1),
                    ..Default::default()
                },
                origin.as_str(),
                Error::InvalidConfig,
            ),
            (
                ImageBuildOptions::default(),
                "not an origin",
                Error::InvalidConfig,
            ),
        ];
        for (options, trusted, expected) in cases {
            let error = client
                .request_image_build_from_builder_context(&builder, trusted, options)
                .await
                .unwrap_err();
            assert_eq!(error, expected);
            assert_redacted(&error, &origin, &base);
        }
        for expiry in [-2, 0, 9_007_199_254_740_992, i64::MAX] {
            let error = client
                .request_image_build_from_builder_context(
                    &builder,
                    &origin,
                    ImageBuildOptions {
                        idle_expiry_seconds: Some(expiry),
                        ..Default::default()
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(error, Error::InvalidConfig);
            assert_redacted(&error, &origin, &base);
        }
        // With all preflight values valid the underlying pack error survives.
        let error = client
            .request_image_build_from_builder_context(&builder, &origin, Default::default())
            .await
            .unwrap_err();
        assert_eq!(error, Error::Transport);
        assert_redacted(&error, &origin, &base);
        no_traffic(&listener).await;
    })
    .await
    .expect("outer watchdog expired");
}

#[tokio::test]
async fn invariant_body_caps_and_origin_are_checked_before_pack() {
    timeout(WATCH, async {
        let (_root, builder) = replaced_source();
        let (listener, origin, base, client) = fixture().await;
        let huge_region = "r".repeat(66_000);
        let huge_name = "name-secret-\"\\".repeat(8_000);
        let cases = [
            // Fixed Dockerfile prevents a large Dockerfile declaration, but a
            // printable region can independently overflow that body.
            (
                ImageBuildOptions {
                    region: Some(&huge_region),
                    ..Default::default()
                },
                origin.as_str(),
                Error::ResponseTooLarge,
            ),
            (
                ImageBuildOptions {
                    name: Some(&huge_name),
                    ..Default::default()
                },
                origin.as_str(),
                Error::ResponseTooLarge,
            ),
            // Invalid origin wins over both otherwise oversized bodies.
            (
                ImageBuildOptions {
                    region: Some(&huge_region),
                    name: Some(&huge_name),
                    ..Default::default()
                },
                "not an origin",
                Error::InvalidConfig,
            ),
        ];
        for (options, trusted, expected) in cases {
            let error = client
                .request_image_build_from_builder_context(&builder, trusted, options)
                .await
                .unwrap_err();
            assert_eq!(error, expected);
            assert_redacted(&error, &origin, &base);
            assert!(!format!("{error:?} {error}").contains("name-secret"));
        }
        no_traffic(&listener).await;
    })
    .await
    .expect("outer watchdog expired");
}
