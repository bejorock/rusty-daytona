//! Public first-poll precedence for the local-context create composition.
use crate::{
    ContextSandboxBuildOptions, ContextSandboxCreateError, ContextSandboxCreateFailure,
    ContextSandboxCreatePhase, DaytonaClient, DaytonaConfig, Error, ImageBuilder,
    SandboxCreateCpuArchitecture, WaitImageOptions,
};
use std::{fs, time::Duration};
use tokio::{net::TcpListener, time::timeout};

const WATCH: Duration = Duration::from_secs(5);
const TOKEN: &str = "synthetic-platform-secret";
const KEY: &str = "synthetic-idempotency-secret";
const SOURCE: &str = "synthetic-source-secret";
const BAD_ORIGIN: &str = "not an origin synthetic-origin-secret";

async fn fixture() -> (TcpListener, String, DaytonaClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(TOKEN.into()),
            api_url: Some(format!("{origin}/synthetic-route-secret")),
        },
        WATCH,
        65_536,
    )
    .unwrap();
    (listener, origin, client)
}

fn replaced_source() -> (tempfile::TempDir, ImageBuilder) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(SOURCE);
    fs::write(&path, b"original-sensitive-content").unwrap();
    let builder = ImageBuilder::from_dockerfile("FROM alpine")
        .unwrap()
        .add_local_file(&path, "/synthetic-destination-secret")
        .unwrap();
    // Keep the declared inode alive so its replacement cannot reuse it.
    fs::rename(&path, root.path().join("retained-original")).unwrap();
    fs::write(&path, b"replacement-sensitive-content").unwrap();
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

fn assert_error(
    error: &ContextSandboxCreateError,
    phase: ContextSandboxCreatePhase,
    expected: Error,
    origin: &str,
) {
    assert_eq!(error.phase(), phase);
    assert!(
        matches!(error.failure(), ContextSandboxCreateFailure::Request(actual) if *actual == expected)
    );
    assert_eq!(error.expose_image_id(), None);
    let source = std::error::Error::source(error).expect("request errors have a source");
    for text in [
        format!("{error:?}"),
        format!("{error}"),
        format!("{source:?}"),
        format!("{source}"),
    ] {
        for secret in [
            TOKEN,
            KEY,
            SOURCE,
            BAD_ORIGIN,
            origin,
            "synthetic-route-secret",
            "synthetic-destination-secret",
            "sensitive-content",
        ] {
            assert!(!text.contains(secret), "error leaked sensitive input");
        }
    }
}

#[tokio::test]
async fn wait_then_local_source_then_key_are_ordered_on_first_poll() {
    timeout(WATCH, async {
        let (listener, origin, client) = fixture().await;
        let bare = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
        let bad = ContextSandboxBuildOptions {
            region: Some(" bad"),
            idle_expiry_seconds: Some(0),
            ..Default::default()
        };
        let invalid_wait = WaitImageOptions {
            timeout: Duration::ZERO,
            ..Default::default()
        };
        let future = client.create_sandbox_from_builder_context(
            &bare,
            BAD_ORIGIN,
            bad.clone(),
            " bad",
            invalid_wait,
        );
        // Constructing the future alone must not contact the platform.
        no_traffic(&listener).await;
        let error = future.await.unwrap_err();
        assert_error(
            &error,
            ContextSandboxCreatePhase::Preflight,
            Error::InvalidWaitOptions,
            &origin,
        );
        let error = client
            .create_sandbox_from_builder_context(
                &bare,
                BAD_ORIGIN,
                bad,
                " bad",
                WaitImageOptions::default(),
            )
            .await
            .unwrap_err();
        assert_error(
            &error,
            ContextSandboxCreatePhase::Preflight,
            Error::InvalidCreateSource,
            &origin,
        );
        no_traffic(&listener).await;
    })
    .await
    .expect("outer watchdog expired");
}

#[tokio::test]
async fn key_region_expiry_and_actual_encoded_body_precede_origin_and_pack() {
    timeout(WATCH, async {
        let (_root, builder) = replaced_source();
        let (listener, origin, client) = fixture().await;
        for key in ["", " padded", "padded ", "tab\tkey", "nonascii-é"] {
            let error = client
                .create_sandbox_from_builder_context(
                    &builder,
                    BAD_ORIGIN,
                    ContextSandboxBuildOptions {
                        region: Some(" bad"),
                        idle_expiry_seconds: Some(0),
                        ..Default::default()
                    },
                    key,
                    WaitImageOptions::default(),
                )
                .await
                .unwrap_err();
            assert_error(
                &error,
                ContextSandboxCreatePhase::Preflight,
                Error::InvalidIdempotencyKey,
                &origin,
            );
        }
        for region in [" bad", "bad ", "bad\tregion", "région"] {
            let error = client
                .create_sandbox_from_builder_context(
                    &builder,
                    BAD_ORIGIN,
                    ContextSandboxBuildOptions {
                        region: Some(region),
                        idle_expiry_seconds: Some(0),
                        ..Default::default()
                    },
                    KEY,
                    WaitImageOptions::default(),
                )
                .await
                .unwrap_err();
            assert_error(
                &error,
                ContextSandboxCreatePhase::Preflight,
                Error::InvalidRegion,
                &origin,
            );
        }
        for expiry in [-2, 0, 9_007_199_254_740_992, i64::MAX] {
            let error = client
                .create_sandbox_from_builder_context(
                    &builder,
                    BAD_ORIGIN,
                    ContextSandboxBuildOptions {
                        idle_expiry_seconds: Some(expiry),
                        ..Default::default()
                    },
                    KEY,
                    WaitImageOptions::default(),
                )
                .await
                .unwrap_err();
            assert_error(
                &error,
                ContextSandboxCreatePhase::Preflight,
                Error::InvalidConfig,
                &origin,
            );
        }
        // Each quote doubles in JSON: the raw valid header is below the body
        // limit but the actual encoded minimum create body exceeds it.
        let region = "\"".repeat(33_000);
        let error = client
            .create_sandbox_from_builder_context(
                &builder,
                BAD_ORIGIN,
                ContextSandboxBuildOptions {
                    region: Some(&region),
                    cpu_arch: Some(SandboxCreateCpuArchitecture::Arm64),
                    ..Default::default()
                },
                KEY,
                WaitImageOptions::default(),
            )
            .await
            .unwrap_err();
        assert_error(
            &error,
            ContextSandboxCreatePhase::Preflight,
            Error::InvalidConfig,
            &origin,
        );
        no_traffic(&listener).await;
    })
    .await
    .expect("outer watchdog expired");
}

#[tokio::test]
async fn valid_preflight_reaches_origin_validation_or_real_pack_failure() {
    timeout(WATCH, async {
        let (_root, builder) = replaced_source();
        let (listener, origin, client) = fixture().await;
        // Valid expiry boundaries and Python-strip local/blank regions all
        // reach the driver's invalid-origin check, before the broken source.
        for expiry in [None, Some(-1), Some(1), Some(9_007_199_254_740_991)] {
            for region in [
                None,
                Some(" \u{1c}"),
                Some(" LoCaL "),
                Some("region-secret"),
            ] {
                let options = ContextSandboxBuildOptions {
                    region,
                    cpu_arch: Some(SandboxCreateCpuArchitecture::Amd64),
                    idle_expiry_seconds: expiry,
                };
                let debug = format!("{options:?}");
                assert!(!debug.contains("region-secret"));
                assert!(!debug.contains("Amd64"));
                assert!(!debug.contains("9007199254740991"));
                let error = client
                    .create_sandbox_from_builder_context(
                        &builder,
                        BAD_ORIGIN,
                        options,
                        KEY,
                        WaitImageOptions::default(),
                    )
                    .await
                    .unwrap_err();
                assert_error(
                    &error,
                    ContextSandboxCreatePhase::BuildSubmission,
                    Error::InvalidConfig,
                    &origin,
                );
            }
        }
        let error = client
            .create_sandbox_from_builder_context(
                &builder,
                &origin,
                ContextSandboxBuildOptions::default(),
                KEY,
                WaitImageOptions::default(),
            )
            .await
            .unwrap_err();
        assert_error(
            &error,
            ContextSandboxCreatePhase::BuildSubmission,
            Error::Transport,
            &origin,
        );
        no_traffic(&listener).await;
    })
    .await
    .expect("outer watchdog expired");
}
