//! First-poll preflight of the public build-to-sandbox methods; loopback only.
use crate::{
    sandbox_inline_build_test_support::{idle, server},
    BuildSandboxCreateOptions, DaytonaClient, Error, ImageBuilder, InlineSandboxCreateError,
    InlineSandboxCreateFailure, InlineSandboxCreatePhase, LinuxSandboxCreateOptions,
    LinuxSandboxCreatePolicies, LinuxSandboxPlacementOptions, LinuxSandboxResources,
    SandboxCreateVolumeMount, SandboxLifecyclePolicyOptions, SandboxNetworkPolicyInput,
    WaitImageOptions,
};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "synthetic-key-secret";
const ORIGIN: &str = "not an origin synthetic-origin-secret";

fn inline_error(error: &InlineSandboxCreateError, expected: Error) {
    assert_eq!(error.phase(), InlineSandboxCreatePhase::Preflight);
    assert!(
        matches!(error.failure(), InlineSandboxCreateFailure::Request(actual) if *actual == expected)
    );
    assert_eq!(error.expose_image_id(), None);
    let source = std::error::Error::source(error).unwrap();
    for rendered in [
        format!("{error:?}"),
        format!("{error}"),
        format!("{source:?}"),
        format!("{source}"),
    ] {
        for secret in [
            KEY,
            ORIGIN,
            "synthetic-value-secret",
            "sandbox-build-test-token",
        ] {
            assert!(!rendered.contains(secret));
        }
    }
}

#[cfg(unix)]
fn context_error(error: &crate::ContextSandboxCreateError, expected: Error) {
    use crate::{ContextSandboxCreateFailure, ContextSandboxCreatePhase};
    assert_eq!(error.phase(), ContextSandboxCreatePhase::Preflight);
    assert!(
        matches!(error.failure(), ContextSandboxCreateFailure::Request(actual) if *actual == expected)
    );
    assert_eq!(error.expose_image_id(), None);
    let source = std::error::Error::source(error).unwrap();
    for rendered in [
        format!("{error:?}"),
        format!("{error}"),
        format!("{source:?}"),
        format!("{source}"),
    ] {
        for secret in [
            KEY,
            ORIGIN,
            "synthetic-value-secret",
            "sandbox-build-test-token",
        ] {
            assert!(!rendered.contains(secret));
        }
    }
}

#[cfg(unix)]
fn local_builder() -> (tempfile::TempDir, ImageBuilder) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("source");
    std::fs::write(&path, b"original").unwrap();
    let builder = ImageBuilder::from_dockerfile("FROM alpine")
        .unwrap()
        .add_local_file(&path, "/destination")
        .unwrap();
    // Preserve the inode and replace the declared source: actual packing fails.
    std::fs::rename(&path, root.path().join("original")).unwrap();
    std::fs::write(&path, b"replacement").unwrap();
    assert_eq!(builder.pack_local_context().unwrap_err(), Error::Transport);
    (root, builder)
}

async fn check_options(
    client: &DaytonaClient,
    inline: &ImageBuilder,
    options: BuildSandboxCreateOptions<'_>,
    key: &str,
    expected: Error,
) {
    let error = timeout(
        WATCH,
        client.create_sandbox_from_inline_build_with_options(
            inline,
            options.clone(),
            key,
            WaitImageOptions::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    inline_error(&error, expected.clone());
    #[cfg(unix)]
    {
        let (_root, local) = local_builder();
        let error = timeout(
            WATCH,
            client.create_sandbox_from_builder_context_with_options(
                &local,
                ORIGIN,
                options,
                key,
                WaitImageOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        context_error(&error, expected);
    }
}

#[tokio::test]
async fn wait_and_source_precede_create_validation() {
    let (client, listener) = server().await;
    let registry = ImageBuilder::from_registry("synthetic-value-secret").unwrap();
    let nonlocal = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
    let options = BuildSandboxCreateOptions {
        placement: LinuxSandboxPlacementOptions {
            region: Some(" bad"),
            ..Default::default()
        },
        idle_expiry_seconds: Some(0),
        ..Default::default()
    };
    let wait = WaitImageOptions {
        timeout: Duration::ZERO,
        ..Default::default()
    };
    let future = client.create_sandbox_from_inline_build_with_options(
        &registry,
        options.clone(),
        " bad",
        wait,
    );
    idle(&listener).await;
    inline_error(
        &timeout(WATCH, future).await.unwrap().unwrap_err(),
        Error::InvalidWaitOptions,
    );
    inline_error(
        &timeout(
            WATCH,
            client.create_sandbox_from_inline_build_with_options(
                &registry,
                options.clone(),
                " bad",
                WaitImageOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::InvalidCreateSource,
    );
    #[cfg(unix)]
    {
        let error = timeout(
            WATCH,
            client.create_sandbox_from_builder_context_with_options(
                &nonlocal,
                ORIGIN,
                options.clone(),
                " bad",
                wait,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        context_error(&error, Error::InvalidWaitOptions);
        let error = timeout(
            WATCH,
            client.create_sandbox_from_builder_context_with_options(
                &nonlocal,
                ORIGIN,
                options.clone(),
                " bad",
                WaitImageOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        context_error(&error, Error::InvalidCreateSource);
        let (_root, local) = local_builder();
        let error = timeout(
            WATCH,
            client.create_sandbox_from_inline_build_with_options(
                &local,
                options,
                " bad",
                WaitImageOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        inline_error(&error, Error::InvalidCreateSource);
    }
    #[cfg(not(unix))]
    let _ = nonlocal;
    idle(&listener).await;
}

#[tokio::test]
async fn create_validators_and_order_run_before_image_and_pack() {
    let (client, listener) = server().await;
    let inline = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
    let mut labels = BTreeMap::new();
    labels.insert("name".to_owned(), "synthetic-value-secret".to_owned());
    let mounts = [SandboxCreateVolumeMount {
        volume_id: " ",
        mount_path: "/mnt",
        subpath: None,
        read_only: None,
    }];
    let policy = SandboxNetworkPolicyInput {
        block_all: Some(false),
        allow_domains: Some(Some(vec!["synthetic-value-secret".into()])),
        ..Default::default()
    };
    let cases = [
        BuildSandboxCreateOptions {
            create: LinuxSandboxCreateOptions {
                resources: LinuxSandboxResources {
                    cpu: Some(0.0),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        },
        BuildSandboxCreateOptions {
            create: LinuxSandboxCreateOptions {
                volumes: Some(&mounts),
                ..Default::default()
            },
            ..Default::default()
        },
        BuildSandboxCreateOptions {
            create: LinuxSandboxCreateOptions {
                name: Some("different"),
                labels: Some(&labels),
                ..Default::default()
            },
            ..Default::default()
        },
        BuildSandboxCreateOptions {
            policies: LinuxSandboxCreatePolicies {
                lifecycle_policy: Some(SandboxLifecyclePolicyOptions {
                    timeout_seconds: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        },
        BuildSandboxCreateOptions {
            policies: LinuxSandboxCreatePolicies {
                network_policy: Some(Some(&policy)),
                ..Default::default()
            },
            ..Default::default()
        },
    ];
    for options in cases {
        // Invalid config must beat the distinct invalid key and image expiry.
        let options = BuildSandboxCreateOptions {
            idle_expiry_seconds: Some(0),
            ..options
        };
        check_options(&client, &inline, options, " bad", Error::InvalidConfig).await;
    }
    for region in [" bad", "bad ", "bad\tregion", "région"] {
        let options = BuildSandboxCreateOptions {
            placement: LinuxSandboxPlacementOptions {
                region: Some(region),
                ..Default::default()
            },
            idle_expiry_seconds: Some(0),
            ..Default::default()
        };
        check_options(&client, &inline, options, " bad", Error::InvalidRegion).await;
    }
    for key in ["", " padded", "padded ", "bad\tkey", "é"] {
        let options = BuildSandboxCreateOptions {
            idle_expiry_seconds: Some(0),
            ..Default::default()
        };
        check_options(&client, &inline, options, key, Error::InvalidIdempotencyKey).await;
    }
    for expiry in [-2, 0, 9_007_199_254_740_992, i64::MAX] {
        let options = BuildSandboxCreateOptions {
            idle_expiry_seconds: Some(expiry),
            ..Default::default()
        };
        check_options(&client, &inline, options, KEY, Error::InvalidConfig).await;
    }
    idle(&listener).await;
}

#[tokio::test]
async fn escaped_placeholder_cap_and_redacted_options() {
    let (client, listener) = server().await;
    let inline = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
    let mut env = BTreeMap::new();
    // The input itself is below the cap; JSON escaping makes the real body exceed it.
    env.insert("synthetic-value-secret".into(), "\"".repeat(33_000));
    let options = BuildSandboxCreateOptions {
        create: LinuxSandboxCreateOptions {
            env: Some(&env),
            ..Default::default()
        },
        placement: LinuxSandboxPlacementOptions {
            region: Some("synthetic-value-secret"),
            ..Default::default()
        },
        idle_expiry_seconds: Some(42),
        ..Default::default()
    };
    let debug = format!("{options:?}");
    assert!(!debug.contains("synthetic-value-secret"));
    assert!(!debug.contains("42"));
    assert_eq!(debug, format!("{:?}", BuildSandboxCreateOptions::default()));
    check_options(
        &client,
        &inline,
        options.clone(),
        " bad",
        Error::InvalidIdempotencyKey,
    )
    .await;
    check_options(&client, &inline, options, KEY, Error::InvalidConfig).await;
    idle(&listener).await;
}

#[cfg(unix)]
#[tokio::test]
async fn valid_create_and_expiry_boundaries_reach_origin_and_broken_pack() {
    use crate::{ContextSandboxCreateFailure, ContextSandboxCreatePhase};
    let (client, listener) = server().await;
    let (_root, local) = local_builder();
    for expiry in [None, Some(-1), Some(1), Some(9_007_199_254_740_991)] {
        let options = BuildSandboxCreateOptions {
            idle_expiry_seconds: expiry,
            ..Default::default()
        };
        let error = timeout(
            WATCH,
            client.create_sandbox_from_builder_context_with_options(
                &local,
                ORIGIN,
                options,
                KEY,
                WaitImageOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.phase(), ContextSandboxCreatePhase::BuildSubmission);
        assert!(matches!(
            error.failure(),
            ContextSandboxCreateFailure::Request(Error::InvalidConfig)
        ));
        assert_eq!(error.expose_image_id(), None);
    }
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let error = timeout(
        WATCH,
        client.create_sandbox_from_builder_context_with_options(
            &local,
            &origin,
            BuildSandboxCreateOptions::default(),
            KEY,
            WaitImageOptions::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error.phase(), ContextSandboxCreatePhase::BuildSubmission);
    assert!(matches!(
        error.failure(),
        ContextSandboxCreateFailure::Request(Error::Transport)
    ));
    assert_eq!(error.expose_image_id(), None);
    idle(&listener).await;
}
