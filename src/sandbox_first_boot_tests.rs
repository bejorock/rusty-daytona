use super::*;
use crate::DaytonaConfig;
use std::time::Duration;
use tokio::{net::TcpListener, time::timeout};

#[tokio::test]
async fn source_name_and_options_precede_key_without_traffic() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("mock".into()),
            api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
        },
        Duration::from_secs(2),
        65_536,
    )
    .unwrap();
    let labels = BTreeMap::from([("".to_owned(), "sensitive".to_owned())]);
    let options = LinuxSandboxCreateOptions {
        name: Some(" \u{2003}"),
        labels: Some(&labels),
        resources: LinuxSandboxResources {
            cpu: Some(-1.0),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        client
            .request_linux_sandbox_create_with_options(Some("  "), options.clone(), " bad ")
            .await
            .unwrap_err(),
        Error::InvalidCreateSource
    );
    assert_eq!(
        client
            .request_linux_sandbox_create_with_options(None, options, " bad ")
            .await
            .unwrap_err(),
        Error::InvalidConfig
    );
    let error = client
        .request_linux_sandbox_create_with_options(
            None,
            LinuxSandboxCreateOptions::default(),
            " bad ",
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidIdempotencyKey);
    assert!(!format!("{error:?} {error}").contains("bad"));
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn preflight_trace_distinguishes_competing_invalid_stages() {
    use std::{cell::RefCell, future::poll_fn, task::Poll};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("mock".into()),
            api_url: Some(format!("http://{}", listener.local_addr().unwrap())),
        },
        Duration::from_secs(2),
        65_536,
    )
    .unwrap();
    let bad_ports = [SandboxCreatePort::tcp(0)];
    let bad_volumes = [SandboxCreateVolumeMount {
        volume_id: "",
        mount_path: "/data",
        subpath: None,
        read_only: None,
    }];
    let bad_labels = BTreeMap::from([("".to_owned(), "x".to_owned())]);
    let stages = [
        "source",
        "name",
        "region",
        "resources",
        "ports",
        "volumes",
        "labels",
        "key",
        "cap",
    ];
    for stop in 0..stages.len() {
        let huge = "x".repeat(70_000);
        let env = BTreeMap::from([("huge".to_owned(), huge)]);
        let options = LinuxSandboxCreateOptions {
            name: (stop <= 1).then_some(" "),
            resources: LinuxSandboxResources {
                cpu: (stop <= 3).then_some(0.0),
                ..Default::default()
            },
            ports: (stop <= 4).then_some(&bad_ports),
            volumes: (stop <= 5).then_some(&bad_volumes),
            labels: (stop <= 6).then_some(&bad_labels),
            env: Some(&env),
        };
        let image = (stop == 0).then_some(" ");
        let key = if stop <= 7 { " bad " } else { "valid" };
        let (result, trace) = PREFLIGHT_TRACE
            .scope(RefCell::new(Vec::new()), async {
                let result = timeout(
                    Duration::from_secs(2),
                    client.request_linux_sandbox_create_with_placement(
                        image,
                        options,
                        LinuxSandboxPlacementOptions {
                            region: (stop <= 2).then_some(" bad-region "),
                            user: Some("selected-user"),
                            ..Default::default()
                        },
                        key,
                    ),
                )
                .await
                .unwrap();
                let trace = PREFLIGHT_TRACE.with(|trace| trace.borrow().clone());
                (result, trace)
            })
            .await;
        let expected = match stop {
            0 => Error::InvalidCreateSource,
            2 => Error::InvalidRegion,
            7 => Error::InvalidIdempotencyKey,
            _ => Error::InvalidConfig,
        };
        assert_eq!(result.unwrap_err(), expected);
        assert_eq!(trace, stages[..=stop]);
        poll_fn(|cx| match listener.poll_accept(cx) {
            Poll::Pending => Poll::Ready(()),
            Poll::Ready(other) => panic!("unexpected connection: {other:?}"),
        })
        .await;
    }
}

#[tokio::test]
async fn policy_preflight_order_distinguishes_colliding_errors() {
    use std::cell::RefCell;
    let (client, listener) = crate::sandbox_placement_test_support::idle_client().await;
    let labels = BTreeMap::from([("".to_string(), "bad".to_string())]);
    let ports = [SandboxCreatePort::tcp(0)];
    let volumes = [SandboxCreateVolumeMount {
        volume_id: "",
        mount_path: "/data",
        subpath: None,
        read_only: None,
    }];
    let secrets = [""];
    let network = SandboxNetworkPolicyInput {
        block_all: Some(false),
        allow_domains: Some(Some(vec![])),
        ..Default::default()
    };
    let stages = [
        "source",
        "lifecycle",
        "name",
        "region",
        "resources",
        "ports",
        "volumes",
        "secrets",
        "labels",
        "network_policy",
        "key",
        "cap",
    ];
    for stop in 0..stages.len() {
        let env = BTreeMap::from([("large".to_owned(), "x".repeat(70_000))]);
        let options = LinuxSandboxCreateOptions {
            name: (stop <= 2).then_some(" "),
            resources: LinuxSandboxResources {
                cpu: (stop <= 4).then_some(0.0),
                ..Default::default()
            },
            ports: (stop <= 5).then_some(&ports),
            volumes: (stop <= 6).then_some(&volumes),
            labels: (stop <= 8).then_some(&labels),
            env: Some(&env),
        };
        let valid_secrets: &[&str] = &[];
        let valid_network = SandboxNetworkPolicyInput::default();
        let policies = LinuxSandboxCreatePolicies {
            lifecycle_policy: Some(SandboxLifecyclePolicyOptions {
                timeout_seconds: (stop <= 1).then_some(0),
                ..Default::default()
            }),
            secrets: Some(if stop <= 7 { &secrets } else { valid_secrets }),
            network_policy: Some(Some(if stop <= 9 { &network } else { &valid_network })),
        };
        let (result, trace) = PREFLIGHT_TRACE
            .scope(RefCell::new(Vec::new()), async {
                let result = timeout(
                    Duration::from_secs(2),
                    client.request_linux_sandbox_create_with_policies(
                        (stop == 0).then_some(" "),
                        options,
                        LinuxSandboxPlacementOptions {
                            region: (stop <= 3).then_some(" bad-region "),
                            ..Default::default()
                        },
                        policies,
                        if stop <= 10 { " bad " } else { "valid" },
                    ),
                )
                .await
                .unwrap();
                (result, PREFLIGHT_TRACE.with(|trace| trace.borrow().clone()))
            })
            .await;
        let expected = match stop {
            0 => Error::InvalidCreateSource,
            3 => Error::InvalidRegion,
            10 => Error::InvalidIdempotencyKey,
            _ => Error::InvalidConfig,
        };
        assert_eq!(result.unwrap_err(), expected);
        assert_eq!(trace, stages[..=stop]);
        crate::sandbox_placement_test_support::assert_idle(&listener).await;
    }
}

#[tokio::test]
async fn explicit_null_network_skips_object_trace_but_empty_supplied_stages_remain() {
    use std::cell::RefCell;
    let (client, listener) = crate::sandbox_placement_test_support::idle_client().await;
    let (result, trace) = PREFLIGHT_TRACE
        .scope(RefCell::new(Vec::new()), async {
            let result = timeout(
                Duration::from_secs(2),
                client.request_linux_sandbox_create_with_policies(
                    None,
                    Default::default(),
                    Default::default(),
                    LinuxSandboxCreatePolicies {
                        lifecycle_policy: Some(Default::default()),
                        secrets: Some(&[]),
                        network_policy: Some(None),
                    },
                    " bad ",
                ),
            )
            .await
            .unwrap();
            (result, PREFLIGHT_TRACE.with(|trace| trace.borrow().clone()))
        })
        .await;
    assert_eq!(result.unwrap_err(), Error::InvalidIdempotencyKey);
    assert_eq!(
        trace,
        [
            "source",
            "lifecycle",
            "name",
            "region",
            "resources",
            "ports",
            "volumes",
            "secrets",
            "labels",
            "key"
        ]
    );
    crate::sandbox_placement_test_support::assert_idle(&listener).await;
}
