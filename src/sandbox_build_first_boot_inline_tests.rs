//! Loopback-only evidence for first-boot options on the inline build path.
//! A create acknowledgement does not prove readiness or remote effects.

use std::{collections::BTreeMap, time::Duration};

use crate::{
    sandbox_inline_build_test_support::{image_json, read_request, reply},
    BuildSandboxCreateOptions, DaytonaClient, DaytonaConfig, ImageBuilder,
    LinuxSandboxCreateOptions, LinuxSandboxCreatePolicies, LinuxSandboxPlacementOptions,
    LinuxSandboxResources, SandboxCreateCpuArchitecture, SandboxCreatePort,
    SandboxCreateVolumeMount, SandboxLifecycleAction, SandboxLifecyclePolicyOptions,
    SandboxNetworkPolicyInput, SandboxState, WaitImageOptions,
};
use tokio::{net::TcpListener, time::timeout};

const WATCH: Duration = Duration::from_secs(8);
const JSON: &str = "Content-Type: application/json\r\n";
const ID: &str = "image /one?%雪";
const PATH: &str = "/inline-build/images/image%20%2Fone%3F%25%E9%9B%AA";
const KEY: &str = "create-only-key";
const TOKEN: &str = "synthetic-platform-token";

async fn client_and_listener() -> (DaytonaClient, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(TOKEN.to_owned()),
        api_url: Some(format!(
            "http://{}/inline-build",
            listener.local_addr().unwrap()
        )),
    })
    .unwrap();
    (client, listener)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn platform_headers(head: &str) {
    assert_eq!(
        header(head, "authorization"),
        Some("Bearer synthetic-platform-token")
    );
    assert_eq!(header(head, "accept"), Some("application/json"));
    assert_eq!(header(head, "accept-encoding"), Some("identity"));
    assert_eq!(header(head, "x-daytona-source"), Some("sdk-rust"));
    assert_eq!(
        header(head, "x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
}

#[tokio::test]
async fn inline_first_boot_exact_wire_matches_ordinary_create_after_build_settles() {
    let labels = BTreeMap::from([("team".to_owned(), "label-create-only".to_owned())]);
    let env = BTreeMap::from([("MODE".to_owned(), "env-create-only".to_owned())]);
    let ports = [SandboxCreatePort::tcp(8080)];
    let volumes = [SandboxCreateVolumeMount {
        volume_id: "volume-create-only",
        mount_path: "/fixture-data",
        subpath: Some("fixture-subpath"),
        read_only: Some(true),
    }];
    let secrets = ["secret-create-only"];
    let network = SandboxNetworkPolicyInput {
        block_all: Some(true),
        allow_cidrs: Some(vec!["192.0.2.0/24".to_owned()]),
        allow_domains: Some(Some(vec!["fixture.invalid".to_owned()])),
    };
    let options = BuildSandboxCreateOptions {
        create: LinuxSandboxCreateOptions {
            name: Some("name-create-only"),
            labels: Some(&labels),
            env: Some(&env),
            resources: LinuxSandboxResources {
                cpu: Some(2.0),
                cpu_max: Some(2.5),
                memory: Some(1.0),
                memory_max: Some(2.0),
                disk: Some(3.0),
                disk_max: Some(4.0),
            },
            ports: Some(&ports),
            volumes: Some(&volumes),
        },
        placement: LinuxSandboxPlacementOptions {
            spot: Some(false),
            user: Some("user-create-only"),
            cpu_arch: Some(SandboxCreateCpuArchitecture::Arm64),
            cpu_type: Some("cpu-create-only"),
            region: Some("eu region"),
        },
        policies: LinuxSandboxCreatePolicies {
            secrets: Some(&secrets),
            lifecycle_policy: Some(SandboxLifecyclePolicyOptions {
                timeout_seconds: Some(30),
                on_timeout: Some(SandboxLifecycleAction::Delete),
                idle_expiry_seconds: Some(12),
                on_idle_timeout: Some(SandboxLifecycleAction::Delete),
            }),
            network_policy: Some(Some(&network)),
        },
        idle_expiry_seconds: Some(123),
    };
    let builder = ImageBuilder::from_dockerfile("FROM alpine\nRUN echo fixture-builder\n").unwrap();
    let (client, listener) = client_and_listener().await;
    let (result, build_create_body) = timeout(WATCH, async {
        tokio::join!(
            client.create_sandbox_from_inline_build_with_options(
                &builder,
                options.clone(),
                KEY,
                WaitImageOptions {
                    timeout: Duration::from_secs(3),
                    poll_interval: Duration::from_millis(200),
                },
            ),
            async {
                let (head, body, stream) = read_request(&listener).await;
                assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
                platform_headers(&head);
                assert_eq!(header(&head, "content-type"), Some("application/json"));
                assert_eq!(header(&head, "idempotency-key"), None);
                assert_eq!(header(&head, "x-daytona-region"), None);
                let expected = serde_json::json!({
                    "dockerfile": builder.to_dockerfile(),
                    "region_id": "eu region",
                    "cpu_arch": "arm64",
                    "idle_expiry_seconds": 123,
                });
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                    expected
                );
                // Exact object above excludes all create-only values, including key and policies.
                let receipt = serde_json::json!({"id": ID}).to_string();
                reply(stream, 202, JSON, receipt.as_bytes()).await;
                for status in ["building", "ready"] {
                    let (head, body, stream) = read_request(&listener).await;
                    assert!(head.starts_with(&format!("GET {PATH} HTTP/1.1\r\n")));
                    platform_headers(&head);
                    assert_eq!(header(&head, "idempotency-key"), None);
                    assert_eq!(header(&head, "x-daytona-region"), None);
                    assert!(body.is_empty());
                    reply(stream, 200, JSON, &image_json(ID, status)).await;
                }
                let (head, body, stream) = read_request(&listener).await;
                assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                platform_headers(&head);
                assert_eq!(header(&head, "content-type"), Some("application/json"));
                assert_eq!(header(&head, "idempotency-key"), Some(KEY));
                assert_eq!(header(&head, "x-daytona-region"), Some("eu region"));
                reply(
                    stream,
                    202,
                    JSON,
                    br#"{"id":"sandbox-ack","name":"ack-name","status":"running"}"#,
                )
                .await;
                body
            }
        )
    })
    .await
    .expect("inline orchestration watchdog");
    let accepted = result.unwrap();
    assert_eq!(accepted.id, "sandbox-ack");
    assert_eq!(accepted.name.as_deref(), Some("ack-name"));
    assert_eq!(accepted.status.as_deref(), Some("running"));
    assert_eq!(accepted.state, SandboxState::Started);
    assert!(timeout(Duration::from_millis(450), listener.accept())
        .await
        .is_err());

    // The fixed object also independently checks transformations such as GiB to
    // MiB, name-label injection, explicit false, and zero create wait.
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&build_create_body).unwrap(),
        serde_json::json!({
            "wait_seconds": 0, "image": ID, "name": "name-create-only",
            "labels": {"name": "name-create-only", "team": "label-create-only"},
            "env": {"MODE": "env-create-only"},
            "cpu": 2.0, "cores_max": 2.5, "memory_mib": 1024, "memory_max_mib": 2048,
            "disk_mib": 3072, "disk_max_mib": 4096,
            "ports": [{"port": 8080, "proto": "tcp"}],
            "volumes": [{"volume": "volume-create-only", "mount_path": "/fixture-data", "subpath": "fixture-subpath", "read_only": true}],
            "spot": false, "user": "user-create-only", "cpu_arch": "arm64", "cpu_type": "cpu-create-only", "region_id": "eu region",
            "secrets": ["secret-create-only"],
            "lifecycle_policy": {"timeout_seconds": 30, "on_timeout": "delete", "idle_expiry_seconds": 12, "on_idle_timeout": "delete"},
            "network_policy": {"block_all": true, "allow_cidrs": ["192.0.2.0/24"], "allow_domains": ["fixture.invalid"]}
        })
    );

    // Compare actual bytes, not only JSON semantics, against ordinary create.
    let (ordinary, ordinary_listener) = client_and_listener().await;
    let (result, ordinary_body) = timeout(WATCH, async {
        tokio::join!(
            ordinary.request_linux_sandbox_create_with_policies(
                Some(ID),
                options.create,
                options.placement,
                options.policies,
                KEY,
            ),
            async {
                let (head, body, stream) = read_request(&ordinary_listener).await;
                assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                platform_headers(&head);
                assert_eq!(header(&head, "idempotency-key"), Some(KEY));
                assert_eq!(header(&head, "x-daytona-region"), Some("eu region"));
                reply(stream, 202, JSON, br#"{"id":"ordinary-ack"}"#).await;
                body
            }
        )
    })
    .await
    .expect("ordinary create watchdog");
    assert_eq!(result.unwrap().id, "ordinary-ack");
    assert_eq!(build_create_body, ordinary_body);
    assert!(
        timeout(Duration::from_millis(450), ordinary_listener.accept())
            .await
            .is_err()
    );
}
