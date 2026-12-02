use crate::{
    sandbox_create_policies_test_support::capture,
    sandbox_placement_test_support::{assert_idle, idle_client},
    Error, LinuxSandboxCreateOptions, LinuxSandboxCreatePolicies, LinuxSandboxPlacementOptions,
    LinuxSandboxResources, SandboxCreateCpuArchitecture, SandboxCreatePort,
    SandboxCreateVolumeMount, SandboxLifecycleAction, SandboxLifecyclePolicyOptions,
    SandboxNetworkPolicyInput, SandboxState,
};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

// Both methods use the same listener, client and key so even Host is comparable.
async fn legacy_pair(image: Option<&str>) -> ((String, Vec<u8>), (String, Vec<u8>)) {
    timeout(Duration::from_secs(10), async {
        let (client, listener) = idle_client().await;
        let server = async {
            let mut requests = Vec::new();
            for _ in 0..2 {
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
                let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
                let len: usize = header(&head, "content-length").unwrap().parse().unwrap();
                while bytes.len() < end + len {
                    let n = stream.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&chunk[..n]);
                    assert!(bytes.len() < 100_000);
                }
                requests.push((head, bytes[end..end + len].to_vec()));
                let body = r#"{"id":"ack","status":"running"}"#;
                let response = format!("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            requests
        };
        let requests = async {
            let options = LinuxSandboxCreateOptions { name: Some("legacy-name"), ..Default::default() };
            let placement = LinuxSandboxPlacementOptions { region: Some("test region"), spot: Some(false), ..Default::default() };
            client.request_linux_sandbox_create_with_placement(image, options.clone(), placement.clone(), "placement mock key").await.unwrap();
            client.request_linux_sandbox_create_with_policies(image, options, placement, Default::default(), "placement mock key").await.unwrap();
        };
        let (mut captures, _) = tokio::join!(server, requests);
        assert_idle(&listener).await;
        let second = captures.pop().unwrap();
        (captures.pop().unwrap(), second)
    }).await.expect("bounded legacy comparison")
}

#[tokio::test]
async fn default_policies_preserve_placement_wire_for_both_image_sources() {
    for image in [None, Some(" registered ")] {
        let (old, new) = legacy_pair(image).await;
        assert_eq!(old, new);
        let body: serde_json::Value = serde_json::from_slice(&new.1).unwrap();
        for key in ["secrets", "lifecycle_policy", "network_policy"] {
            assert!(body.get(key).is_none());
        }
    }
}

// Fixed baseline reconstructed from the pre-policy `Body` and create request in
// .pi-workflow/artifacts/runs/graph-1795933178700-daytona-reviewer-14/transcript.jsonl
// (source lines 52-79 and 125-215 in that record). It is independent of the
// current writer; it was not captured from a pre-policy executable.
#[tokio::test]
async fn legacy_placement_wire_matches_fixed_pre_policy_baseline() {
    let labels = BTreeMap::from([("team".into(), "alpha".into())]);
    let env = BTreeMap::from([("MODE".into(), "test".into())]);
    let ports = [SandboxCreatePort::tcp(8080)];
    let volumes = [SandboxCreateVolumeMount {
        volume_id: "vol-fake",
        mount_path: "/data",
        subpath: Some("dir"),
        read_only: Some(true),
    }];
    for (image, expected) in [
        (
            None,
            r#"{"wait_seconds":0,"name":"job","labels":{"name":"job","team":"alpha"},"env":{"MODE":"test"},"cpu":2.0,"memory_mib":1024,"ports":[{"port":8080,"proto":"tcp"}],"volumes":[{"volume":"vol-fake","mount_path":"/data","subpath":"dir","read_only":true}],"spot":false,"user":"worker","cpu_arch":"arm64","cpu_type":"test-family","region_id":"test-region"}"#,
        ),
        (
            Some(" image "),
            r#"{"wait_seconds":0,"image":"image","name":"job","labels":{"name":"job","team":"alpha"},"env":{"MODE":"test"},"cpu":2.0,"memory_mib":1024,"ports":[{"port":8080,"proto":"tcp"}],"volumes":[{"volume":"vol-fake","mount_path":"/data","subpath":"dir","read_only":true}],"spot":false,"user":"worker","cpu_arch":"arm64","cpu_type":"test-family","region_id":"test-region"}"#,
        ),
    ] {
        let (result, request) = crate::sandbox_placement_test_support::capture(
            image,
            LinuxSandboxCreateOptions {
                name: Some("job"),
                labels: Some(&labels),
                env: Some(&env),
                resources: LinuxSandboxResources {
                    cpu: Some(2.0),
                    memory: Some(1.0),
                    ..Default::default()
                },
                ports: Some(&ports),
                volumes: Some(&volumes),
            },
            LinuxSandboxPlacementOptions {
                spot: Some(false),
                user: Some("worker"),
                cpu_arch: Some(SandboxCreateCpuArchitecture::Arm64),
                cpu_type: Some("test-family"),
                region: Some("test-region"),
            },
            202,
        )
        .await;
        result.unwrap();
        assert_eq!(request.body, expected.as_bytes());
        let mut lines = request.headers.lines();
        assert_eq!(lines.next(), Some("POST /placement/sandboxes HTTP/1.1"));
        let mut actual: Vec<_> = lines.filter(|line| !line.is_empty()).collect();
        actual.sort_unstable();
        let host = header(&request.headers, "host").unwrap();
        let port: u16 = host.strip_prefix("127.0.0.1:").unwrap().parse().unwrap();
        assert_ne!(port, 0);
        let content_length = format!("content-length: {}", expected.len());
        let host_header = format!("host: {host}");
        let version = format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION"));
        let user_agent = format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION"));
        let mut expected_headers = vec![
            "accept: application/json",
            "accept-encoding: identity",
            "authorization: Bearer placement-mock-token",
            "content-type: application/json",
            "idempotency-key: placement mock key",
            "x-daytona-region: test-region",
            "x-daytona-source: sdk-rust",
            &content_length,
            &host_header,
            &version,
            &user_agent,
        ];
        expected_headers.sort_unstable();
        assert_eq!(actual, expected_headers);
    }
}

#[tokio::test]
async fn combined_options_and_policies_send_one_exact_request() {
    let labels = BTreeMap::from([("team".into(), "alpha".into())]);
    let env = BTreeMap::from([("MODE".into(), "test".into())]);
    let ports = [SandboxCreatePort::tcp(8080)];
    let volumes = [SandboxCreateVolumeMount {
        volume_id: "vol-fake",
        mount_path: "/data",
        subpath: Some("dir"),
        read_only: Some(true),
    }];
    let names = ["secret-one", "secret-two"];
    let network = SandboxNetworkPolicyInput {
        block_all: Some(true),
        allow_cidrs: Some(vec!["10.0.0.0/8".into()]),
        allow_domains: Some(Some(vec!["example.test".into()])),
    };
    let (result, request) = capture(
        Some(" image "),
        LinuxSandboxCreateOptions {
            name: Some("job"),
            labels: Some(&labels),
            env: Some(&env),
            resources: LinuxSandboxResources {
                cpu: Some(2.0),
                memory: Some(1.0),
                ..Default::default()
            },
            ports: Some(&ports),
            volumes: Some(&volumes),
        },
        LinuxSandboxPlacementOptions {
            spot: Some(false),
            user: Some("worker"),
            cpu_arch: Some(SandboxCreateCpuArchitecture::Arm64),
            cpu_type: Some("test-family"),
            region: Some("test-region"),
        },
        LinuxSandboxCreatePolicies {
            secrets: Some(&names),
            lifecycle_policy: Some(SandboxLifecyclePolicyOptions {
                timeout_seconds: Some(30),
                on_timeout: Some(SandboxLifecycleAction::Delete),
                idle_expiry_seconds: Some(12),
                on_idle_timeout: Some(SandboxLifecycleAction::Delete),
            }),
            network_policy: Some(Some(&network)),
        },
        202,
    )
    .await;
    let ack = result.unwrap();
    assert_eq!(ack.id, "policy-mock-id");
    assert_eq!(ack.status.as_deref(), Some("running"));
    assert_eq!(ack.state, SandboxState::Started);
    assert!(request
        .headers
        .starts_with("POST /create-policies/sandboxes HTTP/1.1\r\n"));
    for (name, value) in [
        ("authorization", "Bearer policy-mock-token"),
        ("idempotency-key", "policy mock key"),
        ("x-daytona-region", "test-region"),
        ("content-type", "application/json"),
        ("accept", "application/json"),
        ("accept-encoding", "identity"),
        ("x-daytona-source", "sdk-rust"),
    ] {
        assert_eq!(header(&request.headers, name), Some(value));
        assert_eq!(
            request
                .headers
                .lines()
                .filter(|line| line
                    .split_once(':')
                    .is_some_and(|(k, _)| k.eq_ignore_ascii_case(name)))
                .count(),
            1
        );
    }
    assert_eq!(
        header(&request.headers, "x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        header(&request.headers, "user-agent"),
        Some(format!("sdk-rust/{}", env!("CARGO_PKG_VERSION")).as_str())
    );
    assert_eq!(header(&request.headers, "if-match"), None);
    assert_eq!(header(&request.headers, "if-none-match"), None);
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "wait_seconds": 0, "image": "image", "name": "job",
            "labels": {"name": "job", "team": "alpha"}, "env": {"MODE": "test"},
            "cpu": 2.0, "memory_mib": 1024,
            "ports": [{"port": 8080, "proto": "tcp"}],
            "volumes": [{"volume": "vol-fake", "mount_path": "/data", "subpath": "dir", "read_only": true}],
            "spot": false, "user": "worker", "cpu_arch": "arm64", "cpu_type": "test-family", "region_id": "test-region",
            "secrets": ["secret-one", "secret-two"],
            "lifecycle_policy": {"timeout_seconds": 30, "on_timeout": "delete", "idle_expiry_seconds": 12, "on_idle_timeout": "delete"},
            "network_policy": {"block_all": true, "allow_cidrs": ["10.0.0.0/8"], "allow_domains": ["example.test"]}
        })
    );
}

#[tokio::test]
async fn combined_policy_body_limit_is_inclusive_and_rejects_before_io() {
    let network = SandboxNetworkPolicyInput {
        block_all: Some(true),
        ..Default::default()
    };
    let lifecycle = SandboxLifecyclePolicyOptions {
        timeout_seconds: Some(1),
        ..Default::default()
    };
    let base_name = "é\"\\";
    let base_names = [base_name];
    let (result, base) = capture(
        None,
        Default::default(),
        Default::default(),
        LinuxSandboxCreatePolicies {
            secrets: Some(&base_names),
            lifecycle_policy: Some(lifecycle.clone()),
            network_policy: Some(Some(&network)),
        },
        202,
    )
    .await;
    result.unwrap();
    let padding = 65_536 - base.body.len();
    let name = format!("{base_name}{}", "x".repeat(padding));
    let names = [name.as_str()];
    let (result, captured) = capture(
        None,
        Default::default(),
        Default::default(),
        LinuxSandboxCreatePolicies {
            secrets: Some(&names),
            lifecycle_policy: Some(lifecycle.clone()),
            network_policy: Some(Some(&network)),
        },
        202,
    )
    .await;
    result.unwrap();
    assert_eq!(captured.body.len(), 65_536);
    let body: serde_json::Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body["secrets"][0], name);
    assert_eq!(body["lifecycle_policy"]["timeout_seconds"], 1);
    assert_eq!(body["network_policy"]["block_all"], true);
    let too_long = format!("{name}x");
    assert_eq!(captured.body.len() + 1, 65_537);
    let names = [too_long.as_str()];
    let (client, listener) = idle_client().await;
    let result = timeout(
        Duration::from_secs(10),
        client.request_linux_sandbox_create_with_policies(
            None,
            Default::default(),
            Default::default(),
            LinuxSandboxCreatePolicies {
                secrets: Some(&names),
                lifecycle_policy: Some(lifecycle),
                network_policy: Some(Some(&network)),
            },
            "placement mock key",
        ),
    )
    .await
    .unwrap();
    assert_eq!(result.unwrap_err(), Error::InvalidConfig);
    assert_idle(&listener).await;
}

#[tokio::test]
async fn prior_errors_and_policy_debug_remain_redacted() {
    let names = ["sensitive-policy-name"];
    let network = SandboxNetworkPolicyInput {
        block_all: Some(true),
        allow_domains: Some(Some(vec!["sensitive-domain".into()])),
        ..Default::default()
    };
    let populated = LinuxSandboxCreatePolicies {
        secrets: Some(&names),
        lifecycle_policy: Some(SandboxLifecyclePolicyOptions {
            timeout_seconds: Some(37),
            ..Default::default()
        }),
        network_policy: Some(Some(&network)),
    };
    let redacted = format!("{:?}", LinuxSandboxCreatePolicies::default());
    assert_eq!(redacted, format!("{populated:?}"));
    assert_eq!(redacted, format!("{:?}", populated.clone()));
    for sentinel in [
        "sensitive-policy-name",
        "sensitive-domain",
        "37",
        "Some",
        "None",
    ] {
        assert!(!redacted.contains(sentinel));
    }
    let (client, listener) = idle_client().await;
    timeout(Duration::from_secs(10), async {
        for (image, placement, key, expected) in [
            (
                Some("  "),
                LinuxSandboxPlacementOptions::default(),
                "placement mock key",
                Error::InvalidCreateSource,
            ),
            (
                None,
                LinuxSandboxPlacementOptions {
                    region: Some("bad\nregion"),
                    ..Default::default()
                },
                "placement mock key",
                Error::InvalidRegion,
            ),
            (
                None,
                LinuxSandboxPlacementOptions::default(),
                " bad-key",
                Error::InvalidIdempotencyKey,
            ),
        ] {
            let old = client
                .request_linux_sandbox_create_with_placement(
                    image,
                    Default::default(),
                    placement.clone(),
                    key,
                )
                .await
                .unwrap_err();
            let new = client
                .request_linux_sandbox_create_with_policies(
                    image,
                    Default::default(),
                    placement,
                    populated.clone(),
                    key,
                )
                .await
                .unwrap_err();
            assert_eq!(old, expected);
            assert_eq!(new, expected);
            let text = format!("{new:?} {new}");
            for sentinel in [
                "sensitive-policy-name",
                "sensitive-domain",
                "bad-key",
                "placement-mock-token",
            ] {
                assert!(!text.contains(sentinel));
            }
        }
        assert_idle(&listener).await;
    })
    .await
    .expect("bounded legacy validation comparison");
}
