//! Loopback-only context orchestration fixtures. An acknowledgement is not a
//! claim about sandbox readiness, policy enforcement, or other remote effects.
use crate::{
    sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server},
    BuildSandboxCreateOptions, ContextSandboxBuildOptions, ImageBuilder, LinuxSandboxCreateOptions,
    LinuxSandboxCreatePolicies, LinuxSandboxPlacementOptions, LinuxSandboxResources,
    SandboxCreateCpuArchitecture, SandboxCreatePort, SandboxCreateVolumeMount,
    SandboxLifecycleAction, SandboxLifecyclePolicyOptions, SandboxNetworkPolicyInput,
    WaitImageOptions,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, time::Duration};
use tokio::{net::TcpListener, time::timeout};

const JSON: &str = "Content-Type: application/json\r\n";
const KEY: &str = "context create key";
const REGION: &str = "caller-region";
const PLAN_REGION: &str = "plan-region";
const IMAGE: &str = "image /雪?%";
const PAYLOAD: &[u8] = b"\0synthetic context payload\xff\n";

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn platform(head: &str, method: &str, path: &str, create_region: Option<&str>, create: bool) {
    assert!(head.starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
    assert_eq!(
        header(head, "authorization"),
        Some("Bearer sandbox-build-test-token")
    );
    assert_eq!(header(head, "accept"), Some("application/json"));
    assert_eq!(header(head, "accept-encoding"), Some("identity"));
    assert_eq!(header(head, "idempotency-key"), create.then_some(KEY));
    assert_eq!(header(head, "x-daytona-region"), create_region);
    if method == "POST" {
        assert_eq!(header(head, "content-type"), Some("application/json"));
    }
}

fn local_builder() -> (tempfile::TempDir, ImageBuilder) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.bin");
    fs::write(&path, PAYLOAD).unwrap();
    let builder = ImageBuilder::from_registry("alpine")
        .unwrap()
        .add_local_file(&path, "/app/")
        .unwrap();
    (dir, builder)
}

fn digest(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Clone, Copy)]
enum Case {
    Rich,
    Empty,
    Omitted,
    Legacy,
}

async fn exercise(case: Case) {
    timeout(Duration::from_secs(20), async {
        let (_dir, builder) = local_builder();
        let packed = builder.pack_local_context().unwrap();
        assert!(packed.windows(PAYLOAD.len()).any(|w| w == PAYLOAD));
        assert!(packed
            .windows(b".daytona-context/1/input.bin".len())
            .any(|w| w == b".daytona-context/1/input.bin"));
        let (client, listener) = server().await;
        // The ready plan has no transfer. Retaining this listener checks that
        // the explicit trusted origin receives no accidental requests either.
        let storage = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", storage.local_addr().unwrap());
        let labels = BTreeMap::from([("team".to_owned(), "raw label 雪".to_owned())]);
        let env = BTreeMap::from([(
            "ENV_SECRET".to_owned(),
            "value \"with newline\"\n".to_owned(),
        )]);
        let empty = BTreeMap::new();
        let ports = [SandboxCreatePort::tcp(8123)];
        let volumes = [SandboxCreateVolumeMount {
            volume_id: " volume ",
            mount_path: " /mnt ",
            subpath: Some(""),
            read_only: Some(false),
        }];
        let secrets = ["secret-name"];
        let network = SandboxNetworkPolicyInput {
            block_all: Some(true),
            allow_cidrs: Some(vec![]),
            allow_domains: Some(None),
        };
        let rich = matches!(case, Case::Rich);
        let empty_case = matches!(case, Case::Empty);
        let selected_region = match case {
            Case::Rich | Case::Legacy => Some(REGION),
            Case::Empty => Some("  LoCaL  "),
            Case::Omitted => None,
        };
        let normalized_region = matches!(case, Case::Rich | Case::Legacy).then_some(REGION);
        let arch = matches!(case, Case::Rich | Case::Legacy)
            .then_some(SandboxCreateCpuArchitecture::Arm64);
        let expiry = matches!(case, Case::Rich | Case::Legacy).then_some(42);
        let options = BuildSandboxCreateOptions {
            create: LinuxSandboxCreateOptions {
                name: rich.then_some("raw sandbox name"),
                labels: if rich {
                    Some(&labels)
                } else if empty_case {
                    Some(&empty)
                } else {
                    None
                },
                env: if rich {
                    Some(&env)
                } else if empty_case {
                    Some(&empty)
                } else {
                    None
                },
                resources: if rich {
                    LinuxSandboxResources {
                        cpu: Some(1.5),
                        memory: Some(0.5),
                        ..Default::default()
                    }
                } else {
                    Default::default()
                },
                ports: if rich {
                    Some(&ports)
                } else if empty_case {
                    Some(&[])
                } else {
                    None
                },
                volumes: if rich {
                    Some(&volumes)
                } else if empty_case {
                    Some(&[])
                } else {
                    None
                },
            },
            placement: LinuxSandboxPlacementOptions {
                spot: (rich || empty_case).then_some(false),
                user: if rich {
                    Some(" raw user ")
                } else if empty_case {
                    Some("")
                } else {
                    None
                },
                cpu_arch: arch,
                cpu_type: if rich {
                    Some(" raw cpu ")
                } else if empty_case {
                    Some("")
                } else {
                    None
                },
                region: selected_region,
            },
            policies: LinuxSandboxCreatePolicies {
                secrets: if rich {
                    Some(&secrets)
                } else if empty_case {
                    Some(&[])
                } else {
                    None
                },
                lifecycle_policy: if rich {
                    Some(SandboxLifecyclePolicyOptions {
                        timeout_seconds: Some(123),
                        on_timeout: Some(SandboxLifecycleAction::Delete),
                        ..Default::default()
                    })
                } else if empty_case {
                    Some(Default::default())
                } else {
                    None
                },
                network_policy: if rich {
                    Some(Some(&network))
                } else if empty_case {
                    Some(None)
                } else {
                    None
                },
            },
            idle_expiry_seconds: expiry,
        };
        let drive = async {
            let (head, body, stream) = read_request(&listener).await;
            platform(&head, "POST", "/inline-build/build-contexts", None, false);
            let mut declaration =
                json!({"dockerfile":"Dockerfile", "bytes":packed.len(), "sha256":digest(&packed)});
            if let Some(region) = normalized_region {
                declaration["region_id"] = json!(region);
            }
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), declaration);
            reply(
                stream,
                200,
                JSON,
                json!({"id":"upload/雪","region_id":PLAN_REGION,"state":"ready","parts":[]})
                    .to_string()
                    .as_bytes(),
            )
            .await;

            let (head, body, stream) = read_request(&listener).await;
            platform(&head, "POST", "/inline-build/images", None, false);
            let mut build = json!({"context_upload_id":"upload/雪", "region_id":PLAN_REGION});
            if arch.is_some() {
                build["cpu_arch"] = json!("arm64");
            }
            if let Some(value) = expiry {
                build["idle_expiry_seconds"] = json!(value);
            }
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), build);
            for forbidden in [
                KEY,
                "raw sandbox name",
                "raw label",
                "ENV_SECRET",
                "secret-name",
                "raw user",
            ] {
                assert!(!String::from_utf8_lossy(&body).contains(forbidden));
                assert!(!head.contains(forbidden));
            }
            reply(
                stream,
                202,
                JSON,
                json!({"id":IMAGE}).to_string().as_bytes(),
            )
            .await;

            let (head, body, stream) = read_request(&listener).await;
            platform(
                &head,
                "GET",
                "/inline-build/images/image%20%2F%E9%9B%AA%3F%25",
                None,
                false,
            );
            assert!(body.is_empty());
            reply(stream, 200, JSON, &image_json(IMAGE, "ready")).await;

            let (head, body, stream) = read_request(&listener).await;
            platform(
                &head,
                "POST",
                "/inline-build/sandboxes",
                normalized_region,
                true,
            );
            let mut expected = json!({"wait_seconds":0,"image":IMAGE});
            if let Some(region) = normalized_region {
                expected["region_id"] = json!(region);
            }
            if arch.is_some() {
                expected["cpu_arch"] = json!("arm64");
            }
            if rich {
                expected["name"] = json!("raw sandbox name");
                expected["labels"] = json!({"name":"raw sandbox name", "team":"raw label 雪"});
                expected["env"] = json!(env);
                expected["cpu"] = json!(1.5);
                expected["memory_mib"] = json!(512);
                expected["ports"] = json!([{"port":8123,"proto":"tcp"}]);
                expected["volumes"] = json!([{"volume":" volume ","mount_path":" /mnt "}]);
                expected["spot"] = json!(false);
                expected["user"] = json!(" raw user ");
                expected["cpu_type"] = json!(" raw cpu ");
                expected["secrets"] = json!(["secret-name"]);
                expected["lifecycle_policy"] = json!({"timeout_seconds":123,"on_timeout":"delete"});
                expected["network_policy"] =
                    json!({"block_all":true,"allow_cidrs":[],"allow_domains":null});
            } else if empty_case {
                expected["ports"] = json!([]);
                expected["volumes"] = json!([]);
                expected["spot"] = json!(false);
                expected["user"] = json!("");
                expected["cpu_type"] = json!("");
                expected["secrets"] = json!([]);
                expected["network_policy"] = Value::Null;
            }
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
            assert!(!String::from_utf8_lossy(&body).contains(PLAN_REGION));
            reply(
                stream,
                202,
                JSON,
                br#"{"id":"accepted","status":"creating"}"#,
            )
            .await;
        };
        let call = async {
            if matches!(case, Case::Legacy) {
                client
                    .create_sandbox_from_builder_context(
                        &builder,
                        &origin,
                        ContextSandboxBuildOptions {
                            region: selected_region,
                            cpu_arch: arch,
                            idle_expiry_seconds: expiry,
                        },
                        KEY,
                        WaitImageOptions::default(),
                    )
                    .await
            } else {
                client
                    .create_sandbox_from_builder_context_with_options(
                        &builder,
                        &origin,
                        options,
                        KEY,
                        WaitImageOptions::default(),
                    )
                    .await
            }
        };
        let (result, ()) = tokio::join!(call, drive);
        let accepted = result.unwrap();
        assert_eq!(accepted.id, "accepted");
        assert_eq!(accepted.status.as_deref(), Some("creating"));
        let ((), ()) = tokio::join!(idle(&listener), idle(&storage));
    })
    .await
    .expect("bounded context fixture");
}

#[tokio::test]
async fn context_create_forwards_rich_inputs_and_caller_placement() {
    exercise(Case::Rich).await;
}

#[tokio::test]
async fn context_create_preserves_empty_null_and_omission() {
    exercise(Case::Empty).await;
    exercise(Case::Omitted).await;
}

#[tokio::test]
async fn legacy_context_wire_remains_unchanged() {
    exercise(Case::Legacy).await;
}
