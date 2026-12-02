//! Synthetic observations of the explicit build, image-read, and create phases.
//! These tests do not establish provenance, readiness, placement, or replay safety.

use crate::{
    sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server},
    DaytonaClient, Error, ImageBuilder, ImageSummary, InlineSandboxBuildAccepted,
    InlineSandboxBuildOptions, SandboxCreateCpuArchitecture,
};
use std::time::Duration;
use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "caller-key with interior space";
const JSON: &str = "Content-Type: application/json\r\n";

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn builder() -> ImageBuilder {
    ImageBuilder::from_dockerfile("FROM alpine\nRUN echo fixture").unwrap()
}

async fn build(
    client: &DaytonaClient,
    listener: &TcpListener,
    id: &str,
    region: Option<&str>,
    arch: Option<SandboxCreateCpuArchitecture>,
) -> InlineSandboxBuildAccepted {
    let builder = builder();
    let response = serde_json::json!({"id": id}).to_string();
    let (accepted, ()) = timeout(WATCH, async {
        tokio::join!(
            client.request_inline_sandbox_build(
                &builder,
                InlineSandboxBuildOptions {
                    region,
                    cpu_arch: arch,
                    idle_expiry_seconds: Some(123),
                },
                KEY,
            ),
            async {
                let (head, body, stream) = read_request(listener).await;
                assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
                assert_eq!(header(&head, "authorization"), Some("Bearer sandbox-build-test-token"));
                assert_eq!(header(&head, "accept"), Some("application/json"));
                assert_eq!(header(&head, "accept-encoding"), Some("identity"));
                assert_eq!(header(&head, "content-type"), Some("application/json"));
                assert_eq!(header(&head, "idempotency-key"), None);
                assert_eq!(header(&head, "x-daytona-region"), None);
                let mut expected = serde_json::json!({"dockerfile": builder.to_dockerfile(), "idle_expiry_seconds": 123});
                if let Some(region) = region {
                    expected["region_id"] = region.into();
                }
                if let Some(arch) = arch {
                    expected["cpu_arch"] = serde_json::to_value(arch).unwrap();
                }
                assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap(), expected);
                let mut exact = format!("{{\"dockerfile\":{}", serde_json::to_string(&builder.to_dockerfile()).unwrap());
                if let Some(region) = region {
                    exact.push_str(&format!(",\"region_id\":{}", serde_json::to_string(region).unwrap()));
                }
                if let Some(arch) = arch {
                    exact.push_str(&format!(",\"cpu_arch\":{}", serde_json::to_string(&arch).unwrap()));
                }
                exact.push_str(",\"idle_expiry_seconds\":123}");
                assert_eq!(body, exact.as_bytes());
                assert!(builder.to_dockerfile().ends_with('\n'));
                reply(stream, 202, JSON, response.as_bytes()).await;
            }
        )
    }).await.unwrap();
    let accepted = accepted.unwrap();
    assert_eq!(accepted.expose_image_id(), id);
    timeout(WATCH, idle(listener)).await.unwrap();
    accepted
}

async fn observe(
    client: &DaytonaClient,
    listener: &TcpListener,
    query: &str,
    id: &str,
    status: &str,
    path: &str,
) -> ImageSummary {
    let body = image_json(id, status);
    let (result, ()) = timeout(WATCH, async {
        tokio::join!(client.get_image(query), async {
            let (head, request_body, stream) = read_request(listener).await;
            assert!(head.starts_with(&format!("GET /inline-build/images/{path} HTTP/1.1\r\n")));
            assert!(request_body.is_empty());
            assert_eq!(
                header(&head, "authorization"),
                Some("Bearer sandbox-build-test-token")
            );
            reply(stream, 200, JSON, &body).await;
        })
    })
    .await
    .unwrap();
    let observation = result.unwrap();
    assert_eq!(observation.expose_id(), id);
    assert_eq!(observation.expose_status(), status);
    timeout(WATCH, idle(listener)).await.unwrap();
    observation
}

#[tokio::test]
async fn explicit_three_phases_preserve_id_key_region_and_architecture() {
    for (arch, arch_wire) in [
        (SandboxCreateCpuArchitecture::Amd64, "amd64"),
        (SandboxCreateCpuArchitecture::Arm64, "arm64"),
    ] {
        let (client, listener) = server().await;
        let id = "image /one?%";
        let region = "eu region";
        let receipt = build(&client, &listener, id, Some(region), Some(arch)).await;
        assert_eq!(
            format!("{receipt:?}"),
            "InlineSandboxBuildAccepted([REDACTED])"
        );
        let ready = observe(&client, &listener, id, id, "ready", "image%20%2Fone%3F%25").await;
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(receipt.request_sandbox_create(&ready), async {
                let (head, body, stream) = read_request(&listener).await;
                assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                assert_eq!(
                    header(&head, "authorization"),
                    Some("Bearer sandbox-build-test-token")
                );
                assert_eq!(header(&head, "idempotency-key"), Some(KEY));
                assert_eq!(header(&head, "x-daytona-region"), Some(region));
                assert_eq!(header(&head, "content-type"), Some("application/json"));
                let expected = format!(
                    "{{\"image\":{},\"wait_seconds\":0,\"region_id\":{},\"cpu_arch\":{}}}",
                    serde_json::to_string(id).unwrap(),
                    serde_json::to_string(region).unwrap(),
                    serde_json::to_string(arch_wire).unwrap(),
                );
                assert_eq!(body, expected.as_bytes());
                reply(
                    stream,
                    202,
                    JSON,
                    br#"{"id":"sandbox-created","status":"creating"}"#,
                )
                .await;
            })
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap().id, "sandbox-created");
        timeout(WATCH, idle(&listener)).await.unwrap();
    }
}

#[tokio::test]
async fn exact_id_and_exact_ready_are_required_before_io() {
    let (client, listener) = server().await;
    let receipt = build(&client, &listener, "the-image", None, None).await;
    for (id, status) in [
        ("different", "ready"),
        ("the-image", "building"),
        ("the-image", "failed"),
        ("the-image", "error"),
        ("the-image", "Ready"),
        ("the-image", "READY"),
    ] {
        let observation = observe(&client, &listener, id, id, status, id).await;
        assert_eq!(
            receipt
                .request_sandbox_create(&observation)
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
        timeout(WATCH, idle(&listener)).await.unwrap();
    }
}

#[tokio::test]
async fn create_status_and_lost_ack_have_no_implicit_followup() {
    for mode in [0, 1, 2, 3] {
        let (client, listener) = server().await;
        let receipt = build(&client, &listener, "image", None, None).await;
        let ready = observe(&client, &listener, "image", "image", "ready", "image").await;
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(receipt.request_sandbox_create(&ready), async {
                let (head, _, stream) = read_request(&listener).await;
                assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                match mode {
                    0 => reply(stream, 403, JSON, b"not json").await,
                    1 => reply(stream, 202, JSON, b"not json").await,
                    2 => reply(stream, 302, "Location: /inline-build/sandboxes\r\n", b"").await,
                    _ => drop(stream),
                }
            })
        })
        .await
        .unwrap();
        match mode {
            0 => assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 403 }),
            1 => assert_eq!(result.unwrap_err(), Error::InvalidResponse),
            2 => assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 302 }),
            _ => assert!(result.is_err()),
        }
        timeout(WATCH, idle(&listener)).await.unwrap();
    }
}

#[tokio::test]
async fn cancellation_after_create_post_closes_connection_without_cleanup() {
    let (client, listener) = server().await;
    let receipt = build(&client, &listener, "image", None, None).await;
    let ready = observe(&client, &listener, "image", "image", "ready", "image").await;
    let mut pending = Box::pin(receipt.request_sandbox_create(&ready));
    let (head, _, mut stream) = timeout(WATCH, async {
        tokio::select! {
            request = read_request(&listener) => request,
            result = &mut pending => panic!("create completed before its request was observed: {result:?}"),
        }
    }).await.unwrap();
    assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
    drop(pending);
    let mut byte = [0];
    assert_eq!(
        timeout(WATCH, stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    drop(stream);
    timeout(WATCH, idle(&listener)).await.unwrap();
}

#[tokio::test]
async fn separate_create_body_limit_inclusive_after_successful_build_and_observation() {
    for target in [65_536, 65_537] {
        let (client, listener) = server().await;
        let region = "r".repeat(30_000);
        let overhead = serde_json::to_vec(
            &serde_json::json!({"image":"", "wait_seconds":0, "region_id":region}),
        )
        .unwrap()
        .len();
        let id = "i".repeat(target - overhead);
        assert!(image_json(&id, "ready").len() < 65_536);
        let receipt = build(&client, &listener, &id, Some(&region), None).await;
        // An alias is intentionally used only to keep the synthetic GET request line small;
        // the returned summary is caller-supplied observation, not proof of provenance.
        let ready = observe(&client, &listener, "alias", &id, "ready", "alias").await;
        if target == 65_537 {
            assert_eq!(
                receipt.request_sandbox_create(&ready).await.unwrap_err(),
                Error::InvalidConfig
            );
            timeout(WATCH, idle(&listener)).await.unwrap();
        } else {
            let (result, ()) = timeout(WATCH, async {
                tokio::join!(receipt.request_sandbox_create(&ready), async {
                    let (head, body, stream) = read_request(&listener).await;
                    assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                    assert_eq!(body.len(), 65_536);
                    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(
                        value,
                        serde_json::json!({"image":id, "wait_seconds":0, "region_id":region})
                    );
                    assert_eq!(header(&head, "idempotency-key"), Some(KEY));
                    assert_eq!(header(&head, "x-daytona-region"), Some(region.as_str()));
                    reply(stream, 202, JSON, br#"{"id":"created"}"#).await;
                })
            })
            .await
            .unwrap();
            assert_eq!(result.unwrap().id, "created");
            timeout(WATCH, idle(&listener)).await.unwrap();
        }
    }
}

#[tokio::test]
async fn receipt_uses_original_client_and_distinct_key_not_observation_client() {
    let (client_a, listener_a) = server().await;
    let (client_b, listener_b) = server().await;
    let builder = builder();
    let (receipt_a, receipt_b, ()) = timeout(WATCH, async {
        tokio::join!(
            client_a.request_inline_sandbox_build(&builder, Default::default(), "key-a"),
            client_b.request_inline_sandbox_build(&builder, Default::default(), "key-b"),
            async {
                let (_, _, a) = read_request(&listener_a).await;
                let (_, _, b) = read_request(&listener_b).await;
                reply(a, 202, JSON, br#"{"id":"same-image"}"#).await;
                reply(b, 202, JSON, br#"{"id":"same-image"}"#).await;
            }
        )
    })
    .await
    .unwrap();
    let receipt_a = receipt_a.unwrap();
    let receipt_b = receipt_b.unwrap();
    timeout(WATCH, idle(&listener_a)).await.unwrap();
    timeout(WATCH, idle(&listener_b)).await.unwrap();
    let ready = observe(
        &client_b,
        &listener_b,
        "same-image",
        "same-image",
        "ready",
        "same-image",
    )
    .await;
    // Deliberately use B's observation for A: the guard checks fields, not provenance.
    for (receipt, listener, expected_key) in [
        (&receipt_a, &listener_a, "key-a"),
        (&receipt_b, &listener_b, "key-b"),
    ] {
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(receipt.request_sandbox_create(&ready), async {
                let (head, body, stream) = read_request(listener).await;
                assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
                assert_eq!(header(&head, "idempotency-key"), Some(expected_key));
                assert_eq!(header(&head, "x-daytona-region"), None);
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                    serde_json::json!({"image":"same-image", "wait_seconds":0})
                );
                reply(stream, 202, JSON, br#"{"id":"created"}"#).await;
            })
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap().id, "created");
    }
    timeout(WATCH, idle(&listener_a)).await.unwrap();
    timeout(WATCH, idle(&listener_b)).await.unwrap();
}

#[tokio::test]
async fn create_inherited_timeout_is_not_a_retry_or_cleanup() {
    let (client, listener) = server().await;
    let receipt = build(&client, &listener, "image", None, None).await;
    let ready = observe(&client, &listener, "image", "image", "ready", "image").await;
    let (result, ()) = timeout(Duration::from_secs(9), async {
        tokio::join!(receipt.request_sandbox_create(&ready), async {
            let (head, _, mut stream) = read_request(&listener).await;
            assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
            let mut byte = [0];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
        })
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err(), Error::Timeout);
    timeout(WATCH, idle(&listener)).await.unwrap();
}
