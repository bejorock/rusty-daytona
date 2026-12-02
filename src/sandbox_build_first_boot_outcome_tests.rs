//! Outcome and late-encoding regressions against loopback peers only.
use crate::{
    sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server},
    BuildSandboxCreateOptions, Error, ImageBuilder, InlineSandboxCreateError,
    InlineSandboxCreateFailure, InlineSandboxCreatePhase, LinuxSandboxCreateOptions,
    WaitImageOptions,
};
use std::{collections::BTreeMap, error::Error as StdError, time::Duration};
use tokio::{net::TcpListener, time::timeout};

const JSON: &str = "Content-Type: application/json\r\n";
const KEY: &str = "private-idempotency-sentinel";
const ID: &str = "private-image-sentinel";
const OTHER: &str = "other-image-sentinel";
const SERVER_SECRET: &str = "private-server-error-sentinel";
const ENV_SECRET: &str = "private-create-only-sentinel";
const WATCH: Duration = Duration::from_secs(15);

fn wait() -> WaitImageOptions {
    WaitImageOptions {
        timeout: Duration::from_secs(3),
        poll_interval: Duration::from_millis(200),
    }
}

fn redacted(error: &(dyn StdError + 'static), secrets: &[&str]) {
    let mut rendered = format!("{error:?} {error}");
    let mut source = error.source();
    while let Some(cause) = source {
        rendered.push_str(&format!(" {cause:?} {cause}"));
        source = cause.source();
    }
    for secret in secrets {
        assert!(!rendered.contains(secret), "error exposed sensitive input");
    }
}

fn assert_inline(error: &InlineSandboxCreateError, id: &str, failure: Error) {
    assert_eq!(error.phase(), InlineSandboxCreatePhase::SandboxSubmission);
    assert!(matches!(error.failure(), InlineSandboxCreateFailure::Request(e) if *e == failure));
    assert_eq!(error.expose_image_id(), Some(id));
    redacted(
        error,
        &[
            id,
            KEY,
            SERVER_SECRET,
            ENV_SECRET,
            "sandbox-build-test-token",
        ],
    );
}

async fn build(listener: &TcpListener, id: &str) {
    let (head, body, stream) = read_request(listener).await;
    assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
    assert!(!head.to_ascii_lowercase().contains("idempotency-key:"));
    assert!(!body
        .windows(ENV_SECRET.len())
        .any(|w| w == ENV_SECRET.as_bytes()));
    reply(
        stream,
        202,
        JSON,
        &serde_json::to_vec(&serde_json::json!({"id": id})).unwrap(),
    )
    .await;
}

async fn settle(listener: &TcpListener, receipt: &str, returned: &str, status: &str) {
    let (head, body, stream) = read_request(listener).await;
    assert_eq!(
        head.lines().next().unwrap(),
        format!("GET /inline-build/images/{receipt} HTTP/1.1")
    );
    assert!(body.is_empty());
    let mut image: serde_json::Value =
        serde_json::from_slice(&image_json(returned, status)).unwrap();
    image["error"] = SERVER_SECRET.into();
    let bytes = serde_json::to_vec(&image).unwrap();
    assert!(bytes.len() <= 65_536);
    reply(stream, 200, JSON, &bytes).await;
}

async fn refuse(listener: &TcpListener, id: &str) {
    let (head, body, stream) = read_request(listener).await;
    assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
    assert!(head
        .to_ascii_lowercase()
        .contains(&format!("idempotency-key: {KEY}\r\n")));
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["image"], id);
    assert_eq!(body["wait_seconds"], 0);
    reply(stream, 403, JSON, SERVER_SECRET.as_bytes()).await;
}

fn large_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(
        "LARGE".into(),
        format!("{ENV_SECRET}{}", "a".repeat(65_000)),
    );
    env
}

fn assert_sizes(id: &str, env: &BTreeMap<String, String>) {
    // Exact compact shape for these defaults. Both these encodings are actual JSON,
    // not character-count estimates; the network observations prove preflight ran.
    let body = |image: &str| {
        serde_json::to_vec(&serde_json::json!({
            "wait_seconds": 0, "image": image, "env": env
        }))
        .unwrap()
        .len()
    };
    assert!(body("x") <= 65_536);
    assert!(body(id) > 65_536);
    assert!(
        serde_json::to_vec(&serde_json::json!({"id": id}))
            .unwrap()
            .len()
            <= 65_536
    );
    assert!(image_json(id, "ready").len() <= 65_536);
}

#[tokio::test]
async fn inline_terminal_mismatch_and_failures_stop_before_create() {
    for (returned, status) in [(OTHER, "failed"), (ID, "failed"), (ID, "error")] {
        let (client, listener) = server().await;
        let builder = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(
                client.create_sandbox_from_inline_build_with_options(
                    &builder,
                    BuildSandboxCreateOptions::default(),
                    KEY,
                    wait()
                ),
                async {
                    build(&listener, ID).await;
                    settle(&listener, ID, returned, status).await;
                }
            )
        })
        .await
        .unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.phase(), InlineSandboxCreatePhase::BuildSettlement);
        assert_eq!(error.expose_image_id(), Some(ID));
        if returned != ID {
            assert!(matches!(
                error.failure(),
                InlineSandboxCreateFailure::Request(Error::InvalidResponse)
            ));
        } else if status == "failed" {
            assert!(matches!(
                error.failure(),
                InlineSandboxCreateFailure::BuildFailed
            ));
        } else {
            assert!(matches!(
                error.failure(),
                InlineSandboxCreateFailure::BuildError
            ));
        }
        redacted(
            &error,
            &[ID, OTHER, KEY, SERVER_SECRET, "sandbox-build-test-token"],
        );
        idle(&listener).await;
    }
}

#[tokio::test]
async fn inline_refusal_preserves_receipt_without_retry() {
    let (client, listener) = server().await;
    let builder = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
    let (result, ()) = timeout(WATCH, async {
        tokio::join!(
            client.create_sandbox_from_inline_build_with_options(
                &builder,
                BuildSandboxCreateOptions::default(),
                KEY,
                wait()
            ),
            async {
                build(&listener, ID).await;
                settle(&listener, ID, ID, "ready").await;
                refuse(&listener, ID).await;
            }
        )
    })
    .await
    .unwrap();
    assert_inline(&result.unwrap_err(), ID, Error::HttpStatus { status: 403 });
    idle(&listener).await;
}

#[tokio::test]
async fn inline_actual_final_body_overflow_never_posts_create() {
    let (client, listener) = server().await;
    let builder = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
    let id = format!("private-image-{}", "i".repeat(1_000));
    let env = large_env();
    assert_sizes(&id, &env);
    let options = BuildSandboxCreateOptions {
        create: LinuxSandboxCreateOptions {
            env: Some(&env),
            ..Default::default()
        },
        ..Default::default()
    };
    let (result, ()) = timeout(WATCH, async {
        tokio::join!(
            client.create_sandbox_from_inline_build_with_options(&builder, options, KEY, wait()),
            async {
                build(&listener, &id).await;
                settle(&listener, &id, &id, "ready").await;
            }
        )
    })
    .await
    .unwrap();
    assert_inline(&result.unwrap_err(), &id, Error::InvalidConfig);
    idle(&listener).await;
}

#[cfg(unix)]
mod context {
    use super::*;
    use crate::{
        ContextSandboxCreateError, ContextSandboxCreateFailure, ContextSandboxCreatePhase,
    };

    fn assert_context(error: &ContextSandboxCreateError, id: &str, failure: Error) {
        assert_eq!(error.phase(), ContextSandboxCreatePhase::SandboxSubmission);
        assert!(
            matches!(error.failure(), ContextSandboxCreateFailure::Request(e) if *e == failure)
        );
        assert_eq!(error.expose_image_id(), Some(id));
        redacted(
            error,
            &[
                id,
                KEY,
                SERVER_SECRET,
                ENV_SECRET,
                "sandbox-build-test-token",
            ],
        );
    }

    async fn plan(listener: &TcpListener) {
        let (head, body, stream) = read_request(listener).await;
        assert!(head.starts_with("POST /inline-build/build-contexts HTTP/1.1\r\n"));
        assert!(!head.to_ascii_lowercase().contains("idempotency-key:"));
        assert!(!body
            .windows(ENV_SECRET.len())
            .any(|w| w == ENV_SECRET.as_bytes()));
        reply(
            stream,
            200,
            JSON,
            br#"{"id":"context","region_id":"plan-region","state":"ready","parts":[]}"#,
        )
        .await;
    }

    #[tokio::test]
    async fn context_refusal_preserves_receipt_without_retry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input");
        std::fs::write(&path, "synthetic").unwrap();
        let builder = ImageBuilder::from_registry("alpine")
            .unwrap()
            .add_local_file(&path, "/input")
            .unwrap();
        let (client, listener) = server().await;
        let storage = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", storage.local_addr().unwrap());
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(
                client.create_sandbox_from_builder_context_with_options(
                    &builder,
                    &origin,
                    BuildSandboxCreateOptions::default(),
                    KEY,
                    wait()
                ),
                async {
                    plan(&listener).await;
                    build(&listener, ID).await;
                    settle(&listener, ID, ID, "ready").await;
                    refuse(&listener, ID).await;
                }
            )
        })
        .await
        .unwrap();
        assert_context(&result.unwrap_err(), ID, Error::HttpStatus { status: 403 });
        tokio::join!(idle(&listener), idle(&storage));
    }

    #[tokio::test]
    async fn context_actual_final_body_overflow_never_posts_create() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input");
        std::fs::write(&path, "synthetic").unwrap();
        let builder = ImageBuilder::from_registry("alpine")
            .unwrap()
            .add_local_file(&path, "/input")
            .unwrap();
        let (client, listener) = server().await;
        let storage = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", storage.local_addr().unwrap());
        let id = format!("private-image-{}", "i".repeat(1_000));
        let env = large_env();
        assert_sizes(&id, &env);
        let options = BuildSandboxCreateOptions {
            create: LinuxSandboxCreateOptions {
                env: Some(&env),
                ..Default::default()
            },
            ..Default::default()
        };
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(
                client.create_sandbox_from_builder_context_with_options(
                    &builder,
                    &origin,
                    options,
                    KEY,
                    wait()
                ),
                async {
                    plan(&listener).await;
                    build(&listener, &id).await;
                    settle(&listener, &id, &id, "ready").await;
                }
            )
        })
        .await
        .unwrap();
        assert_context(&result.unwrap_err(), &id, Error::InvalidConfig);
        tokio::join!(idle(&listener), idle(&storage));
    }
}
