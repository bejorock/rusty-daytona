//! Loopback observations of the context-build settlement phase; no live resources.

use crate::{
    sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server},
    ContextSandboxBuildOptions, ContextSandboxCreateError, ContextSandboxCreateFailure,
    ContextSandboxCreatePhase, DaytonaClient, Error, ImageBuilder, SandboxCreateAccepted,
    WaitImageOptions,
};
use std::{fs, time::Duration};
use tokio::{io::AsyncReadExt, net::TcpListener, task::JoinHandle, time::timeout};

const JSON: &str = "Content-Type: application/json\r\n";
const ID: &str = "fixture/image?%";
const PATH: &str = "/inline-build/images/fixture%2Fimage%3F%25";
const WATCH: Duration = Duration::from_secs(10);

fn start(
    client: DaytonaClient,
    origin: String,
    options: WaitImageOptions,
) -> JoinHandle<Result<SandboxCreateAccepted, ContextSandboxCreateError>> {
    tokio::spawn(async move {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input");
        fs::write(&path, b"synthetic context").unwrap();
        let builder = ImageBuilder::from_registry("alpine")
            .unwrap()
            .add_local_file(&path, "/input")
            .unwrap();
        client
            .create_sandbox_from_builder_context(
                &builder,
                &origin,
                ContextSandboxBuildOptions::default(),
                "fixture-key",
                options,
            )
            .await
    })
}

fn options(timeout: Duration, poll_interval: Duration) -> WaitImageOptions {
    WaitImageOptions {
        timeout,
        poll_interval,
    }
}

async fn setup(
    options: WaitImageOptions,
) -> (
    TcpListener,
    JoinHandle<Result<SandboxCreateAccepted, ContextSandboxCreateError>>,
) {
    let (client, listener) = server().await;
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = start(client, origin, options);
    let (head, _, stream) = read_request(&listener).await;
    assert!(head.starts_with("POST /inline-build/build-contexts HTTP/1.1\r\n"));
    reply(
        stream,
        200,
        JSON,
        br#"{"id":"ctx","region_id":"region","state":"ready","parts":[]}"#,
    )
    .await;
    (listener, task)
}

async fn build_request(listener: &TcpListener) -> tokio::net::TcpStream {
    let (head, _, stream) = read_request(listener).await;
    assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
    stream
}

async fn acknowledge(stream: tokio::net::TcpStream) {
    let body = serde_json::json!({"id": ID}).to_string();
    reply(stream, 202, JSON, body.as_bytes()).await;
}

async fn get(listener: &TcpListener) -> tokio::net::TcpStream {
    let (head, body, stream) = read_request(listener).await;
    assert!(head.starts_with(&format!("GET {PATH} HTTP/1.1\r\n")));
    assert!(body.is_empty());
    stream
}

async fn result(
    task: JoinHandle<Result<SandboxCreateAccepted, ContextSandboxCreateError>>,
) -> Result<SandboxCreateAccepted, ContextSandboxCreateError> {
    timeout(WATCH, task)
        .await
        .expect("orchestration watchdog")
        .expect("task panicked")
}

fn assert_timeout(err: &ContextSandboxCreateError) {
    assert_eq!(err.phase(), ContextSandboxCreatePhase::BuildSettlement);
    assert_eq!(err.expose_image_id(), Some(ID));
    assert!(matches!(
        err.failure(),
        ContextSandboxCreateFailure::Request(Error::Timeout)
    ));
}

#[tokio::test]
async fn settlement_budget_begins_after_build_ack() {
    let (listener, task) = setup(options(Duration::from_secs(1), Duration::from_millis(200))).await;
    let stream = build_request(&listener).await;
    // The build POST is observed; withhold its acknowledgement across a longer
    // duration than the whole settlement budget, without expiring build budget.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(!task.is_finished());
    tokio::time::resume();
    acknowledge(stream).await;
    reply(get(&listener).await, 200, JSON, &image_json(ID, "ready")).await;
    let (head, body, stream) = read_request(&listener).await;
    assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["image"], ID);
    assert_eq!(body["wait_seconds"], 0);
    reply(stream, 202, JSON, br#"{"id":"sandbox-fixture"}"#).await;
    assert_eq!(result(task).await.unwrap().id, "sandbox-fixture");
    idle(&listener).await;
}

#[tokio::test]
async fn building_poll_is_completion_spaced_then_ready_creates() {
    let (listener, task) = setup(options(Duration::from_secs(8), Duration::from_secs(1))).await;
    acknowledge(build_request(&listener).await).await;
    let stream = get(&listener).await;
    // A held first GET establishes a causal response-completion boundary.
    assert!(timeout(Duration::from_millis(1200), listener.accept())
        .await
        .is_err());
    reply(stream, 200, JSON, &image_json(ID, "building")).await;
    // This interval is comfortably shorter than the one-second poll delay.
    // No subsequent GET may start before the first response completes + delay.
    assert!(timeout(Duration::from_millis(350), listener.accept())
        .await
        .is_err());
    reply(get(&listener).await, 200, JSON, &image_json(ID, "ready")).await;
    let (head, _, stream) = read_request(&listener).await;
    assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
    reply(stream, 202, JSON, br#"{"id":"sandbox-fixture"}"#).await;
    assert_eq!(result(task).await.unwrap().id, "sandbox-fixture");
    idle(&listener).await;
}

#[tokio::test]
async fn held_settlement_get_times_out_without_create() {
    let (listener, task) = setup(options(Duration::from_secs(1), Duration::from_millis(200))).await;
    acknowledge(build_request(&listener).await).await;
    let stream = get(&listener).await;
    tokio::time::pause();
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_secs(2)).await;
    // Prevent automatic virtual-time advancement; this watchdog uses the real clock.
    let deadline = std::time::Instant::now() + WATCH;
    while !task.is_finished() {
        assert!(std::time::Instant::now() < deadline, "settlement watchdog");
        tokio::task::yield_now().await;
    }
    let err = task.await.expect("task panicked").unwrap_err();
    assert_timeout(&err);
    tokio::time::resume();
    drop(stream);
    idle(&listener).await;
}

#[tokio::test]
async fn cancellation_during_observed_get_never_creates() {
    let (listener, task) = setup(options(Duration::from_secs(3), Duration::from_millis(200))).await;
    acknowledge(build_request(&listener).await).await;
    let mut stream = get(&listener).await;
    assert!(!task.is_finished());
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let mut byte = [0];
    match timeout(WATCH, stream.read(&mut byte))
        .await
        .expect("peer closure watchdog")
    {
        Ok(0) => (),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected EOF or reset, got {other:?}"),
    }
    drop(stream);
    assert!(timeout(Duration::from_millis(450), listener.accept())
        .await
        .is_err());
}
