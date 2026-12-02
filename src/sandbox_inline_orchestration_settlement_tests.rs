//! Offline wire observations of the build-settlement portion of orchestration.
//! These fixtures establish neither remote effects nor timer origin.

use crate::{
    sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server},
    DaytonaClient, Error, ImageBuilder, InlineSandboxBuildOptions, InlineSandboxCreateError,
    InlineSandboxCreateFailure, InlineSandboxCreatePhase, WaitImageOptions,
};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::TcpListener,
    task::JoinHandle,
    time::{timeout, Instant},
};

const JSON: &str = "Content-Type: application/json\r\n";
const ID: &str = "fixture/image?%";
const PATH: &str = "/inline-build/images/fixture%2Fimage%3F%25";
const WATCH: Duration = Duration::from_secs(4);

fn wait(timeout: Duration, poll_interval: Duration) -> WaitImageOptions {
    WaitImageOptions {
        timeout,
        poll_interval,
    }
}

fn start(
    client: DaytonaClient,
    options: WaitImageOptions,
) -> JoinHandle<Result<crate::SandboxCreateAccepted, InlineSandboxCreateError>> {
    tokio::spawn(async move {
        let builder = ImageBuilder::from_dockerfile("FROM alpine\n").unwrap();
        client
            .create_sandbox_from_inline_build(
                &builder,
                InlineSandboxBuildOptions::default(),
                "fixture-key",
                options,
            )
            .await
    })
}

async fn build_request(listener: &TcpListener) -> tokio::net::TcpStream {
    let (head, _, stream) = read_request(listener).await;
    assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
    stream
}

async fn acknowledge_build(stream: tokio::net::TcpStream) {
    let body = serde_json::json!({"id": ID}).to_string();
    reply(stream, 202, JSON, body.as_bytes()).await;
}

async fn get_request(listener: &TcpListener) -> tokio::net::TcpStream {
    let (head, body, stream) = read_request(listener).await;
    assert!(head.starts_with(&format!("GET {PATH} HTTP/1.1\r\n")));
    assert!(body.is_empty());
    stream
}

async fn result(
    task: JoinHandle<Result<crate::SandboxCreateAccepted, InlineSandboxCreateError>>,
) -> Result<crate::SandboxCreateAccepted, InlineSandboxCreateError> {
    timeout(WATCH, task)
        .await
        .expect("orchestration watchdog")
        .expect("task panicked")
}

fn settlement_request(err: &InlineSandboxCreateError, expected: Error) {
    assert_eq!(err.phase(), InlineSandboxCreatePhase::BuildSettlement);
    assert_eq!(err.expose_image_id(), Some(ID));
    assert!(
        matches!(err.failure(), InlineSandboxCreateFailure::Request(actual) if *actual == expected)
    );
}

#[tokio::test]
async fn settlement_budget_starts_after_observed_build_acknowledgement() {
    let (client, listener) = server().await;
    let task = start(
        client,
        wait(Duration::from_secs(1), Duration::from_millis(200)),
    );
    let stream = build_request(&listener).await;
    // The build is on the wire, and the peer deliberately withholds its entire
    // acknowledgement. No deadline should have been started for settlement.
    tokio::time::pause();
    let before = Instant::now();
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(Instant::now() - before, Duration::from_secs(2));
    assert!(!task.is_finished());
    tokio::time::resume();
    acknowledge_build(stream).await;
    let stream = get_request(&listener).await;
    reply(stream, 200, JSON, &image_json(ID, "ready")).await;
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
async fn stalled_get_expires_without_create_or_retry() {
    let (client, listener) = server().await;
    let task = start(
        client,
        wait(Duration::from_secs(1), Duration::from_millis(200)),
    );
    acknowledge_build(build_request(&listener).await).await;
    let stream = get_request(&listener).await;
    // The GET is observed and the peer retains the socket without responding.
    tokio::time::pause();
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_secs(2)).await;
    // Keep virtual time frozen. A real-clock watchdog and repeated yields
    // prevent Tokio from auto-advancing the separate five-second HTTP timer.
    let deadline = std::time::Instant::now() + WATCH;
    while !task.is_finished() {
        assert!(std::time::Instant::now() < deadline, "settlement watchdog");
        tokio::task::yield_now().await;
    }
    let err = task.await.expect("task panicked").unwrap_err();
    settlement_request(&err, Error::Timeout);
    tokio::time::resume();
    drop(stream);
    idle(&listener).await;
}

#[tokio::test]
async fn dropping_during_observed_get_closes_peer_without_followup() {
    let (client, listener) = server().await;
    let task = start(
        client,
        wait(Duration::from_secs(3), Duration::from_millis(200)),
    );
    acknowledge_build(build_request(&listener).await).await;
    let mut stream = get_request(&listener).await;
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

#[tokio::test]
async fn unexpected_final_status_is_rejected_at_classification_seam() {
    let (_client, listener) = server().await;
    let err = crate::sandbox_inline_orchestration::validate_settled_image(ID, ID, "future-status")
        .unwrap_err();
    settlement_request(&err, Error::InvalidResponse);
    idle(&listener).await;
}

#[tokio::test]
async fn observed_sleep_expires_at_deadline_without_another_request() {
    let (mut client, listener) = server().await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    client.wait_sleep_observer = Some(tx);
    let task = start(client, wait(Duration::from_secs(1), Duration::from_secs(2)));
    acknowledge_build(build_request(&listener).await).await;
    let stream = get_request(&listener).await;
    reply(stream, 200, JSON, &image_json(ID, "building")).await;
    let _sleep_start = timeout(WATCH, rx.recv())
        .await
        .unwrap()
        .expect("sleep observer closed");
    tokio::time::pause();
    assert!(!task.is_finished());
    // The real waiter entered its sleep; exceed its overall budget explicitly.
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    settlement_request(&result(task).await.unwrap_err(), Error::Timeout);
    idle(&listener).await;
}

#[tokio::test]
async fn subsequent_poll_is_completion_spaced_and_nonterminal_id_is_not_authority() {
    let (mut client, listener) = server().await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    client.wait_sleep_observer = Some(tx);
    let task = start(
        client,
        wait(Duration::from_secs(3), Duration::from_millis(500)),
    );
    acknowledge_build(build_request(&listener).await).await;
    let stream = get_request(&listener).await;
    reply(stream, 200, JSON, &image_json("other-image", "building")).await;
    let sleep_start = timeout(WATCH, rx.recv())
        .await
        .unwrap()
        .expect("sleep observer closed");
    tokio::time::pause();
    let early = sleep_start + Duration::from_millis(499);
    let now = Instant::now();
    assert!(now < early, "test stalled before clock control");
    tokio::time::advance(early - now).await;
    assert!(!task.is_finished());
    // Check the actual listener while time is frozen; the yield arm prevents
    // the runtime from auto-advancing a timer to the next polling instant.
    tokio::select! { biased;
        accepted = listener.accept() => panic!("unexpected early connection: {:?}", accepted.map(|(_, a)| a)),
        _ = tokio::task::yield_now() => {}
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::time::resume();
    let stream = get_request(&listener).await;
    assert!(Instant::now() >= sleep_start + Duration::from_millis(500));
    reply(stream, 200, JSON, &image_json(ID, "ready")).await;
    let (head, _, stream) = read_request(&listener).await;
    assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
    reply(stream, 202, JSON, br#"{"id":"sandbox-fixture"}"#).await;
    assert_eq!(result(task).await.unwrap().id, "sandbox-fixture");
    idle(&listener).await;
}

#[tokio::test]
async fn server_timeout_and_malformed_get_are_settlement_errors_without_create() {
    for (status, body, expected) in [
        (
            408,
            b"secret-server-body".as_slice(),
            Error::HttpStatus { status: 408 },
        ),
        (
            200,
            b"not-json secret-server-body".as_slice(),
            Error::InvalidResponse,
        ),
    ] {
        let (client, listener) = server().await;
        let task = start(
            client,
            wait(Duration::from_secs(3), Duration::from_millis(200)),
        );
        acknowledge_build(build_request(&listener).await).await;
        let stream = get_request(&listener).await;
        reply(stream, status, JSON, body).await;
        let err = result(task).await.unwrap_err();
        settlement_request(&err, expected);
        for text in [format!("{err:?}"), format!("{err}")] {
            assert!(!text.contains(ID));
            assert!(!text.contains("secret-server-body"));
        }
        idle(&listener).await;
    }
}

#[tokio::test]
async fn terminal_projection_at_exact_deadline_loses_to_timeout() {
    let (mut client, listener) = server().await;
    let reached = Arc::new(AtomicBool::new(false));
    client.image_projection_observer = Some(crate::snapshots::SnapshotProjectionObserver {
        deadline: Arc::new(Mutex::new(None)),
        before_deadline: Duration::ZERO,
        reached: reached.clone(),
    });
    let task = start(
        client,
        wait(Duration::from_secs(3), Duration::from_millis(200)),
    );
    acknowledge_build(build_request(&listener).await).await;
    let stream = get_request(&listener).await;
    reply(stream, 200, JSON, &image_json(ID, "ready")).await;
    let err = result(task).await.unwrap_err();
    assert!(reached.load(Ordering::SeqCst));
    settlement_request(&err, Error::Timeout);
    tokio::time::resume();
    idle(&listener).await;
}
