//! Outcome classification against synthetic loopback peers; no live resources.
use crate::{
    sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server},
    ContextSandboxBuildOptions, ContextSandboxCreateError, ContextSandboxCreateFailure,
    ContextSandboxCreatePhase, Error, ImageBuilder, WaitImageOptions,
};
use std::{error::Error as StdError, time::Duration};
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(10);
const RECEIPT: &str = "receipt-private-id";
const OTHER: &str = "other-private-id";
const KEY: &str = "idempotency-private-key";
const SERVER_SECRET: &str = "server-private-build-error";

// The ready context plan deliberately avoids a storage upload; the image POST and
// optional settlement GET still traverse the actual SDK HTTP boundary.
async fn outcome(ack: &[u8], terminal: Option<(&str, &str)>) -> ContextSandboxCreateError {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    std::fs::write(&path, "source-private-content").unwrap();
    let builder = ImageBuilder::from_registry("alpine")
        .unwrap()
        .add_local_file(&path, "/input")
        .unwrap();
    let (client, listener) = server().await;
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let operation = client.create_sandbox_from_builder_context(
        &builder,
        &origin,
        ContextSandboxBuildOptions::default(),
        KEY,
        WaitImageOptions::default(),
    );
    let peer = async {
        let (head, _, stream) = read_request(&listener).await;
        assert!(head.starts_with("POST /inline-build/build-contexts HTTP/1.1\r\n"));
        reply(
            stream,
            200,
            "Content-Type: application/json\r\n",
            br#"{"id":"context-private","region_id":"region-private","state":"ready","parts":[]}"#,
        )
        .await;
        let (head, _, stream) = read_request(&listener).await;
        assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
        assert!(!head.to_ascii_lowercase().contains("idempotency-key:"));
        reply(stream, 200, "Content-Type: application/json\r\n", ack).await;
        if let Some((id, status)) = terminal {
            let (head, _, stream) = read_request(&listener).await;
            assert!(head.starts_with("GET /inline-build/images/receipt-private-id HTTP/1.1\r\n"));
            let mut body: serde_json::Value =
                serde_json::from_slice(&image_json(id, status)).unwrap();
            body["error"] = SERVER_SECRET.into();
            reply(
                stream,
                200,
                "Content-Type: application/json\r\n",
                &serde_json::to_vec(&body).unwrap(),
            )
            .await;
        }
    };
    let (result, ()) = timeout(WATCH, async { tokio::join!(operation, peer) })
        .await
        .expect("operation watchdog expired");
    let error = result.expect_err("unexpected sandbox creation");
    // Keep the listener open after return, so a create, poll, retry, or cleanup
    // request is observed instead of being hidden by a closed listener.
    idle(&listener).await;
    error
}

fn assert_redacted(error: &ContextSandboxCreateError) {
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [
            RECEIPT,
            OTHER,
            KEY,
            SERVER_SECRET,
            "sandbox-build-test-token",
            "context-private",
            "region-private",
            "source-private-content",
            "/inline-build",
            "/images",
            "/sandboxes",
        ] {
            assert!(!text.contains(secret), "error leaked {secret}");
        }
    }
}

fn assert_request(error: &ContextSandboxCreateError, phase: ContextSandboxCreatePhase) {
    assert_eq!(error.phase(), phase);
    assert!(matches!(
        error.failure(),
        ContextSandboxCreateFailure::Request(Error::InvalidResponse)
    ));
    let source = error.source().expect("wrapped request has source");
    assert_eq!(
        source.downcast_ref::<Error>(),
        Some(&Error::InvalidResponse)
    );
    assert_redacted(error);
}

#[tokio::test]
async fn terminal_identity_precedes_all_terminal_statuses() {
    for status in ["ready", "failed", "error"] {
        let error = outcome(br#"{"id":"receipt-private-id"}"#, Some((OTHER, status))).await;
        assert_request(&error, ContextSandboxCreatePhase::BuildSettlement);
        assert_eq!(error.expose_image_id(), Some(RECEIPT));
    }
}

#[tokio::test]
async fn matching_failed_and_error_are_typed_and_never_create() {
    for status in ["failed", "error"] {
        let error = outcome(br#"{"id":"receipt-private-id"}"#, Some((RECEIPT, status))).await;
        assert_eq!(error.phase(), ContextSandboxCreatePhase::BuildSettlement);
        assert_eq!(error.expose_image_id(), Some(RECEIPT));
        match status {
            "failed" => assert!(matches!(
                error.failure(),
                ContextSandboxCreateFailure::BuildFailed
            )),
            "error" => assert!(matches!(
                error.failure(),
                ContextSandboxCreateFailure::BuildError
            )),
            _ => unreachable!(),
        }
        assert!(error.source().is_none());
        assert_redacted(&error);
    }
}

#[tokio::test]
async fn malformed_reserved_and_stripped_receipts_are_never_polled() {
    for ack in [
        r#"{}"#,
        r#"{"id":null}"#,
        r#"{"id":""}"#,
        r#"{"id":"."}"#,
        r#"{"id":".."}"#,
        r#"{"id":"search"}"#,
        r#"{"id":" receipt-private-id"}"#,
        r#"{"id":"receipt-private-id\u2003"}"#,
        r#"{"id":"\u001creceipt-private-id"}"#,
        r#"{"id":"receipt-private-id","id":"duplicate"}"#,
        r#"{"id":"receipt-private-id"} trailing"#,
    ] {
        let error = outcome(ack.as_bytes(), None).await;
        assert_request(&error, ContextSandboxCreatePhase::BuildSubmission);
        assert_eq!(error.expose_image_id(), None);
    }
}
