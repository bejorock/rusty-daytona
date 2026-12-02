//! Recorded local sources must never be sent through either inline submission path.

use crate::{
    sandbox_inline_build_test_support::{idle, read_request, reply, server},
    Error, ImageBuildOptions, ImageBuilder, InlineSandboxBuildOptions, InlineSandboxCreateFailure,
    InlineSandboxCreatePhase, WaitImageOptions,
};
use std::{fs, time::Duration};

// Remove the source after declaration: the guard must not read or revalidate it.
fn removed_source() -> (tempfile::TempDir, ImageBuilder) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("secret-local-name");
    fs::write(&path, b"secret-local-content").unwrap();
    let builder = ImageBuilder::from_dockerfile("FROM alpine")
        .unwrap()
        .add_local_file(&path, "/secret-destination/")
        .unwrap();
    fs::remove_file(path).unwrap();
    (root, builder)
}

#[tokio::test]
async fn image_inline_local_guard_precedes_options_and_never_sends() {
    let (_root, builder) = removed_source();
    let (client, listener) = server().await;
    let error = client
        .request_image_build(
            &builder,
            ImageBuildOptions {
                name: Some("  "),
                region: Some(" bad "),
                idle_expiry_seconds: Some(0),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidCreateSource);
    assert!(!format!("{error:?} {error}").contains("secret"));
    idle(&listener).await;
    assert!(matches!(
        client
            .request_image_build(&builder, Default::default())
            .await,
        Err(Error::InvalidCreateSource)
    ));
    idle(&listener).await;
}

#[tokio::test]
async fn staged_inline_local_guard_precedes_key_and_options_and_never_sends() {
    let (_root, builder) = removed_source();
    let (client, listener) = server().await;
    let error = client
        .request_inline_sandbox_build(
            &builder,
            InlineSandboxBuildOptions {
                region: Some(" bad "),
                idle_expiry_seconds: Some(0),
                ..Default::default()
            },
            "",
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidCreateSource);
    assert!(!format!("{error:?} {error}").contains("secret"));
    idle(&listener).await;
    assert!(matches!(
        client
            .request_inline_sandbox_build(&builder, Default::default(), "valid-key")
            .await,
        Err(Error::InvalidCreateSource)
    ));
    idle(&listener).await;
}

#[tokio::test]
async fn orchestration_preserves_wait_precedence_and_envelopes_guard() {
    let (_root, builder) = removed_source();
    let (client, listener) = server().await;
    let invalid_wait = WaitImageOptions {
        timeout: Duration::ZERO,
        ..Default::default()
    };
    let error = client
        .create_sandbox_from_inline_build(&builder, Default::default(), "", invalid_wait)
        .await
        .unwrap_err();
    assert_eq!(error.phase(), InlineSandboxCreatePhase::Preflight);
    assert!(matches!(
        error.failure(),
        InlineSandboxCreateFailure::Request(Error::InvalidWaitOptions)
    ));
    assert_eq!(error.expose_image_id(), None);
    idle(&listener).await;

    let error = client
        .create_sandbox_from_inline_build(
            &builder,
            Default::default(),
            "valid-key",
            Default::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.phase(), InlineSandboxCreatePhase::BuildSubmission);
    assert!(matches!(
        error.failure(),
        InlineSandboxCreateFailure::Request(Error::InvalidCreateSource)
    ));
    assert_eq!(error.expose_image_id(), None);
    assert!(!format!("{error:?} {error}").contains("secret"));
    idle(&listener).await;
}

#[tokio::test]
async fn manual_copy_is_not_policed() {
    let (client, listener) = server().await;
    let builder = ImageBuilder::from_dockerfile("FROM alpine\nCOPY local /dest").unwrap();
    let peer = async {
        let (headers, body, stream) = read_request(&listener).await;
        assert!(headers.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
        assert_eq!(body, br#"{"dockerfile":"FROM alpine\nCOPY local /dest\n"}"#);
        reply(
            stream,
            202,
            "Content-Type: application/json\r\n",
            br#"{"id":"image"}"#,
        )
        .await;
    };
    let ((), result) = tokio::join!(
        peer,
        client.request_image_build(&builder, Default::default())
    );
    assert_eq!(result.unwrap().expose_image_id(), "image");
    idle(&listener).await;
}
