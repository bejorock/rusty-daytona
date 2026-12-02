//! Requirements declarations inherit the local-source inline guard; they do not upload.

use crate::{
    sandbox_inline_build_test_support::{idle, server},
    Error, ImageBuilder, InlineSandboxCreateFailure, InlineSandboxCreatePhase,
};
use std::fs;

// Keep the directory alive but remove the file to prove the inline guard does not
// re-read or revalidate a declared requirements source before rejecting it.
fn removed_requirements() -> (tempfile::TempDir, ImageBuilder) {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("secret-requirements-input");
    fs::write(&path, b"secret-package\n-r missing-other-file\n").unwrap();
    let builder = ImageBuilder::from_dockerfile("FROM alpine")
        .unwrap()
        .pip_install_from_requirements(&path)
        .unwrap();
    fs::remove_file(path).unwrap();
    (root, builder)
}

#[tokio::test]
async fn requirements_builder_is_rejected_by_both_inline_submission_paths_without_http() {
    let (_root, builder) = removed_requirements();
    let (client, listener) = server().await;

    let error = client
        .request_image_build(&builder, Default::default())
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidCreateSource);
    assert!(!format!("{error:?} {error}").contains("secret"));
    idle(&listener).await;

    let error = client
        .request_inline_sandbox_build(&builder, Default::default(), "valid-key")
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidCreateSource);
    assert!(!format!("{error:?} {error}").contains("secret"));
    idle(&listener).await;
}

#[tokio::test]
async fn requirements_builder_orchestration_reports_submission_failure_without_http() {
    let (_root, builder) = removed_requirements();
    let (client, listener) = server().await;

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
