//! Bounded orchestration of inline build, settlement and sandbox submission.

use crate::{
    images::validate_wait_image_options, DaytonaClient, Error, ImageBuilder,
    InlineSandboxBuildOptions, SandboxCreateAccepted, WaitImageOptions,
};
use std::{error, fmt};

/// The local stage in which the operation failed, not proof of a remote effect.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InlineSandboxCreatePhase {
    Preflight,
    BuildSubmission,
    BuildSettlement,
    SandboxSubmission,
}

/// Typed failure without server failure text or a full image.
#[derive(Debug)]
pub enum InlineSandboxCreateFailure {
    Request(Error),
    BuildFailed,
    BuildError,
}

/// A redacted stage failure; the image ID is available only by explicit access.
pub struct InlineSandboxCreateError {
    phase: InlineSandboxCreatePhase,
    failure: InlineSandboxCreateFailure,
    image_id: Option<String>,
}

impl InlineSandboxCreateError {
    /// Local stage where the operation failed.
    pub fn phase(&self) -> InlineSandboxCreatePhase {
        self.phase
    }

    /// Explicitly inspect the typed failure.
    pub fn failure(&self) -> &InlineSandboxCreateFailure {
        &self.failure
    }

    /// Explicitly expose the potentially sensitive original build receipt ID.
    pub fn expose_image_id(&self) -> Option<&str> {
        self.image_id.as_deref()
    }

    fn new(
        phase: InlineSandboxCreatePhase,
        failure: InlineSandboxCreateFailure,
        image_id: Option<&str>,
    ) -> Self {
        Self {
            phase,
            failure,
            image_id: image_id.map(str::to_owned),
        }
    }
}

impl fmt::Debug for InlineSandboxCreateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InlineSandboxCreateError")
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for InlineSandboxCreateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.phase {
            InlineSandboxCreatePhase::Preflight => "inline sandbox preflight failed",
            InlineSandboxCreatePhase::BuildSubmission => "inline sandbox build submission failed",
            InlineSandboxCreatePhase::BuildSettlement => "inline sandbox build settlement failed",
            InlineSandboxCreatePhase::SandboxSubmission => "inline sandbox submission failed",
        })
    }
}

impl error::Error for InlineSandboxCreateError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match &self.failure {
            InlineSandboxCreateFailure::Request(error) => Some(error),
            InlineSandboxCreateFailure::BuildFailed | InlineSandboxCreateFailure::BuildError => {
                None
            }
        }
    }
}

pub(crate) fn validate_settled_image(
    receipt_id: &str,
    image_id: &str,
    status: &str,
) -> Result<(), InlineSandboxCreateError> {
    use InlineSandboxCreateFailure::{BuildError, BuildFailed, Request};
    let failure = if image_id != receipt_id {
        Some(Request(Error::InvalidResponse))
    } else {
        match status {
            "ready" => None,
            "failed" => Some(BuildFailed),
            "error" => Some(BuildError),
            _ => Some(Request(Error::InvalidResponse)),
        }
    };
    match failure {
        Some(failure) => Err(InlineSandboxCreateError::new(
            InlineSandboxCreatePhase::BuildSettlement,
            failure,
            Some(receipt_id),
        )),
        None => Ok(()),
    }
}

impl DaytonaClient {
    /// Submit an inline image build, wait for its settlement, and request a sandbox.
    ///
    /// This returns only a create acknowledgement, not a ready sandbox or a handle.
    /// Wait options are mandatory and bounded; unlike Python this uses ordinary,
    /// completion-spaced GETs and requires exact terminal image identity. Richer
    /// create options, local contexts, build logs, and sandbox waiting are excluded.
    ///
    /// Dropping the future cancels local work only. A build or create may have
    /// reached the server even on failure or cancellation, potentially incurring
    /// charges, and a usable image ID may not be available. No retry, replay,
    /// rollback or cleanup is attempted; the phase is not proof of remote effects.
    pub async fn create_sandbox_from_inline_build(
        &self,
        builder: &ImageBuilder,
        options: InlineSandboxBuildOptions<'_>,
        idempotency_key: &str,
        wait: WaitImageOptions,
    ) -> Result<SandboxCreateAccepted, InlineSandboxCreateError> {
        use InlineSandboxCreateFailure::Request;
        use InlineSandboxCreatePhase::{
            BuildSettlement, BuildSubmission, Preflight, SandboxSubmission,
        };

        validate_wait_image_options(&wait)
            .map_err(|error| InlineSandboxCreateError::new(Preflight, Request(error), None))?;
        let receipt = self
            .request_inline_sandbox_build(builder, options, idempotency_key)
            .await
            .map_err(|error| {
                InlineSandboxCreateError::new(BuildSubmission, Request(error), None)
            })?;
        let image = self
            .wait_image_settled(receipt.expose_image_id(), wait)
            .await
            .map_err(|error| {
                InlineSandboxCreateError::new(
                    BuildSettlement,
                    Request(error),
                    Some(receipt.expose_image_id()),
                )
            })?;
        validate_settled_image(
            receipt.expose_image_id(),
            image.expose_id(),
            image.expose_status(),
        )?;
        receipt
            .request_sandbox_create(&image)
            .await
            .map_err(|error| {
                InlineSandboxCreateError::new(
                    SandboxSubmission,
                    Request(error),
                    Some(receipt.expose_image_id()),
                )
            })
    }
}

impl DaytonaClient {
    /// Build an anonymous inline image, observe exact settlement, then submit
    /// one zero-wait Linux create. The result is only an acknowledgement.
    /// Errors or cancellation may follow billable effects; there is no retry,
    /// rollback, cleanup, sandbox wait, or readiness guarantee. Request bytes
    /// are bounded, while option conversions can allocate proportionally.
    pub async fn create_sandbox_from_inline_build_with_options(
        &self,
        builder: &ImageBuilder,
        options: crate::sandbox_build_first_boot::BuildSandboxCreateOptions<'_>,
        idempotency_key: &str,
        wait: WaitImageOptions,
    ) -> Result<SandboxCreateAccepted, InlineSandboxCreateError> {
        use crate::sandbox_first_boot::build_linux_create_body;
        use InlineSandboxCreateFailure::Request;
        use InlineSandboxCreatePhase::{
            BuildSettlement, BuildSubmission, Preflight, SandboxSubmission,
        };

        let preflight = |error| InlineSandboxCreateError::new(Preflight, Request(error), None);
        validate_wait_image_options(&wait).map_err(preflight)?;
        if builder.has_local_sources() || builder.bare_registry_ref().is_some() {
            return Err(preflight(Error::InvalidCreateSource));
        }
        build_linux_create_body(
            Some("x"),
            options.create.clone(),
            options.placement.clone(),
            options.policies.clone(),
            idempotency_key,
            true,
        )
        .map_err(preflight)?;
        crate::sandbox_build_first_boot::validate_idle_expiry(options.idle_expiry_seconds)
            .map_err(preflight)?;
        let region = crate::sandbox_placement_region::create_region(options.placement.region)
            .map_err(preflight)?;
        let receipt = self
            .request_inline_sandbox_build(
                builder,
                InlineSandboxBuildOptions {
                    region,
                    cpu_arch: options.placement.cpu_arch,
                    idle_expiry_seconds: options.idle_expiry_seconds,
                },
                idempotency_key,
            )
            .await
            .map_err(|error| {
                InlineSandboxCreateError::new(BuildSubmission, Request(error), None)
            })?;
        let image_id = receipt.expose_image_id();
        let image = self
            .wait_image_settled(image_id, wait)
            .await
            .map_err(|error| {
                InlineSandboxCreateError::new(BuildSettlement, Request(error), Some(image_id))
            })?;
        validate_settled_image(image_id, image.expose_id(), image.expose_status())?;
        let (body, region_header) = build_linux_create_body(
            Some(image_id),
            options.create,
            options.placement,
            options.policies,
            idempotency_key,
            true,
        )
        .map_err(|error| {
            InlineSandboxCreateError::new(SandboxSubmission, Request(error), Some(image_id))
        })?;
        self.submit_sandbox_create_with_region("/sandboxes", idempotency_key, body, region_header)
            .await
            .map_err(|error| {
                InlineSandboxCreateError::new(SandboxSubmission, Request(error), Some(image_id))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server};
    use std::time::Duration;

    #[tokio::test]
    async fn preflight_precedes_other_validation_without_io() {
        let (client, listener) = server().await;
        let builder = ImageBuilder::from_registry("alpine").unwrap();
        let wait = WaitImageOptions {
            timeout: Duration::ZERO,
            ..Default::default()
        };
        let error = client
            .create_sandbox_from_inline_build(&builder, Default::default(), "", wait)
            .await
            .unwrap_err();
        assert_eq!(error.phase(), InlineSandboxCreatePhase::Preflight);
        assert!(matches!(
            error.failure(),
            InlineSandboxCreateFailure::Request(Error::InvalidWaitOptions)
        ));
        assert_eq!(error.expose_image_id(), None);
        idle(&listener).await;
    }

    #[tokio::test]
    async fn ready_build_then_create_uses_receipt() {
        let (client, listener) = server().await;
        let builder = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
        let peer = async {
            let (head, _, stream) = read_request(&listener).await;
            assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
            reply(
                stream,
                202,
                "Content-Type: application/json\r\n",
                br#"{"id":"image-test"}"#,
            )
            .await;
            let (head, _, stream) = read_request(&listener).await;
            assert!(head.starts_with("GET /inline-build/images/image-test HTTP/1.1\r\n"));
            reply(
                stream,
                200,
                "Content-Type: application/json\r\n",
                &image_json("image-test", "ready"),
            )
            .await;
            let (head, body, stream) = read_request(&listener).await;
            assert!(head.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
            assert!(head
                .to_ascii_lowercase()
                .contains("idempotency-key: test-key\r\n"));
            assert_eq!(body, br#"{"image":"image-test","wait_seconds":0}"#);
            reply(
                stream,
                202,
                "Content-Type: application/json\r\n",
                br#"{"id":"sandbox-test","status":"running"}"#,
            )
            .await;
        };
        let ((), result) = tokio::join!(
            peer,
            client.create_sandbox_from_inline_build(
                &builder,
                Default::default(),
                "test-key",
                Default::default()
            )
        );
        assert!(result.is_ok());
        idle(&listener).await;
    }

    #[tokio::test]
    async fn terminal_identity_takes_precedence_over_failure_and_redacts() {
        let (client, listener) = server().await;
        let builder = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
        let peer = async {
            let (_, _, stream) = read_request(&listener).await;
            reply(
                stream,
                202,
                "Content-Type: application/json\r\n",
                br#"{"id":"secret-image"}"#,
            )
            .await;
            let (_, _, stream) = read_request(&listener).await;
            reply(
                stream,
                200,
                "Content-Type: application/json\r\n",
                &image_json("other-image", "failed"),
            )
            .await;
        };
        let ((), result) = tokio::join!(
            peer,
            client.create_sandbox_from_inline_build(
                &builder,
                Default::default(),
                "secret-key",
                Default::default()
            )
        );
        let error = result.unwrap_err();
        assert_eq!(error.phase(), InlineSandboxCreatePhase::BuildSettlement);
        assert!(matches!(
            error.failure(),
            InlineSandboxCreateFailure::Request(Error::InvalidResponse)
        ));
        assert_eq!(error.expose_image_id(), Some("secret-image"));
        assert!(!format!("{error:?} {error}").contains("secret"));
        assert!(std::error::Error::source(&error).is_some());
        idle(&listener).await;
    }
}
