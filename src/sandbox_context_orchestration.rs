//! Unix local-context build, settlement and zero-wait sandbox submission.

#[cfg(test)]
#[path = "sandbox_context_create_tests.rs"]
mod create_tests;
#[cfg(test)]
#[path = "sandbox_context_outcome_tests.rs"]
mod outcome_tests;
#[cfg(test)]
#[path = "sandbox_context_preflight_tests.rs"]
mod preflight_tests;
#[cfg(test)]
#[path = "sandbox_context_settlement_tests.rs"]
mod settlement_tests;

use crate::{
    images::validate_wait_image_options, python_strip, sandbox_inline_build::encode_create_body,
    sandbox_placement_region::create_region, DaytonaClient, Error, ImageBuildOptions, ImageBuilder,
    ImagePullArchitecture, SandboxCreateAccepted, SandboxCreateCpuArchitecture, WaitImageOptions,
};
use reqwest::header::HeaderValue;
use std::{error::Error as StdError, fmt};

/// Optional anonymous image build and sandbox placement requests.
#[derive(Clone, Default)]
pub struct ContextSandboxBuildOptions<'a> {
    pub region: Option<&'a str>,
    pub cpu_arch: Option<SandboxCreateCpuArchitecture>,
    pub idle_expiry_seconds: Option<i64>,
}

impl fmt::Debug for ContextSandboxBuildOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContextSandboxBuildOptions([REDACTED])")
    }
}

/// Local stage at which the operation stopped, not proof of remote effects.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ContextSandboxCreatePhase {
    Preflight,
    BuildSubmission,
    BuildSettlement,
    SandboxSubmission,
}

/// Sanitized reason for failure; build-service error text is never retained.
#[derive(Debug)]
pub enum ContextSandboxCreateFailure {
    Request(Error),
    BuildFailed,
    BuildError,
}

/// Failure with optional recovery metadata. The ID is exposed only explicitly.
pub struct ContextSandboxCreateError {
    phase: ContextSandboxCreatePhase,
    failure: ContextSandboxCreateFailure,
    image_id: Option<String>,
}

impl ContextSandboxCreateError {
    /// The local stage in which failure occurred.
    pub fn phase(&self) -> ContextSandboxCreatePhase {
        self.phase
    }

    /// The sanitized failure classification.
    pub fn failure(&self) -> &ContextSandboxCreateFailure {
        &self.failure
    }

    /// Deliberately expose the validated, potentially sensitive build receipt ID.
    pub fn expose_image_id(&self) -> Option<&str> {
        self.image_id.as_deref()
    }

    fn request(phase: ContextSandboxCreatePhase, error: Error, image_id: Option<&str>) -> Self {
        Self {
            phase,
            failure: ContextSandboxCreateFailure::Request(error),
            image_id: image_id.map(str::to_owned),
        }
    }
}

impl fmt::Debug for ContextSandboxCreateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContextSandboxCreateError([REDACTED])")
    }
}

impl fmt::Display for ContextSandboxCreateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.phase {
            ContextSandboxCreatePhase::Preflight => "sandbox context create preflight failed",
            ContextSandboxCreatePhase::BuildSubmission => "sandbox context build submission failed",
            ContextSandboxCreatePhase::BuildSettlement => "sandbox context build settlement failed",
            ContextSandboxCreatePhase::SandboxSubmission => {
                "sandbox context create submission failed"
            }
        })
    }
}

impl StdError for ContextSandboxCreateError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &self.failure {
            ContextSandboxCreateFailure::Request(error) => Some(error),
            ContextSandboxCreateFailure::BuildFailed | ContextSandboxCreateFailure::BuildError => {
                None
            }
        }
    }
}

impl DaytonaClient {
    /// Build from a trusted local context, observe settlement, then submit one
    /// zero-wait sandbox create. The return is an acknowledgement, not a handle
    /// or readiness guarantee; its own fields and Debug may be sensitive.
    ///
    /// Unlike Python's initial image GET and server long-poll, this uses a
    /// separately bounded ordinary-GET wait after the build acknowledgement.
    /// The inherited archive phase has its own budget and synchronous packing
    /// cannot be preempted. Storage uses an explicit trusted origin without
    /// forwarding platform authentication. Unix local sources and origin must
    /// be trusted by the caller; this does not ensure an atomic filesystem snapshot.
    ///
    /// There is no named build, rich create options, follow-up sandbox wait,
    /// retry, rollback or cleanup. Error, timeout or cancellation can leave
    /// remote work and charges, even without a known receipt ID. No remote
    /// cancellation or replay safety is guaranteed.
    pub async fn create_sandbox_from_builder_context(
        &self,
        builder: &ImageBuilder,
        trusted_storage_origin: &str,
        options: ContextSandboxBuildOptions<'_>,
        idempotency_key: &str,
        wait: WaitImageOptions,
    ) -> Result<SandboxCreateAccepted, ContextSandboxCreateError> {
        use ContextSandboxCreatePhase::{
            BuildSettlement, BuildSubmission, Preflight, SandboxSubmission,
        };

        let preflight = |error| ContextSandboxCreateError::request(Preflight, error, None);
        validate_wait_image_options(&wait).map_err(preflight)?;
        if !builder.has_local_sources() {
            return Err(preflight(Error::InvalidCreateSource));
        }
        let key = idempotency_key.as_bytes();
        if key.is_empty()
            || key.first() == Some(&b' ')
            || key.last() == Some(&b' ')
            || !key.iter().all(|byte| (0x20..=0x7e).contains(byte))
        {
            return Err(preflight(Error::InvalidIdempotencyKey));
        }
        let mut key_header =
            HeaderValue::from_bytes(key).map_err(|_| preflight(Error::InvalidIdempotencyKey))?;
        key_header.set_sensitive(true);
        let region = create_region(options.region).map_err(preflight)?;
        let region_header = region
            .map(|value| {
                let mut header = HeaderValue::from_str(value).map_err(|_| Error::InvalidRegion)?;
                header.set_sensitive(true);
                Ok(header)
            })
            .transpose()
            .map_err(preflight)?;
        if options
            .idle_expiry_seconds
            .is_some_and(|value| value != -1 && !(1..=9_007_199_254_740_991).contains(&value))
        {
            return Err(preflight(Error::InvalidConfig));
        }
        encode_create_body("x", region, options.cpu_arch).map_err(preflight)?;

        let cpu_arch = options.cpu_arch.map(|arch| match arch {
            SandboxCreateCpuArchitecture::Amd64 => ImagePullArchitecture::Amd64,
            SandboxCreateCpuArchitecture::Arm64 => ImagePullArchitecture::Arm64,
        });
        let receipt = self
            .request_image_build_from_builder_context(
                builder,
                trusted_storage_origin,
                ImageBuildOptions {
                    name: None,
                    region,
                    cpu_arch,
                    idle_expiry_seconds: options.idle_expiry_seconds,
                },
            )
            .await
            .map_err(|error| ContextSandboxCreateError::request(BuildSubmission, error, None))?;
        let image_id = receipt.expose_image_id();
        if image_id == "search" || python_strip(image_id) != image_id {
            return Err(ContextSandboxCreateError::request(
                BuildSubmission,
                Error::InvalidResponse,
                None,
            ));
        }
        let image = self
            .wait_image_settled(image_id, wait)
            .await
            .map_err(|error| {
                ContextSandboxCreateError::request(BuildSettlement, error, Some(image_id))
            })?;
        if image.expose_id() != image_id {
            return Err(ContextSandboxCreateError::request(
                BuildSettlement,
                Error::InvalidResponse,
                Some(image_id),
            ));
        }
        let failure = match image.expose_status() {
            "ready" => None,
            "failed" => Some(ContextSandboxCreateFailure::BuildFailed),
            "error" => Some(ContextSandboxCreateFailure::BuildError),
            _ => Some(ContextSandboxCreateFailure::Request(Error::InvalidResponse)),
        };
        if let Some(failure) = failure {
            return Err(ContextSandboxCreateError {
                phase: BuildSettlement,
                failure,
                image_id: Some(image_id.to_owned()),
            });
        }
        let body = encode_create_body(image_id, region, options.cpu_arch).map_err(|error| {
            ContextSandboxCreateError::request(SandboxSubmission, error, Some(image_id))
        })?;
        self.submit_sandbox_create_with_region("/sandboxes", idempotency_key, body, region_header)
            .await
            .map_err(|error| {
                ContextSandboxCreateError::request(SandboxSubmission, error, Some(image_id))
            })
    }
}

impl DaytonaClient {
    /// Build from a trusted local context, observe exact settlement, and submit
    /// one zero-wait Linux create. This is only an acknowledgement. Packing is
    /// synchronous and not an atomic snapshot; create option conversions can
    /// allocate proportionally. Errors or cancellation can follow billable
    /// work; no retry, rollback, cleanup, or sandbox readiness is guaranteed.
    pub async fn create_sandbox_from_builder_context_with_options(
        &self,
        builder: &ImageBuilder,
        trusted_storage_origin: &str,
        options: crate::sandbox_build_first_boot::BuildSandboxCreateOptions<'_>,
        idempotency_key: &str,
        wait: WaitImageOptions,
    ) -> Result<SandboxCreateAccepted, ContextSandboxCreateError> {
        use crate::sandbox_first_boot::build_linux_create_body;
        use ContextSandboxCreatePhase::{
            BuildSettlement, BuildSubmission, Preflight, SandboxSubmission,
        };
        let preflight = |error| ContextSandboxCreateError::request(Preflight, error, None);
        validate_wait_image_options(&wait).map_err(preflight)?;
        if !builder.has_local_sources() {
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
        let region = create_region(options.placement.region).map_err(preflight)?;
        let cpu_arch = options.placement.cpu_arch.map(|arch| match arch {
            SandboxCreateCpuArchitecture::Amd64 => ImagePullArchitecture::Amd64,
            SandboxCreateCpuArchitecture::Arm64 => ImagePullArchitecture::Arm64,
        });
        let receipt = self
            .request_image_build_from_builder_context(
                builder,
                trusted_storage_origin,
                ImageBuildOptions {
                    name: None,
                    region,
                    cpu_arch,
                    idle_expiry_seconds: options.idle_expiry_seconds,
                },
            )
            .await
            .map_err(|error| ContextSandboxCreateError::request(BuildSubmission, error, None))?;
        let image_id = receipt.expose_image_id();
        if image_id == "search" || python_strip(image_id) != image_id {
            return Err(ContextSandboxCreateError::request(
                BuildSubmission,
                Error::InvalidResponse,
                None,
            ));
        }
        let image = self
            .wait_image_settled(image_id, wait)
            .await
            .map_err(|error| {
                ContextSandboxCreateError::request(BuildSettlement, error, Some(image_id))
            })?;
        if image.expose_id() != image_id {
            return Err(ContextSandboxCreateError::request(
                BuildSettlement,
                Error::InvalidResponse,
                Some(image_id),
            ));
        }
        let failure = match image.expose_status() {
            "ready" => None,
            "failed" => Some(ContextSandboxCreateFailure::BuildFailed),
            "error" => Some(ContextSandboxCreateFailure::BuildError),
            _ => Some(ContextSandboxCreateFailure::Request(Error::InvalidResponse)),
        };
        if let Some(failure) = failure {
            return Err(ContextSandboxCreateError {
                phase: BuildSettlement,
                failure,
                image_id: Some(image_id.to_owned()),
            });
        }
        let (body, region_header) = build_linux_create_body(
            Some(image_id),
            options.create,
            options.placement,
            options.policies,
            idempotency_key,
            true,
        )
        .map_err(|error| {
            ContextSandboxCreateError::request(SandboxSubmission, error, Some(image_id))
        })?;
        self.submit_sandbox_create_with_region("/sandboxes", idempotency_key, body, region_header)
            .await
            .map_err(|error| {
                ContextSandboxCreateError::request(SandboxSubmission, error, Some(image_id))
            })
    }
}
