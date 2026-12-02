//! Request-only sandbox disk image capture.

use crate::{
    encode_sandbox_id, network_error, python_strip, sandbox_capture_support::encode_capture_json,
    validate_sandbox_id, DaytonaClient, Error,
};
use serde::Serialize;
use std::fmt;

/// Optional capture parameters. The service may reject a name and expiry together.
#[derive(Default)]
pub struct SandboxImageCaptureOptions<'a> {
    pub name: Option<&'a str>,
    pub idle_expiry_seconds: Option<i64>,
}

impl fmt::Debug for SandboxImageCaptureOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxImageCaptureOptions([REDACTED])")
    }
}

/// A submission acknowledgement, not an image handle or a readiness guarantee.
pub struct SandboxImageCaptureAccepted {
    id: String,
}

impl SandboxImageCaptureAccepted {
    /// Deliberately expose the exact, potentially sensitive image ID.
    pub fn expose_image_id(&self) -> &str {
        &self.id
    }
}

impl fmt::Debug for SandboxImageCaptureAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxImageCaptureAccepted([REDACTED])")
    }
}

#[derive(Serialize)]
struct Body<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_expiry_seconds: Option<i64>,
}

impl DaytonaClient {
    /// Submit one disk image capture without a follow-up GET or readiness wait.
    ///
    /// Python immediately fetches image detail; this method deliberately does not.
    /// The compact request is bounded to 65,536 encoded bytes, unlike Python.
    /// Capture concerns disk, not memory; disk may contain persistent secrets.
    /// Errors, cancellation or a lost acknowledgement may follow acceptance and
    /// billable work. Reconcile externally before considering another submission.
    /// An acknowledgement does not establish readiness, usability, persistence,
    /// state consistency, authorization scope or rollback. No state, class or disk
    /// checks, retry, refresh, polling, cleanup or automatic reconciliation occur.
    pub async fn request_sandbox_image_capture(
        &self,
        sandbox_id: &str,
        options: SandboxImageCaptureOptions<'_>,
    ) -> Result<SandboxImageCaptureAccepted, Error> {
        validate_sandbox_id(sandbox_id)?;
        if options
            .name
            .is_some_and(|name| python_strip(name).is_empty())
        {
            return Err(Error::InvalidConfig);
        }
        if options
            .idle_expiry_seconds
            .is_some_and(|expiry| expiry != -1 && !(1..=9_007_199_254_740_991).contains(&expiry))
        {
            return Err(Error::InvalidConfig);
        }
        let body = encode_capture_json(&Body {
            name: options.name,
            idle_expiry_seconds: options.idle_expiry_seconds,
        })?;
        let url = format!(
            "{}/sandboxes/{}/images",
            self.base,
            encode_sandbox_id(sandbox_id)
        );
        let response = self
            .platform_json_request(reqwest::Method::POST, url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        let id = self.decode_capture_id(response).await?;
        Ok(SandboxImageCaptureAccepted { id })
    }
}

#[cfg(test)]
#[path = "sandbox_image_capture_tests.rs"]
mod tests;
