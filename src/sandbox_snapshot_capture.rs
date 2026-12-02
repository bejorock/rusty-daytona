//! Explicit, request-only sandbox snapshot capture.
use crate::{
    encode_sandbox_id, network_error, python_strip, sandbox_capture_support::encode_capture_json,
    validate_sandbox_id, DaytonaClient, Error,
};
use serde::Serialize;
use std::fmt;

/// A server acknowledgement containing only the sensitive snapshot ID.
///
/// This is not a snapshot handle or evidence of readiness, usability, consistency,
/// completeness, scope, or durability.
pub struct SandboxSnapshotCaptureAccepted {
    id: String,
}

impl SandboxSnapshotCaptureAccepted {
    /// Explicitly reveal the potentially sensitive snapshot ID.
    pub fn expose_snapshot_id(&self) -> &str {
        &self.id
    }
}

impl fmt::Debug for SandboxSnapshotCaptureAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxSnapshotCaptureAccepted([REDACTED])")
    }
}

#[derive(Serialize)]
struct CaptureRequest<'a> {
    name: &'a str,
}

impl DaytonaClient {
    /// Submit one snapshot capture request and return only its acknowledged ID.
    ///
    /// Captures may include sensitive memory and disk state and incur costs. A
    /// lost acknowledgement, cancellation, timeout, or other error can follow
    /// acceptance; it does not establish rollback or justify blind replay. The
    /// acknowledgement establishes neither readiness nor consistency. This does
    /// not inspect sandbox class, state or authorization, or guarantee deployed
    /// support. No detail GET, polling, retry, refresh, lifecycle action or cleanup
    /// is performed. Unlike this method, Python fetches snapshot detail afterward.
    /// The compact encoded request is limited to 65,536 bytes, a deliberate Rust
    /// restriction; outbound overflow returns `Error::ResponseTooLarge`.
    pub async fn request_sandbox_snapshot_capture(
        &self,
        sandbox_id: &str,
        name: &str,
    ) -> Result<SandboxSnapshotCaptureAccepted, Error> {
        validate_sandbox_id(sandbox_id)?;
        if python_strip(name).is_empty() {
            return Err(Error::InvalidConfig);
        }
        let body = encode_capture_json(&CaptureRequest { name })?;
        let url = format!(
            "{}/sandboxes/{}/snapshots",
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
        Ok(SandboxSnapshotCaptureAccepted { id })
    }
}

#[cfg(test)]
#[path = "sandbox_snapshot_capture_tests.rs"]
mod tests;
