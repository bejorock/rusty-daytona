//! Fresh, bounded sandbox secret attachment names and apply-state projection.
use crate::{encode_sandbox_id, validate_sandbox_id, DaytonaClient, Error};
use serde_json::{Map, Value};
use std::fmt;

/// An owned, sensitive projection, not secret values or evidence of readiness.
/// Accessors intentionally disclose sensitive names, state and revision data.
#[derive(Clone, PartialEq, Eq)]
pub struct SandboxSecretsInfo {
    secrets: Vec<String>,
    etag: String,
    desired_revision: i64,
    applied_revision: Option<i64>,
    status: Option<String>,
    error: Option<String>,
    capture_status: Option<String>,
    capture_unresolved_count: Option<i64>,
}

impl fmt::Debug for SandboxSecretsInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxSecretsInfo([REDACTED])")
    }
}
impl SandboxSecretsInfo {
    /// Exposes the exact ordered secret names, which may be sensitive.
    pub fn expose_secrets(&self) -> &[String] {
        &self.secrets
    }
    /// Exposes the exact opaque ETag; it is not a readiness signal.
    pub fn etag(&self) -> &str {
        &self.etag
    }
    /// Exposes the desired revision without interpreting its ordering.
    pub fn desired_revision(&self) -> i64 {
        self.desired_revision
    }
    /// Exposes the applied revision, if present.
    pub fn applied_revision(&self) -> Option<i64> {
        self.applied_revision
    }
    /// Exposes the status string, including empty and unknown values.
    pub fn status(&self) -> Option<&str> {
        self.status.as_deref()
    }
    /// Exposes the potentially sensitive error text.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
    /// Exposes the capture status string, including empty and unknown values.
    pub fn capture_status(&self) -> Option<&str> {
        self.capture_status.as_deref()
    }
    /// Exposes the unresolved count without interpreting its sign.
    pub fn capture_unresolved_count(&self) -> Option<i64> {
        self.capture_unresolved_count
    }
}

fn required_integer(map: &mut Map<String, Value>, key: &str) -> Result<i64, Error> {
    match map.remove(key) {
        Some(Value::Number(n)) => n.as_i64().ok_or(Error::InvalidResponse),
        _ => Err(Error::InvalidResponse),
    }
}
fn optional_integer(map: &mut Map<String, Value>, key: &str) -> Result<Option<i64>, Error> {
    match map.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_i64().map(Some).ok_or(Error::InvalidResponse),
        _ => Err(Error::InvalidResponse),
    }
}
fn optional_string(map: &mut Map<String, Value>, key: &str) -> Option<String> {
    match map.remove(key) {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}
fn project(value: Value, etag: String) -> Result<SandboxSecretsInfo, Error> {
    let Value::Object(mut root) = value else {
        return Err(Error::InvalidResponse);
    };
    let secrets = match root.remove("secrets") {
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|item| match item {
                Value::String(s) => Ok(s),
                _ => Err(Error::InvalidResponse),
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(Error::InvalidResponse),
    };
    Ok(SandboxSecretsInfo {
        secrets,
        etag,
        desired_revision: required_integer(&mut root, "desired_revision")?,
        applied_revision: optional_integer(&mut root, "applied_revision")?,
        status: optional_string(&mut root, "status"),
        error: optional_string(&mut root, "error"),
        capture_status: optional_string(&mut root, "capture_status"),
        capture_unresolved_count: optional_integer(&mut root, "capture_unresolved_count")?,
    })
}

impl DaytonaClient {
    /// Fetch fresh attached secret names and apply state with one platform GET.
    ///
    /// This does not retrieve values, mutate attachments, wait, cache or infer
    /// readiness. Responses have stricter bounds, header and JSON rules than
    /// Python. Cancellation only stops local progress.
    pub async fn get_sandbox_secrets(&self, sandbox_id: &str) -> Result<SandboxSecretsInfo, Error> {
        validate_sandbox_id(sandbox_id)?;
        let url = format!(
            "{}/sandboxes/{}/secrets",
            self.base,
            encode_sandbox_id(sandbox_id)
        );
        let response = self.response(url).await?;
        self.decode_sandbox_secrets(response).await
    }

    pub(crate) async fn decode_sandbox_secrets(
        &self,
        response: reqwest::Response,
    ) -> Result<SandboxSecretsInfo, Error> {
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let etag = crate::sandbox_network_policy::response_etag(&response)?;
        project(self.decode_sandbox_secrets_json(response).await?, etag)
    }
}

#[cfg(test)]
#[path = "sandbox_secret_attachments_tests.rs"]
mod tests;
