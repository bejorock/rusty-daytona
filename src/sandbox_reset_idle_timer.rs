//! One explicit idle-timer reset and a shared, status-gated lifecycle echo projection.
use crate::{
    encode_sandbox_id, filesystem, network_error, validate_sandbox_id, DaytonaClient, Error,
};
use serde_json::{Map, Value};
use std::fmt;

/// Immutable, sensitive values echoed by the server, not a sandbox handle or a
/// guarantee of current remote state. Accessors intentionally disclose values;
/// Debug redaction is not zeroization. Absent and null values are indistinguishable.
#[derive(Clone, PartialEq, Eq)]
pub struct SandboxLifecycle {
    timeout_seconds: Option<i32>,
    idle_expiry_seconds: Option<i32>,
    on_timeout: Option<String>,
    on_idle_timeout: Option<String>,
    last_activity_source: Option<String>,
    timeout_at: Option<String>,
    idle_timeout_at: Option<String>,
    last_activity_at: Option<String>,
}

impl fmt::Debug for SandboxLifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxLifecycle([REDACTED])")
    }
}

impl SandboxLifecycle {
    /// Exposes the echoed timeout, if any.
    pub fn timeout_seconds(&self) -> Option<i32> {
        self.timeout_seconds
    }
    /// Exposes the echoed idle expiry, if any.
    pub fn idle_expiry_seconds(&self) -> Option<i32> {
        self.idle_expiry_seconds
    }
    /// Exposes the possibly unknown timeout action.
    pub fn on_timeout(&self) -> Option<&str> {
        self.on_timeout.as_deref()
    }
    /// Exposes the possibly unknown idle timeout action.
    pub fn on_idle_timeout(&self) -> Option<&str> {
        self.on_idle_timeout.as_deref()
    }
    /// Exposes the echoed activity source.
    pub fn last_activity_source(&self) -> Option<&str> {
        self.last_activity_source.as_deref()
    }
    /// Exposes the exact validated timestamp text.
    pub fn timeout_at(&self) -> Option<&str> {
        self.timeout_at.as_deref()
    }
    /// Exposes the exact validated timestamp text.
    pub fn idle_timeout_at(&self) -> Option<&str> {
        self.idle_timeout_at.as_deref()
    }
    /// Exposes the exact validated timestamp text.
    pub fn last_activity_at(&self) -> Option<&str> {
        self.last_activity_at.as_deref()
    }
}

fn integer(map: &mut Map<String, Value>, key: &str) -> Result<Option<i32>, Error> {
    match map.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .map(Some)
            .ok_or(Error::InvalidResponse),
        _ => Err(Error::InvalidResponse),
    }
}
fn string(map: &mut Map<String, Value>, key: &str) -> Result<Option<String>, Error> {
    match map.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        _ => Err(Error::InvalidResponse),
    }
}
fn timestamp(map: &mut Map<String, Value>, key: &str) -> Result<Option<String>, Error> {
    let value = string(map, key)?;
    if value
        .as_deref()
        .is_some_and(|s| !filesystem::valid_file_timestamp(s))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
fn project(value: Value) -> Result<SandboxLifecycle, Error> {
    let Value::Object(mut envelope) = value else {
        return Err(Error::InvalidResponse);
    };
    if !matches!(envelope.remove("id"), Some(Value::String(_))) {
        return Err(Error::InvalidResponse);
    }
    let Some(Value::Object(mut policy)) = envelope.remove("lifecycle_policy") else {
        return Err(Error::InvalidResponse);
    };
    Ok(SandboxLifecycle {
        timeout_seconds: integer(&mut policy, "timeout_seconds")?,
        idle_expiry_seconds: integer(&mut policy, "idle_expiry_seconds")?,
        on_timeout: string(&mut policy, "on_timeout")?,
        on_idle_timeout: string(&mut policy, "on_idle_timeout")?,
        last_activity_source: string(&mut policy, "last_activity_source")?,
        timeout_at: timestamp(&mut policy, "timeout_at")?,
        idle_timeout_at: timestamp(&mut policy, "idle_timeout_at")?,
        last_activity_at: timestamp(&mut policy, "last_activity_at")?,
    })
}

impl DaytonaClient {
    /// Submit one bodyless idle-timer reset and return its fresh lifecycle echo.
    ///
    /// This is not a sandbox handle, cache update, clock reconciliation, or proof
    /// of a remote state change. Cancellation or any failure may follow a remote
    /// mutation: do not assume rollback or blindly retry. There is no retry,
    /// follow-up, implicit timer or cleanup. The configured base must be trusted.
    /// Unlike Python's handle, timestamps remain raw validated strings; Rust also
    /// imposes bounded strict JSON and transport validation. Values are sensitive.
    pub async fn reset_sandbox_idle_timer(
        &self,
        sandbox_id: &str,
    ) -> Result<SandboxLifecycle, Error> {
        validate_sandbox_id(sandbox_id)?;
        let url = format!(
            "{}/sandboxes/{}/reset-idle-timer",
            self.base,
            encode_sandbox_id(sandbox_id)
        );
        let response = self
            .platform_json_request(reqwest::Method::POST, url)
            .send()
            .await
            .map_err(network_error)?;
        self.decode_sandbox_lifecycle_echo(response).await
    }

    pub(crate) async fn decode_sandbox_lifecycle_echo(
        &self,
        response: reqwest::Response,
    ) -> Result<SandboxLifecycle, Error> {
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        project(self.decode_sandbox_lifecycle_json(response).await?)
    }
}

#[cfg(test)]
#[path = "sandbox_reset_idle_timer_tests.rs"]
mod tests;
