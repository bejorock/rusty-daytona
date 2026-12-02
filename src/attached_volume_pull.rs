//! One request to pull an already attached sandbox volume through a prepared toolbox.

use crate::{toolbox_read_json::post_toolbox_json, Error, JsonParser, PreparedToolbox};
use serde::Serialize;
use serde_json::Value;
use std::{fmt, time::Duration};

/// Known status values; unknown wire values remain available on the result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttachedVolumePullStatus {
    Pulled,
    Unchanged,
    Pending,
    Unknown,
}

/// A partial projection of a single response, not a guarantee of remote effects.
pub struct AttachedVolumePullResult {
    request_id: String,
    status: AttachedVolumePullStatus,
    raw_status: String,
    manifest_id: Option<String>,
}

impl AttachedVolumePullResult {
    /// Returns the normalized known-or-unknown status.
    pub fn status(&self) -> AttachedVolumePullStatus {
        self.status
    }
    /// Deliberately exposes the server-provided request identifier.
    pub fn expose_request_id(&self) -> &str {
        &self.request_id
    }
    /// Deliberately exposes the exact server-provided status.
    pub fn expose_raw_status(&self) -> &str {
        &self.raw_status
    }
    /// Deliberately exposes the optional server-provided manifest identifier.
    pub fn expose_manifest_id(&self) -> Option<&str> {
        self.manifest_id.as_deref()
    }
}

impl fmt::Debug for AttachedVolumePullResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AttachedVolumePullResult([REDACTED])")
    }
}

#[derive(Serialize)]
struct PullBody<'a> {
    #[serde(rename = "requestId")]
    request_id: &'a str,
    #[serde(rename = "waitMs", skip_serializing_if = "Option::is_none")]
    wait_ms: Option<u64>,
}

fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn pull_spec<'a>(
    volume_id: &str,
    request_id: &'a str,
    timeout: Option<Duration>,
) -> Result<(String, Duration, PullBody<'a>), Error> {
    if !valid_id(volume_id) {
        return Err(Error::InvalidConfig);
    }
    if !valid_id(request_id) {
        return Err(Error::InvalidConfig);
    }
    if timeout.is_some_and(|duration| duration > Duration::from_secs(30)) {
        return Err(Error::InvalidConfig);
    }
    let wait_ms = timeout.map(|duration| {
        if duration.is_zero() {
            0
        } else {
            (duration.as_millis() as u64).max(1)
        }
    });
    Ok((
        format!("/volumes/{volume_id}/pull"),
        timeout.unwrap_or(Duration::from_secs(30)) + Duration::from_secs(5),
        PullBody {
            request_id,
            wait_ms,
        },
    ))
}

fn project(value: Value) -> Result<AttachedVolumePullResult, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let request_id = object
        .get("requestId")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)?
        .to_owned();
    let raw_status = object
        .get("status")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)?
        .to_owned();
    let status = match raw_status.as_str() {
        "pulled" => AttachedVolumePullStatus::Pulled,
        "unchanged" => AttachedVolumePullStatus::Unchanged,
        "pending" => AttachedVolumePullStatus::Pending,
        _ => AttachedVolumePullStatus::Unknown,
    };
    let manifest_id = match object.get("manifestId") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(Error::InvalidResponse),
    };
    Ok(AttachedVolumePullResult {
        request_id,
        status,
        raw_status,
        manifest_id,
    })
}

impl PreparedToolbox {
    /// Submit or check a caller-identified pull once using the existing toolbox.
    ///
    /// The endpoint must be trusted; prepared credentials may not authorize this
    /// route. The server may have changed remote files even on error, timeout or
    /// cancellation. Dropping the future stops local work only. No retry, token
    /// refresh, mount, local file operation, or remote cancellation is performed.
    /// The response is not a guarantee of completion, consistency or no changes.
    /// The strict JSON/headers and total request/body deadline are narrower than
    /// Python's generated model and per-phase timeout.
    pub async fn pull_attached_volume(
        &self,
        volume_id: &str,
        request_id: &str,
        timeout: Option<Duration>,
    ) -> Result<AttachedVolumePullResult, Error> {
        let (route, deadline, body) = pull_spec(volume_id, request_id, timeout)?;
        let body = serde_json::to_vec(&body).map_err(|_| Error::InvalidConfig)?;
        let value =
            post_toolbox_json(self, &route, deadline, body, |body| JsonParser::parse(body)).await?;
        project(value)
    }
}

#[cfg(test)]
#[path = "attached_volume_pull_tests.rs"]
mod tests;
