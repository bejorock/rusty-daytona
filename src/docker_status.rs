//! One bounded Docker status projection from prepared toolbox material.
use crate::{toolbox_read_json::read_toolbox_json, Error, JsonParser, PreparedToolbox, TIMEOUT};
use serde_json::Value;
use std::fmt;

/// Normalized owner; unrecognized wire strings are retained in [`DockerStatus`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DockerOwner {
    None,
    Daemon,
    Entrypoint,
    Unknown,
}

/// Normalized engine state, not a readiness guarantee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DockerState {
    NotPresent,
    Disabled,
    Unmanaged,
    Deferred,
    Starting,
    Ready,
    Failed,
    Unsupported,
    Unknown,
}

/// A single bounded observation, not a Docker client or proof of engine availability.
///
/// Strict JSON, media and body limits deliberately narrow Python's behavior.
/// Accessors explicitly expose potentially sensitive server-provided values.
pub struct DockerStatus {
    owner: DockerOwner,
    state: DockerState,
    raw_owner: String,
    raw_state: String,
    process_id: Option<String>,
    reason: Option<String>,
}

impl DockerStatus {
    /// The normalized owner.
    pub fn owner(&self) -> DockerOwner {
        self.owner
    }
    /// The normalized state; a failed state is data, not a request error.
    pub fn state(&self) -> DockerState {
        self.state
    }
    /// Exact potentially sensitive owner string supplied by the server.
    pub fn expose_raw_owner(&self) -> &str {
        &self.raw_owner
    }
    /// Exact potentially sensitive state string supplied by the server.
    pub fn expose_raw_state(&self) -> &str {
        &self.raw_state
    }
    /// Potentially sensitive process ID, if supplied; no logs are fetched.
    pub fn expose_process_id(&self) -> Option<&str> {
        self.process_id.as_deref()
    }
    /// Potentially sensitive reason, if supplied; it is not interpreted.
    pub fn expose_reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }
}

impl fmt::Debug for DockerStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DockerStatus([REDACTED])")
    }
}

pub(crate) fn project(value: Value) -> Result<DockerStatus, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let raw_owner = object
        .get("owner")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)?;
    let raw_state = object
        .get("state")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)?;
    let optional = |name: &str| -> Result<Option<String>, Error> {
        match object.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(value)) => Ok(Some(value.clone())),
            Some(_) => Err(Error::InvalidResponse),
        }
    };
    Ok(DockerStatus {
        owner: match raw_owner {
            "none" => DockerOwner::None,
            "daemon" => DockerOwner::Daemon,
            "entrypoint" => DockerOwner::Entrypoint,
            _ => DockerOwner::Unknown,
        },
        state: match raw_state {
            "not_present" => DockerState::NotPresent,
            "disabled" => DockerState::Disabled,
            "unmanaged" => DockerState::Unmanaged,
            "deferred" => DockerState::Deferred,
            "starting" => DockerState::Starting,
            "ready" => DockerState::Ready,
            "failed" => DockerState::Failed,
            "unsupported" => DockerState::Unsupported,
            _ => DockerState::Unknown,
        },
        raw_owner: raw_owner.to_owned(),
        raw_state: raw_state.to_owned(),
        process_id: optional("processId")?,
        reason: optional("reason")?,
    })
}

impl PreparedToolbox {
    /// Read status once using this prepared bearer, with no wait, retry or refresh.
    ///
    /// The endpoint must be trusted. HTTP is only for trusted local/private use;
    /// validation is not SSRF protection. A response is not proof of readiness,
    /// live grant sufficiency or engine availability. Dropping the future cancels
    /// local work only. Strict bounded decoding differs from Python.
    pub async fn docker_status(&self) -> Result<DockerStatus, Error> {
        let value = read_toolbox_json(self, "/docker/status", TIMEOUT, |body| {
            JsonParser::parse(body)
        })
        .await?;
        project(value)
    }
}

#[cfg(test)]
#[path = "docker_status_tests.rs"]
mod tests;
