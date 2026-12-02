//! Request-only sandbox fork submission, not a readiness or remote-effect guarantee.

use crate::{
    encode_sandbox_id, network_error, python_strip, state, validate_sandbox_id, DaytonaClient,
    Error, SandboxState,
};
use serde::Serialize;
use serde_json::Value;
use std::fmt;

/// Optional fork fields; absent values are omitted from the request.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SandboxForkOptions {
    /// A name forwarded exactly as supplied, provided it is not Python-strip-blank.
    pub name: Option<String>,
    /// Whether to request copying memory; absent delegates the choice to the service.
    pub memory: Option<bool>,
}

#[derive(Serialize)]
struct ForkBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory: Option<bool>,
}

impl fmt::Debug for SandboxForkOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxForkOptions([REDACTED])")
    }
}

/// A sensitive fork acknowledgement, not a sandbox handle or readiness result.
pub struct SandboxForkAccepted {
    id: String,
    status: Option<String>,
    forked_from: String,
}

impl fmt::Debug for SandboxForkAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxForkAccepted([REDACTED])")
    }
}

impl SandboxForkAccepted {
    /// Deliberately expose the exact returned identifier.
    pub fn expose_id(&self) -> &str {
        &self.id
    }
    /// Deliberately expose the raw status string, if one was returned.
    pub fn expose_status(&self) -> Option<&str> {
        self.status.as_deref()
    }
    /// Deliberately expose the returned source or original input fallback.
    pub fn expose_forked_from(&self) -> &str {
        &self.forked_from
    }
    /// Map the status to a safe state; this does not establish readiness.
    pub fn state(&self) -> SandboxState {
        self.status.as_deref().map_or(SandboxState::Unknown, state)
    }
}

fn project(value: Value, source: &str) -> Result<SandboxForkAccepted, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::String(id)) = object.remove("id") else {
        return Err(Error::InvalidResponse);
    };
    validate_sandbox_id(&id).map_err(|_| Error::InvalidResponse)?;
    let status = match object.remove("status") {
        Some(Value::String(s)) => Some(s),
        _ => None,
    };
    let forked_from = match object.remove("forked_from") {
        Some(Value::String(s)) if !s.is_empty() => s,
        _ => source.to_owned(),
    };
    Ok(SandboxForkAccepted {
        id,
        status,
        forked_from,
    })
}

impl DaytonaClient {
    /// Submit exactly one fork request and return its acknowledgement without waiting.
    ///
    /// Unlike Python's default, this does not wait or construct a sandbox handle.
    /// Forking may create a billable resource and copy disk, memory or running
    /// processes and sensitive data. Errors or cancellation may follow remote
    /// effects, even without an acknowledgement; reconcile externally before
    /// considering another submission. No retry, rollback, cleanup or readiness
    /// guarantee is provided. Trust the configured platform endpoint.
    pub async fn request_sandbox_fork(
        &self,
        sandbox_id: &str,
        options: SandboxForkOptions,
    ) -> Result<SandboxForkAccepted, Error> {
        validate_sandbox_id(sandbox_id)?;
        if options
            .name
            .as_deref()
            .is_some_and(|s| python_strip(s).is_empty())
        {
            return Err(Error::InvalidSandboxName);
        }
        let body = serde_json::to_vec(&ForkBody {
            name: options.name.as_deref(),
            memory: options.memory,
        })
        .map_err(|_| Error::InvalidConfig)?;
        let url = format!(
            "{}/sandboxes/{}/fork",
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
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        project(self.decode_resource_json(response).await?, sandbox_id)
    }
}

#[cfg(test)]
#[path = "sandbox_fork_tests.rs"]
mod tests;
