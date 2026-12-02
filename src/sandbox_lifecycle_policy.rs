//! ID-based lifecycle policy update, a narrow subset of pinned Python v2.
use crate::{
    encode_sandbox_id, network_error, parse_detail, validate_sandbox_id, DaytonaClient, Error,
    SandboxLifecycle,
};
use serde::Serialize;
use serde_json::Value;

/// A requested future lifecycle action. Delete configures remote deletion; it
/// does not immediately delete a local resource. Pause is currently unavailable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxLifecycleAction {
    Stop,
    Pause,
    Delete,
}

/// Optional policy changes. Absent fields are omitted, not cleared.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SandboxLifecyclePolicyOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_timeout: Option<SandboxLifecycleAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_expiry_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_idle_timeout: Option<SandboxLifecycleAction>,
}

impl SandboxLifecyclePolicyOptions {
    fn validate(&self) -> Result<(), Error> {
        let positive = |n| (1..=i64::from(i32::MAX)).contains(&n);
        if self.timeout_seconds.is_some_and(|n| !positive(n)) {
            return Err(Error::InvalidConfig);
        }
        if self
            .idle_expiry_seconds
            .is_some_and(|n| n != -1 && !positive(n))
        {
            return Err(Error::InvalidConfig);
        }
        if self.idle_expiry_seconds == Some(-1) && self.on_idle_timeout.is_some() {
            return Err(Error::InvalidConfig);
        }
        if self.timeout_seconds.is_none()
            && self.on_timeout.is_none()
            && self.idle_expiry_seconds.is_none()
            && self.on_idle_timeout.is_none()
        {
            return Err(Error::InvalidConfig);
        }
        Ok(())
    }
}

impl DaytonaClient {
    /// Update a future lifecycle policy after one fresh, bounded detail read.
    ///
    /// Unlike Python's cached handle this reads every time; it does not resolve
    /// aliases or discover regions. Class and persistence can change between
    /// read and write, and neither preflight nor the echo proves authorization,
    /// application, durability, deadlines, or remote effects. A Delete action
    /// configures potentially destructive future deletion. An error or dropped
    /// future after PATCH may follow a remote change; no retry, readback, or
    /// rollback is attempted.
    pub async fn update_sandbox_lifecycle_policy(
        &self,
        sandbox_id: &str,
        options: SandboxLifecyclePolicyOptions,
    ) -> Result<SandboxLifecycle, Error> {
        validate_sandbox_id(sandbox_id)?;
        options.validate()?;
        let url = format!("{}/sandboxes/{}", self.base, encode_sandbox_id(sandbox_id));
        let detail = parse_detail(self.read_resource_json(url.clone()).await?)?;
        let persistent = match detail.extra.get("persistent") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(value)) => *value,
            _ => return Err(Error::InvalidResponse),
        };
        if !matches!(detail.class.as_str(), "linux" | "macos") {
            return Err(Error::InvalidConfig);
        }
        for action in [options.on_timeout, options.on_idle_timeout]
            .into_iter()
            .flatten()
        {
            match action {
                SandboxLifecycleAction::Delete => (),
                SandboxLifecycleAction::Stop if detail.class == "macos" && persistent => (),
                _ => return Err(Error::InvalidConfig),
            }
        }
        let body = serde_json::to_vec(&options).map_err(|_| Error::InvalidConfig)?;
        let response = self
            .platform_json_request(reqwest::Method::PATCH, format!("{url}/lifecycle-policy"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        self.decode_sandbox_lifecycle_echo(response).await
    }
}

#[cfg(test)]
#[path = "sandbox_lifecycle_policy_tests.rs"]
mod tests;
