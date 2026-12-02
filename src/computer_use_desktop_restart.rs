//! Explicit, bounded desktop restart acknowledgement.
use crate::{
    computer_use_desktop_lifecycle::{resolution_body, DesktopResolution},
    toolbox_read_json::post_toolbox_json_optional_body,
    Error, JsonParser, PreparedComputerUse,
};
use serde_json::Value;
use std::{fmt, time::Duration};

/// A validated restart acknowledgement, not proof of desktop readiness.
pub struct DesktopRestartResult {
    message: String,
}

impl DesktopRestartResult {
    /// Disclose the potentially sensitive server-supplied message.
    pub fn expose_message(&self) -> &str {
        &self.message
    }
}

impl fmt::Debug for DesktopRestartResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DesktopRestartResult([REDACTED])")
    }
}

fn project(value: Value) -> Result<DesktopRestartResult, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let message = object
        .get("message")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidResponse)?;
    if object.get("status").and_then(Value::as_str) != Some("active")
        || object.get("desktop").and_then(Value::as_str) != Some("ready")
    {
        return Err(Error::InvalidResponse);
    }
    Ok(DesktopRestartResult {
        message: message.to_owned(),
    })
}

impl PreparedComputerUse {
    /// Send one explicit desktop restart with the prepared desktop bearer.
    ///
    /// The acknowledgement is not independent proof of readiness. Failure,
    /// timeout, invalid acknowledgement or cancellation can follow a remote
    /// mutation; no retry, reconciliation or stop/start emulation is attempted.
    pub async fn restart_desktop(
        &self,
        resolution: Option<DesktopResolution>,
    ) -> Result<DesktopRestartResult, Error> {
        self.restart_desktop_with_timeout(resolution, Duration::from_secs(60))
            .await
    }

    async fn restart_desktop_with_timeout(
        &self,
        resolution: Option<DesktopResolution>,
        timeout: Duration,
    ) -> Result<DesktopRestartResult, Error> {
        let value = post_toolbox_json_optional_body(
            &self.toolbox,
            "/computeruse/restart",
            timeout,
            resolution_body(resolution),
            |body| JsonParser::parse(body),
        )
        .await?;
        project(value)
    }
}

#[cfg(test)]
#[path = "computer_use_desktop_restart_tests.rs"]
mod tests;
