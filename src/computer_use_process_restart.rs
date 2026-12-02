//! Restart one named computer-use add-on process using a prepared desktop grant.
use crate::{
    computer_use_process_running::named_process_route,
    toolbox_read_json::post_toolbox_json_optional_body, Error, JsonParser, PreparedComputerUse,
};
use serde_json::Value;
use std::{fmt, time::Duration};

/// A server-reported acknowledgement, not proof of process identity or restart.
/// Both strings may be sensitive and are disclosed only through explicit accessors.
pub struct ComputerUseProcessRestartResult {
    process_name: String,
    message: String,
}

impl ComputerUseProcessRestartResult {
    /// Disclose the exact server-reported process name, which may differ from the request.
    pub fn expose_process_name(&self) -> &str {
        &self.process_name
    }

    /// Disclose the exact server-reported message.
    pub fn expose_message(&self) -> &str {
        &self.message
    }
}

impl fmt::Debug for ComputerUseProcessRestartResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ComputerUseProcessRestartResult([REDACTED])")
    }
}

fn project(value: Value) -> Result<ComputerUseProcessRestartResult, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let string = |key| {
        object
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(Error::InvalidResponse)
    };
    Ok(ComputerUseProcessRestartResult {
        process_name: string("processName")?,
        message: string("message")?,
    })
}

impl PreparedComputerUse {
    /// Request one named desktop add-on process restart using the prepared bearer.
    ///
    /// The response is only a server report, not proof of restart, readiness or
    /// identity. Failure, timeout or cancellation can follow remote effects; no
    /// retry, refresh, follow-up or rollback is performed. The endpoint and grant
    /// must be trusted, and live grant sufficiency is unverified.
    ///
    /// Unlike Python, responses are strictly parsed and bounded to 65,536 bytes,
    /// redirects and token refresh are refused, and errors are sanitized. Unknown
    /// response properties are discarded; reported strings are not validated
    /// against the requested name. The request and body share a 60-second deadline.
    pub async fn restart_addon_process(
        &self,
        name: &str,
    ) -> Result<ComputerUseProcessRestartResult, Error> {
        self.restart_addon_process_with_timeout(name, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn restart_addon_process_with_timeout(
        &self,
        name: &str,
        timeout: Duration,
    ) -> Result<ComputerUseProcessRestartResult, Error> {
        let route = named_process_route(name, "restart")?;
        let value = post_toolbox_json_optional_body(&self.toolbox, &route, timeout, None, |body| {
            JsonParser::parse(body)
        })
        .await?;
        project(value)
    }
}

#[cfg(test)]
#[path = "computer_use_process_restart_deadline_tests.rs"]
mod deadline_tests;
#[cfg(test)]
#[path = "computer_use_process_restart_http_tests.rs"]
mod http_tests;
#[cfg(test)]
#[path = "computer_use_process_restart_projection_tests.rs"]
mod projection_tests;
#[cfg(test)]
#[path = "computer_use_process_restart_wire_tests.rs"]
mod wire_tests;
