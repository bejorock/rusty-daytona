//! Shared bounded projection and request machinery for desktop lifecycle calls.
use crate::{
    computer_use_process_map::project, toolbox_read_json::post_toolbox_json_optional_body,
    ComputerUseProcessStatusMap, Error, JsonParser, PreparedComputerUse,
};
use std::{fmt, time::Duration};

/// Supported explicit desktop sizes, narrower than Python's dynamic dataclass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DesktopResolution {
    R1024x768,
    R1280x720,
    R1920x1080,
}

pub(crate) fn resolution_body(resolution: Option<DesktopResolution>) -> Option<Vec<u8>> {
    resolution.map(|resolution| {
        let (width, height) = match resolution {
            DesktopResolution::R1024x768 => (1024, 768),
            DesktopResolution::R1280x720 => (1280, 720),
            DesktopResolution::R1920x1080 => (1920, 1080),
        };
        format!("{{\"resolution\":{{\"width\":{width},\"height\":{height}}}}}").into_bytes()
    })
}

/// A server acknowledgement, not independent proof of desktop state.
pub struct DesktopLifecycleResult {
    message: String,
    status: ComputerUseProcessStatusMap,
}

impl DesktopLifecycleResult {
    /// Explicitly expose the potentially sensitive server message.
    pub fn expose_message(&self) -> &str {
        &self.message
    }

    /// Server-reported process statuses, which may already be stale.
    pub fn status(&self) -> &ComputerUseProcessStatusMap {
        &self.status
    }
}

impl fmt::Debug for DesktopLifecycleResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DesktopLifecycleResult([REDACTED])")
    }
}

fn project_lifecycle(value: serde_json::Value) -> Result<DesktopLifecycleResult, Error> {
    let obj = value.as_object().ok_or(Error::InvalidResponse)?;
    let message = obj
        .get("message")
        .and_then(serde_json::Value::as_str)
        .ok_or(Error::InvalidResponse)?;
    let status = obj.get("status").ok_or(Error::InvalidResponse)?;
    Ok(DesktopLifecycleResult {
        message: message.to_owned(),
        status: project(status.clone())?,
    })
}

pub(crate) async fn request_lifecycle(
    desktop: &PreparedComputerUse,
    route: &str,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<DesktopLifecycleResult, Error> {
    let value = post_toolbox_json_optional_body(&desktop.toolbox, route, timeout, body, |body| {
        JsonParser::parse_computer_use_desktop_lifecycle(body)
    })
    .await?;
    project_lifecycle(value)
}

#[cfg(test)]
#[path = "computer_use_desktop_lifecycle_tests.rs"]
mod tests;
