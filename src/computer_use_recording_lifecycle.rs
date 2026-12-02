//! Shared bounded recording mutation encoding and metadata response handling.
//! An acknowledgement is not proof of a remote effect; no retry is performed.
use crate::{
    computer_use_recordings::project_recording, sandbox_capture_support::encode_capture_json,
    toolbox_read_json::post_toolbox_json, ComputerUseRecording, Error, JsonParser,
    PreparedComputerUse,
};
use std::time::Duration;

pub(crate) fn encode_recording_body<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    encode_capture_json(value)
}

pub(crate) async fn post_recording(
    desktop: &PreparedComputerUse,
    route: &str,
    body: Vec<u8>,
    timeout: Duration,
) -> Result<ComputerUseRecording, Error> {
    let value = post_toolbox_json(&desktop.toolbox, route, timeout, body, |body| {
        JsonParser::parse_computer_use_recordings(body)
    })
    .await?;
    project_recording(&value)
}

#[cfg(test)]
#[path = "computer_use_recording_lifecycle_tests.rs"]
mod tests;
