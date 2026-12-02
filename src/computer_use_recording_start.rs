//! Explicit, single-request recording start.
use crate::{
    computer_use_recording_lifecycle::{encode_recording_body, post_recording},
    ComputerUseRecording, Error, PreparedComputerUse,
};
use serde::Serialize;
use std::time::Duration;

#[derive(Serialize)]
struct StartRecordingBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
}

impl PreparedComputerUse {
    /// Request a recording start with an optional, uninterpreted label.
    ///
    /// The compact JSON request is limited to 65,536 bytes. This sends one
    /// request with no retry, refresh, wait or follow-up. The returned metadata
    /// is an untrusted report, not proof of remote state. Failure, timeout or
    /// cancellation may follow remote mutation; no rollback or safe replay is
    /// implied. Live grant sufficiency and server effects are unverified.
    pub async fn start_recording(
        &self,
        label: Option<&str>,
    ) -> Result<ComputerUseRecording, Error> {
        self.start_recording_with_timeout(label, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn start_recording_with_timeout(
        &self,
        label: Option<&str>,
        timeout: Duration,
    ) -> Result<ComputerUseRecording, Error> {
        let body = encode_recording_body(&StartRecordingBody { label })?;
        post_recording(self, "/computeruse/recordings/start", body, timeout).await
    }
}

#[cfg(test)]
#[path = "computer_use_recording_start_tests.rs"]
mod tests;
