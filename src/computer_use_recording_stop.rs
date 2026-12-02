//! Explicit recording stop using a prepared desktop bearer.
use crate::{
    computer_use_recording_lifecycle::{encode_recording_body, post_recording},
    ComputerUseRecording, Error, PreparedComputerUse,
};
use std::time::Duration;

#[derive(serde::Serialize)]
struct StopBody<'a> {
    id: &'a str,
}

impl PreparedComputerUse {
    /// Send one stop request with the literal recording ID in JSON.
    ///
    /// The returned metadata is an untrusted report, not proof of finalization.
    /// A timeout, cancellation, or response error can follow a remote effect;
    /// no polling, retry, or rollback is performed.
    pub async fn stop_recording(&self, id: &str) -> Result<ComputerUseRecording, Error> {
        self.stop_recording_with_timeout(id, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn stop_recording_with_timeout(
        &self,
        id: &str,
        timeout: Duration,
    ) -> Result<ComputerUseRecording, Error> {
        let body = encode_recording_body(&StopBody { id })?;
        post_recording(self, "/computeruse/recordings/stop", body, timeout).await
    }
}

#[cfg(test)]
#[path = "computer_use_recording_stop_tests.rs"]
mod tests;
