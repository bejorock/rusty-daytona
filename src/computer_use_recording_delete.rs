use crate::{
    encode_sandbox_id, filesystem::consume_write_ack, network_error, python_strip, safe_client,
    Error, PreparedComputerUse,
};
use std::time::Duration;

impl PreparedComputerUse {
    /// Send one request to delete a recording using the prepared desktop bearer.
    ///
    /// An acknowledgement does not establish erasure or any remote effect. A
    /// timeout, error or cancellation may occur after an effect; no retry,
    /// reconciliation, or local file operation is performed.
    pub async fn delete_recording(&self, id: &str) -> Result<(), Error> {
        self.delete_recording_with_timeout(id, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn delete_recording_with_timeout(
        &self,
        id: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.delete_recording_impl(
            id,
            timeout,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(test)]
    async fn delete_recording_observed(
        &self,
        id: &str,
        timeout: Duration,
        observer: &tokio::sync::mpsc::UnboundedSender<usize>,
    ) -> Result<(), Error> {
        self.delete_recording_impl(id, timeout, Some(observer))
            .await
    }

    async fn delete_recording_impl(
        &self,
        id: &str,
        timeout: Duration,
        #[cfg(test)] observer: Option<&tokio::sync::mpsc::UnboundedSender<usize>>,
    ) -> Result<(), Error> {
        if python_strip(id).is_empty() || id == "." || id == ".." {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        let response = client
            .delete(format!(
                "{}/computeruse/recordings/{}",
                self.toolbox.endpoint,
                encode_sandbox_id(id)
            ))
            .header("Authorization", format!("Bearer {}", self.toolbox.token))
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
            .send()
            .await
            .map_err(network_error)?;
        #[cfg(test)]
        if observer.is_some() {
            return crate::filesystem::consume_write_ack_observed(response, observer).await;
        }
        consume_write_ack(response).await
    }
}

#[cfg(test)]
#[path = "computer_use_recording_delete_tests.rs"]
mod tests;
