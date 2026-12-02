use crate::{
    encode_sandbox_id, filesystem::consume_write_ack, network_error, process::validate_process_id,
    safe_client, Error, PreparedToolbox, TIMEOUT,
};
use std::time::Duration;

impl PreparedToolbox {
    /// Request deletion of a process record and its retained logs using the prepared bearer.
    ///
    /// This is one destructive request, not the PTY namespace's guarded deletion.
    /// A successful acknowledgement does not prove deletion or termination. Errors,
    /// timeout and cancellation can occur after remote effects; no retry or cleanup is
    /// performed. The endpoint must be trusted and live grant sufficiency is unverified.
    pub async fn request_process_delete(&self, process_id: &str) -> Result<(), Error> {
        self.request_process_delete_inner(process_id, TIMEOUT).await
    }

    pub(crate) async fn request_process_delete_inner(
        &self,
        process_id: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.request_process_delete_impl(
            process_id,
            timeout,
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn request_process_delete_observed(
        &self,
        process_id: &str,
        timeout: Duration,
        observer: &tokio::sync::mpsc::UnboundedSender<usize>,
    ) -> Result<(), Error> {
        self.request_process_delete_impl(process_id, timeout, Some(observer))
            .await
    }

    async fn request_process_delete_impl(
        &self,
        process_id: &str,
        timeout: Duration,
        #[cfg(test)] observer: Option<&tokio::sync::mpsc::UnboundedSender<usize>>,
    ) -> Result<(), Error> {
        validate_process_id(process_id)?;
        let client = safe_client(timeout)?;
        let response = client
            .delete(format!(
                "{}/processes/{}",
                self.endpoint,
                encode_sandbox_id(process_id)
            ))
            .header("Authorization", format!("Bearer {}", self.token))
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
