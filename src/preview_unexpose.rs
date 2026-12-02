//! Explicit, request-only removal of one preview port.

use crate::{network_error, preview_management, DaytonaClient, Error};

impl DaytonaClient {
    /// Request removal of a preview port. Reserved daemon ports are accepted.
    ///
    /// This sends one request, with no retries or follow-up. An acknowledgement
    /// does not establish reachability, authorization, removal, or revocation of
    /// previously issued credentials. An error, timeout, or cancellation can
    /// occur after the server has acted; no rollback or safe replay is implied.
    pub async fn unexpose_preview_port(&self, sandbox_id: &str, port: u16) -> Result<(), Error> {
        let url = preview_management::preview_port_path(self, sandbox_id, port, true)?;
        let response = self
            .platform_json_request(reqwest::Method::DELETE, url)
            .send()
            .await
            .map_err(network_error)?;
        preview_management::preview_ack(self, response).await
    }
}
