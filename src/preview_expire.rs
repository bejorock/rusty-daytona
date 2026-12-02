//! Request-only expiration of sandbox-wide signed preview links.

use crate::{network_error, preview_management, DaytonaClient, Error};

impl DaytonaClient {
    /// Request expiration of previously signed preview links on every port.
    ///
    /// This sends one request and consumes its acknowledgement; it does not
    /// verify reachability, authorization, timing, or actual revocation. The
    /// server may act even if this future is cancelled or returns an error; no
    /// rollback, retry, confirmation, or follow-up is performed. Reconcile
    /// deliberately rather than blindly replaying an ambiguous request.
    pub async fn expire_signed_preview_links(&self, sandbox_id: &str) -> Result<(), Error> {
        let sandbox = preview_management::preview_sandbox_path(self, sandbox_id)?;
        let response = self
            .platform_json_request(
                reqwest::Method::POST,
                format!("{sandbox}/signed-preview-urls/revoke"),
            )
            .send()
            .await
            .map_err(network_error)?;
        preview_management::preview_ack(self, response).await
    }
}
