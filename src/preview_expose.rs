use crate::{network_error, preview_management, DaytonaClient, Error, PreviewEndpoint};

impl DaytonaClient {
    /// Request exposure of a port. `public = true` explicitly opts into
    /// credentialless access; `false` corresponds to Python's private default.
    ///
    /// The acknowledgement does not establish reachability, authorization or
    /// actual visibility. The mutation may have occurred even if this call
    /// fails or is dropped; no rollback, retry, lookup or reconciliation occurs.
    /// Returned URLs are opaque and are never contacted by this method.
    pub async fn expose_preview_port(
        &self,
        sandbox_id: &str,
        port: u16,
        public: bool,
    ) -> Result<PreviewEndpoint, Error> {
        let path = preview_management::preview_port_path(self, sandbox_id, port, false)?;
        let response = self
            .platform_json_request(reqwest::Method::PUT, path)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(if public {
                "{\"public\":true}"
            } else {
                "{\"public\":false}"
            })
            .send()
            .await
            .map_err(network_error)?;
        let endpoint = preview_management::read_preview_endpoint(self, response, port).await?;
        if endpoint.public() != public {
            return Err(Error::InvalidResponse);
        }
        Ok(endpoint)
    }
}
