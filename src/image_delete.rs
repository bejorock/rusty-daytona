use crate::{encode_sandbox_id, filesystem, network_error, python_strip, DaytonaClient, Error};

impl DaytonaClient {
    /// Requests deletion of an image by ID or name without waiting.
    ///
    /// This sends one request, including for the literal name `search`. An
    /// acknowledgement is not proof of deletion, erasure, or cessation of costs.
    /// Errors, timeouts, and cancellation may occur after the request was
    /// delivered; reconcile separately before considering a replay. No lookup,
    /// retry, credential refresh, forced deletion, dependency cleanup, or
    /// follow-up request is performed. Local tests do not establish deployed
    /// authorization, name resolution, or remote effects.
    ///
    /// Unlike the pinned Python v2 client, this method returns sanitized local
    /// configuration errors for invalid strings, processes non-success status
    /// before its body, never refreshes or retries, and applies a bounded,
    /// stricter acknowledgement policy. Rust `&str` excludes nonstrings and
    /// lone surrogates. See `docs/slices/078-image-delete.md` and the frozen
    /// `sdk-python/src/daytona/v2/services.py:390-391` at commit
    /// `7559e8fccd41458acce94f3f6c04b318a8c12511`.
    pub async fn request_image_delete(&self, image_id: &str) -> Result<(), Error> {
        if python_strip(image_id).is_empty() || image_id == "." || image_id == ".." {
            return Err(Error::InvalidConfig);
        }
        let url = format!("{}/images/{}", self.base, encode_sandbox_id(image_id));
        let response = self
            .platform_json_request(reqwest::Method::DELETE, url)
            .send()
            .await
            .map_err(network_error)?;
        #[cfg(test)]
        {
            filesystem::consume_write_ack_observed(response, self.image_ack_observer.as_ref()).await
        }
        #[cfg(not(test))]
        {
            filesystem::consume_write_ack(response).await
        }
    }
}
