use crate::{encode_sandbox_id, filesystem, network_error, python_strip, DaytonaClient, Error};
use serde::Serialize;

#[derive(Serialize)]
struct Promotion<'a> {
    name: &'a str,
}

impl DaytonaClient {
    /// Request naming an anonymous image, returning only the HTTP acknowledgement.
    ///
    /// This is not a general rename operation, and does not prove ownership,
    /// naming, permanence, or any remote effect. Promotion may affect retention
    /// and costs. Errors, timeouts, or cancellation can follow delivery; no
    /// rollback or safe blind replay is guaranteed. There is no lookup, retry,
    /// refresh, or follow-up GET. Unlike Python's PATCH then GET, this returns
    /// no image. Local fixtures do not establish live service behavior.
    /// The compact request and consumed response are limited to 65,536 bytes;
    /// non-success status is handled before the response body.
    pub async fn request_image_promote(&self, image_id: &str, name: &str) -> Result<(), Error> {
        if python_strip(image_id).is_empty() || image_id == "." || image_id == ".." {
            return Err(Error::InvalidConfig);
        }
        if python_strip(name).is_empty() {
            return Err(Error::InvalidConfig);
        }
        let body = crate::sandbox_capture_support::encode_capture_json(&Promotion { name })?;
        let url = format!("{}/images/{}", self.base, encode_sandbox_id(image_id));
        let response = self
            .platform_json_request(reqwest::Method::PATCH, url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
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

#[cfg(test)]
#[path = "image_promote_tests.rs"]
mod tests;
