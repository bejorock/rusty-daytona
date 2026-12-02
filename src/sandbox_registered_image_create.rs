//! Request-only creation from a registered image.

use crate::{
    network_error, parse_create_accepted, python_strip, DaytonaClient, Error, SandboxCreateAccepted,
};
use reqwest::header::{HeaderValue, CONTENT_ENCODING, CONTENT_TYPE};
use serde::Serialize;

#[derive(Serialize)]
struct Body<'a> {
    image: &'a str,
    wait_seconds: u8,
}

impl DaytonaClient {
    /// Submit one zero-wait Linux sandbox creation from a registered image.
    ///
    /// The returned projection is an acknowledgement, not a handle or readiness
    /// guarantee. Its public fields and Debug output may contain sensitive data;
    /// response tokens and other unprojected fields are discarded. The image and
    /// caller-owned key may also be sensitive. A compact request is limited to
    /// 65,536 bytes; response media and encoding checks are stricter than Python.
    ///
    /// Creation can continue, fail, or incur charges after transmission, even if
    /// the call errors, times out, or is cancelled. There is no automatic retry,
    /// follow-up, wait, reconciliation, rollback, or cleanup. Retaining the key
    /// does not guarantee replay safety. Other create options, builders, dynamic
    /// Python values, default images, handles, and nonzero waits are unsupported.
    pub async fn request_sandbox_create_from_image(
        &self,
        image: &str,
        idempotency_key: &str,
    ) -> Result<SandboxCreateAccepted, Error> {
        let image = python_strip(image);
        if image.is_empty() {
            return Err(Error::InvalidCreateSource);
        }
        let key = idempotency_key.as_bytes();
        if key.is_empty()
            || key.first() == Some(&b' ')
            || key.last() == Some(&b' ')
            || !key.iter().all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(Error::InvalidIdempotencyKey);
        }
        HeaderValue::from_bytes(key).map_err(|_| Error::InvalidIdempotencyKey)?;
        let body = serde_json::to_vec(&Body {
            image,
            wait_seconds: 0,
        })
        .map_err(|_| Error::InvalidConfig)?;
        if body.len() > 65_536 {
            return Err(Error::InvalidConfig);
        }
        self.submit_sandbox_create("/sandboxes", idempotency_key, body)
            .await
    }

    pub(crate) async fn submit_sandbox_create(
        &self,
        route: &str,
        idempotency_key: &str,
        body: Vec<u8>,
    ) -> Result<SandboxCreateAccepted, Error> {
        self.submit_sandbox_create_with_region(route, idempotency_key, body, None)
            .await
    }

    pub(crate) async fn submit_sandbox_create_with_region(
        &self,
        route: &str,
        idempotency_key: &str,
        body: Vec<u8>,
        region: Option<HeaderValue>,
    ) -> Result<SandboxCreateAccepted, Error> {
        let mut key = HeaderValue::from_bytes(idempotency_key.as_bytes())
            .map_err(|_| Error::InvalidIdempotencyKey)?;
        key.set_sensitive(true);
        let mut request = self
            .platform_json_request(reqwest::Method::POST, format!("{}{route}", self.base))
            .header(CONTENT_TYPE, "application/json")
            .header("Idempotency-Key", key)
            .body(body);
        if let Some(region) = region {
            request = request.header("x-daytona-region", region);
        }
        let response = request.send().await.map_err(network_error)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let headers = response.headers();
        let mut types = headers.get_all(CONTENT_TYPE).iter();
        if let Some(value) = types.next() {
            if value.as_bytes().contains(&b',') || types.next().is_some() {
                return Err(Error::InvalidResponse);
            }
        }
        let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
        if let Some(value) = encodings.next() {
            if encodings.next().is_some()
                || !value
                    .to_str()
                    .ok()
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("identity"))
            {
                return Err(Error::InvalidResponse);
            }
        }
        parse_create_accepted(self.decode_success(response).await?)
    }
}

#[cfg(test)]
#[path = "sandbox_registered_image_create_tests.rs"]
mod tests;
