//! Shared bounded transport for interpreter session identity operations.
use crate::{
    filesystem::valid_stat_json_type, network_error, safe_client, Error, JsonParser,
    PreparedToolbox,
};
use serde_json::Value;
use std::time::Duration;

impl PreparedToolbox {
    /// Build a request to an internal, prefix-relative toolbox route.
    pub(crate) fn interpreter_request(
        &self,
        method: reqwest::Method,
        path: &str,
        timeout: Duration,
    ) -> Result<reqwest::RequestBuilder, Error> {
        debug_assert!(path.starts_with('/'));
        Ok(safe_client(timeout)?
            .request(method, format!("{}{path}", self.endpoint))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            ))
    }
}

pub(crate) async fn decode_interpreter_json(
    mut response: reqwest::Response,
) -> Result<Value, Error> {
    if !response.status().is_success() {
        return Err(Error::HttpStatus {
            status: response.status().as_u16(),
        });
    }
    let mut types = response
        .headers()
        .get_all(reqwest::header::CONTENT_TYPE)
        .iter();
    if !types
        .next()
        .is_some_and(|v| valid_stat_json_type(v.as_bytes()))
        || types.next().is_some()
    {
        return Err(Error::InvalidResponse);
    }
    if !response
        .headers()
        .get_all(reqwest::header::CONTENT_ENCODING)
        .iter()
        .all(|v| {
            v.to_str()
                .is_ok_and(|s| s.trim().eq_ignore_ascii_case("identity"))
        })
    {
        return Err(Error::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_error)? {
        #[cfg(test)]
        crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|observer| {
            if let Some(sender) = observer.borrow_mut().take() {
                let _ = sender.send(());
            }
        });
        if chunk.len() > 65_536usize.saturating_sub(body.len()) {
            return Err(Error::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    JsonParser::parse(&body)
}
