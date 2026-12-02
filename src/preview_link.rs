//! Preview lookup and optional registration; returned credentials are never used here.

use crate::{
    network_error,
    preview_management::{preview_json, preview_port_path, read_preview_endpoint},
    process::decode_log_base64,
    DaytonaClient, Error, JsonParser,
};
use serde_json::Value;
use std::fmt;

/// A sensitive, opaque URL and route-returned token with optional advisory expiry.
/// Accessors expose secrets; expiry is not verified or used for authorization.
pub struct PreviewLink {
    url: String,
    token: String,
    expires_at_unix_millis: Option<i64>,
}

impl fmt::Debug for PreviewLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreviewLink([REDACTED])")
    }
}

impl PreviewLink {
    /// Deliberately expose the unvalidated, potentially secret URL.
    pub fn expose_url(&self) -> &str {
        &self.url
    }
    /// Deliberately expose the opaque route token.
    pub fn expose_token(&self) -> &str {
        &self.token
    }
    /// Untrusted metadata; no signature or authorization is checked.
    pub fn expires_at_unix_millis(&self) -> Option<i64> {
        self.expires_at_unix_millis
    }
}

impl DaytonaClient {
    /// Look up a preview link, privately registering a missing endpoint once.
    ///
    /// Registration or token issuance may occur even if this future fails or is
    /// dropped. There is no rollback, retry, endpoint contact, or guarantee of
    /// reachability or authorization. Unlike Python, no handle-based mint is
    /// attempted; only the preview route's token is returned.
    pub async fn get_preview_link(
        &self,
        sandbox_id: &str,
        port: u16,
    ) -> Result<PreviewLink, Error> {
        let path = preview_port_path(self, sandbox_id, port, false)?;
        let response = self
            .platform_json_request(reqwest::Method::GET, path.clone())
            .send()
            .await
            .map_err(network_error)?;
        let endpoint = if response.status() == reqwest::StatusCode::NOT_FOUND {
            self.expose_preview_port(sandbox_id, port, false).await?
        } else {
            read_preview_endpoint(self, response, port).await?
        };
        if endpoint.public() {
            return Ok(PreviewLink {
                url: endpoint.expose_url().to_owned(),
                token: String::new(),
                expires_at_unix_millis: None,
            });
        }
        let response = self
            .platform_json_request(reqwest::Method::POST, format!("{path}/preview-url"))
            .send()
            .await
            .map_err(network_error)?;
        let Value::Object(mut object) = preview_json(self, response).await? else {
            return Err(Error::InvalidResponse);
        };
        let Some(Value::String(url)) = object.remove("url") else {
            return Err(Error::InvalidResponse);
        };
        let Some(Value::String(token)) = object.remove("token") else {
            return Err(Error::InvalidResponse);
        };
        let expires_at_unix_millis = advisory_expiry(&token);
        Ok(PreviewLink {
            url: if url.is_empty() {
                endpoint.expose_url().to_owned()
            } else {
                url
            },
            token,
            expires_at_unix_millis,
        })
    }
}

fn advisory_expiry(token: &str) -> Option<i64> {
    let mut parts = token.split('.');
    let first = parts.next()?;
    let payload = parts.next()?;
    let last = parts.next()?;
    if parts.next().is_some()
        || [first, payload, last].iter().any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return None;
    }
    let mut encoded = payload.replace('-', "+").replace('_', "/");
    while encoded.len() % 4 != 0 {
        encoded.push('=');
    }
    let bytes = decode_log_base64(&encoded).ok()?;
    let Value::Object(object) = JsonParser::parse(&bytes).ok()? else {
        return None;
    };
    let Value::Number(number) = object.get("exp")? else {
        return None;
    };
    let seconds = number.as_f64()?;
    if !seconds.is_finite() || seconds <= 0.0 {
        return None;
    }
    let millis = (seconds * 1000.0).floor();
    if !(0.0..=253_402_300_799_999.0).contains(&millis) {
        return None;
    }
    Some(millis as i64)
}
