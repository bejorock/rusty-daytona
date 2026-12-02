//! One bounded page of platform preview-endpoint metadata. No preview URL is
//! contacted, no port is exposed, and no credentials are minted. This partial
//! projection is not a sandbox handle or evidence of reachability/completeness.

use crate::{
    encode_sandbox_id, filesystem, network_error, validate_sandbox_id, DaytonaClient, Error,
};
use serde_json::Value;
use std::fmt;

/// Options for one page. An empty cursor is distinct from an absent cursor.
#[derive(Clone, Default)]
pub struct PreviewEndpointListOptions {
    pub cursor: Option<String>,
    pub limit: Option<u16>,
}
impl fmt::Debug for PreviewEndpointListOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreviewEndpointListOptions([REDACTED])")
    }
}

/// Selected server metadata. The URL and timestamp are sensitive and opaque.
pub struct PreviewEndpoint {
    port: i32,
    public: bool,
    url: String,
    created_at: String,
}
impl fmt::Debug for PreviewEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreviewEndpoint([REDACTED])")
    }
}
impl PreviewEndpoint {
    pub fn port(&self) -> i32 {
        self.port
    }
    pub fn public(&self) -> bool {
        self.public
    }
    /// Deliberately exposes the potentially secret server-provided URL. It is not validated.
    pub fn expose_url(&self) -> &str {
        &self.url
    }
    /// Deliberately exposes the server's exact validated timestamp text.
    pub fn expose_created_at(&self) -> &str {
        &self.created_at
    }
}

/// One ordered page. Accessors deliberately expose potentially sensitive data.
pub struct PreviewEndpointPage {
    items: Vec<PreviewEndpoint>,
    next_cursor: Option<String>,
}
impl fmt::Debug for PreviewEndpointPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreviewEndpointPage([REDACTED])")
    }
}
impl PreviewEndpointPage {
    pub fn expose_items(&self) -> &[PreviewEndpoint] {
        &self.items
    }
    pub fn expose_next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
    pub(crate) fn into_parts(self) -> (Vec<PreviewEndpoint>, Option<String>) {
        (self.items, self.next_cursor)
    }
}

impl DaytonaClient {
    /// Fetch one page without following cursors or contacting returned URLs.
    pub async fn list_preview_endpoints(
        &self,
        sandbox_id: &str,
        options: PreviewEndpointListOptions,
    ) -> Result<PreviewEndpointPage, Error> {
        if options.limit.is_some_and(|n| !(1..=200).contains(&n)) {
            return Err(Error::InvalidListLimit);
        }
        validate_sandbox_id(sandbox_id)?;
        let mut url = format!(
            "{}/sandboxes/{}/ports",
            self.base,
            encode_sandbox_id(sandbox_id)
        );
        let mut separator = '?';
        let mut add = |key: &str, value: &str| {
            url.push(separator);
            separator = '&';
            url.push_str(key);
            url.push('=');
            url.push_str(&encode_sandbox_id(value).replace("%20", "+"));
        };
        if let Some(cursor) = options.cursor.as_deref() {
            add("cursor", cursor);
        }
        if let Some(limit) = options.limit {
            add("limit", &limit.to_string());
        }
        let response = self
            .platform_json_request(reqwest::Method::GET, url)
            .send()
            .await
            .map_err(network_error)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        parse_page(self.decode_preview_endpoints_json(response).await?)
    }
}

fn parse_page(value: Value) -> Result<PreviewEndpointPage, Error> {
    let Value::Object(mut root) = value else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(items)) = root.remove("ports") else {
        return Err(Error::InvalidResponse);
    };
    if items.len() > 200 {
        return Err(Error::ResponseTooLarge);
    }
    let items = items
        .into_iter()
        .map(parse_endpoint)
        .collect::<Result<Vec<_>, _>>()?;
    let next_cursor = match root.remove("next_cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(cursor)) => Some(cursor),
        _ => return Err(Error::InvalidResponse),
    };
    Ok(PreviewEndpointPage { items, next_cursor })
}

pub(crate) fn parse_endpoint(value: Value) -> Result<PreviewEndpoint, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let port = match object.remove("port") {
        Some(Value::Number(n)) => n
            .as_i64()
            .and_then(|v| i32::try_from(v).ok())
            .ok_or(Error::InvalidResponse)?,
        _ => return Err(Error::InvalidResponse),
    };
    let public = match object.remove("public") {
        Some(Value::Bool(v)) => v,
        _ => return Err(Error::InvalidResponse),
    };
    let url = match object.remove("url") {
        Some(Value::String(v)) => v,
        _ => return Err(Error::InvalidResponse),
    };
    let created_at = match object.remove("created_at") {
        Some(Value::String(v)) if filesystem::valid_file_timestamp(&v) => v,
        _ => return Err(Error::InvalidResponse),
    };
    Ok(PreviewEndpoint {
        port,
        public,
        url,
        created_at,
    })
}
