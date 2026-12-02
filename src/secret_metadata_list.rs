//! One bounded page of project secret metadata, not secret values or iteration.
//!
//! The pinned Python v2 `AsyncSecretsService.list` issues one GET and maps a
//! page (`sdk-python/src/daytona/v2/services.py:1148-1155`, commit
//! `7559e8fccd41458acce94f3f6c04b318a8c12511`). Rust deliberately limits
//! response bytes and item count, strictly validates JSON and timestamps,
//! preserves timestamp text rather than Python datetimes, and discards extras.
//! Neither this operation nor its result establishes authorization or completeness.
use crate::{
    encode_sandbox_id,
    secret_metadata::{parse_secret_metadata, SecretMetadata},
    DaytonaClient, Error,
};
use serde_json::Value;
use std::fmt;

/// Optional parameters for a single secret metadata page.
///
/// Negative and dynamically typed limits cannot be represented:
/// ```compile_fail
/// use rusty_daytona::ListSecretsOptions;
/// let _ = ListSecretsOptions { cursor: None, limit: Some(-1) };
/// ```
/// ```compile_fail
/// use rusty_daytona::ListSecretsOptions;
/// let _ = ListSecretsOptions { cursor: None, limit: Some(true) };
/// ```
/// ```compile_fail
/// use rusty_daytona::ListSecretsOptions;
/// let _ = ListSecretsOptions { cursor: Some(42), limit: None };
/// ```
#[derive(Default)]
pub struct ListSecretsOptions<'a> {
    pub cursor: Option<&'a str>,
    pub limit: Option<u16>,
}
impl fmt::Debug for ListSecretsOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListSecretsOptions([REDACTED])")
    }
}

/// An ordered metadata page. Accessors deliberately disclose sensitive data.
pub struct SecretMetadataPage {
    items: Vec<SecretMetadata>,
    next_cursor: Option<String>,
}
impl fmt::Debug for SecretMetadataPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretMetadataPage([REDACTED])")
    }
}
impl SecretMetadataPage {
    pub(crate) fn into_parts(self) -> (Vec<SecretMetadata>, Option<String>) {
        (self.items, self.next_cursor)
    }
    /// Returns the items in server order, including duplicates.
    pub fn expose_items(&self) -> &[SecretMetadata] {
        &self.items
    }
    /// Returns the exact optional continuation cursor; no automatic paging occurs.
    pub fn expose_next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
}

impl DaytonaClient {
    /// Reads one bounded page of metadata, without iteration, retries or follow-up.
    pub async fn list_secrets(
        &self,
        options: ListSecretsOptions<'_>,
    ) -> Result<SecretMetadataPage, Error> {
        let url = format!("{}{}", self.base, list_route(options)?);
        parse_page(self.read_resource_json(url).await?)
    }
}

pub(crate) fn list_route(options: ListSecretsOptions<'_>) -> Result<String, Error> {
    if options
        .limit
        .is_some_and(|limit| !(1..=200).contains(&limit))
    {
        return Err(Error::InvalidListLimit);
    }
    let mut url = String::from("/secrets");
    let mut separator = '?';
    let mut add = |key: &str, value: &str| {
        url.push(separator);
        separator = '&';
        url.push_str(key);
        url.push('=');
        url.push_str(&encode_sandbox_id(value).replace("%20", "+"));
    };
    if let Some(cursor) = options.cursor {
        add("cursor", cursor);
    }
    if let Some(limit) = options.limit {
        add("limit", &limit.to_string());
    }
    Ok(url)
}

pub(crate) fn parse_page(value: Value) -> Result<SecretMetadataPage, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(items)) = object.remove("secrets") else {
        return Err(Error::InvalidResponse);
    };
    if items.len() > 200 {
        return Err(Error::ResponseTooLarge);
    }
    let next_cursor = match object.remove("next_cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(cursor)) => Some(cursor),
        _ => return Err(Error::InvalidResponse),
    };
    let items = items
        .into_iter()
        .map(parse_secret_metadata)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SecretMetadataPage { items, next_cursor })
}
