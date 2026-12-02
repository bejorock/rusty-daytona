//! Read-only, bounded secret metadata projection, not secret values.
//!
//! Pinned Python v2 `services.py:1163-1167` and `_api_core.py:164-171`
//! (commit 7559e8fccd41458acce94f3f6c04b318a8c12511) return a dataclass
//! with datetime objects. Rust retains validated timestamp text, discards extras,
//! and applies stricter bounded transport and JSON validation. Listing, writes,
//! values and full Python parity are outside this operation.
use crate::{encode_sandbox_id, filesystem, python_strip, take_string, DaytonaClient, Error};
use serde_json::Value;
use std::fmt;

/// Sensitive metadata. Accessors deliberately expose the server-provided data.
/// Debug conceals all fields, including option presence and collection length.
pub struct SecretMetadata {
    name: String,
    allowed_domains: Vec<String>,
    description: Option<String>,
    created_at: String,
    updated_at: String,
}

impl fmt::Debug for SecretMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretMetadata([REDACTED])")
    }
}

impl SecretMetadata {
    /// Exposes the exact reported name.
    pub fn expose_name(&self) -> &str {
        &self.name
    }
    /// Exposes the ordered reported domains, including duplicates.
    pub fn expose_allowed_domains(&self) -> &[String] {
        &self.allowed_domains
    }
    /// Exposes the optional description.
    pub fn expose_description(&self) -> Option<&str> {
        self.description.as_deref()
    }
    /// Exposes the validated, unmodified creation timestamp.
    pub fn expose_created_at(&self) -> &str {
        &self.created_at
    }
    /// Exposes the validated, unmodified update timestamp.
    pub fn expose_updated_at(&self) -> &str {
        &self.updated_at
    }
}

impl DaytonaClient {
    /// Fetches one bounded metadata object, without a follow-up or secret value.
    ///
    /// Dropping the future cancels local work only; it does not prove remote
    /// cancellation or authorization. Accessors expose sensitive metadata.
    pub async fn get_secret(&self, name: &str) -> Result<SecretMetadata, Error> {
        let url = format!("{}{}", self.base, get_route(name)?);
        parse_secret_metadata(self.read_resource_json(url).await?)
    }
}

pub(crate) fn get_route(name: &str) -> Result<String, Error> {
    if python_strip(name).is_empty() || name == "." || name == ".." {
        return Err(Error::InvalidConfig);
    }
    Ok(format!("/secrets/{}", encode_sandbox_id(name)))
}

/// Project one already strictly decoded item; shared with secret listing.
pub(crate) fn parse_secret_metadata(value: Value) -> Result<SecretMetadata, Error> {
    let mut map = match value {
        Value::Object(map) => map,
        _ => return Err(Error::InvalidResponse),
    };
    let name = take_string(&mut map, "name")?;
    let allowed_domains = match map.remove("allowed_domains") {
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|item| match item {
                Value::String(s) => Ok(s),
                _ => Err(Error::InvalidResponse),
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(Error::InvalidResponse),
    };
    let description = match map.remove("description") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        _ => return Err(Error::InvalidResponse),
    };
    let created_at = take_string(&mut map, "created_at")?;
    let updated_at = take_string(&mut map, "updated_at")?;
    if !filesystem::valid_file_timestamp(&created_at)
        || !filesystem::valid_file_timestamp(&updated_at)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(SecretMetadata {
        name,
        allowed_domains,
        description,
        created_at,
        updated_at,
    })
}
