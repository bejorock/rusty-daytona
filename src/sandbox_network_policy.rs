//! A bounded, ID-based network-policy read. This is not enforcement or a handle.
use crate::{encode_sandbox_id, validate_sandbox_id, DaytonaClient, Error};
use serde_json::{Map, Value};
use std::fmt;

/// An owned policy response. Accessors expose sensitive values; Debug hides them.
/// It does not establish authorization, consistency or actual enforcement.
#[derive(Clone, PartialEq, Eq)]
pub struct SandboxNetworkPolicyInfo {
    desired: Option<SandboxNetworkPolicy>,
    desired_revision: i64,
    etag: String,
    applied: Option<SandboxNetworkPolicy>,
    applied_revision: Option<i64>,
    applied_start_id: Option<String>,
    status: Option<String>,
    error: Option<String>,
}

/// An owned policy projection; values are sensitive and not locally validated as rules.
#[derive(Clone, PartialEq, Eq)]
pub struct SandboxNetworkPolicy {
    version: i64,
    block_all: bool,
    allow_cidrs: Vec<String>,
    allow_domains: Option<Vec<String>>,
}

impl fmt::Debug for SandboxNetworkPolicyInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxNetworkPolicyInfo([REDACTED])")
    }
}
impl fmt::Debug for SandboxNetworkPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxNetworkPolicy([REDACTED])")
    }
}
impl SandboxNetworkPolicyInfo {
    /// Exposes the desired policy, if present.
    pub fn desired(&self) -> Option<&SandboxNetworkPolicy> {
        self.desired.as_ref()
    }
    /// Exposes the desired revision; no ordering is inferred.
    pub fn desired_revision(&self) -> i64 {
        self.desired_revision
    }
    /// Exposes the exact opaque ETag, not a parsed or normalized token.
    pub fn etag(&self) -> &str {
        &self.etag
    }
    /// Exposes the applied policy, if present.
    pub fn applied(&self) -> Option<&SandboxNetworkPolicy> {
        self.applied.as_ref()
    }
    /// Exposes the applied revision, if present.
    pub fn applied_revision(&self) -> Option<i64> {
        self.applied_revision
    }
    /// Exposes the applied start ID, if it was a string.
    pub fn applied_start_id(&self) -> Option<&str> {
        self.applied_start_id.as_deref()
    }
    /// Exposes the status string, including unknown and empty values.
    pub fn status(&self) -> Option<&str> {
        self.status.as_deref()
    }
    /// Exposes the error string, if it was a string.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}
impl SandboxNetworkPolicy {
    /// Exposes the version.
    pub fn version(&self) -> i64 {
        self.version
    }
    /// Exposes the block-all flag.
    pub fn block_all(&self) -> bool {
        self.block_all
    }
    /// Exposes exact ordered CIDR strings without normalization.
    pub fn allow_cidrs(&self) -> &[String] {
        &self.allow_cidrs
    }
    /// Exposes exact ordered domain strings, distinguishing absent from empty.
    pub fn allow_domains(&self) -> Option<&[String]> {
        self.allow_domains.as_deref()
    }
}

fn required_integer(map: &mut Map<String, Value>, key: &str) -> Result<i64, Error> {
    match map.remove(key) {
        Some(Value::Number(n)) => n.as_i64().ok_or(Error::InvalidResponse),
        _ => Err(Error::InvalidResponse),
    }
}
fn optional_integer(map: &mut Map<String, Value>, key: &str) -> Result<Option<i64>, Error> {
    match map.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_i64().map(Some).ok_or(Error::InvalidResponse),
        _ => Err(Error::InvalidResponse),
    }
}
fn optional_string(map: &mut Map<String, Value>, key: &str) -> Option<String> {
    match map.remove(key) {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}
fn string_list(value: Value) -> Result<Vec<String>, Error> {
    let Value::Array(items) = value else {
        return Err(Error::InvalidResponse);
    };
    items
        .into_iter()
        .map(|v| match v {
            Value::String(s) => Ok(s),
            _ => Err(Error::InvalidResponse),
        })
        .collect()
}
fn optional_policy(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<SandboxNetworkPolicy>, Error> {
    let mut p = match map.remove(key) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(p)) => p,
        _ => return Err(Error::InvalidResponse),
    };
    let version = required_integer(&mut p, "version")?;
    let block_all = match p.remove("block_all") {
        Some(Value::Bool(b)) => b,
        _ => return Err(Error::InvalidResponse),
    };
    let allow_cidrs = string_list(p.remove("allow_cidrs").ok_or(Error::InvalidResponse)?)?;
    let allow_domains = match p.remove("allow_domains") {
        None | Some(Value::Null) => None,
        Some(v) => Some(string_list(v)?),
    };
    Ok(Some(SandboxNetworkPolicy {
        version,
        block_all,
        allow_cidrs,
        allow_domains,
    }))
}
fn project(value: Value, etag: String) -> Result<SandboxNetworkPolicyInfo, Error> {
    let Value::Object(mut root) = value else {
        return Err(Error::InvalidResponse);
    };
    Ok(SandboxNetworkPolicyInfo {
        desired: optional_policy(&mut root, "desired")?,
        desired_revision: required_integer(&mut root, "desired_revision")?,
        etag,
        applied: optional_policy(&mut root, "applied")?,
        applied_revision: optional_integer(&mut root, "applied_revision")?,
        applied_start_id: optional_string(&mut root, "applied_start_id"),
        status: optional_string(&mut root, "status"),
        error: optional_string(&mut root, "error"),
    })
}
fn safe_etag(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.first() != Some(&b' ')
        && bytes.last() != Some(&b' ')
        && bytes.iter().all(|b| (0x20..=0x7e).contains(b))
}
pub(crate) fn response_etag(response: &reqwest::Response) -> Result<String, Error> {
    let mut values = response.headers().get_all(reqwest::header::ETAG).iter();
    let value = values.next().ok_or(Error::InvalidResponse)?;
    if values.next().is_some() || !safe_etag(value.as_bytes()) {
        return Err(Error::InvalidResponse);
    }
    Ok(std::str::from_utf8(value.as_bytes())
        .map_err(|_| Error::InvalidResponse)?
        .to_owned())
}
impl DaytonaClient {
    /// Read one fresh network-policy projection with one platform GET.
    ///
    /// This does not write, wait, cache or verify authorization or enforcement.
    /// The ETag is opaque. Responses have stricter bounded JSON and header
    /// requirements than Python; cancellation affects local work only.
    pub async fn get_sandbox_network_policy(
        &self,
        sandbox_id: &str,
    ) -> Result<SandboxNetworkPolicyInfo, Error> {
        validate_sandbox_id(sandbox_id)?;
        let url = format!(
            "{}/sandboxes/{}/network-policy",
            self.base,
            encode_sandbox_id(sandbox_id)
        );
        let response = self.response(url).await?;
        self.decode_sandbox_network_policy(response).await
    }

    pub(crate) async fn decode_sandbox_network_policy(
        &self,
        response: reqwest::Response,
    ) -> Result<SandboxNetworkPolicyInfo, Error> {
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let etag = response_etag(&response)?;
        project(
            self.decode_sandbox_network_policy_json(response).await?,
            etag,
        )
    }
}

#[cfg(test)]
#[path = "sandbox_network_policy_tests.rs"]
mod tests;
