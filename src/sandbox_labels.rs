//! Replacement labels subset of pinned Python v2 `sandbox.py:815-853,2250-2292`
//! (commit 7559e8fccd41458acce94f3f6c04b318a8c12511). Not a sandbox
//! handle: no metadata refresh or toolbox rebinding is performed.
use crate::{
    encode_sandbox_id, network_error, parse_detail, validate_sandbox_id, DaytonaClient, Error,
};
use serde::Serialize;
use serde_json::Value;
use std::{collections::BTreeMap, fmt};

const LABEL_BODY_LIMIT: usize = 65_536;

/// The server-reported applied labels. Debug deliberately discloses no contents.
pub struct SandboxLabels {
    labels: BTreeMap<String, String>,
}
impl SandboxLabels {
    /// Deliberately disclose the server-reported labels; do not log sensitive data.
    pub fn expose_labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }
}
impl fmt::Debug for SandboxLabels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxLabels([REDACTED])")
    }
}

#[derive(Serialize)]
struct Envelope<'a> {
    labels: &'a BTreeMap<String, String>,
}
fn serialize_labels(labels: &BTreeMap<String, String>) -> Result<Vec<u8>, Error> {
    let body = serde_json::to_vec(&Envelope { labels }).map_err(|_| Error::InvalidResponse)?;
    if body.len() > LABEL_BODY_LIMIT {
        return Err(Error::ResponseTooLarge);
    }
    Ok(body)
}
fn string_labels(value: &Value) -> Result<BTreeMap<String, String>, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    object
        .iter()
        .map(|(key, value)| {
            Ok((
                key.clone(),
                value.as_str().ok_or(Error::InvalidResponse)?.to_owned(),
            ))
        })
        .collect()
}
impl DaytonaClient {
    /// Replace labels and return the server-reported applied map. If `name` is
    /// absent, a fresh detail read preserves its reported value when present.
    /// The read and write are not atomic. Once the PUT is sent, an error or
    /// cancellation may follow a remote change; no retry or rollback is made.
    /// This does not refresh a handle, guarantee durability, or prevent races.
    pub async fn set_sandbox_labels(
        &self,
        sandbox_id: &str,
        labels: &BTreeMap<String, String>,
    ) -> Result<SandboxLabels, Error> {
        validate_sandbox_id(sandbox_id)?;
        if labels.contains_key("") {
            return Err(Error::InvalidLabelKey);
        }
        let mut body = serialize_labels(labels)?;
        let url = format!("{}/sandboxes/{}", self.base, encode_sandbox_id(sandbox_id));
        if !labels.contains_key("name") {
            let response = self
                .platform_json_request(reqwest::Method::GET, url.clone())
                .send()
                .await
                .map_err(network_error)?;
            if !response.status().is_success() {
                return Err(Error::HttpStatus {
                    status: response.status().as_u16(),
                });
            }
            let detail = parse_detail(self.decode_resource_json(response).await?)?;
            if detail.id != sandbox_id {
                return Err(Error::InvalidResponse);
            }
            let current = match detail.extra.get("labels") {
                None | Some(Value::Null) => BTreeMap::new(),
                Some(value) => string_labels(value)?,
            };
            let mut replacement = labels.clone();
            if let Some(name) = current.get("name") {
                replacement.insert("name".to_owned(), name.clone());
            }
            body = serialize_labels(&replacement)?;
        }
        let response = self
            .platform_json_request(reqwest::Method::PUT, format!("{url}/labels"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let value = self.decode_resource_json(response).await?;
        let labels = value
            .as_object()
            .and_then(|object| object.get("labels"))
            .ok_or(Error::InvalidResponse)
            .and_then(string_labels)?;
        Ok(SandboxLabels { labels })
    }
}
