//! Request-only named Linux sandbox creation.

use std::{collections::BTreeMap, fmt};

use serde::Serialize;

use crate::{python_strip, DaytonaClient, Error, SandboxCreateAccepted};

/// The optional registered image or snapshot used for a named Linux sandbox.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NamedSandboxCreateSource<'a> {
    DefaultImage,
    Image(&'a str),
    Snapshot(&'a str),
}

impl fmt::Debug for NamedSandboxCreateSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DefaultImage => f.write_str("DefaultImage"),
            Self::Image(_) => f.write_str("Image([REDACTED])"),
            Self::Snapshot(_) => f.write_str("Snapshot([REDACTED])"),
        }
    }
}

#[derive(Serialize)]
struct Body<'a> {
    name: &'a str,
    labels: BTreeMap<&'a str, &'a str>,
    wait_seconds: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot: Option<&'a str>,
}

impl DaytonaClient {
    /// Submit one zero-wait named Linux sandbox creation using a caller-owned key.
    ///
    /// The acknowledgement is not a handle or readiness guarantee; its public
    /// fields and Debug can expose server data. Response tokens are discarded.
    /// Source and name follow Python's blank checks; a nonblank name is preserved
    /// verbatim and stamped into a copy of the labels. The compact request is
    /// capped at 65,536 bytes. The required key is never generated or hashed.
    ///
    /// One POST may create a billable sandbox. Errors, timeouts or cancellation
    /// after transmission can leave an ambiguous outcome, and remote work can
    /// continue. There is no retry, wait, recovery, rollback or cleanup; keeping
    /// the key does not guarantee safe replay. Other create options, rich handles,
    /// nonzero waits, dynamic Python inputs and remote effects are unsupported or
    /// unverified. Successful response checks are stricter than Python's.
    pub async fn request_named_sandbox_create(
        &self,
        source: NamedSandboxCreateSource<'_>,
        name: &str,
        labels: Option<&BTreeMap<String, String>>,
        idempotency_key: &str,
    ) -> Result<SandboxCreateAccepted, Error> {
        let (route, image, snapshot) = match source {
            NamedSandboxCreateSource::DefaultImage => ("/sandboxes", None, None),
            NamedSandboxCreateSource::Image(value) => {
                let value = python_strip(value);
                if value.is_empty() {
                    return Err(Error::InvalidCreateSource);
                }
                ("/sandboxes", Some(value), None)
            }
            NamedSandboxCreateSource::Snapshot(value) => {
                let value = python_strip(value);
                if value.is_empty() {
                    return Err(Error::InvalidCreateSource);
                }
                ("/sandboxes/from-snapshot", None, Some(value))
            }
        };
        if python_strip(name).is_empty() {
            return Err(Error::InvalidSandboxName);
        }
        if let Some(labels) = labels {
            if labels.contains_key("") {
                return Err(Error::InvalidLabelKey);
            }
            if labels.get("name").is_some_and(|value| value != name) {
                return Err(Error::InvalidConfig);
            }
        }
        let key = idempotency_key.as_bytes();
        if key.is_empty()
            || key.first() == Some(&b' ')
            || key.last() == Some(&b' ')
            || !key.iter().all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(Error::InvalidIdempotencyKey);
        }
        let mut stamped = BTreeMap::new();
        if let Some(labels) = labels {
            stamped.extend(labels.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        stamped.insert("name", name);
        let body = serde_json::to_vec(&Body {
            name,
            labels: stamped,
            wait_seconds: 0,
            image,
            snapshot,
        })
        .map_err(|_| Error::InvalidConfig)?;
        if body.len() > 65_536 {
            return Err(Error::InvalidConfig);
        }
        self.submit_sandbox_create(route, idempotency_key, body)
            .await
    }
}

#[cfg(test)]
#[path = "sandbox_named_create_tests.rs"]
mod tests;
