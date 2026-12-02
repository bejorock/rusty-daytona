//! Request-only Linux snapshot creation; this is a partial Python comparison.

use crate::sandbox_create_lifecycle::create_lifecycle;
use crate::sandbox_create_ports::create_ports;
use crate::sandbox_placement_region::create_region;
use crate::{
    python_strip, DaytonaClient, Error, SandboxCreateAccepted, SandboxCreatePort,
    SandboxLifecyclePolicyOptions,
};
use reqwest::header::HeaderValue;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fmt,
    io::{self, Write},
};

/// Optional request fields. Debug redacts values and their presence.
#[derive(Clone, Default)]
pub struct LinuxSnapshotCreateOptions<'a> {
    pub name: Option<&'a str>,
    pub labels: Option<&'a BTreeMap<String, String>>,
    pub ports: Option<&'a [SandboxCreatePort]>,
    pub lifecycle_policy: Option<SandboxLifecyclePolicyOptions>,
    pub region: Option<&'a str>,
}
impl fmt::Debug for LinuxSnapshotCreateOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxSnapshotCreateOptions([REDACTED])")
    }
}

#[derive(Serialize)]
struct Body<'a> {
    snapshot: &'a str,
    wait_seconds: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    labels: Option<BTreeMap<&'a str, &'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ports: Option<&'a [SandboxCreatePort]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lifecycle_policy: Option<&'a SandboxLifecyclePolicyOptions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region_id: Option<&'a str>,
}

// The buffer is bounded, though the borrowed-label index and serde escaping may
// still allocate proportionally to inputs before or during serialization.
struct LimitedBody(Vec<u8>);
impl Write for LimitedBody {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > 65_536 - self.0.len() {
            return Err(io::Error::other("request too large"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
thread_local! { static TRACE: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) }; }
#[cfg(test)]
fn stage(s: &'static str) {
    TRACE.with(|t| t.borrow_mut().push(s));
}
#[cfg(not(test))]
fn stage(_: &'static str) {}

impl DaytonaClient {
    /// Submit a single zero-wait snapshot request; returns only an acknowledgement.
    ///
    /// Inputs may be sensitive; the acknowledgement's public fields and Debug
    /// are not redacted. The compact body is limited to 65,536 bytes, although
    /// temporary allocations can be proportional to inputs. Strict response
    /// handling differs from the older create API. No lookup, wait, retry,
    /// rollback or cleanup is performed; timeout or cancellation after sending
    /// leaves an ambiguous remote outcome. Handles, dynamic Python inputs and
    /// other create options are unsupported. No readiness or restoration is proven.
    pub async fn request_linux_sandbox_create_from_snapshot_with_options(
        &self,
        snapshot: &str,
        options: LinuxSnapshotCreateOptions<'_>,
        idempotency_key: &str,
    ) -> Result<SandboxCreateAccepted, Error> {
        stage("snapshot");
        let snapshot = python_strip(snapshot);
        if snapshot.is_empty() {
            return Err(Error::InvalidCreateSource);
        }
        stage("lifecycle");
        let lifecycle_policy = create_lifecycle(options.lifecycle_policy.as_ref())?;
        stage("name");
        if options
            .name
            .is_some_and(|name| python_strip(name).is_empty())
        {
            return Err(Error::InvalidConfig);
        }
        stage("region");
        let region = create_region(options.region)?;
        let region_header = region
            .map(|value| {
                let mut header =
                    HeaderValue::from_bytes(value.as_bytes()).map_err(|_| Error::InvalidRegion)?;
                header.set_sensitive(true);
                Ok::<_, Error>(header)
            })
            .transpose()?;
        stage("ports");
        let ports = create_ports(options.ports)?;
        stage("labels");
        if let Some(labels) = options.labels {
            if labels.contains_key("")
                || options
                    .name
                    .is_some_and(|name| labels.get("name").is_some_and(|v| v != name))
            {
                return Err(Error::InvalidConfig);
            }
        }
        let mut labels = BTreeMap::new();
        if let Some(input) = options.labels {
            labels.extend(input.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        if let Some(name) = options.name {
            labels.insert("name", name);
        }
        let labels = (!labels.is_empty()).then_some(labels);
        stage("key");
        let key = idempotency_key.as_bytes();
        if key.is_empty()
            || key.first() == Some(&b' ')
            || key.last() == Some(&b' ')
            || !key.iter().all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(Error::InvalidIdempotencyKey);
        }
        HeaderValue::from_bytes(key).map_err(|_| Error::InvalidIdempotencyKey)?;
        stage("body");
        let mut body = LimitedBody(Vec::new());
        serde_json::to_writer(
            &mut body,
            &Body {
                snapshot,
                wait_seconds: 0,
                name: options.name,
                labels,
                ports,
                lifecycle_policy,
                region_id: region,
            },
        )
        .map_err(|_| Error::InvalidConfig)?;
        self.submit_sandbox_create_with_region(
            "/sandboxes/from-snapshot",
            idempotency_key,
            body.0,
            region_header,
        )
        .await
    }
}

#[cfg(test)]
#[path = "sandbox_snapshot_create_joint_tests.rs"]
mod tests;
