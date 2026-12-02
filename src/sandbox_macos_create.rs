//! Request-only macOS sandbox creation (partial Python parity).

use crate::{python_strip, DaytonaClient, Error, SandboxCreateAccepted};
use reqwest::header::HeaderValue;
use serde::Serialize;
use std::{
    fmt,
    io::{self, Write},
};

/// Optional macOS creation fields. Debug hides both values and presence.
#[derive(Clone, Default)]
pub struct MacosSandboxCreateOptions<'a> {
    pub reservation: Option<&'a str>,
    pub persistent: Option<bool>,
    pub auto_renew: Option<bool>,
}

impl fmt::Debug for MacosSandboxCreateOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacosSandboxCreateOptions([REDACTED])")
    }
}

/// Optional explicit sizing and region; no defaults are inferred.
#[derive(Clone, Default)]
pub struct MacosSandboxSizingOptions<'a> {
    pub cpu: Option<u32>,
    pub memory_gib: Option<f64>,
    pub disk_gib: Option<f64>,
    pub region: Option<&'a str>,
}

impl fmt::Debug for MacosSandboxSizingOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacosSandboxSizingOptions([REDACTED])")
    }
}

#[derive(Serialize)]
struct SizingBody<'a> {
    image: &'a str,
    wait_seconds: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    reservation: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    persistent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_renew: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cores: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_mib: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_mib: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region_id: Option<&'a str>,
}

// The text preflights below accept only printable ASCII, a strict subset of
// HeaderValue's accepted bytes. Construct headers only after bounded body
// serialization, so oversized caller strings cannot cause an earlier copy.
fn sizing_region_header(value: &str) -> Result<HeaderValue, Error> {
    let mut header = HeaderValue::from_str(value).map_err(|_| Error::InvalidRegion)?;
    header.set_sensitive(true);
    #[cfg(test)]
    SIZING_HEADERS.with(|t| t.borrow_mut().push(("region", header.is_sensitive())));
    Ok(header)
}

fn sizing_key_header(value: &[u8]) -> Result<(), Error> {
    HeaderValue::from_bytes(value).map_err(|_| Error::InvalidIdempotencyKey)?;
    #[cfg(test)]
    SIZING_HEADERS.with(|t| t.borrow_mut().push(("key", false)));
    Ok(())
}

fn sizing_mib(value: Option<f64>, minimum: f64) -> Result<Option<u32>, Error> {
    value
        .map(|gib| {
            let mib = gib * 1024.0;
            if !mib.is_finite()
                || mib.fract() != 0.0
                || !(minimum..=f64::from(i32::MAX)).contains(&mib)
            {
                return Err(Error::InvalidConfig);
            }
            Ok(mib as u32)
        })
        .transpose()
}

#[cfg(test)]
thread_local! {
    static SIZING_TRACE: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
    static SIZING_HEADERS: std::cell::RefCell<Vec<(&'static str, bool)>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[derive(Serialize)]
struct Body<'a> {
    image: &'a str,
    wait_seconds: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    reservation: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    persistent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_renew: Option<bool>,
}

#[cfg(test)]
thread_local! {
    static PREFLIGHT_TRACE: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
}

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

impl DaytonaClient {
    /// Submit one zero-wait macOS creation with explicit sizing and region.
    ///
    /// This is partial Python behavior: there is no client-wide target, inferred
    /// sizing, Python handle, wait, retry, lookup or cleanup. A timeout, lost
    /// acknowledgement or cancellation can leave effects and charges; even an
    /// omitted reservation can trigger organization auto-reservation. No live
    /// routing, capacity, provisioning, billing or persistence is established.
    pub async fn request_macos_sandbox_create_with_sizing(
        &self,
        image: &str,
        options: MacosSandboxCreateOptions<'_>,
        sizing: MacosSandboxSizingOptions<'_>,
        idempotency_key: &str,
    ) -> Result<SandboxCreateAccepted, Error> {
        #[cfg(test)]
        SIZING_TRACE.with(|t| t.borrow_mut().push("image"));
        let image = python_strip(image);
        if image.is_empty() {
            return Err(Error::InvalidCreateSource);
        }
        #[cfg(test)]
        SIZING_TRACE.with(|t| t.borrow_mut().push("renewal"));
        if options.auto_renew.is_some() && options.reservation != Some("new") {
            return Err(Error::InvalidConfig);
        }
        #[cfg(test)]
        SIZING_TRACE.with(|t| t.borrow_mut().push("cpu"));
        if sizing
            .cpu
            .is_some_and(|cpu| !(4..=i32::MAX as u32).contains(&cpu))
        {
            return Err(Error::InvalidConfig);
        }
        #[cfg(test)]
        SIZING_TRACE.with(|t| t.borrow_mut().push("memory"));
        let memory_mib = sizing_mib(sizing.memory_gib, 4096.0)?;
        #[cfg(test)]
        SIZING_TRACE.with(|t| t.borrow_mut().push("disk"));
        let disk_mib = sizing_mib(sizing.disk_gib, 81920.0)?;
        #[cfg(test)]
        SIZING_TRACE.with(|t| t.borrow_mut().push("region"));
        let region = crate::sandbox_placement_region::create_region(sizing.region)?;
        #[cfg(test)]
        SIZING_TRACE.with(|t| t.borrow_mut().push("key"));
        let key = idempotency_key.as_bytes();
        if key.is_empty()
            || key.first() == Some(&b' ')
            || key.last() == Some(&b' ')
            || !key.iter().all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(Error::InvalidIdempotencyKey);
        }
        #[cfg(test)]
        SIZING_TRACE.with(|t| t.borrow_mut().push("serialization"));
        let body = SizingBody {
            image,
            wait_seconds: 0,
            reservation: options.reservation,
            persistent: options.persistent,
            auto_renew: options.auto_renew,
            cores: sizing.cpu,
            memory_mib,
            disk_mib,
            region_id: region,
        };
        let mut writer = LimitedBody(Vec::new());
        serde_json::to_writer(&mut writer, &body).map_err(|_| Error::InvalidConfig)?;
        let region_header = region.map(sizing_region_header).transpose()?;
        sizing_key_header(key)?;
        self.submit_sandbox_create_with_region(
            "/sandboxes/macos",
            idempotency_key,
            writer.0,
            region_header,
        )
        .await
    }

    /// Submit one zero-wait macOS create request; returns an acknowledgement, not a handle.
    ///
    /// Explicit `new`, or omission when the organization auto-reserves, may incur
    /// charges. Timeout, lost acknowledgement, or cancellation after transmission
    /// can leave remote effects and costs. No retry, wait, lookup, rollback, or
    /// cleanup is performed; retaining the key does not guarantee replay safety.
    /// The response projection's fields and Debug may contain sensitive values.
    /// Other create options, Python handles, events, tokens, and typed service
    /// errors are unsupported. No image eligibility, capacity, persistence, renewal,
    /// readiness, or absence of charges is established by an acknowledgement.
    pub async fn request_macos_sandbox_create(
        &self,
        image: &str,
        options: MacosSandboxCreateOptions<'_>,
        idempotency_key: &str,
    ) -> Result<SandboxCreateAccepted, Error> {
        let image = python_strip(image);
        if image.is_empty() {
            return Err(Error::InvalidCreateSource);
        }
        #[cfg(test)]
        PREFLIGHT_TRACE.with(|trace| trace.borrow_mut().push("renewal"));
        if options.auto_renew.is_some() && options.reservation != Some("new") {
            return Err(Error::InvalidConfig);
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
        let body = Body {
            image,
            wait_seconds: 0,
            reservation: options.reservation,
            persistent: options.persistent,
            auto_renew: options.auto_renew,
        };
        #[cfg(test)]
        PREFLIGHT_TRACE.with(|trace| trace.borrow_mut().push("serialization"));
        let mut writer = LimitedBody(Vec::new());
        serde_json::to_writer(&mut writer, &body).map_err(|_| Error::InvalidConfig)?;
        self.submit_sandbox_create("/sandboxes/macos", idempotency_key, writer.0)
            .await
    }
}

#[cfg(test)]
#[path = "sandbox_macos_create_joint_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "sandbox_macos_sizing_joint_tests.rs"]
mod sizing_tests;
