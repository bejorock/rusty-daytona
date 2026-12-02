//! Prepared-toolbox metrics, with bounded, strict response handling.

use crate::{
    filesystem::{valid_file_timestamp, valid_stat_json_type},
    network_error, safe_client, Error, JsonParser, PreparedToolbox, TIMEOUT,
};
use std::{fmt, time::Duration};

const BODY_LIMIT: usize = 65_536;

/// A single observed metrics response, not a freshness or consistency guarantee.
///
/// The timestamp is preserved verbatim. Unlike Python, integer fields are bounded
/// to u64; whole-body JSON, media headers and response size are strictly checked,
/// including numeric values in otherwise ignored members.
pub struct SystemMetrics {
    timestamp: String,
    cpu_count: u64,
    cpu_utilization: f64,
    memory_usage_bytes: u64,
    memory_total_bytes: u64,
    disk_usage_bytes: u64,
    disk_total_bytes: u64,
}

impl SystemMetrics {
    /// Exact validated wire timestamp.
    pub fn timestamp(&self) -> &str {
        &self.timestamp
    }
    /// Reported CPU count.
    pub fn cpu_count(&self) -> u64 {
        self.cpu_count
    }
    /// Reported CPU utilization in the inclusive range zero to one.
    pub fn cpu_utilization(&self) -> f64 {
        self.cpu_utilization
    }
    /// Reported memory usage in bytes.
    pub fn memory_usage_bytes(&self) -> u64 {
        self.memory_usage_bytes
    }
    /// Reported memory total in bytes.
    pub fn memory_total_bytes(&self) -> u64 {
        self.memory_total_bytes
    }
    /// Reported disk usage in bytes.
    pub fn disk_usage_bytes(&self) -> u64 {
        self.disk_usage_bytes
    }
    /// Reported disk total in bytes.
    pub fn disk_total_bytes(&self) -> u64 {
        self.disk_total_bytes
    }
}
impl fmt::Debug for SystemMetrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SystemMetrics([REDACTED])")
    }
}

fn project(body: &[u8]) -> Result<SystemMetrics, Error> {
    let value = JsonParser::parse_system_metrics(body)?;
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let integer = |key: &str| {
        object
            .get(key)
            .and_then(|v| v.as_u64())
            .ok_or(Error::InvalidResponse)
    };
    let timestamp = object
        .get("timestamp")
        .and_then(|v| v.as_str())
        .filter(|v| valid_file_timestamp(v))
        .ok_or(Error::InvalidResponse)?;
    let cpu_utilization = object
        .get("cpuUtilization")
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
        .ok_or(Error::InvalidResponse)?;
    Ok(SystemMetrics {
        timestamp: timestamp.to_owned(),
        cpu_count: integer("cpuCount")?,
        cpu_utilization,
        memory_usage_bytes: integer("memoryUsageBytes")?,
        memory_total_bytes: integer("memoryTotalBytes")?,
        disk_usage_bytes: integer("diskUsageBytes")?,
        disk_total_bytes: integer("diskTotalBytes")?,
    })
}

impl PreparedToolbox {
    /// Fetch one bounded metrics snapshot using only this prepared bearer.
    ///
    /// The endpoint must be trusted. No refresh, retry, redirect, fallback, or
    /// sandbox state check occurs; live authorization and measurement semantics
    /// are not established. Dropping this future only cancels local work.
    pub async fn metrics(&self) -> Result<SystemMetrics, Error> {
        self.metrics_inner(TIMEOUT, || {}).await
    }

    async fn metrics_inner(
        &self,
        timeout: Duration,
        mut observed_chunk: impl FnMut(),
    ) -> Result<SystemMetrics, Error> {
        let client = safe_client(timeout)?;
        let mut response = client
            .get(format!("{}/system/metrics", self.endpoint))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
            .send()
            .await
            .map_err(network_error)?;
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
        let mut encodings = response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter();
        if let Some(encoding) = encodings.next() {
            if !encoding
                .to_str()
                .is_ok_and(|v| v.trim_matches([' ', '\t']).eq_ignore_ascii_case("identity"))
                || encodings.next().is_some()
            {
                return Err(Error::InvalidResponse);
            }
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            observed_chunk();
            if chunk.len() > BODY_LIMIT.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        project(&body)
    }
}

#[cfg(test)]
#[path = "sandbox_metrics_tests.rs"]
mod tests;
