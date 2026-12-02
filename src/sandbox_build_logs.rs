use crate::{
    encode_sandbox_id,
    image_build_logs_discovery::{uuid_digits, validated_build_logs_destination},
    image_build_logs_download::trusted_origin,
    network_error, validate_sandbox_id, DaytonaClient, Error, ImageBuildLogs,
};
use std::time::Duration;

// A UUID and a Base58 sandbox ID share the same 128-bit identity. Region is
// relevant only if both IDs explicitly carry one.
fn identity(value: &str) -> Option<(u128, Option<&str>)> {
    if let Some(digits) = uuid_digits(value) {
        return Some((u128::from_str_radix(&digits, 16).ok()?, None));
    }
    let (body, region) = match value.split_once('-') {
        Some((body, region)) => (body, Some(region)),
        None => (value, None),
    };
    if body.is_empty() || body.len() > 22 {
        return None;
    }
    if let Some(region) = region {
        if region.is_empty()
            || region.len() > 64
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return None;
        }
    }
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut number = 0u128;
    for b in body.bytes() {
        let digit = ALPHABET.iter().position(|&c| c == b)? as u128;
        number = number.checked_mul(58)?.checked_add(digit)?;
    }
    let zeros = body.bytes().take_while(|&b| b == b'1').count();
    let significant = ((128 - number.leading_zeros()) as usize).div_ceil(8);
    if zeros + significant != 16 {
        return None;
    }
    Some((number, region))
}

fn same_sandbox_id(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (identity(a), identity(b)) {
        (Some((x, xr)), Some((y, yr))) => x == y && (xr.is_none() || yr.is_none() || xr == yr),
        _ => false,
    }
}

fn preflight(
    sandbox_id: &str,
    origin: &str,
    max_bytes: usize,
    mut observe: impl FnMut(&'static str),
) -> Result<reqwest::Url, Error> {
    observe("id");
    validate_sandbox_id(sandbox_id)?;
    observe("origin");
    let origin = trusted_origin(origin)?;
    observe("limit");
    if !(1..=2_097_152).contains(&max_bytes) {
        return Err(Error::InvalidConfig);
    }
    Ok(origin)
}

impl DaytonaClient {
    /// Fetch one bounded sandbox build-log snapshot with explicit destination trust.
    ///
    /// Discovery uses platform credentials; the destination request never forwards them.
    /// Origin matching does not provide DNS or network confinement, authenticity, or
    /// completeness. There is no follower, retry, redirect or automatic refresh.
    pub async fn get_sandbox_build_logs(
        &self,
        sandbox_id: &str,
        trusted_origin: &str,
        max_bytes: usize,
    ) -> Result<ImageBuildLogs, Error> {
        self.sandbox_build_logs_with_timeout(
            sandbox_id,
            trusted_origin,
            max_bytes,
            Duration::from_secs(60),
        )
        .await
    }

    async fn sandbox_build_logs_with_timeout(
        &self,
        sandbox_id: &str,
        origin: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<ImageBuildLogs, Error> {
        let origin = preflight(sandbox_id, origin, max_bytes, |_| {})?;
        let destination = self.discover_sandbox_build_logs(sandbox_id).await?;
        self.download_retained_build_logs(&destination, &origin, max_bytes, timeout)
            .await
    }

    pub(crate) async fn discover_sandbox_build_logs(
        &self,
        sandbox_id: &str,
    ) -> Result<reqwest::Url, Error> {
        let url = format!(
            "{}/sandboxes/{}/build-logs-url",
            self.base,
            encode_sandbox_id(sandbox_id)
        );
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
        let value = self.decode_resource_json(response).await?;
        let url = value
            .as_object()
            .and_then(|o| o.get("url"))
            .and_then(|v| v.as_str())
            .ok_or(Error::InvalidResponse)?;
        validated_build_logs_destination(url, "sandboxes", |actual| {
            same_sandbox_id(sandbox_id, actual)
        })
    }
}

#[cfg(test)]
#[path = "sandbox_build_logs_tests.rs"]
mod tests;
