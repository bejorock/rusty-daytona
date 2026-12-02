use crate::{encode_sandbox_id, network_error, validate_sandbox_id, DaytonaClient, Error};
use std::fmt;

/// A validated discovery result. Its destination is sensitive and is not a trust decision.
/// No download or network request to this destination is performed by discovery.
pub struct ImageBuildLogsUrl {
    original: String,
    parsed: reqwest::Url,
}

impl fmt::Debug for ImageBuildLogsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImageBuildLogsUrl([REDACTED])")
    }
}

impl ImageBuildLogsUrl {
    /// Intentionally exposes the exact sensitive URL returned by the platform.
    pub fn expose_url(&self) -> &str {
        &self.original
    }

    pub(crate) fn parsed_url(&self) -> &reqwest::Url {
        &self.parsed
    }

    #[cfg(test)]
    pub(crate) fn from_test_url(url: reqwest::Url) -> Self {
        Self {
            original: url.as_str().to_owned(),
            parsed: url,
        }
    }
}

pub(crate) fn uuid_digits(input: &str) -> Option<String> {
    let inner = if let Some(value) = input.strip_prefix("urn:uuid:") {
        value
    } else if let Some(value) = input.strip_prefix('{').and_then(|v| v.strip_suffix('}')) {
        value
    } else {
        input
    };
    let bytes = inner.as_bytes();
    if bytes.len() != 32 && bytes.len() != 36 {
        return None;
    }
    let mut digits = String::with_capacity(32);
    for (i, &b) in bytes.iter().enumerate() {
        if bytes.len() == 36 && matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return None;
            }
        } else if b.is_ascii_hexdigit() {
            digits.push((b as char).to_ascii_lowercase());
        } else {
            return None;
        }
    }
    Some(digits)
}

fn same_image_id(a: &str, b: &str) -> bool {
    a == b || matches!((uuid_digits(a), uuid_digits(b)), (Some(a), Some(b)) if a == b)
}

fn validate_url(original: &str, image_id: &str) -> Result<ImageBuildLogsUrl, Error> {
    let parsed = validated_build_logs_destination(original, "images", |actual| {
        same_image_id(actual, image_id)
    })?;
    Ok(ImageBuildLogsUrl {
        original: original.to_owned(),
        parsed,
    })
}

pub(crate) fn validated_build_logs_destination(
    original: &str,
    collection: &str,
    accept_id: impl FnOnce(&str) -> bool,
) -> Result<reqwest::Url, Error> {
    let invalid = || Error::InvalidResponse;
    if original.is_empty()
        || original.len() > 4096
        || original
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'?' | b'#'))
    {
        return Err(invalid());
    }
    let (scheme, rest) = original.split_once("://").ok_or_else(invalid)?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(invalid());
    }
    let path_start = rest.find('/').ok_or_else(invalid)?;
    let authority = &rest[..path_start];
    let path = &rest[path_start..];
    if authority.is_empty() || authority.contains('@') || path.contains('%') {
        return Err(invalid());
    }
    // Reject empty ports explicitly; URL parsers may normalize them away.
    if authority.ends_with(':') {
        return Err(invalid());
    }
    if scheme.eq_ignore_ascii_case("http") {
        let host = if authority.starts_with('[') {
            let end = authority.find(']').ok_or_else(invalid)?;
            &authority[..=end]
        } else {
            authority.split(':').next().ok_or_else(invalid)?
        };
        if host != "127.0.0.1" && host != "[::1]" {
            return Err(invalid());
        }
    }
    let parsed = reqwest::Url::parse(original).map_err(|_| invalid())?;
    if parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != path
    {
        return Err(invalid());
    }
    let prefix = format!("/build-logs/{collection}/");
    let actual = path.strip_prefix(&prefix).ok_or_else(invalid)?;
    if actual.is_empty() || actual.contains('/') || !accept_id(actual) {
        return Err(invalid());
    }
    Ok(parsed)
}

impl DaytonaClient {
    /// Discovers one image build-log URL without fetching it.
    ///
    /// The returned host is not established as trusted, credential-free, live or usable;
    /// validation is not DNS confinement or SSRF protection. There is no retry,
    /// redirect, polling, streaming, follow-up or log completeness guarantee.
    /// Unlike the pinned Python follow helper, this only discovers and imposes a
    /// strict image path and scheme policy. Python scopes its destination with its token.
    pub async fn discover_image_build_logs(
        &self,
        image_id: &str,
    ) -> Result<ImageBuildLogsUrl, Error> {
        validate_sandbox_id(image_id)?;
        let url = format!(
            "{}/images/{}/build-logs-url",
            self.base,
            encode_sandbox_id(image_id)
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
        validate_url(url, image_id)
    }
}

#[cfg(test)]
#[path = "image_build_logs_discovery_tests.rs"]
mod tests;
