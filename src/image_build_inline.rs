//! Inline, no-context image build submission. This is not a readiness API.

use crate::{
    network_error, python_strip, sandbox_capture_support::encode_capture_json, DaytonaClient,
    Error, ImageBuilder, ImagePullArchitecture,
};
use serde::Serialize;
use std::fmt;

/// Optional inline build fields; potentially sensitive values are redacted in Debug.
#[derive(Default)]
pub struct ImageBuildOptions<'a> {
    pub name: Option<&'a str>,
    pub idle_expiry_seconds: Option<i64>,
    pub region: Option<&'a str>,
    pub cpu_arch: Option<ImagePullArchitecture>,
}

impl fmt::Debug for ImageBuildOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImageBuildOptions([REDACTED])")
    }
}

/// Submission acknowledgement, not an image handle or readiness guarantee.
pub struct ImageBuildAccepted {
    pub(crate) id: String,
}
impl ImageBuildAccepted {
    /// Explicitly expose the exact, potentially sensitive identifier.
    pub fn expose_image_id(&self) -> &str {
        &self.id
    }
}
impl fmt::Debug for ImageBuildAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImageBuildAccepted([REDACTED])")
    }
}

#[derive(Serialize)]
struct Source<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "ref")]
    reference: &'a str,
}
#[derive(Serialize)]
struct Body<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<Source<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dockerfile: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_expiry_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_arch: Option<ImagePullArchitecture>,
}

fn select_region(region: Option<&str>) -> Result<Option<&str>, Error> {
    let Some(region) = region else {
        return Ok(None);
    };
    let stripped = python_strip(region);
    if stripped.is_empty() || stripped.eq_ignore_ascii_case("local") {
        return Ok(None);
    }
    if region.len() > 256
        || region.starts_with(' ')
        || region.ends_with(' ')
        || !region.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(Error::InvalidRegion);
    }
    Ok(Some(region))
}

fn encode_body(builder: &ImageBuilder, options: ImageBuildOptions<'_>) -> Result<Vec<u8>, Error> {
    if builder.has_local_sources() {
        return Err(Error::InvalidCreateSource);
    }
    if options
        .name
        .is_some_and(|name| python_strip(name).is_empty())
    {
        return Err(Error::InvalidConfig);
    }
    let region_id = select_region(options.region)?;
    if options
        .idle_expiry_seconds
        .is_some_and(|value| value != -1 && !(1..=9_007_199_254_740_991).contains(&value))
    {
        return Err(Error::InvalidConfig);
    }
    let reference = builder.bare_registry_ref();
    let dockerfile = if reference.is_none() {
        Some(builder.to_dockerfile())
    } else {
        None
    };
    encode_capture_json(&Body {
        source: reference.map(|reference| Source {
            kind: "registry",
            reference,
        }),
        dockerfile: dockerfile.as_deref(),
        name: options.name,
        idle_expiry_seconds: options.idle_expiry_seconds,
        region_id,
        cpu_arch: options.cpu_arch,
    })
}

impl DaytonaClient {
    /// Submit one inline build without a follow-up GET, retry, wait or cleanup.
    ///
    /// Unlike Python this returns an acknowledgement only. A lost response,
    /// error or cancellation may follow acceptance of billable work; do not
    /// blindly retry. Neither readiness, Dockerfile validity, isolation nor
    /// remote effects are established. Local context uploads are unsupported.
    /// Compact request and response bodies are bounded to 65,536 bytes.
    pub async fn request_image_build(
        &self,
        builder: &ImageBuilder,
        options: ImageBuildOptions<'_>,
    ) -> Result<ImageBuildAccepted, Error> {
        let body = encode_body(builder, options)?;
        let response = self
            .platform_json_request(reqwest::Method::POST, format!("{}/images", self.base))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        let id = self.decode_capture_id(response).await?;
        Ok(ImageBuildAccepted { id })
    }
}

#[cfg(test)]
#[path = "image_build_inline_tests.rs"]
mod tests;
