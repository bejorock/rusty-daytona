//! Bounded registry image pull submission; not an image handle or readiness wait.

use crate::{network_error, python_strip, DaytonaClient, Error};
use serde::Serialize;
use std::{
    fmt,
    io::{self, Write},
};

const BODY_LIMIT: usize = 65_536;

/// Optional image creation fields. Values are exposed only to the service.
#[derive(Default)]
pub struct ImagePullOptions<'a> {
    pub name: Option<&'a str>,
    pub idle_expiry_seconds: Option<i64>,
    pub region: Option<&'a str>,
    pub cpu_arch: Option<ImagePullArchitecture>,
}

impl fmt::Debug for ImagePullOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImagePullOptions([REDACTED])")
    }
}

/// Supported registry image architectures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ImagePullArchitecture {
    Amd64,
    Arm64,
}

/// An acknowledgement only; it is not proof of a ready or usable image.
pub struct ImagePullAccepted {
    id: String,
}
impl ImagePullAccepted {
    /// Deliberately exposes the exact, potentially sensitive image identifier.
    pub fn expose_image_id(&self) -> &str {
        &self.id
    }
}
impl fmt::Debug for ImagePullAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImagePullAccepted([REDACTED])")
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
    source: Source<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_expiry_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_arch: Option<ImagePullArchitecture>,
}

// The writer never accumulates more than the request limit, even for huge inputs.
struct BoundedBody(Vec<u8>);
impl Write for BoundedBody {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > BODY_LIMIT - self.0.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "body limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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

fn encode_body(image: &str, options: ImagePullOptions<'_>) -> Result<Vec<u8>, Error> {
    let image = python_strip(image);
    if image.is_empty()
        || image.ends_with('\\')
        || image.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}')
    {
        return Err(Error::InvalidConfig);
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
        .is_some_and(|value| value != -1 && value <= 0)
    {
        return Err(Error::InvalidConfig);
    }
    let body = Body {
        source: Source {
            kind: "registry",
            reference: image,
        },
        name: options.name,
        idle_expiry_seconds: options.idle_expiry_seconds,
        region_id,
        cpu_arch: options.cpu_arch,
    };
    let mut writer = BoundedBody(Vec::with_capacity(BODY_LIMIT));
    serde_json::to_writer(&mut writer, &body).map_err(|_| Error::InvalidConfig)?;
    Ok(writer.0)
}

impl DaytonaClient {
    /// Submit one registry pull without following it up or waiting for readiness.
    ///
    /// Submission may start billable work even if this call fails or is cancelled;
    /// neither rollback nor safe replay is promised. No polling, retry, credential
    /// refresh, cleanup, or remote-effect verification is performed. Unlike Python,
    /// this returns only an acknowledgement and accepts positive idle values through
    /// i64::MAX; request and response sizes and transport are strictly bounded.
    pub async fn request_image_pull(
        &self,
        image: &str,
        options: ImagePullOptions<'_>,
    ) -> Result<ImagePullAccepted, Error> {
        let body = encode_body(image, options)?;
        let response = self
            .platform_json_request(reqwest::Method::POST, format!("{}/images", self.base))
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
        let id = value
            .as_object()
            .and_then(|o| o.get("id"))
            .and_then(|v| v.as_str())
            .ok_or(Error::InvalidResponse)?;
        if python_strip(id).is_empty() || id == "." || id == ".." {
            return Err(Error::InvalidResponse);
        }
        Ok(ImagePullAccepted { id: id.to_owned() })
    }
}

#[cfg(test)]
#[path = "image_pull_tests.rs"]
mod tests;
