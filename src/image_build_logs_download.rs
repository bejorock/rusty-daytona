use crate::{network_error, safe_client, DaytonaClient, Error, ImageBuildLogsUrl};
use std::{fmt, time::Duration};

/// Sensitive bounded output from one explicitly trusted download.
pub struct ImageBuildLogs {
    text: String,
}

impl ImageBuildLogs {
    /// Intentionally expose potentially sensitive log contents.
    pub fn expose_text(&self) -> &str {
        &self.text
    }
}

impl fmt::Debug for ImageBuildLogs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImageBuildLogs([REDACTED])")
    }
}

// Check the raw authority and path before the URL parser normalizes them.
pub(crate) fn trusted_origin(input: &str) -> Result<reqwest::Url, Error> {
    if input.len() > 4096
        || input
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b == b'\\' || b == b'?' || b == b'#')
    {
        return Err(Error::InvalidConfig);
    }
    let (_, rest) = input.split_once("://").ok_or(Error::InvalidConfig)?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.ends_with(':')
        || path.is_some_and(|p| !p.is_empty())
    {
        return Err(Error::InvalidConfig);
    }
    let parsed = reqwest::Url::parse(input).map_err(|_| Error::InvalidConfig)?;
    if parsed.host_str().is_none() || !matches!(parsed.scheme(), "http" | "https") {
        return Err(Error::InvalidConfig);
    }
    if parsed.scheme() == "http" {
        let raw_host = if let Some(tail) = authority.strip_prefix("[::1]") {
            if !tail.is_empty() && !tail.starts_with(':') {
                return Err(Error::InvalidConfig);
            }
            "[::1]"
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if raw_host != "127.0.0.1" && raw_host != "[::1]" {
            return Err(Error::InvalidConfig);
        }
    }
    Ok(parsed)
}

fn preflight(
    url: &ImageBuildLogsUrl,
    origin: &str,
    max_bytes: usize,
    mut observe: impl FnMut(&'static str),
) -> Result<(), Error> {
    observe("origin");
    let origin = trusted_origin(origin)?;
    if origin.origin() != url.parsed_url().origin() {
        return Err(Error::InvalidConfig);
    }
    observe("max_bytes");
    if !(1..=2_097_152).contains(&max_bytes) {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}

impl DaytonaClient {
    /// Download one bounded snapshot from a separately discovered URL, only
    /// after the caller explicitly trusts its origin. This sends no platform
    /// credentials, unlike the pinned Python helper, and may be unauthorized.
    /// It does not guarantee authenticity, freshness, readiness or completeness;
    /// HTTPS trust is not DNS or private-network filtering. No retries, redirects,
    /// streaming output, refresh or discovery are performed.
    pub async fn download_image_build_logs(
        &self,
        url: &ImageBuildLogsUrl,
        trusted_origin: &str,
        max_bytes: usize,
    ) -> Result<ImageBuildLogs, Error> {
        self.download_image_build_logs_with_timeout(
            url,
            trusted_origin,
            max_bytes,
            Duration::from_secs(60),
        )
        .await
    }

    async fn download_image_build_logs_with_timeout(
        &self,
        url: &ImageBuildLogsUrl,
        origin: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<ImageBuildLogs, Error> {
        preflight(url, origin, max_bytes, |_| {})?;
        let origin = trusted_origin(origin)?;
        self.download_retained_build_logs(url.parsed_url(), &origin, max_bytes, timeout)
            .await
    }

    pub(crate) async fn download_retained_build_logs(
        &self,
        destination: &reqwest::Url,
        origin: &reqwest::Url,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<ImageBuildLogs, Error> {
        if destination.origin() != origin.origin() {
            return Err(Error::InvalidConfig);
        }
        let mut destination = destination.clone();
        destination.set_query(Some("follow=false&format=text"));
        let mut response = safe_client(timeout)?
            .get(destination)
            .header(reqwest::header::ACCEPT, "text/plain")
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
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
            .is_some_and(|v| crate::sandbox_entrypoint_logs::valid_text_type(v.as_bytes()))
            || types.next().is_some()
        {
            return Err(Error::InvalidResponse);
        }
        let mut encodings = response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter();
        if let Some(encoding) = encodings.next() {
            let bytes = encoding.as_bytes();
            let start = bytes
                .iter()
                .position(|b| !matches!(b, b' ' | b'\t'))
                .unwrap_or(bytes.len());
            let end = bytes
                .iter()
                .rposition(|b| !matches!(b, b' ' | b'\t'))
                .map_or(start, |i| i + 1);
            if !bytes[start..end].eq_ignore_ascii_case(b"identity") || encodings.next().is_some() {
                return Err(Error::InvalidResponse);
            }
        }
        let limit = max_bytes.min(self.max_body);
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            #[cfg(test)]
            if let Some(observer) = &self.test_body_chunk_observer {
                let _ = observer.send(chunk.len());
            }
            if body
                .len()
                .checked_add(chunk.len())
                .is_none_or(|n| n > limit)
            {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(ImageBuildLogs {
            text: String::from_utf8_lossy(&body).into_owned(),
        })
    }
}

#[cfg(test)]
#[path = "image_build_logs_download_tests.rs"]
mod tests;
