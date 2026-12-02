use super::*;
use chrono::Datelike;
use std::time::{SystemTime, UNIX_EPOCH};

/// Lifetime requested from the platform, in seconds (default 3600).
#[derive(Debug, Clone, Copy)]
pub struct PresignedUrlOptions {
    pub expires_in_seconds: u32,
}
impl Default for PresignedUrlOptions {
    fn default() -> Self {
        Self {
            expires_in_seconds: 3600,
        }
    }
}

/// An owned bearer-like URL. Trust the supplied base and never log or share this value.
/// A returned string does not establish usability, proxy compatibility, authorization,
/// lifetime, file existence, or a successful transfer.
pub struct PresignedFileUrl(String);
impl PresignedFileUrl {
    /// Deliberately expose the entire sensitive URL; do not log or share it.
    pub fn expose_url(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for PresignedFileUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresignedFileUrl([REDACTED])")
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static TRACE: std::cell::RefCell<Option<Vec<&'static str>>> = const { std::cell::RefCell::new(None) };
    pub(super) static CLOCK: std::cell::RefCell<Option<Result<Duration, Error>>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
fn trace(stage: &'static str) {
    TRACE.with(|t| {
        if let Some(v) = t.borrow_mut().as_mut() {
            v.push(stage);
        }
    });
}

fn now() -> Result<Duration, Error> {
    #[cfg(test)]
    if let Some(value) = CLOCK.with(|c| c.borrow_mut().take()) {
        return value;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::InvalidConfig)
}

impl DaytonaClient {
    /// Request a signed download URL using the platform key. The caller must trust
    /// and choose the correct sandbox-scoped toolbox base. No URL is fetched.
    /// A signature may be issued even if the request fails or is cancelled; cancellation
    /// does not revoke it. The returned URL is a secret, not proof of transfer or access.
    pub async fn presigned_download_url(
        &self,
        sandbox_id: &str,
        toolbox_base: &str,
        path: &str,
        options: PresignedUrlOptions,
    ) -> Result<PresignedFileUrl, Error> {
        self.presigned(sandbox_id, toolbox_base, path, options, "GET", now)
            .await
    }
    /// Request a signed upload URL using the platform key. The caller must trust
    /// and choose the correct sandbox-scoped toolbox base. No URL is fetched.
    /// A signature may be issued even if the request fails or is cancelled; cancellation
    /// does not revoke it. The returned URL is a secret, not proof of transfer or access.
    pub async fn presigned_upload_url(
        &self,
        sandbox_id: &str,
        toolbox_base: &str,
        path: &str,
        options: PresignedUrlOptions,
    ) -> Result<PresignedFileUrl, Error> {
        self.presigned(sandbox_id, toolbox_base, path, options, "POST", now)
            .await
    }

    async fn presigned(
        &self,
        id: &str,
        base: &str,
        path: &str,
        options: PresignedUrlOptions,
        method: &str,
        clock: impl FnOnce() -> Result<Duration, Error>,
    ) -> Result<PresignedFileUrl, Error> {
        #[cfg(test)]
        trace("id");
        validate_sandbox_id(id)?;
        #[cfg(test)]
        trace("path");
        if !path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        #[cfg(test)]
        trace("ttl");
        if !(1..=604_800).contains(&options.expires_in_seconds) {
            return Err(Error::InvalidConfig);
        }
        let seconds = clock()?
            .as_secs()
            .checked_add(u64::from(options.expires_in_seconds))
            .ok_or(Error::InvalidConfig)?;
        let seconds = i64::try_from(seconds).map_err(|_| Error::InvalidConfig)?;
        let date = chrono::DateTime::from_timestamp(seconds, 0).ok_or(Error::InvalidConfig)?;
        if !(1..=9999).contains(&date.year()) {
            return Err(Error::InvalidConfig);
        }
        let expiry = date.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let url = format!(
            "{}/sandboxes/{}/files/sign",
            self.base,
            encode_sandbox_id(id)
        );
        let body =
            serde_json::json!({"method": method, "path": path, "expires_at": expiry}).to_string();
        let mut response = self
            .client
            .post(url)
            .header("Authorization", format!("Bearer {}", self.key))
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("Content-Type", "application/json")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
            .body(body)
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
        let valid = types
            .next()
            .is_some_and(|v| filesystem::valid_stat_json_type(v.as_bytes()))
            && types.next().is_none();
        if !valid
            || !response
                .headers()
                .get_all(reqwest::header::CONTENT_ENCODING)
                .iter()
                .all(|v| {
                    v.to_str()
                        .is_ok_and(|s| s.trim().eq_ignore_ascii_case("identity"))
                })
        {
            return Err(Error::InvalidResponse);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > 65_536usize.saturating_sub(bytes.len()) {
                return Err(Error::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        let Value::Object(object) = JsonParser::parse(&bytes)? else {
            return Err(Error::InvalidResponse);
        };
        let signature = object
            .get("signature")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(Error::InvalidResponse)?;
        let expiry = object
            .get("expires_at")
            .and_then(Value::as_str)
            .and_then(server_seconds)
            .ok_or(Error::InvalidResponse)?;
        let route = if method == "GET" {
            "download"
        } else {
            "upload"
        };
        Ok(PresignedFileUrl(format!(
            "{}/files/{route}?path={}&expires={expiry}&signature={signature}",
            base.trim_end_matches('/'),
            encode_sandbox_id(path)
        )))
    }
}

pub(super) fn server_seconds(s: &str) -> Option<i64> {
    if !filesystem::valid_file_timestamp(s) {
        return None;
    }
    let b = s.as_bytes();
    let n = |i: usize| u32::from(b[i] - b'0') * 10 + u32::from(b[i + 1] - b'0');
    let year = (n(0) * 100 + n(2)) as i32;
    let date =
        chrono::NaiveDate::from_ymd_opt(year, n(5), n(8))?.and_hms_opt(n(11), n(14), n(17))?;
    let mut i = 19;
    let mut micros = 0u32;
    if b[i] == b'.' {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            if i - start < 6 {
                micros = micros * 10 + u32::from(b[i] - b'0');
            }
            i += 1;
        }
        for _ in (i - start).min(6)..6 {
            micros *= 10;
        }
    }
    let offset = if matches!(b[i], b'Z' | b'z') {
        0i64
    } else {
        let amount = i64::from(n(i + 1) * 3600 + n(i + 4) * 60);
        if b[i] == b'+' {
            amount
        } else {
            -amount
        }
    };
    let seconds = date.and_utc().timestamp().checked_sub(offset)?;
    let utc = chrono::DateTime::from_timestamp(seconds, micros * 1000)?;
    if !(1..=9999).contains(&utc.year()) {
        return None;
    }
    Some(if seconds < 0 && micros != 0 {
        seconds + 1
    } else {
        seconds
    })
}
