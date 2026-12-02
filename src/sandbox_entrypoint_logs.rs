use crate::{encode_sandbox_id, network_error, validate_sandbox_id, DaytonaClient, Error};
use std::fmt;

/// Sensitive entrypoint output. The byte bound applies before UTF-8 replacement.
pub struct SandboxEntrypointLogs {
    text: String,
}

impl SandboxEntrypointLogs {
    /// Intentionally expose the possibly sensitive log contents.
    pub fn expose_text(&self) -> &str {
        &self.text
    }
}

impl fmt::Debug for SandboxEntrypointLogs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxEntrypointLogs([REDACTED])")
    }
}

impl DaytonaClient {
    /// Fetch one bounded entrypoint log response. This does not establish log
    /// completeness, freshness, sandbox readiness, or remote cancellation.
    /// Unlike Python, only text/plain and identity encoding are accepted; no
    /// retry, refresh, discovery, streaming or handle binding is performed.
    pub async fn get_sandbox_entrypoint_logs(
        &self,
        sandbox_id: &str,
        max_bytes: usize,
    ) -> Result<SandboxEntrypointLogs, Error> {
        validate_sandbox_id(sandbox_id)?;
        if !(1..=1_048_576).contains(&max_bytes) {
            return Err(Error::InvalidConfig);
        }
        let url = format!(
            "{}/sandboxes/{}/logs",
            self.base,
            encode_sandbox_id(sandbox_id)
        );
        let mut response = self
            .client
            .get(url)
            .header("Authorization", format!("Bearer {}", self.key))
            .header("Accept", "text/plain")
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
        let encoding_headers = response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING);
        let mut encodings = encoding_headers.iter();
        if let Some(encoding) = encodings.next() {
            if !encoding
                .as_bytes()
                .trim_ascii()
                .eq_ignore_ascii_case(b"identity")
                || encodings.next().is_some()
            {
                return Err(Error::InvalidResponse);
            }
        }
        let type_headers = response.headers().get_all(reqwest::header::CONTENT_TYPE);
        let mut types = type_headers.iter();
        if !types.next().is_some_and(|v| valid_text_type(v.as_bytes())) || types.next().is_some() {
            return Err(Error::InvalidResponse);
        }
        let mut body = Vec::new();
        let limit = max_bytes.min(self.max_body);
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            #[cfg(test)]
            if let Some(observer) = &self.test_body_chunk_observer {
                let _ = observer.send(chunk.len());
            }
            if chunk.len() > limit.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(SandboxEntrypointLogs {
            text: String::from_utf8_lossy(&body).into_owned(),
        })
    }
}

// Deliberately narrow HTTP media grammar; parameters are validated but ignored.
pub(crate) fn valid_text_type(input: &[u8]) -> bool {
    fn token(input: &[u8], pos: &mut usize) -> bool {
        let start = *pos;
        while input
            .get(*pos)
            .is_some_and(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c))
        {
            *pos += 1;
        }
        *pos != start
    }
    fn ows(input: &[u8], pos: &mut usize) {
        while input.get(*pos).is_some_and(|c| matches!(c, b' ' | b'\t')) {
            *pos += 1;
        }
    }
    let mut pos = 0;
    ows(input, &mut pos);
    let start = pos;
    if !token(input, &mut pos)
        || !input[start..pos].eq_ignore_ascii_case(b"text")
        || input.get(pos) != Some(&b'/')
    {
        return false;
    }
    pos += 1;
    let start = pos;
    if !token(input, &mut pos) || !input[start..pos].eq_ignore_ascii_case(b"plain") {
        return false;
    }
    loop {
        ows(input, &mut pos);
        if pos == input.len() {
            return true;
        }
        if input[pos] != b';' {
            return false;
        }
        pos += 1;
        ows(input, &mut pos);
        if !token(input, &mut pos) || input.get(pos) != Some(&b'=') {
            return false;
        }
        pos += 1;
        if input.get(pos) != Some(&b'"') {
            if !token(input, &mut pos) {
                return false;
            }
            continue;
        }
        pos += 1;
        loop {
            match input.get(pos).copied() {
                Some(b'"') => {
                    pos += 1;
                    break;
                }
                Some(b'\\') => {
                    pos += 1;
                    if !input
                        .get(pos)
                        .is_some_and(|c| matches!(*c, b'\t' | b' ' | 0x21..=0x7e | 0x80..=0xff))
                    {
                        return false;
                    }
                    pos += 1;
                }
                Some(b'\t' | b' ' | 0x21 | 0x23..=0x5b | 0x5d..=0x7e | 0x80..=0xff) => pos += 1,
                _ => return false,
            }
        }
    }
}

#[cfg(test)]
#[path = "sandbox_entrypoint_logs_tests.rs"]
mod tests;
