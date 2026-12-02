use super::*;
use std::io::{self, Write};

mod multipart;

/// A server-reported file. Accessors deliberately expose sensitive data.
pub struct BulkReadFile {
    path: String,
    bytes: Vec<u8>,
}
impl BulkReadFile {
    /// Sensitive server-reported name; not necessarily a requested path.
    pub fn path(&self) -> &str {
        &self.path
    }
    /// Intentionally expose sensitive file contents.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
impl fmt::Debug for BulkReadFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BulkReadFile([REDACTED])")
    }
}
/// A server-reported per-file failure; accessors expose sensitive values.
pub struct BulkReadError {
    path: String,
    message: String,
    code: Option<String>,
    source: Option<String>,
}
impl BulkReadError {
    /// Sensitive server-reported path.
    pub fn path(&self) -> &str {
        &self.path
    }
    /// Sensitive server-reported message.
    pub fn message(&self) -> &str {
        &self.message
    }
    /// Sensitive server-reported code, when present.
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }
    /// Sensitive server-reported source, when present.
    pub fn source(&self) -> Option<&str> {
        self.source.as_deref()
    }
}
impl fmt::Debug for BulkReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BulkReadError([REDACTED])")
    }
}
/// Sensitive server-reported files and errors, not a completeness or consistency guarantee.
pub struct BulkReadResult {
    files: Vec<BulkReadFile>,
    errors: Vec<BulkReadError>,
}
impl BulkReadResult {
    /// Files in first-name insertion order; duplicate names retain the last bytes.
    pub fn files(&self) -> &[BulkReadFile] {
        &self.files
    }
    /// Server-reported failures in encounter order.
    pub fn errors(&self) -> &[BulkReadError] {
        &self.errors
    }
}
impl fmt::Debug for BulkReadResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BulkReadResult([REDACTED])")
    }
}

// serde writes directly to this bounded buffer, including escapes, without creating
// an intermediate proportional to an unchecked path.
struct CappedWriter(Vec<u8>);
impl Write for CappedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > 65_536usize.saturating_sub(self.0.len()) {
            return Err(io::Error::other("request too large"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl PreparedFilesystem {
    /// Read up to 256 paths in one request. Paths must start with `/`; duplicates
    /// and empty input are sent unchanged. The serialized request is capped at
    /// 65,536 bytes and the explicit whole-response limit is 1..=1,048,576 bytes.
    ///
    /// Results may contain both files and errors. Duplicate names replace bytes in
    /// place; reports need not correspond to inputs or represent a complete or
    /// consistent snapshot. Accessors expose sensitive paths, bytes and errors.
    /// Unlike Python this requires a positive bound, strict MIME and identity
    /// encoding; it has no automatic credential refresh, retry or fallback.
    /// One fs-bearer request has a 60-second network/body deadline; local CPU work
    /// is not hard realtime. Cancellation stops local work only and remote reads may
    /// already have occurred. Authorization, containment and symlinks are unverified.
    pub async fn read_many(
        &self,
        paths: &[String],
        max_response_bytes: usize,
    ) -> Result<BulkReadResult, Error> {
        self.read_many_inner(paths, max_response_bytes, TIMEOUT)
            .await
    }
    pub(super) async fn read_many_inner(
        &self,
        paths: &[String],
        max_response_bytes: usize,
        timeout: Duration,
    ) -> Result<BulkReadResult, Error> {
        #[cfg(test)]
        trace_validation("bulk read limit");
        if !(1..=1_048_576).contains(&max_response_bytes) {
            return Err(Error::InvalidConfig);
        }
        #[cfg(test)]
        trace_validation("bulk read paths");
        if paths.iter().any(|p| !p.starts_with('/')) {
            return Err(Error::InvalidConfig);
        }
        #[cfg(test)]
        trace_validation("bulk read count");
        if paths.len() > 256 {
            return Err(Error::InvalidConfig);
        }
        #[cfg(test)]
        trace_validation("bulk read serialized");
        let mut body = CappedWriter(Vec::new());
        body.write_all(b"{\"paths\":")
            .map_err(|_| Error::InvalidConfig)?;
        serde_json::to_writer(&mut body, paths).map_err(|_| Error::InvalidConfig)?;
        body.write_all(b"}").map_err(|_| Error::InvalidConfig)?;
        let client = safe_client(timeout)?;
        let mut response = client
            .post(format!("{}/files/bulk-download", self.endpoint))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .header("Accept", "multipart/form-data")
            .header("Accept-Encoding", "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
            .body(body.0)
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
        let boundary = multipart::boundary(types.next().ok_or(Error::InvalidResponse)?.as_bytes())?;
        if types.next().is_some()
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
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > max_response_bytes.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        multipart::parse(&body, &boundary)
    }
}
