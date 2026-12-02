mod watch;
pub(crate) use watch::valid_event_stream_type;
pub use watch::{DirectoryWatch, DirectoryWatchEvent, FilesystemWatchEvent};
mod bulk;
mod bulk_read;
#[cfg(test)]
#[path = "filesystem_bulk_read_http_tests.rs"]
mod bulk_read_http_tests;
mod download_file;
#[cfg(all(test, unix))]
#[path = "filesystem_download_file_http_tests.rs"]
mod download_file_http_tests;
#[cfg(all(test, unix))]
#[path = "filesystem_download_file_local_tests.rs"]
mod download_file_local_tests;
mod upload_file;
#[cfg(all(test, unix))]
#[path = "filesystem_upload_file_http_tests.rs"]
mod upload_file_http_tests;
#[cfg(test)]
#[path = "filesystem_upload_file_local_tests.rs"]
mod upload_file_local_tests;
use super::*;
pub use bulk::{BulkWriteFile, BulkWriteResult};
pub use bulk_read::{BulkReadError, BulkReadFile, BulkReadResult};

// Per-thread, opt-in observation of validation evaluation in synchronous polls.
// No shared state or instrumentation is present in production builds.
#[cfg(test)]
thread_local! {
    pub(super) static VALIDATION_TRACE: std::cell::RefCell<Option<Vec<&'static str>>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
thread_local! {
    pub(super) static READ_CHUNK_OBSERVER: std::cell::RefCell<Option<tokio::sync::oneshot::Sender<()>>> = const { std::cell::RefCell::new(None) };
}
// Scoped to a single glob/grep test future, including across task migrations.
#[cfg(test)]
tokio::task_local! {
    pub(super) static SEARCH_CHUNK_OBSERVER: std::cell::RefCell<Option<tokio::sync::oneshot::Sender<()>>>;
}
#[cfg(test)]
fn observe_search_chunk(chunk: &[u8]) {
    if !chunk.is_empty() {
        let _ = SEARCH_CHUNK_OBSERVER.try_with(|observer| {
            if let Some(sender) = observer.borrow_mut().take() {
                let _ = sender.send(());
            }
        });
    }
}
#[cfg(test)]
fn trace_validation(stage: &'static str) {
    VALIDATION_TRACE.with(|trace| {
        if let Some(trace) = trace.borrow_mut().as_mut() {
            trace.push(stage);
        }
    });
}

/// Platform-issued filesystem grant material, not a connection or sandbox handle.
///
/// Trust the endpoint: validation is not SSRF protection. Plain HTTP is for trusted
/// private networks only. The grant's live sufficiency and complete authority are
/// unknown; a 403 is authoritative. Protect the endpoint and bearer from disclosure.
pub struct PreparedFilesystem {
    pub(super) endpoint: String,
    pub(super) token: String,
    pub(super) expires_at: String,
}
impl fmt::Debug for PreparedFilesystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedFilesystem")
            .field("material", &"[REDACTED]")
            .finish()
    }
}

/// Optional sensitive permission and ownership strings. None is omitted; empty is sent.
/// Values are forwarded without parsing or validation and may allocate proportionally.
#[derive(Default)]
pub struct FilesystemPermissionsOptions {
    /// Optional mode string.
    pub mode: Option<String>,
    /// Optional owner string.
    pub owner: Option<String>,
    /// Optional group string.
    pub group: Option<String>,
}
impl fmt::Debug for FilesystemPermissionsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FilesystemPermissionsOptions([REDACTED])")
    }
}

/// Exact sensitive file contents. Debug exposes only the byte count.
pub struct FileBytes(Vec<u8>);
impl fmt::Debug for FileBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileBytes")
            .field("len", &self.0.len())
            .finish()
    }
}
impl FileBytes {
    /// Intentionally expose sensitive bytes; do not log them.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }
}
/// Owned sensitive UTF-8 file contents. Debug never reveals content or length.
pub struct FileText(String);
impl fmt::Debug for FileText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileText([REDACTED])")
    }
}
impl FileText {
    /// Deliberately expose sensitive contents; do not log them.
    pub fn expose_text(&self) -> &str {
        &self.0
    }
}
impl PreparedFilesystem {
    /// Sensitive endpoint; do not log it.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
    /// Sensitive bearer; do not log it.
    pub fn expose_access_token(&self) -> &str {
        &self.token
    }
    /// Server-supplied expiry, not a validity guarantee.
    pub fn expires_at(&self) -> &str {
        &self.expires_at
    }

    /// Download and strictly decode UTF-8 without newline, BOM or Unicode normalization.
    /// The byte limit is 1..=1 MiB. No partial result is returned. Paths and text
    /// are sensitive. The 60-second request/body deadline is not a CPU deadline.
    /// Uses one fs-bearer request; no retry, refresh or local filesystem access.
    /// Remote encoding, permissions, symlinks and consistency are not guaranteed.
    /// Python surrogate strings and its exception taxonomy are not supported.
    pub async fn read_text(&self, path: &str, max_bytes: usize) -> Result<FileText, Error> {
        self.read_text_inner(path, max_bytes, TIMEOUT).await
    }

    /// Send the exact UTF-8 bytes as one non-atomic multipart write (at most 1 MiB).
    /// No normalization, local file access, stat, retry, refresh or cleanup occurs.
    /// Path and content are sensitive. Errors or cancellation can follow partial or
    /// complete remote changes; do not blindly replay or assume rollback. An
    /// acknowledgement proves neither content, consistency, atomicity nor durability.
    /// Remote permissions and symlinks are unverified. This method does not request
    /// atomic mode; use `write_text_with_atomic` to request it explicitly.
    /// Rust strings exclude Python surrogate-containing strings.
    pub async fn write_text(&self, path: &str, content: &str) -> Result<(), Error> {
        self.write_text_inner(path, content, TIMEOUT).await
    }

    /// Send exact UTF-8 bytes with an optional atomic request. False omits the flag;
    /// true requests atomic mode but proves no atomicity, rollback, durability,
    /// consistency, containment, ownership or parent cleanup. Path, content,
    /// endpoint and bearer are sensitive. Input is capped at 1 MiB of UTF-8,
    /// acknowledgement at 65,536 bytes and request/body deadline at 60 seconds.
    /// Success is only an acknowledgement; errors, timeout or cancellation can
    /// follow remote effects. Dropping stops local work only. No retry, fallback,
    /// stat, rename, reconciliation or cleanup occurs; do not blindly replay.
    pub async fn write_text_with_atomic(
        &self,
        path: &str,
        content: &str,
        atomic: bool,
    ) -> Result<(), Error> {
        self.write_text_with_atomic_inner(path, content, atomic, TIMEOUT)
            .await
    }

    pub(super) async fn write_text_with_atomic_inner(
        &self,
        path: &str,
        content: &str,
        atomic: bool,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.write_bytes_with_atomic_inner(path, content.as_bytes(), atomic, timeout)
            .await
    }

    pub(super) async fn read_text_inner(
        &self,
        path: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<FileText, Error> {
        let bytes = self.read_bytes_inner(path, max_bytes, timeout).await?;
        String::from_utf8(bytes.0)
            .map(FileText)
            .map_err(|_| Error::InvalidResponse)
    }
    pub(super) async fn write_text_inner(
        &self,
        path: &str,
        content: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.write_bytes_inner(path, content.as_bytes(), timeout)
            .await
    }

    /// Read one absolute `/`-rooted path into memory with an explicit 1..=1 MiB cap.
    ///
    /// One bearer-only GET, no retry, refresh, fallback or partial result. A total
    /// 60-second deadline covers response headers and body. Paths and returned bytes
    /// are sensitive; remote authorization, symlink handling, consistency and costs
    /// are not guaranteed. Cancellation stops local work only. Unlike Python, this
    /// requires octet-stream and identity encoding and a small positive bound.
    /// No streaming reads, sync facade or rich handles are provided.
    pub async fn read_bytes(&self, path: &str, max_bytes: usize) -> Result<FileBytes, Error> {
        self.read_bytes_inner(path, max_bytes, TIMEOUT).await
    }
    pub(super) async fn read_bytes_inner(
        &self,
        path: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<FileBytes, Error> {
        let invalid_path = {
            #[cfg(test)]
            trace_validation("read path");
            !path.starts_with('/')
        };
        if invalid_path {
            return Err(Error::InvalidConfig);
        }
        let invalid_limit = {
            #[cfg(test)]
            trace_validation("read limit");
            !(1..=1_048_576).contains(&max_bytes)
        };
        if invalid_limit {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        let mut response = client
            .get(format!(
                "{}/files/download?path={}",
                self.endpoint,
                encode_sandbox_id(path)
            ))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/octet-stream")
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
        let types = response.headers().get_all(reqwest::header::CONTENT_TYPE);
        let mut types = types.iter();
        let valid_type = types
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<mime::Mime>().ok())
            .is_some_and(|v| v.type_() == mime::APPLICATION && v.subtype() == mime::OCTET_STREAM)
            && types.next().is_none();
        if !valid_type
            || !response
                .headers()
                .get_all(reqwest::header::CONTENT_ENCODING)
                .iter()
                .all(|v| {
                    v.to_str()
                        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("identity"))
                })
        {
            return Err(Error::InvalidResponse);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > max_bytes.saturating_sub(bytes.len()) {
                return Err(Error::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
            #[cfg(test)]
            if !chunk.is_empty() {
                READ_CHUNK_OBSERVER.with(|observer| {
                    if let Some(sender) = observer.borrow_mut().take() {
                        let _ = sender.send(());
                    }
                });
            }
        }
        Ok(FileBytes(bytes))
    }
    /// Request creation of an absolute sandbox directory with Python's explicit
    /// default mode, `0755`. This is a single fs-bearer request.
    ///
    /// The acknowledgement does not prove existence, completeness, durability,
    /// permissions, symlink safety or containment. Errors, timeout or cancellation
    /// may follow creation of the directory or parents; there is no rollback,
    /// cleanup, retry or blind replay. Cancellation stops local work only. Live
    /// authorization and server effects are unverified. Strict bounded responses,
    /// no refresh and a 60-second total deadline differ from Python.
    pub async fn mkdir(&self, path: &str) -> Result<(), Error> {
        self.mkdir_inner(path, "0755", TIMEOUT).await
    }

    /// As [`Self::mkdir`], sending the exact mode string, including an empty or
    /// non-octal value, without local validation. The path and mode are sensitive.
    pub async fn mkdir_with_mode(&self, path: &str, mode: &str) -> Result<(), Error> {
        self.mkdir_inner(path, mode, TIMEOUT).await
    }

    pub(super) async fn mkdir_inner(
        &self,
        path: &str,
        mode: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        if !path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        let response = client
            .post(format!(
                "{}/files/folder?path={}&mode={}",
                self.endpoint,
                encode_sandbox_id(path),
                encode_sandbox_id(mode)
            ))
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
        consume_write_ack(response).await
    }

    /// Request one move or rename between slash-rooted paths, without normalization.
    ///
    /// One bodyless fs-bearer POST; no stat, retry, refresh, reconciliation or
    /// cleanup. Both paths, endpoint and bearer are sensitive. The acknowledgement
    /// is not proof of destination existence, source absence, atomicity, overwrite,
    /// durability, permissions or symlink containment. Errors, timeout, disconnect
    /// or cancellation can follow remote changes; no rollback or blind replay is
    /// implied, and cancellation stops local work only. Cross-filesystem behavior
    /// and live authorization are unverified. Unlike Python, responses are strictly
    /// bounded and validated, status-first, identity-only, and `+json` is parsed;
    /// there is no refresh and the total deadline is 60 seconds.
    pub async fn move_path(&self, source: &str, destination: &str) -> Result<(), Error> {
        self.move_path_inner(source, destination, TIMEOUT).await
    }

    pub(super) async fn move_path_inner(
        &self,
        source: &str,
        destination: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        if !source.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        if !destination.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        let response = client
            .post(format!(
                "{}/files/move?source={}&destination={}",
                self.endpoint,
                encode_sandbox_id(source),
                encode_sandbox_id(destination)
            ))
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
        consume_write_ack(response).await
    }

    /// Request removal of a slash-rooted path with `recursive=false` explicitly.
    ///
    /// This is one bodyless fs-bearer DELETE, without stat, retry, refresh,
    /// reconciliation or cleanup. Neither this flag nor path validation proves
    /// safety. Server root, recursion and symlink behavior and authorization are
    /// not live verified. Paths, endpoint and bearer are sensitive.
    ///
    /// An acknowledgement does not prove absence, complete erasure, containment,
    /// atomicity or cessation of costs. Errors, malformed acknowledgements,
    /// disconnect, timeout or cancellation can follow partial or complete remote
    /// deletion. Cancellation stops local work only; no rollback, retry, blind
    /// replay or recovery is promised. Unlike Python, responses are status-first,
    /// strictly bounded and validated, identity-only, and `+json` is parsed; the
    /// total request and body deadline is 60 seconds, without refresh.
    pub async fn remove(&self, path: &str) -> Result<(), Error> {
        self.remove_inner(path, false, TIMEOUT).await
    }

    /// As [`Self::remove`], explicitly selecting the recursive flag.
    ///
    /// **`recursive=true` requests destructive directory-tree removal.** Actual
    /// server behavior, including root and symlink handling, is not live verified;
    /// even `false` is not a safety proof. The ambiguity and warnings of
    /// [`Self::remove`] apply equally to either value.
    pub async fn remove_with_recursive(&self, path: &str, recursive: bool) -> Result<(), Error> {
        self.remove_inner(path, recursive, TIMEOUT).await
    }

    pub(super) async fn remove_inner(
        &self,
        path: &str,
        recursive: bool,
        timeout: Duration,
    ) -> Result<(), Error> {
        if !path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        let response = client
            .delete(format!(
                "{}/files?path={}&recursive={}",
                self.endpoint,
                encode_sandbox_id(path),
                recursive
            ))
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
        consume_write_ack(response).await
    }

    /// Request permission and ownership changes to a slash-rooted path.
    ///
    /// Path, mode, owner, group, endpoint and bearer are sensitive. All omitted
    /// options still send a request; strings, including empty strings, are not
    /// parsed or normalized. This is one fs-bearer POST without stat, retry,
    /// refresh, reconciliation or cleanup. The acknowledgement does not prove
    /// effective permissions, ownership, atomicity, durability or containment.
    /// Errors, malformed acknowledgement, disconnect, timeout or cancellation
    /// may follow partial or complete changes. Cancellation stops local work only;
    /// there is no rollback or blind replay. Server umask, IDs, privileges, group
    /// names, symlinks, tree handling and live authorization are unverified.
    /// Unlike Python, response handling is status-first, identity-only and capped
    /// at 65,536 actual bytes. Empty JSON acknowledgements succeed; nonempty
    /// `application/json` and `application/*+json` must be strict JSON, while
    /// other media are opaque. The total request and body deadline is 60 seconds.
    pub async fn chmod(
        &self,
        path: &str,
        options: FilesystemPermissionsOptions,
    ) -> Result<(), Error> {
        self.chmod_inner(path, options, TIMEOUT).await
    }

    pub(super) async fn chmod_inner(
        &self,
        path: &str,
        options: FilesystemPermissionsOptions,
        timeout: Duration,
    ) -> Result<(), Error> {
        if !path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        let mut url = format!(
            "{}/files/permissions?path={}",
            self.endpoint,
            encode_sandbox_id(path)
        );
        for (key, value) in [
            ("mode", options.mode),
            ("owner", options.owner),
            ("group", options.group),
        ] {
            if let Some(value) = value {
                url.push('&');
                url.push_str(key);
                url.push('=');
                url.push_str(&encode_sandbox_id(&value));
            }
        }
        let client = safe_client(timeout)?;
        let response = client
            .post(url)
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
        consume_write_ack(response).await
    }

    /// Write at most 1 MiB of sensitive bytes to an absolute sandbox path.
    ///
    /// This is one non-atomic multipart POST, with no retry, refresh, stat,
    /// reconciliation or cleanup. Empty content is allowed. Path and contents,
    /// endpoint and bearer are sensitive. Acknowledgement is not proof of content
    /// or durability. Timeout, cancellation, disconnection or any error can follow
    /// remote modification or partial modification, including directory creation;
    /// do not blindly replay or assume rollback. Cancellation stops local work only.
    ///
    /// Upstream describes regular-file destinations and sandbox-user permission,
    /// ownership and parent-creation behavior; those are not independently verified
    /// guarantees, nor is mode, symlink behavior or grant sufficiency. A 403 is
    /// authoritative. Unlike Python this uses an input cap, strict bounded response,
    /// approximate MIME inference and a 60-second total request deadline.
    pub async fn write_bytes(&self, path: &str, content: &[u8]) -> Result<(), Error> {
        self.write_bytes_inner(path, content, TIMEOUT).await
    }

    /// Send one multipart write, optionally requesting atomic mode. False omits
    /// the flag; true is a request, not proof of atomicity, rollback, durability,
    /// consistency, containment, ownership or parent cleanup. Path, content,
    /// endpoint and bearer are sensitive. Input is capped at 1 MiB, the response
    /// at 65,536 bytes, with a 60-second request/body deadline. Success is only
    /// an acknowledgement; errors, timeout or cancellation can follow remote
    /// effects. Dropping stops local work only. No retry, fallback, stat, rename,
    /// reconciliation or cleanup occurs; do not blindly replay.
    pub async fn write_bytes_with_atomic(
        &self,
        path: &str,
        content: &[u8],
        atomic: bool,
    ) -> Result<(), Error> {
        self.write_bytes_with_atomic_inner(path, content, atomic, TIMEOUT)
            .await
    }

    pub(super) async fn write_bytes_inner(
        &self,
        path: &str,
        content: &[u8],
        timeout: Duration,
    ) -> Result<(), Error> {
        self.write_bytes_with_atomic_inner(path, content, false, timeout)
            .await
    }

    pub(super) async fn write_bytes_with_atomic_inner(
        &self,
        path: &str,
        content: &[u8],
        atomic: bool,
        timeout: Duration,
    ) -> Result<(), Error> {
        let invalid_path = {
            #[cfg(test)]
            trace_validation("write path");
            !path.starts_with('/')
        };
        if invalid_path {
            return Err(Error::InvalidConfig);
        }
        let invalid_limit = {
            #[cfg(test)]
            trace_validation("write limit");
            content.len() > 1_048_576
        };
        if invalid_limit {
            return Err(Error::InvalidConfig);
        }
        let filename = path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("file");
        let escaped = escape_filename(filename);
        let boundary = multipart_boundary(content, escaped.as_bytes());
        let mime = mime_guess::from_path(filename).first_or_octet_stream();
        let header = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{escaped}\"\r\nContent-Type: {mime}\r\n\r\n");
        let tail = format!("\r\n--{boundary}--\r\n");
        let mut body = Vec::new();
        body.extend_from_slice(header.as_bytes());
        body.extend_from_slice(content);
        body.extend_from_slice(tail.as_bytes());
        let client = safe_client(timeout)?;
        let response = client
            .post(format!(
                "{}/files/upload?path={}{}",
                self.endpoint,
                encode_sandbox_id(path),
                if atomic { "&atomic=true" } else { "" }
            ))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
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
        consume_write_ack(response).await
    }
}

// HTML-form quoting used by httpx, with ESC additionally escaped.
// Shared acknowledgement policy; deliberately unchanged for filesystem writes.
pub(crate) async fn consume_write_ack(response: reqwest::Response) -> Result<(), Error> {
    consume_write_ack_inner(
        response,
        #[cfg(test)]
        None,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn consume_write_ack_observed(
    response: reqwest::Response,
    observer: Option<&tokio::sync::mpsc::UnboundedSender<usize>>,
) -> Result<(), Error> {
    consume_write_ack_inner(response, observer).await
}

async fn consume_write_ack_inner(
    mut response: reqwest::Response,
    #[cfg(test)] observer: Option<&tokio::sync::mpsc::UnboundedSender<usize>>,
) -> Result<(), Error> {
    if !response.status().is_success() {
        return Err(Error::HttpStatus {
            status: response.status().as_u16(),
        });
    }
    if !response
        .headers()
        .get_all(reqwest::header::CONTENT_ENCODING)
        .iter()
        .all(|v| {
            v.to_str()
                .is_ok_and(|v| v.trim().eq_ignore_ascii_case("identity"))
        })
    {
        return Err(Error::InvalidResponse);
    }
    let is_json = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(json_type);
    let mut bytes = Vec::new();
    let mut size = 0usize;
    while let Some(chunk) = response.chunk().await.map_err(network_error)? {
        if chunk.len() > 65_536usize.saturating_sub(size) {
            return Err(Error::ResponseTooLarge);
        }
        size += chunk.len();
        #[cfg(test)]
        if let Some(observer) = observer {
            let _ = observer.send(size);
        }
        if is_json {
            bytes.extend_from_slice(&chunk);
        }
    }
    if is_json && !bytes.is_empty() {
        JsonParser::parse(&bytes)?;
    }
    Ok(())
}

fn escape_filename(filename: &str) -> String {
    use std::fmt::Write;
    let mut result = String::new();
    for c in filename.chars() {
        match c {
            '"' => result.push_str("%22"),
            '\\' => result.push_str("\\\\"),
            c if (c as u32) < 32 => {
                write!(&mut result, "%{:02X}", c as u32).expect("writing to String");
            }
            c => result.push(c),
        }
    }
    result
}

// Collect every decimal prefix following our marker in one pass over each
// input. A candidate is absent as a substring iff its number is absent from
// this set. Decimal u64 has at most 20 digits, so even adversarial runs of
// digits take linear work rather than repeatedly scanning the whole input.
fn multipart_boundary(content: &[u8], filename: &[u8]) -> String {
    const PREFIX: &[u8] = b"daytona-boundary-";
    let mut seen = HashSet::new();
    for input in [content, filename] {
        for (index, window) in input.windows(PREFIX.len()).enumerate() {
            if window != PREFIX {
                continue;
            }
            let mut number = 0u64;
            for (index, digit) in input[index + PREFIX.len()..].iter().enumerate() {
                if !digit.is_ascii_digit() || (index > 0 && number == 0) {
                    break;
                }
                let Some(next) = number
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(u64::from(digit - b'0')))
                else {
                    break;
                };
                number = next;
                seen.insert(number);
            }
        }
    }
    for n in 0u64.. {
        if !seen.contains(&n) {
            return format!("daytona-boundary-{n}");
        }
    }
    unreachable!("finite input cannot contain every boundary")
}

/// Owned, sensitive server-supplied metadata. Debug redacts every field.
///
/// This is a bounded projection, not a guarantee about existence, consistency,
/// authorization or symlinks. Timestamps are validated wire strings rather than
/// Python datetimes; sizes are limited to nonnegative signed 64-bit integers.
pub struct FileMetadata {
    name: String,
    path: String,
    size: u64,
    is_dir: bool,
    mode: String,
    permissions: String,
    owner: String,
    group: String,
    modified_at: String,
    mod_time: String,
}
impl fmt::Debug for FileMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileMetadata")
            .field("fields", &"[REDACTED]")
            .finish()
    }
}
impl FileMetadata {
    /// Expose the sensitive server-supplied name.
    pub fn expose_name(&self) -> &str {
        &self.name
    }
    /// Expose the sensitive server-supplied path.
    pub fn expose_path(&self) -> &str {
        &self.path
    }
    /// Server-reported byte size.
    pub fn size(&self) -> u64 {
        self.size
    }
    /// Server-reported directory flag.
    pub fn is_dir(&self) -> bool {
        self.is_dir
    }
    /// Expose the sensitive server-supplied mode.
    pub fn expose_mode(&self) -> &str {
        &self.mode
    }
    /// Expose the sensitive server-supplied permissions.
    pub fn expose_permissions(&self) -> &str {
        &self.permissions
    }
    /// Expose the sensitive server-supplied owner.
    pub fn expose_owner(&self) -> &str {
        &self.owner
    }
    /// Expose the sensitive server-supplied group.
    pub fn expose_group(&self) -> &str {
        &self.group
    }
    /// Expose the exact sensitive validated timestamp.
    pub fn expose_modified_at(&self) -> &str {
        &self.modified_at
    }
    /// Expose the sensitive server-supplied modification time.
    pub fn expose_mod_time(&self) -> &str {
        &self.mod_time
    }
}
impl PreparedFilesystem {
    /// Request one bounded metadata projection for a slash-rooted path.
    ///
    /// One fs-bearer GET; no refresh, retry or consistency guarantees. A 60-second
    /// request-and-body deadline applies. Cancellation stops local work only.
    /// Paths and returned metadata are sensitive. Unknown fields are validated then
    /// discarded. No live authorization or symlink semantics have been verified.
    pub async fn stat(&self, path: &str) -> Result<FileMetadata, Error> {
        self.stat_inner(path, TIMEOUT).await
    }
    pub(super) async fn stat_inner(
        &self,
        path: &str,
        timeout: Duration,
    ) -> Result<FileMetadata, Error> {
        if !path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        let mut response = client
            .get(format!(
                "{}/files/info?path={}",
                self.endpoint,
                encode_sandbox_id(path)
            ))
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
        let valid_type = types
            .next()
            .is_some_and(|v| valid_stat_json_type(v.as_bytes()))
            && types.next().is_none();
        if !valid_type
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
            if chunk.len() > 65_536usize.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        parse_file_metadata(&body)
    }
}
// HTTP media-type grammar: token / token followed by semicolon parameters.
// Quoted strings and quoted-pairs are parsed here because mime's parser both
// accepts empty unquoted values and rejects valid escaped/empty quoted values.
pub(super) fn valid_stat_json_type(input: &[u8]) -> bool {
    fn token_byte(c: u8) -> bool {
        c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
    }
    fn token(input: &[u8], pos: &mut usize) -> bool {
        let start = *pos;
        while input.get(*pos).is_some_and(|c| token_byte(*c)) {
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
        || !input[start..pos].eq_ignore_ascii_case(b"application")
        || input.get(pos) != Some(&b'/')
    {
        return false;
    }
    pos += 1;
    let start = pos;
    if !token(input, &mut pos) {
        return false;
    }
    let subtype = &input[start..pos];
    if !subtype.eq_ignore_ascii_case(b"json")
        && !(subtype.len() > 5 && subtype[subtype.len() - 5..].eq_ignore_ascii_case(b"+json"))
    {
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
pub(super) fn parse_file_metadata(body: &[u8]) -> Result<FileMetadata, Error> {
    project_file_metadata(JsonParser::parse_file_metadata(body)?)
}
fn project_file_metadata(value: Value) -> Result<FileMetadata, Error> {
    let Value::Object(mut obj) = value else {
        return Err(Error::InvalidResponse);
    };
    let size = obj
        .remove("size")
        .and_then(|v| v.as_u64())
        .ok_or(Error::InvalidResponse)?;
    let is_dir = obj
        .remove("isDir")
        .and_then(|v| v.as_bool())
        .ok_or(Error::InvalidResponse)?;
    let metadata = FileMetadata {
        name: take_string(&mut obj, "name")?,
        path: take_string(&mut obj, "path")?,
        size,
        is_dir,
        mode: take_string(&mut obj, "mode")?,
        permissions: take_string(&mut obj, "permissions")?,
        owner: take_string(&mut obj, "owner")?,
        group: take_string(&mut obj, "group")?,
        modified_at: take_string(&mut obj, "modifiedAt")?,
        mod_time: take_string(&mut obj, "modTime")?,
    };
    if !valid_file_timestamp(&metadata.modified_at) {
        return Err(Error::InvalidResponse);
    }
    Ok(metadata)
}
pub(super) fn valid_file_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20
        || ![0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let n = |i: usize| u32::from(b[i] - b'0') * 10 + u32::from(b[i + 1] - b'0');
    let year = n(0) * 100 + n(2);
    if year == 0
        || chrono::NaiveDate::from_ymd_opt(year as i32, n(5), n(8)).is_none()
        || n(11) > 23
        || n(14) > 59
        || n(17) > 59
    {
        return false;
    }
    let mut i = 19;
    if b[i] == b'.' {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    let z = &b[i..];
    matches!(z, [b'Z' | b'z'])
        || (z.len() == 6
            && matches!(z[0], b'+' | b'-')
            && z[1].is_ascii_digit()
            && z[2].is_ascii_digit()
            && z[3] == b':'
            && z[4].is_ascii_digit()
            && z[5].is_ascii_digit()
            && (z[1] - b'0') * 10 + (z[2] - b'0') <= 23
            && (z[4] - b'0') * 10 + (z[5] - b'0') <= 59)
}

/// A bounded, sensitive listing; Debug hides its contents, cursor and count.
/// This is not a guarantee of completeness, consistency or authorization.
pub struct FileList {
    items: Vec<FileMetadata>,
    next_cursor: Option<String>,
}
impl fmt::Debug for FileList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileList")
            .field("contents", &"[REDACTED]")
            .finish()
    }
}
impl FileList {
    /// Intentionally expose sensitive metadata in server order.
    pub fn expose_items(&self) -> &[FileMetadata] {
        &self.items
    }
    /// Intentionally expose a sensitive server-supplied cursor, if any.
    pub fn expose_next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
}
impl PreparedFilesystem {
    /// One bounded default-depth directory listing, without cursor following or retries.
    ///
    /// Paths and results are sensitive. At most 256 entries and 65,536 response
    /// bytes are accepted; +json media types are accepted as a Rust extension.
    /// Pagination and sync access are deferred. Cancellation stops
    /// local work only; live authorization and filesystem semantics are unverified.
    pub async fn list(&self, path: &str) -> Result<FileList, Error> {
        self.list_with_depth_inner(path, None, TIMEOUT).await
    }

    /// One bounded listing with an optional explicit server depth. Every `i64`
    /// is forwarded, including zero and negative values; server semantics and
    /// completeness are unverified. `None` is identical to [`Self::list`].
    /// Python's dynamic and arbitrary-precision inputs are not supported.
    ///
    /// ```compile_fail
    /// # async fn example(fs: &rusty_daytona::PreparedFilesystem) {
    /// fs.list_with_depth("/", Some(true)).await;
    /// # }
    /// ```
    /// ```compile_fail
    /// # async fn example(fs: &rusty_daytona::PreparedFilesystem) {
    /// fs.list_with_depth("/", Some(1.5)).await;
    /// # }
    /// ```
    /// ```compile_fail
    /// # async fn example(fs: &rusty_daytona::PreparedFilesystem) {
    /// fs.list_with_depth("/", Some("2")).await;
    /// # }
    /// ```
    /// ```compile_fail
    /// # async fn example(fs: &rusty_daytona::PreparedFilesystem) {
    /// fs.list_with_depth("/", Some(9223372036854775808)).await;
    /// # }
    /// ```
    pub async fn list_with_depth(&self, path: &str, depth: Option<i64>) -> Result<FileList, Error> {
        self.list_with_depth_inner(path, depth, TIMEOUT).await
    }
    #[cfg(test)]
    pub(super) async fn list_inner(
        &self,
        path: &str,
        timeout: Duration,
    ) -> Result<FileList, Error> {
        self.list_with_depth_inner(path, None, timeout).await
    }
    pub(super) async fn list_with_depth_inner(
        &self,
        path: &str,
        depth: Option<i64>,
        timeout: Duration,
    ) -> Result<FileList, Error> {
        if !path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        let mut url = format!("{}/files?path={}", self.endpoint, encode_sandbox_id(path));
        if let Some(depth) = depth {
            url.push_str(&format!("&depth={depth}"));
        }
        let mut response = client
            .get(url)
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
            if chunk.len() > 65_536usize.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        parse_file_list(&body)
    }
}
pub(super) fn parse_file_list(body: &[u8]) -> Result<FileList, Error> {
    let (items, next_cursor) = match JsonParser::parse_file_list(body)? {
        Value::Array(items) => (items, None),
        Value::Object(mut object) => {
            let Some(Value::Array(items)) = object.remove("items") else {
                return Err(Error::InvalidResponse);
            };
            let cursor = match object.remove("nextCursor") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if s.is_empty() => None,
                Some(Value::String(s)) => Some(s),
                _ => return Err(Error::InvalidResponse),
            };
            (items, cursor)
        }
        _ => return Err(Error::InvalidResponse),
    };
    if items.len() > 256 {
        return Err(Error::ResponseTooLarge);
    }
    let items = items
        .into_iter()
        .map(project_file_metadata)
        .collect::<Result<_, _>>()?;
    Ok(FileList { items, next_cursor })
}

/// Bounded sensitive search results. Debug reveals neither paths nor counts.
/// Neither list establishes completeness, consistency, containment or authorization.
pub struct FileGlobResult {
    items: Vec<String>,
    skipped: Vec<String>,
}
impl fmt::Debug for FileGlobResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileGlobResult([REDACTED])")
    }
}
impl FileGlobResult {
    /// Intentionally expose sensitive server-returned strings in order.
    pub fn expose_items(&self) -> &[String] {
        &self.items
    }
    /// Intentionally expose sensitive server-returned skipped strings in order.
    pub fn expose_skipped(&self) -> &[String] {
        &self.skipped
    }
}
impl PreparedFilesystem {
    /// Send one bounded filesystem glob request without interpreting the pattern.
    ///
    /// Paths and results are sensitive. At most 256 combined entries and 65,536
    /// response bytes are accepted. No retry, cursor following, or local matching.
    /// Cancellation stops local work only. Live grant and server behavior are unknown;
    /// results do not guarantee completeness, consistency or containment. Dynamic
    /// inputs, sync support and unbounded Python responses are deferred.
    pub async fn glob(&self, path: &str, pattern: &str) -> Result<FileGlobResult, Error> {
        self.glob_inner(path, pattern, TIMEOUT).await
    }
    pub(super) async fn glob_inner(
        &self,
        path: &str,
        pattern: &str,
        timeout: Duration,
    ) -> Result<FileGlobResult, Error> {
        if !path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        let mut response = client
            .get(format!(
                "{}/files/search?path={}&pattern={}",
                self.endpoint,
                encode_sandbox_id(path),
                encode_sandbox_id(pattern)
            ))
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
            if chunk.len() > 65_536usize.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
            #[cfg(test)]
            observe_search_chunk(&chunk);
        }
        parse_file_glob(&body)
    }
}
pub(super) fn parse_file_glob(body: &[u8]) -> Result<FileGlobResult, Error> {
    let Value::Object(mut object) = JsonParser::parse(body)? else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(items)) = object.remove("files") else {
        return Err(Error::InvalidResponse);
    };
    let skipped = match object.remove("skipped") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items,
        _ => return Err(Error::InvalidResponse),
    };
    if items
        .len()
        .checked_add(skipped.len())
        .is_none_or(|n| n > 256)
    {
        return Err(Error::ResponseTooLarge);
    }
    fn strings(values: Vec<Value>) -> Result<Vec<String>, Error> {
        values
            .into_iter()
            .map(|value| match value {
                Value::String(s) => Ok(s),
                _ => Err(Error::InvalidResponse),
            })
            .collect()
    }
    Ok(FileGlobResult {
        items: strings(items)?,
        skipped: strings(skipped)?,
    })
}

/// Sensitive bounded grep results, without completeness guarantees.
pub struct FileGrepResult {
    items: Vec<FileMatch>,
    skipped: Vec<String>,
}
impl fmt::Debug for FileGrepResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileGrepResult([REDACTED])")
    }
}
impl FileGrepResult {
    /// Exposes sensitive matches in server order.
    pub fn expose_items(&self) -> &[FileMatch] {
        &self.items
    }
    /// Exposes sensitive skipped paths in server order.
    pub fn expose_skipped(&self) -> &[String] {
        &self.skipped
    }
}
/// Sensitive match; line numbers are restricted to nonnegative i64.
pub struct FileMatch {
    file: String,
    line: i64,
    content: String,
}
impl fmt::Debug for FileMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileMatch([REDACTED])")
    }
}
impl FileMatch {
    /// Exposes the sensitive server-supplied file string.
    pub fn expose_file(&self) -> &str {
        &self.file
    }
    /// Exposes the sensitive server-supplied line number.
    pub fn expose_line(&self) -> i64 {
        self.line
    }
    /// Exposes the sensitive server-supplied match content.
    pub fn expose_content(&self) -> &str {
        &self.content
    }
}
impl PreparedFilesystem {
    /// Send one bearer-only bounded grep request, without local matching.
    ///
    /// Results are sensitive and do not establish completeness or live grant sufficiency.
    /// The response is limited to 65,536 bytes and 256 combined entries; lines are
    /// nonnegative i64 unlike Python's unbounded integers. Sync and dynamic inputs,
    /// pagination and server behavior are not provided or verified.
    pub async fn grep(&self, path: &str, pattern: &str) -> Result<FileGrepResult, Error> {
        self.grep_inner(path, pattern, TIMEOUT).await
    }
    pub(super) async fn grep_inner(
        &self,
        path: &str,
        pattern: &str,
        timeout: Duration,
    ) -> Result<FileGrepResult, Error> {
        if !path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        let mut response = client
            .get(format!(
                "{}/files/find?path={}&pattern={}",
                self.endpoint,
                encode_sandbox_id(path),
                encode_sandbox_id(pattern)
            ))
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
            if chunk.len() > 65_536usize.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
            #[cfg(test)]
            observe_search_chunk(&chunk);
        }
        parse_file_grep(&body)
    }
}
pub(super) fn parse_file_grep(body: &[u8]) -> Result<FileGrepResult, Error> {
    let (items, skipped) = match JsonParser::parse_file_grep(body)? {
        Value::Array(items) => (items, Vec::new()),
        Value::Object(mut object) => {
            let Some(Value::Array(items)) = object.remove("items") else {
                return Err(Error::InvalidResponse);
            };
            let skipped = match object.remove("skipped") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(values)) => values,
                _ => return Err(Error::InvalidResponse),
            };
            (items, skipped)
        }
        _ => return Err(Error::InvalidResponse),
    };
    if items
        .len()
        .checked_add(skipped.len())
        .is_none_or(|n| n > 256)
    {
        return Err(Error::ResponseTooLarge);
    }
    let items = items
        .into_iter()
        .map(|item| {
            let Value::Object(mut object) = item else {
                return Err(Error::InvalidResponse);
            };
            let file = take_string(&mut object, "file")?;
            let content = take_string(&mut object, "content")?;
            let line = take_int(&mut object, "line")?;
            if line < 0 {
                return Err(Error::InvalidResponse);
            }
            Ok(FileMatch {
                file,
                line,
                content,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let skipped = skipped
        .into_iter()
        .map(|v| match v {
            Value::String(s) => Ok(s),
            _ => Err(Error::InvalidResponse),
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(FileGrepResult { items, skipped })
}

/// Sensitive replacement results. Debug exposes neither values nor counts.
pub struct FileReplaceResults {
    items: Vec<FileReplaceResult>,
    next_cursor: Option<String>,
}
impl fmt::Debug for FileReplaceResults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileReplaceResults([REDACTED])")
    }
}
impl FileReplaceResults {
    /// Intentionally expose sensitive outcomes in server order.
    pub fn expose_items(&self) -> &[FileReplaceResult] {
        &self.items
    }
    /// Intentionally expose the sensitive cursor; it is not followed.
    pub fn expose_next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
}
/// Sensitive per-file outcome, not proof of modification.
pub struct FileReplaceResult {
    file: String,
    success: bool,
    error: Option<String>,
}
impl fmt::Debug for FileReplaceResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileReplaceResult([REDACTED])")
    }
}
impl FileReplaceResult {
    /// Intentionally expose the sensitive server-supplied file string.
    pub fn expose_file(&self) -> &str {
        &self.file
    }
    /// Intentionally expose the sensitive server-supplied success value.
    pub fn expose_success(&self) -> bool {
        self.success
    }
    /// Intentionally expose sensitive server-supplied error text.
    pub fn expose_error(&self) -> Option<&str> {
        self.error.as_deref()
    }
}
#[derive(serde::Serialize)]
struct ReplaceRequest<'a> {
    files: &'a [String],
    pattern: &'a str,
    #[serde(rename = "newValue")]
    new_value: &'a str,
}
impl PreparedFilesystem {
    /// Send one filesystem replacement request, with no retry or local matching.
    ///
    /// Paths must start with `/`; at most 256 paths and 65,536 serialized bytes
    /// are accepted. Serialization may allocate proportionally to the input. The
    /// response is limited to 256 results and 65,536 bytes, with a 60-second total
    /// deadline. The cursor is not followed. Dynamic inputs and sync are deferred.
    ///
    /// Results do not prove modification, matching, completeness, containment,
    /// atomicity or durability. The server may modify files before an error, timeout,
    /// cancellation or malformed response; no rollback, blind replay or cleanup is
    /// performed. Live grant sufficiency, authorization and effects are unverified.
    pub async fn replace(
        &self,
        files: &[String],
        pattern: &str,
        new_value: &str,
    ) -> Result<FileReplaceResults, Error> {
        self.replace_inner(files, pattern, new_value, TIMEOUT).await
    }
    pub(super) async fn replace_inner(
        &self,
        files: &[String],
        pattern: &str,
        new_value: &str,
        timeout: Duration,
    ) -> Result<FileReplaceResults, Error> {
        if files.iter().any(|p| !p.starts_with('/')) {
            return Err(Error::InvalidConfig);
        }
        if files.len() > 256 {
            return Err(Error::InvalidConfig);
        }
        let body = serde_json::to_vec(&ReplaceRequest {
            files,
            pattern,
            new_value,
        })
        .map_err(|_| Error::InvalidConfig)?;
        if body.len() > 65_536 {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        let mut response = client
            .post(format!("{}/files/replace", self.endpoint))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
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
        if !types
            .next()
            .is_some_and(|v| valid_stat_json_type(v.as_bytes()))
            || types.next().is_some()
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
            if chunk.len() > 65_536usize.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        parse_file_replace(&body)
    }
}
pub(super) fn parse_file_replace(body: &[u8]) -> Result<FileReplaceResults, Error> {
    let (items, cursor) = match JsonParser::parse(body)? {
        Value::Array(items) => (items, None),
        Value::Object(mut object) => {
            let Some(Value::Array(items)) = object.remove("items") else {
                return Err(Error::InvalidResponse);
            };
            (items, object.remove("nextCursor"))
        }
        _ => return Err(Error::InvalidResponse),
    };
    if items.len() > 256 {
        return Err(Error::ResponseTooLarge);
    }
    if items.iter().any(|item| !item.is_object()) {
        return Err(Error::InvalidResponse);
    }
    let next_cursor = match cursor {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => Some(s),
        _ => return Err(Error::InvalidResponse),
    };
    let items = items
        .into_iter()
        .map(|item| {
            let Value::Object(mut object) = item else {
                return Err(Error::InvalidResponse);
            };
            let file = take_string(&mut object, "file")?;
            let Some(Value::Bool(success)) = object.remove("success") else {
                return Err(Error::InvalidResponse);
            };
            let error = match object.remove("error") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s),
                _ => return Err(Error::InvalidResponse),
            };
            Ok(FileReplaceResult {
                file,
                success,
                error,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(FileReplaceResults { items, next_cursor })
}
