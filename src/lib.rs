//! A small API-key-only Daytona v2 client, including a limited owned sandbox handle.
//! Full Python handle parity, JWT, and most toolbox APIs are unsupported.
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    env, fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

#[cfg(unix)]
mod directory_context;
#[cfg(unix)]
pub use directory_context::pack_image_build_context;

const MAX_BODY: usize = 1_073_741_824;
const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
enum PreparedGrant {
    Exec,
    Filesystem,
    Git,
    GitConfig,
    Desktop,
}

async fn before_deadline<T>(
    deadline: tokio::time::Instant,
    future: impl std::future::Future<Output = T>,
) -> Result<T, Error> {
    if tokio::time::Instant::now() >= deadline {
        return Err(Error::WaitTimeout);
    }
    let result = tokio::time::timeout_at(deadline, future).await;
    if tokio::time::Instant::now() >= deadline {
        return Err(Error::WaitTimeout);
    }
    result.map_err(|_| Error::WaitTimeout)
}

fn validate_sandbox_id(id: &str) -> Result<(), Error> {
    if python_strip(id).is_empty() || id == "." || id == ".." {
        Err(Error::InvalidSandboxId)
    } else {
        Ok(())
    }
}

fn encode_sandbox_id(id: &str) -> String {
    let mut encoded = String::new();
    for b in id.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            encoded.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(encoded, "%{b:02X}");
        }
    }
    encoded
}

/// Prepared platform-issued toolbox authentication material, not a connection.
///
/// The endpoint and bearer token are sensitive. Do not log them or send the token
/// to an untrusted origin. HTTP endpoints are only for trusted local/private networks;
/// endpoint validation is not SSRF protection.
pub struct PreparedToolbox {
    endpoint: String,
    token: String,
    expires_at: String,
}
impl fmt::Debug for PreparedToolbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedToolbox")
            .field("material", &"[REDACTED]")
            .finish()
    }
}
impl PreparedToolbox {
    /// Sensitive endpoint base; do not log it. Its origin must be trusted.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
    /// Sensitive bearer credential, intended only for the returned endpoint; never log it.
    pub fn expose_access_token(&self) -> &str {
        &self.token
    }
    /// Server-supplied expiry, not a guarantee that the token is still valid.
    pub fn expires_at(&self) -> &str {
        &self.expires_at
    }
}

#[derive(Clone, Default)]
pub struct DaytonaConfig {
    pub api_key: Option<String>,
    pub api_url: Option<String>,
}
impl fmt::Debug for DaytonaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaytonaConfig")
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("api_url", &"[REDACTED]")
            .finish()
    }
}
#[derive(Clone)]
pub struct DaytonaClient {
    key: String,
    base: String,
    client: reqwest::Client,
    max_body: usize,
    list_mode: Arc<AtomicBool>,
    snapshot_list_mode: Arc<AtomicBool>,
    image_list_mode: Arc<AtomicBool>,
    key_organization_id: Arc<tokio::sync::OnceCell<String>>,
    #[cfg(test)]
    wait_sleep_observer: Option<tokio::sync::mpsc::UnboundedSender<tokio::time::Instant>>,
    #[cfg(test)]
    test_body_chunk_observer: Option<tokio::sync::mpsc::UnboundedSender<usize>>,
    #[cfg(test)]
    snapshot_projection_observer: Option<snapshots::SnapshotProjectionObserver>,
    #[cfg(test)]
    image_projection_observer: Option<snapshots::SnapshotProjectionObserver>,
    #[cfg(test)]
    image_ack_observer: Option<tokio::sync::mpsc::UnboundedSender<usize>>,
}
impl fmt::Debug for DaytonaClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaytonaClient")
            .field("credentials_and_endpoint", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidConfig,
    InvalidSandboxId,
    InvalidSandboxName,
    InvalidRegion,
    InvalidLabelKey,
    InvalidWaitOptions,
    WaitTimeout,
    SandboxTerminalState { state: SandboxState },
    InvalidListLimit,
    InvalidSearchLimit,
    InvalidCreateSource,
    InvalidIdempotencyKey,
    InvalidProcessCommand,
    InvalidProcessExecutionTimeout,
    InvalidProcessId,
    InvalidProcessSignalEscalation,
    InvalidLogOptions,
    InvalidLogCollectOptions,
    ProcessLogCollectTimeout,
    ProcessLogCollectLimitExceeded,
    ProcessWaitTimeout,
    ProcessExecutionTimeout,
    PaginationCycle,
    Transport,
    Timeout,
    ResponseTooLarge,
    InvalidResponse,
    HttpStatus { status: u16 },
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => write!(f, "invalid configuration"),
            Self::InvalidSandboxId => write!(f, "invalid sandbox ID"),
            Self::InvalidSandboxName => write!(f, "invalid sandbox name"),
            Self::InvalidRegion => write!(f, "invalid region"),
            Self::InvalidLabelKey => write!(f, "invalid label key"),
            Self::InvalidWaitOptions => write!(f, "invalid wait options"),
            Self::WaitTimeout => write!(f, "sandbox wait timed out"),
            Self::SandboxTerminalState { .. } => write!(f, "sandbox reached a terminal state"),
            Self::InvalidListLimit => write!(f, "invalid list limit"),
            Self::InvalidSearchLimit => write!(f, "invalid search limit"),
            Self::InvalidCreateSource => write!(f, "invalid create source"),
            Self::InvalidIdempotencyKey => write!(f, "invalid idempotency key"),
            Self::InvalidProcessCommand => write!(f, "invalid process command"),
            Self::InvalidProcessExecutionTimeout => write!(f, "invalid process execution timeout"),
            Self::InvalidProcessId => write!(f, "invalid process ID"),
            Self::InvalidProcessSignalEscalation => write!(f, "invalid process signal escalation"),
            Self::InvalidLogOptions => write!(f, "invalid log options"),
            Self::InvalidLogCollectOptions => write!(f, "invalid log collection options"),
            Self::ProcessLogCollectTimeout => write!(f, "log collection timed out"),
            Self::ProcessLogCollectLimitExceeded => write!(f, "log collection limit exceeded"),
            Self::ProcessWaitTimeout => write!(f, "process wait timed out"),
            Self::ProcessExecutionTimeout => write!(f, "process execution timed out"),
            Self::PaginationCycle => write!(f, "pagination cursor cycle"),
            Self::Transport => write!(f, "transport failure"),
            Self::Timeout => write!(f, "request timed out"),
            Self::ResponseTooLarge => write!(f, "response too large"),
            Self::InvalidResponse => write!(f, "invalid response"),
            Self::HttpStatus { status } => write!(f, "HTTP status {status}"),
        }
    }
}
impl std::error::Error for Error {}
/// Source for a request-only create. A snapshot may contain sensitive state.
#[derive(Clone, PartialEq, Eq)]
pub enum SandboxCreateSource {
    DefaultImage,
    Snapshot(String),
}
impl fmt::Debug for SandboxCreateSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DefaultImage => f.write_str("DefaultImage"),
            Self::Snapshot(_) => f.write_str("Snapshot([REDACTED])"),
        }
    }
}
/// Caller-owned idempotency key and create source. The key is potentially sensitive.
#[derive(Clone, PartialEq, Eq)]
pub struct CreateSandboxRequest {
    pub source: SandboxCreateSource,
    pub idempotency_key: String,
}
impl fmt::Debug for CreateSandboxRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateSandboxRequest")
            .field("source", &self.source)
            .field("idempotency_key", &"[REDACTED]")
            .finish()
    }
}
/// A create acknowledgement, not a ready sandbox or toolbox handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCreateAccepted {
    pub id: String,
    pub name: Option<String>,
    pub status: Option<String>,
    pub state: SandboxState,
}
/// Bounded polling options for the platform started, stopped and paused states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitSandboxOptions {
    pub timeout: Duration,
    pub poll_interval: Duration,
}
impl Default for WaitSandboxOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1),
        }
    }
}

/// Pagination options for sandbox pages. No filters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListSandboxesOptions {
    pub cursor: Option<String>,
    pub limit: Option<u16>,
}
/// Typed wire records, not Python sandbox handles.
#[derive(Debug, Clone, PartialEq)]
pub struct SandboxPage {
    pub items: Vec<SandboxDetail>,
    pub next_cursor: Option<String>,
}
/// Lazy, independently owned iteration over sandbox wire details.
///
/// Repeated nonempty cursors return a cycle error (unlike Python's silent stop).
/// One page and all distinct cursors are retained; unbounded sequences can use
/// unbounded memory. Dropping a pending `next` retries the same cursor later.
pub struct SandboxIterator {
    client: DaytonaClient,
    options: ListSandboxesOptions,
    seen: HashSet<String>,
    items: VecDeque<SandboxDetail>,
    phase: IterPhase,
}
enum IterPhase {
    Fetch,
    Page(Option<String>),
    Done,
}
impl SandboxIterator {
    /// Return the next wire detail, fetching only when the current page is drained.
    pub async fn next(&mut self) -> Result<Option<SandboxDetail>, Error> {
        loop {
            if let Some(item) = self.items.pop_front() {
                return Ok(Some(item));
            }
            match &mut self.phase {
                IterPhase::Done => return Ok(None),
                IterPhase::Page(cursor) => {
                    let cursor = cursor.take();
                    match cursor {
                        None => self.phase = IterPhase::Done,
                        Some(cursor) if cursor.is_empty() => self.phase = IterPhase::Done,
                        Some(cursor) if !self.seen.insert(cursor.clone()) => {
                            self.phase = IterPhase::Done;
                            return Err(Error::PaginationCycle);
                        }
                        Some(cursor) => {
                            self.options.cursor = Some(cursor);
                            self.phase = IterPhase::Fetch;
                        }
                    }
                }
                IterPhase::Fetch => {
                    // No page state changes until the await succeeds, so cancellation
                    // leaves the same cursor ready to retry.
                    match self.client.list_sandboxes(self.options.clone()).await {
                        Ok(page) => {
                            self.items = page.items.into();
                            self.phase = IterPhase::Page(page.next_cursor);
                        }
                        Err(error) => {
                            self.phase = IterPhase::Done;
                            return Err(error);
                        }
                    }
                }
            }
        }
    }
}
#[derive(Debug, Clone, PartialEq)]
pub struct SandboxDetail {
    pub id: String,
    pub name: String,
    pub status: String,
    pub state: SandboxState,
    pub class: String,
    pub region_id: String,
    pub cpu: f64,
    pub cores_max: f64,
    pub memory_mib: i64,
    pub disk_mib: i64,
    pub port_map: Vec<PortAssignment>,
    pub extra: BTreeMap<String, Value>,
}
#[derive(Debug, Clone, PartialEq)]
pub struct PortAssignment {
    pub host_port: u16,
    pub vm_port: u16,
    pub proto: String,
    pub extra: BTreeMap<String, Value>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxState {
    Queued,
    Creating,
    Starting,
    Started,
    Pausing,
    Paused,
    Stopping,
    Stopped,
    Destroying,
    Destroyed,
    Error,
    Unknown,
}
fn state(s: &str) -> SandboxState {
    match s {
        "queued" => SandboxState::Queued,
        "pending" | "assigned" => SandboxState::Creating,
        "booting" => SandboxState::Starting,
        "running" => SandboxState::Started,
        "pausing" => SandboxState::Pausing,
        "paused" => SandboxState::Paused,
        "stopping" => SandboxState::Stopping,
        "stopped" => SandboxState::Stopped,
        "deleting" => SandboxState::Destroying,
        "deleted" => SandboxState::Destroyed,
        "failed" | "lost" => SandboxState::Error,
        _ => SandboxState::Unknown,
    }
}
// Python str.strip includes four information separators beyond Unicode White_Space.
fn python_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}
fn ambient(name: &str) -> Result<Option<String>, Error> {
    match env::var(name) {
        Ok(v) => {
            let s = python_strip(&v);
            Ok((!s.is_empty()).then(|| s.to_owned()))
        }
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(Error::InvalidConfig),
    }
}
impl DaytonaClient {
    pub fn new(config: DaytonaConfig) -> Result<Self, Error> {
        Self::build(config, TIMEOUT, MAX_BODY)
    }
    fn build(config: DaytonaConfig, timeout: Duration, max_body: usize) -> Result<Self, Error> {
        let key = match config.api_key {
            Some(v) => v,
            None => ambient("DAYTONA_API_KEY")?.ok_or(Error::InvalidConfig)?,
        };
        if key.is_empty() || !key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(Error::InvalidConfig);
        }
        let base = match config.api_url {
            Some(v) => v,
            None => ambient("DAYTONA_V2_API_URL")?
                .filter(|v| !v.trim_end_matches('/').is_empty())
                .unwrap_or_else(|| "https://api.daytona.com".into()),
        };
        let base = base.trim_end_matches('/');
        let url = reqwest::Url::parse(base).map_err(|_| Error::InvalidConfig)?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::InvalidConfig);
        }
        // Empty userinfo is also forbidden, although Url normalizes it away.
        let authority = base
            .split_once("://")
            .map(|(_, s)| s.split('/').next().unwrap_or(""));
        if authority.is_some_and(|s| s.contains('@')) {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        Ok(Self {
            key,
            base: base.to_owned(),
            client,
            max_body,
            list_mode: Arc::new(AtomicBool::new(false)),
            snapshot_list_mode: Arc::new(AtomicBool::new(false)),
            image_list_mode: Arc::new(AtomicBool::new(false)),
            key_organization_id: Arc::new(tokio::sync::OnceCell::new()),
            #[cfg(test)]
            wait_sleep_observer: None,
            #[cfg(test)]
            test_body_chunk_observer: None,
            #[cfg(test)]
            snapshot_projection_observer: None,
            #[cfg(test)]
            image_projection_observer: None,
            #[cfg(test)]
            image_ack_observer: None,
        })
    }
    pub async fn get_sandbox(&self, sandbox_id: &str) -> Result<SandboxDetail, Error> {
        validate_sandbox_id(sandbox_id)?;
        let url = format!("{}/sandboxes/{}", self.base, encode_sandbox_id(sandbox_id));
        parse_detail(self.get_json(url).await?)
    }

    /// Discover an endpoint and issue a narrowly scoped toolbox bearer on the platform.
    ///
    /// This does not contact the toolbox or establish connectivity, running state, or
    /// authorization. Trust the platform and the returned endpoint; HTTP is only for
    /// trusted local/private networks. Never log the endpoint or token. The strict
    /// fixed-grant check rejects deployments returning missing or broader metadata.
    /// No caching, refresh, fallback, retry, revocation or cleanup is performed.
    /// Cancellation, timeout, disconnect, invalid response or server error can leave
    /// an issued token even when this operation fails. A subsequent call issues anew.
    pub async fn prepare_toolbox(&self, sandbox_id: &str) -> Result<PreparedToolbox, Error> {
        self.prepare_grant(sandbox_id, PreparedGrant::Exec).await
    }

    /// Discover and mint filesystem-only grant material, without contacting the toolbox.
    /// The platform and returned endpoint must be trusted; validation is not SSRF protection.
    /// Cancellation or failure may leave an issued token; there is no retry or cleanup.
    /// The grant is not a read-only or live authorization guarantee.
    pub async fn prepare_filesystem(&self, sandbox_id: &str) -> Result<PreparedFilesystem, Error> {
        let p = self
            .prepare_grant(sandbox_id, PreparedGrant::Filesystem)
            .await?;
        Ok(PreparedFilesystem {
            endpoint: p.endpoint,
            token: p.token,
            expires_at: p.expires_at,
        })
    }

    /// Discover and mint Git-only grant material without contacting the toolbox.
    ///
    /// Trust the platform and endpoint; endpoint validation is not SSRF protection.
    /// Plain HTTP is only appropriate on trusted local/private networks. The grant's
    /// live sufficiency and complete authority are unverified. Failure or cancellation
    /// can leave an issued token; there is no retry, refresh, revocation or cleanup.
    pub async fn prepare_git(&self, sandbox_id: &str) -> Result<PreparedGit, Error> {
        let p = self.prepare_grant(sandbox_id, PreparedGrant::Git).await?;
        Ok(PreparedGit {
            endpoint: p.endpoint,
            token: p.token,
            expires_at: p.expires_at,
        })
    }

    /// Discover and mint a Git-plus-exec bearer for configuration writes.
    ///
    /// This bearer has both authorities; the wrapper is not permission containment.
    /// Trust the platform and endpoint: validation is not SSRF protection. HTTP is
    /// only for trusted local/private networks. Live grant sufficiency is unverified.
    /// Failure or cancellation can leave an issued token; no retry or cleanup occurs.
    pub async fn prepare_git_config(&self, sandbox_id: &str) -> Result<PreparedGitConfig, Error> {
        let prepared = self
            .prepare_grant(sandbox_id, PreparedGrant::GitConfig)
            .await?;
        Ok(PreparedGitConfig::new(prepared))
    }

    async fn prepare_grant(
        &self,
        sandbox_id: &str,
        operation: PreparedGrant,
    ) -> Result<PreparedToolbox, Error> {
        validate_sandbox_id(sandbox_id)?;
        let body = match operation {
            PreparedGrant::Exec => r#"{"operations":["toolbox:exec"],"ports":[]}"#,
            PreparedGrant::Filesystem => r#"{"operations":["toolbox:fs"],"ports":[]}"#,
            PreparedGrant::Git => r#"{"operations":["toolbox:git"],"ports":[]}"#,
            PreparedGrant::Desktop => r#"{"operations":["desktop"],"ports":[]}"#,
            PreparedGrant::GitConfig => {
                r#"{"operations":["toolbox:git","toolbox:exec"],"ports":[]}"#
            }
        };
        let detail = self.get_sandbox(sandbox_id).await?;
        if detail.id != sandbox_id {
            return Err(Error::InvalidResponse);
        }
        let base = detail
            .extra
            .get("toolbox_proxy_url")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?;
        let endpoint = toolbox_endpoint(base, sandbox_id)?;
        let url = format!(
            "{}/sandboxes/{}/access-token",
            self.base,
            encode_sandbox_id(sandbox_id)
        );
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
        let valid_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(json_type);
        let limit = self.max_body.min(65_536);
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > limit.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        if !valid_type {
            return Err(Error::InvalidResponse);
        }
        parse_toolbox_token(endpoint, JsonParser::parse(&body)?, operation)
    }

    /// Poll fresh details until platform state is running, not toolbox readiness.
    ///
    /// Requires a Tokio time driver. The overall deadline includes requests and sleeps,
    /// in addition to the independent request timeout. Dropping this future stops local
    /// polling, not a transmitted request or an earlier creation; resources may incur costs.
    pub async fn wait_sandbox_started(
        &self,
        sandbox_id: &str,
        options: WaitSandboxOptions,
    ) -> Result<SandboxDetail, Error> {
        self.wait_sandbox_state(sandbox_id, options, SandboxState::Started)
            .await
    }

    /// Poll fresh platform details until stopped; this method does not stop anything.
    ///
    /// A successful `request_sandbox_stop(id).await?` is an acknowledgement; call
    /// `wait_sandbox_stopped(id, WaitSandboxOptions::default()).await?` separately
    /// to observe state. Do not blindly replay a failed or ambiguous stop request.
    /// Observed state is not proof of quiescence, descendant termination, or cost
    /// cessation. Timeout or cancellation stops only local reads; a previous stop
    /// may still be in flight, and resources may still incur costs. Requires a Tokio
    /// time driver; the overall deadline includes requests and sleeps.
    pub async fn wait_sandbox_stopped(
        &self,
        sandbox_id: &str,
        options: WaitSandboxOptions,
    ) -> Result<SandboxDetail, Error> {
        self.wait_sandbox_state(sandbox_id, options, SandboxState::Stopped)
            .await
    }

    async fn wait_sandbox_state(
        &self,
        sandbox_id: &str,
        options: WaitSandboxOptions,
        target: SandboxState,
    ) -> Result<SandboxDetail, Error> {
        validate_sandbox_id(sandbox_id)?;
        if !(Duration::from_millis(1)..=Duration::from_secs(24 * 60 * 60))
            .contains(&options.timeout)
            || !(Duration::from_millis(200)..=Duration::from_secs(60))
                .contains(&options.poll_interval)
        {
            return Err(Error::InvalidWaitOptions);
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(options.timeout)
            .ok_or(Error::InvalidWaitOptions)?;
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::WaitTimeout);
            }
            let detail = before_deadline(deadline, self.get_sandbox(sandbox_id)).await??;
            match detail.state {
                state if state == target => return Ok(detail),
                SandboxState::Started if target == SandboxState::Paused => {
                    return Err(Error::SandboxTerminalState {
                        state: detail.state,
                    });
                }
                SandboxState::Destroying | SandboxState::Destroyed | SandboxState::Error => {
                    return Err(Error::SandboxTerminalState {
                        state: detail.state,
                    });
                }
                _ => {}
            }
            let wake = tokio::time::Instant::now()
                .checked_add(options.poll_interval)
                .unwrap_or(deadline)
                .min(deadline);
            #[cfg(test)]
            if let Some(observer) = &self.wait_sleep_observer {
                let _ = observer.send(tokio::time::Instant::now());
            }
            tokio::time::sleep_until(wake).await;
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::WaitTimeout);
            }
        }
    }

    /// Submit one create request with zero server wait; this does not wait for readiness.
    ///
    /// Creation may continue, fail, or incur costs after acceptance. Cancellation,
    /// timeout, disconnect, decode failure, and some server errors can leave an
    /// ambiguous outcome even without an acknowledgement. No retries or cleanup are
    /// performed. Retain the caller-provided key for deliberate reconciliation and
    /// arrange resource cleanup separately; replay is not guaranteed. Snapshot state
    /// and the idempotency key can be sensitive. Toolbox and access tokens are omitted.
    pub async fn request_sandbox_create(
        &self,
        request: CreateSandboxRequest,
    ) -> Result<SandboxCreateAccepted, Error> {
        let (route, body) = match &request.source {
            SandboxCreateSource::DefaultImage => {
                ("/sandboxes", serde_json::json!({"wait_seconds": 0}))
            }
            SandboxCreateSource::Snapshot(snapshot) => {
                let snapshot = python_strip(snapshot);
                if snapshot.is_empty() {
                    return Err(Error::InvalidCreateSource);
                }
                (
                    "/sandboxes/from-snapshot",
                    serde_json::json!({"snapshot": snapshot, "wait_seconds": 0}),
                )
            }
        };
        let key = request.idempotency_key.as_bytes();
        if key.is_empty()
            || key.first() == Some(&b' ')
            || key.last() == Some(&b' ')
            || !key.iter().all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(Error::InvalidIdempotencyKey);
        }
        let response = self
            .client
            .post(format!("{}{route}", self.base))
            .header("Authorization", format!("Bearer {}", self.key))
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("Content-Type", "application/json")
            .header("Idempotency-Key", &request.idempotency_key)
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
            .body(body.to_string())
            .send()
            .await
            .map_err(network_error)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        parse_create_accepted(self.decode_success(response).await?)
    }

    /// Submit one explicit deletion request, without waiting for deletion to finish.
    ///
    /// Success only acknowledges the request, not resource removal or cessation of
    /// costs. Unlike Python's delete, this does not wait, learn event endpoints, or
    /// accept a sandbox handle. No retry or cleanup is performed. Timeout,
    /// cancellation, disconnect, decoding failures and server errors can leave an
    /// ambiguous outcome; dropping the future cannot undo a transmitted DELETE.
    /// Reconcile deliberately before making another request.
    pub async fn request_sandbox_delete(&self, sandbox_id: &str) -> Result<(), Error> {
        validate_sandbox_id(sandbox_id)?;
        let url = format!("{}/sandboxes/{}", self.base, encode_sandbox_id(sandbox_id));
        let mut response = self
            .client
            .delete(url)
            .header("Authorization", format!("Bearer {}", self.key))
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
        let is_json = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(json_type);
        let mut body = Vec::new();
        let mut size = 0usize;
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > self.max_body.saturating_sub(size) {
                return Err(Error::ResponseTooLarge);
            }
            size += chunk.len();
            if is_json {
                body.extend_from_slice(&chunk);
            }
        }
        if is_json {
            JsonParser::parse(&body)?;
        }
        Ok(())
    }

    /// Submit one stop request by ID, without waiting for the sandbox to stop.
    ///
    /// An acknowledgement is not proof of termination, session closure or cessation
    /// of costs. Stop may terminate work and disrupt sessions. Timeout, cancellation,
    /// disconnect, decode failure or server error may follow an accepted stop; do not
    /// blindly replay or assume rollback. No wait, retry, signal or cleanup is performed.
    /// Remote effects are not verified by local tests.
    ///
    /// Unlike pinned Python, which treats only `application/json` as JSON, this
    /// method also strictly parses `application/*+json`: malformed content of that
    /// type fails here even though Python discards it as opaque bytes. Empty JSON,
    /// duplicate keys, excessive depth and invalid numbers are rejected; successful
    /// bodies are capped at 1 GiB and nonidentity content encoding is rejected.
    pub async fn request_sandbox_stop(&self, sandbox_id: &str) -> Result<(), Error> {
        self.request_sandbox_lifecycle_mutation(sandbox_id, "stop")
            .await
    }

    /// Submit one unconditional start request by ID, without waiting for readiness.
    ///
    /// Unlike pinned Python's start, this does not refresh a handle, choose resume
    /// for a paused sandbox, learn event endpoints, or wait for a running state.
    /// Success is only a processed HTTP acknowledgement, not proof of running,
    /// toolbox readiness, termination of earlier work or any cost/effect guarantee.
    /// Starting may resume work and incur costs. Timeout, cancellation, disconnect,
    /// decode/network failure or server error may follow an accepted start; never
    /// blindly replay or assume rollback. Reconcile deliberately. No retry, wait,
    /// signal or cleanup is performed; remote effects are unverified by local mocks.
    ///
    /// Pinned Python treats only `application/json` as JSON and accepts empty JSON;
    /// Rust also strictly parses `application/*+json`, so malformed content of that
    /// type fails here although Python discards it as opaque bytes. Rust rejects empty
    /// JSON, duplicate keys, excessive depth and invalid numbers, caps successful
    /// bodies at 1 GiB, and rejects nonidentity content encoding.
    pub async fn request_sandbox_start(&self, sandbox_id: &str) -> Result<(), Error> {
        self.request_sandbox_lifecycle_mutation(sandbox_id, "start")
            .await
    }

    /// Submit one unconditional resume request by ID, without waiting for running.
    ///
    /// A fully processed acknowledgement is not proof of running, toolbox readiness,
    /// restored sessions, remote effects or costs. Resuming can run work and incur
    /// costs. Timeout, cancellation, disconnect, decode/network failure or server
    /// error may follow an accepted resume; never blindly replay or assume rollback.
    /// Reconcile deliberately. Unlike Python's handle-based resume, this does not
    /// wait or learn event endpoints. No state lookup, fallback, retry or cleanup is
    /// performed. An optional separate `wait_sandbox_started` observes running, not
    /// readiness or restored sessions.
    ///
    /// Pinned Python recognizes only `application/json` and accepts empty JSON;
    /// Rust also strictly parses `application/*+json`, rejects empty JSON, duplicate
    /// keys, excessive depth and invalid numbers, caps successful bodies at 1 GiB,
    /// and rejects nonidentity content encoding. These are deliberate restrictions.
    pub async fn request_sandbox_resume(&self, sandbox_id: &str) -> Result<(), Error> {
        self.request_sandbox_lifecycle_mutation(sandbox_id, "resume")
            .await
    }

    async fn request_sandbox_lifecycle_mutation(
        &self,
        sandbox_id: &str,
        action: &str,
    ) -> Result<(), Error> {
        validate_sandbox_id(sandbox_id)?;
        let url = format!(
            "{}/sandboxes/{}/{}",
            self.base,
            encode_sandbox_id(sandbox_id),
            action
        );
        let mut response = self
            .client
            .post(url)
            .header("Authorization", format!("Bearer {}", self.key))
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
        if response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter()
            .any(|value| {
                !value
                    .to_str()
                    .is_ok_and(|value| value.trim().eq_ignore_ascii_case("identity"))
            })
        {
            return Err(Error::InvalidResponse);
        }
        let is_json = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(json_type);
        let mut body = Vec::new();
        let mut size = 0usize;
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            #[cfg(test)]
            if let Some(observer) = &self.test_body_chunk_observer {
                let _ = observer.send(chunk.len());
            }
            if chunk.len() > self.max_body.saturating_sub(size) {
                return Err(Error::ResponseTooLarge);
            }
            size += chunk.len();
            if is_json {
                body.extend_from_slice(&chunk);
            }
        }
        if is_json {
            JsonParser::parse(&body)?;
        }
        Ok(())
    }

    /// Construct a lazy iterator; no validation or network traffic occurs yet.
    /// Uses the same fallback behavior as `list_sandboxes` and yields wire
    /// details rather than Python sandbox handles.
    pub fn iter_sandboxes(&self, options: ListSandboxesOptions) -> SandboxIterator {
        let seen = options.cursor.iter().cloned().collect();
        SandboxIterator {
            client: self.clone(),
            options,
            seen,
            items: VecDeque::new(),
            phase: IterPhase::Fetch,
        }
    }

    /// Fetch one page, with cached search/list capability fallback. Returns wire details.
    pub async fn list_sandboxes(
        &self,
        options: ListSandboxesOptions,
    ) -> Result<SandboxPage, Error> {
        if options
            .limit
            .is_some_and(|limit| !(1..=200).contains(&limit))
        {
            return Err(Error::InvalidListLimit);
        }
        let list = self.list_mode.load(Ordering::SeqCst);
        let mut query = String::new();
        let mut separator = '?';
        if let Some(cursor) = options.cursor {
            query.push(separator);
            query.push_str("cursor=");
            for b in cursor.bytes() {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    query.push(b as char);
                } else if b == b' ' {
                    query.push('+');
                } else {
                    use std::fmt::Write;
                    let _ = write!(query, "%{b:02X}");
                }
            }
            separator = '&';
        }
        if let Some(limit) = options.limit {
            use std::fmt::Write;
            let _ = write!(query, "{separator}limit={limit}");
        }
        let (result, fallback) = self.list_request(list, &query).await;
        if fallback {
            self.list_mode.store(!list, Ordering::SeqCst);
            let (result, _) = self.list_request(!list, &query).await;
            return parse_page(result?);
        }
        parse_page(result?)
    }

    async fn list_request(&self, list: bool, query: &str) -> (Result<Value, Error>, bool) {
        let route = if list {
            "/sandboxes"
        } else {
            "/sandboxes/search"
        };
        self.get_json_inner(format!("{}{route}{query}", self.base), Some(list))
            .await
    }

    async fn get_json(&self, url: String) -> Result<Value, Error> {
        self.get_json_inner(url, None).await.0
    }

    async fn get_json_inner(
        &self,
        url: String,
        list: Option<bool>,
    ) -> (Result<Value, Error>, bool) {
        match self.response(url).await {
            Ok(mut response) => {
                let status = response.status().as_u16();
                if !response.status().is_success() {
                    let recognized = match (list, status) {
                        (Some(false), 404) => true,
                        (Some(false), 501) => {
                            self.has_code(&mut response, "SEARCH_NOT_CONFIGURED").await
                        }
                        (Some(true), 410) => self.has_code(&mut response, "GONE").await,
                        _ => false,
                    };
                    return (Err(Error::HttpStatus { status }), recognized);
                }
                (self.decode_success(response).await, false)
            }
            Err(e) => (Err(e), false),
        }
    }

    async fn has_code(&self, response: &mut reqwest::Response, expected: &str) -> bool {
        let headers = response.headers();
        let valid_type = headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            });
        let valid_encoding = headers
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter()
            .all(|v| {
                v.to_str()
                    .is_ok_and(|v| v.trim().eq_ignore_ascii_case("identity"))
            });
        if !valid_type || !valid_encoding {
            return false;
        }
        let limit = self.max_body.min(65_536);
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) if chunk.len() <= limit.saturating_sub(body.len()) => {
                    body.extend_from_slice(&chunk)
                }
                Ok(None) => break,
                _ => return false,
            }
        }
        matches!(JsonParser::parse(&body), Ok(Value::Object(obj)) if obj.get("code").and_then(Value::as_str) == Some(expected))
    }

    fn platform_json_request(
        &self,
        method: reqwest::Method,
        url: String,
    ) -> reqwest::RequestBuilder {
        self.client
            .request(method, url)
            .header("Authorization", format!("Bearer {}", self.key))
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
    }

    async fn response(&self, url: String) -> Result<reqwest::Response, Error> {
        self.platform_json_request(reqwest::Method::GET, url)
            .send()
            .await
            .map_err(network_error)
    }

    async fn decode_success(&self, mut response: reqwest::Response) -> Result<Value, Error> {
        let valid_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(json_type);
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            #[cfg(test)]
            if let Some(observer) = &self.test_body_chunk_observer {
                let _ = observer.send(chunk.len());
            }
            if chunk.len() > self.max_body.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        if !valid_type {
            return Err(Error::InvalidResponse);
        }
        JsonParser::parse(&body)
    }
}
fn toolbox_endpoint(base: &str, id: &str) -> Result<String, Error> {
    let invalid = || Error::InvalidResponse;
    if base
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'\\')
        || base.contains(['?', '#'])
    {
        return Err(invalid());
    }
    let (scheme, rest) = base.split_once("://").ok_or_else(invalid)?;
    if !matches!(scheme, "http" | "https") {
        return Err(invalid());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty()
        || authority.ends_with(':')
        || authority.contains(['@', '{', '}'])
        || path.contains('%')
    {
        return Err(invalid());
    }
    let path = path.trim_end_matches('/');
    let encoded = encode_sandbox_id(id);
    let mut replaced = false;
    let mut output = String::new();
    for segment in path.split('/').skip(1) {
        if segment == "." || segment == ".." {
            return Err(invalid());
        }
        output.push('/');
        if matches!(segment, "{sandbox_id}" | "{sandboxId}") {
            replaced = true;
            output.push_str(&encoded);
        } else {
            if segment.contains(['{', '}']) {
                return Err(invalid());
            }
            output.push_str(segment);
        }
    }
    if !replaced {
        output.push('/');
        output.push_str(&encoded);
    }
    let result = format!("{scheme}://{authority}{output}");
    let parsed = reqwest::Url::parse(&result).map_err(|_| invalid())?;
    if parsed.scheme() != scheme
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.path() != output
    {
        return Err(invalid());
    }
    Ok(result)
}

// Chrono accepts a space separator, year zero and leap seconds. This slice
// requires RFC 3339 syntax and real calendar/time fields, so check the lexical
// form and those bounds in addition to Chrono's calendar/offset validation.
fn valid_toolbox_expiry(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20
        || ![0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
        || &b[0..4] == b"0000"
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
        || b[17] >= b'6'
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
    let zone = &b[i..];
    let valid_zone = matches!(zone, [b'Z' | b'z'])
        || (zone.len() == 6
            && matches!(zone[0], b'+' | b'-')
            && zone[1..3].iter().all(u8::is_ascii_digit)
            && zone[3] == b':'
            && zone[4..6].iter().all(u8::is_ascii_digit));
    valid_zone && chrono::DateTime::parse_from_rfc3339(s).is_ok()
}

fn parse_toolbox_token(
    endpoint: String,
    value: Value,
    operation: PreparedGrant,
) -> Result<PreparedToolbox, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let token = take_string(&mut object, "access_token")?;
    let bytes = token.as_bytes();
    if bytes.is_empty()
        || bytes.first() == Some(&b' ')
        || bytes.last() == Some(&b' ')
        || !bytes.iter().all(|b| (0x20..=0x7e).contains(b))
    {
        return Err(Error::InvalidResponse);
    }
    if take_string(&mut object, "token_type")? != "Bearer" {
        return Err(Error::InvalidResponse);
    }
    let expires_at = take_string(&mut object, "expires_at")?;
    if !valid_toolbox_expiry(&expires_at) {
        return Err(Error::InvalidResponse);
    }
    let operations = object.remove("operations");
    let valid_operations = match operation {
        PreparedGrant::Exec => operations == Some(serde_json::json!(["toolbox:exec"])),
        PreparedGrant::Filesystem => operations == Some(serde_json::json!(["toolbox:fs"])),
        PreparedGrant::Git => operations == Some(serde_json::json!(["toolbox:git"])),
        PreparedGrant::Desktop => operations == Some(serde_json::json!(["desktop"])),
        PreparedGrant::GitConfig => {
            operations == Some(serde_json::json!(["toolbox:git", "toolbox:exec"]))
                || operations == Some(serde_json::json!(["toolbox:exec", "toolbox:git"]))
        }
    };
    if !valid_operations || object.remove("ports") != Some(serde_json::json!([])) {
        return Err(Error::InvalidResponse);
    }
    Ok(PreparedToolbox {
        endpoint,
        token,
        expires_at,
    })
}

fn parse_create_accepted(value: Value) -> Result<SandboxCreateAccepted, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let id = take_string(&mut object, "id")?;
    if python_strip(&id).is_empty() || id == "." || id == ".." {
        return Err(Error::InvalidResponse);
    }
    let name = object
        .remove("name")
        .and_then(|v| v.as_str().map(str::to_owned));
    let status = object
        .remove("status")
        .and_then(|v| v.as_str().map(str::to_owned));
    let state = state(status.as_deref().unwrap_or(""));
    Ok(SandboxCreateAccepted {
        id,
        name,
        status,
        state,
    })
}
fn parse_page(value: Value) -> Result<SandboxPage, Error> {
    let Value::Object(mut envelope) = value else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(items)) = envelope.remove("sandboxes") else {
        return Err(Error::InvalidResponse);
    };
    fn cursor(value: Option<Value>) -> Result<Option<String>, Error> {
        match value {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            _ => Err(Error::InvalidResponse),
        }
    }
    let snake = cursor(envelope.remove("next_cursor"))?;
    let camel = cursor(envelope.remove("nextCursor"))?;
    let items = items
        .into_iter()
        .map(parse_detail)
        .collect::<Result<_, _>>()?;
    Ok(SandboxPage {
        items,
        next_cursor: snake.or(camel),
    })
}
fn network_error(e: reqwest::Error) -> Error {
    if e.is_timeout() {
        Error::Timeout
    } else {
        Error::Transport
    }
}
fn json_type(s: &str) -> bool {
    let media = s.split(';').next().unwrap_or("").trim();
    if let Some((a, b)) = media.split_once('/') {
        a.eq_ignore_ascii_case("application")
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&' *+-.^_`|~".contains(&c) && c != b' ')
            && (b.eq_ignore_ascii_case("json")
                || (b.len() > 5 && b.to_ascii_lowercase().ends_with("+json")))
    } else {
        false
    }
}
// Parse containers ourselves so serde_json feature unification cannot disguise numbers as
// private maps. Depth is checked before descending, and keys are checked before insertion.
struct JsonParser<'a> {
    input: &'a [u8],
    pos: usize,
    process_exit_code: bool,
    log_page: bool,
    in_log_frames: bool,
    file_metadata: bool,
    file_list: bool,
    file_grep: bool,
    bulk_write: bool,
    watch_event: bool,
    git_status: bool,
    in_bulk_files: bool,
    list_items_array: bool,
    list_item_depth: Option<usize>,
    image_mode: ImageJsonMode,
    in_image_array: bool,
    in_image_item: bool,
    mac_array: Option<MacArray>,
    in_mac_item: bool,
    in_mac_default: bool,
    catalog_regions: bool,
    catalog_region: bool,
    catalog_models: bool,
    catalog_entry: bool,
    catalog_model: bool,
    catalog_price: bool,
    catalog_default: bool,
    organization_path: Vec<String>,
    in_lifecycle_policy: bool,
    in_network_policy: bool,
    in_port_array: bool,
    in_screenshot_cursor: bool,
    in_desktop_lifecycle_status: bool,
    in_desktop_lifecycle_entry: bool,
}

#[derive(Clone, Copy)]
enum MacArray {
    Models,
    Reservations,
}

#[derive(Clone, Copy)]
enum ImageJsonMode {
    None,
    Detail,
    Page,
    MacModels,
    MacReservations,
    MacReservationDetail,
    MacReservationBatch,
    MacCatalog,
    ProjectBudget,
    OrganizationLimits,
    SandboxName,
    PortInspection,
    PreviewEndpoints,
    SystemMetrics,
    SandboxLifecycle,
    SandboxNetworkPolicy,
    SandboxSecrets,
    ComputerUseDisplays,
    ComputerUseWindows,
    ComputerUseProcessMap,
    ComputerUseDesktopLifecycle,
    ComputerUseScreenshot,
    ComputerUseA11y,
    ComputerUseRecordings,
    ComputerUseMousePosition,
}
impl<'a> JsonParser<'a> {
    fn parse(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_modes(input, false, false, false, false, false, false)
    }
    fn parse_process_status(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_modes(input, true, false, false, false, false, false)
    }
    fn parse_process_log_event_frame(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_modes_inner(input, false, false, false, false, false, false, true)
    }
    fn parse_log_page(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_modes(input, false, true, false, false, false, false)
    }
    fn parse_file_metadata(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_modes(input, false, false, true, false, false, false)
    }
    fn parse_file_list(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_modes(input, false, false, false, true, false, false)
    }
    fn parse_file_grep(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_modes(input, false, false, false, false, true, false)
    }
    fn parse_bulk_write(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_modes(input, false, false, false, false, false, true)
    }
    fn parse_with_modes(
        input: &'a [u8],
        process_exit_code: bool,
        log_page: bool,
        file_metadata: bool,
        file_list: bool,
        file_grep: bool,
        bulk_write: bool,
    ) -> Result<Value, Error> {
        Self::parse_modes_inner(
            input,
            process_exit_code,
            log_page,
            file_metadata,
            file_list,
            file_grep,
            bulk_write,
            false,
        )
    }
    fn parse_git_status(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_modes_status(input, false, false, false, false, false, false, false, true)
    }
    #[allow(clippy::too_many_arguments)]
    fn parse_modes_inner(
        input: &'a [u8],
        process_exit_code: bool,
        log_page: bool,
        file_metadata: bool,
        file_list: bool,
        file_grep: bool,
        bulk_write: bool,
        watch_event: bool,
    ) -> Result<Value, Error> {
        Self::parse_modes_status(
            input,
            process_exit_code,
            log_page,
            file_metadata,
            file_list,
            file_grep,
            bulk_write,
            watch_event,
            false,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn parse_modes_status(
        input: &'a [u8],
        process_exit_code: bool,
        log_page: bool,
        file_metadata: bool,
        file_list: bool,
        file_grep: bool,
        bulk_write: bool,
        watch_event: bool,
        git_status: bool,
    ) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            process_exit_code,
            log_page,
            file_metadata,
            file_list,
            file_grep,
            bulk_write,
            watch_event,
            git_status,
            ImageJsonMode::None,
        )
    }
    fn parse_image(input: &'a [u8], page: bool) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            if page {
                ImageJsonMode::Page
            } else {
                ImageJsonMode::Detail
            },
        )
    }
    fn parse_mac(input: &'a [u8], models: bool) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            if models {
                ImageJsonMode::MacModels
            } else {
                ImageJsonMode::MacReservations
            },
        )
    }
    fn parse_mac_reservation_detail(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::MacReservationDetail,
        )
    }
    fn parse_mac_reservation_batch(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::MacReservationBatch,
        )
    }
    fn parse_mac_catalog(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::MacCatalog,
        )
    }
    fn parse_project_budget(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::ProjectBudget,
        )
    }
    fn parse_organization_limits(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::OrganizationLimits,
        )
    }
    fn parse_sandbox_name(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::SandboxName,
        )
    }
    fn parse_port_inspection(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::PortInspection,
        )
    }
    fn parse_preview_endpoints(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::PreviewEndpoints,
        )
    }
    fn parse_system_metrics(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::SystemMetrics,
        )
    }
    fn parse_sandbox_lifecycle(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::SandboxLifecycle,
        )
    }
    fn parse_sandbox_network_policy(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::SandboxNetworkPolicy,
        )
    }
    fn parse_sandbox_secrets(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::SandboxSecrets,
        )
    }
    fn parse_computer_use_displays(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::ComputerUseDisplays,
        )
    }
    fn parse_computer_use_windows(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::ComputerUseWindows,
        )
    }
    fn parse_computer_use_process_map(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::ComputerUseProcessMap,
        )
    }
    fn parse_computer_use_desktop_lifecycle(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::ComputerUseDesktopLifecycle,
        )
    }
    fn parse_computer_use_screenshot(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::ComputerUseScreenshot,
        )
    }
    fn parse_computer_use_a11y(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::ComputerUseA11y,
        )
    }
    fn parse_computer_use_recordings(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::ComputerUseRecordings,
        )
    }
    fn parse_computer_use_mouse_position(input: &'a [u8]) -> Result<Value, Error> {
        Self::parse_with_image_mode(
            input,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            ImageJsonMode::ComputerUseMousePosition,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn parse_with_image_mode(
        input: &'a [u8],
        process_exit_code: bool,
        log_page: bool,
        file_metadata: bool,
        file_list: bool,
        file_grep: bool,
        bulk_write: bool,
        watch_event: bool,
        git_status: bool,
        image_mode: ImageJsonMode,
    ) -> Result<Value, Error> {
        let mut parser = Self {
            input,
            pos: 0,
            process_exit_code,
            log_page,
            in_log_frames: false,
            file_metadata,
            file_list,
            file_grep,
            bulk_write,
            watch_event,
            git_status,
            in_bulk_files: false,
            list_items_array: false,
            list_item_depth: None,
            image_mode,
            in_image_array: false,
            in_image_item: false,
            mac_array: None,
            in_mac_item: false,
            in_mac_default: false,
            catalog_regions: false,
            catalog_region: false,
            catalog_models: false,
            catalog_entry: false,
            catalog_model: false,
            catalog_price: false,
            catalog_default: false,
            organization_path: Vec::new(),
            in_lifecycle_policy: false,
            in_network_policy: false,
            in_port_array: false,
            in_screenshot_cursor: false,
            in_desktop_lifecycle_status: false,
            in_desktop_lifecycle_entry: false,
        };
        let value = parser.value(0)?;
        parser.whitespace();
        if parser.pos != input.len() {
            return Err(Error::InvalidResponse);
        }
        Ok(value)
    }
    fn whitespace(&mut self) {
        while self
            .input
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.pos += 1;
        }
    }
    fn consume(&mut self, byte: u8) -> Result<(), Error> {
        self.whitespace();
        if self.input.get(self.pos) != Some(&byte) {
            return Err(Error::InvalidResponse);
        }
        self.pos += 1;
        Ok(())
    }
    fn string(&mut self) -> Result<String, Error> {
        let start = self.pos;
        self.consume(b'"')?;
        while let Some(&byte) = self.input.get(self.pos) {
            self.pos += 1;
            match byte {
                b'"' => {
                    return serde_json::from_slice(&self.input[start..self.pos])
                        .map_err(|_| Error::InvalidResponse)
                }
                b'\\' => {
                    if self.pos == self.input.len() {
                        return Err(Error::InvalidResponse);
                    }
                    self.pos += 1;
                }
                _ => {}
            }
        }
        Err(Error::InvalidResponse)
    }
    // This scanner is used only for direct computer-use geometry numbers. It
    // checks JSON syntax independently of numeric range and leaves projection
    // to the caller, which has access to the original token.
    fn deferred_computer_use_number(&mut self) -> Result<Value, Error> {
        if self.input.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.input.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.input.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => return Err(Error::InvalidResponse),
        }
        if self.input.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let start = self.pos;
            while self.input.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == start {
                return Err(Error::InvalidResponse);
            }
        }
        if matches!(self.input.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.input.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let start = self.pos;
            while self.input.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == start {
                return Err(Error::InvalidResponse);
            }
        }
        // The enclosing object validates the separator, including rejecting
        // leading zeros and other invalid trailing token characters.
        Ok(Value::Null)
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        self.whitespace();
        match self.input.get(self.pos).copied() {
            Some(b'{') => {
                if depth >= 128 {
                    return Err(Error::InvalidResponse);
                }
                self.pos += 1;
                let mut map = Map::new();
                self.whitespace();
                if self.input.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                loop {
                    self.whitespace();
                    let key = self.string()?;
                    if map.contains_key(&key) {
                        return Err(Error::InvalidResponse);
                    }
                    self.consume(b':')?;
                    self.whitespace();
                    let start = self.pos;
                    let is_frames = self.log_page && depth == 0 && key == "frames";
                    if is_frames {
                        self.in_log_frames = true;
                    }
                    let is_list_items =
                        (self.file_list || self.file_grep) && depth == 0 && key == "items";
                    if is_list_items {
                        self.list_items_array = true;
                    }
                    let is_bulk_files = self.bulk_write && depth == 0 && key == "files";
                    if is_bulk_files {
                        self.in_bulk_files = true;
                    }
                    let is_image_array = matches!(self.image_mode, ImageJsonMode::Page)
                        && depth == 0
                        && key == "images"
                        && self.input.get(self.pos) == Some(&b'[');
                    if is_image_array {
                        self.in_image_array = true;
                    }
                    let mac_array = if depth == 0 && self.input.get(self.pos) == Some(&b'[') {
                        match key.as_str() {
                            "mac_models" if matches!(self.image_mode, ImageJsonMode::MacModels) => {
                                Some(MacArray::Models)
                            }
                            "reservations"
                                if matches!(
                                    self.image_mode,
                                    ImageJsonMode::MacReservations
                                        | ImageJsonMode::MacReservationBatch
                                ) =>
                            {
                                Some(MacArray::Reservations)
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    if mac_array.is_some() {
                        self.mac_array = mac_array;
                    }
                    let mac_default = matches!(self.mac_array, Some(MacArray::Models))
                        && self.in_mac_item
                        && depth == 2
                        && key == "default_size"
                        && self.input.get(self.pos) == Some(&b'{');
                    if mac_default {
                        self.in_mac_default = true;
                    }
                    let catalog_regions = matches!(self.image_mode, ImageJsonMode::MacCatalog)
                        && depth == 0
                        && key == "regions"
                        && self.input.get(self.pos) == Some(&b'[');
                    let catalog_models = self.catalog_region
                        && depth == 2
                        && key == "models"
                        && self.input.get(self.pos) == Some(&b'[');
                    let catalog_model = self.catalog_entry
                        && depth == 4
                        && key == "model"
                        && self.input.get(self.pos) == Some(&b'{');
                    let catalog_price = self.catalog_entry
                        && depth == 4
                        && key == "price"
                        && self.input.get(self.pos) == Some(&b'{');
                    let catalog_default = self.catalog_model
                        && depth == 5
                        && key == "default_size"
                        && self.input.get(self.pos) == Some(&b'{');
                    if catalog_regions {
                        self.catalog_regions = true;
                    }
                    if catalog_models {
                        self.catalog_models = true;
                    }
                    if catalog_model {
                        self.catalog_model = true;
                    }
                    if catalog_price {
                        self.catalog_price = true;
                    }
                    if catalog_default {
                        self.catalog_default = true;
                    }
                    if matches!(self.image_mode, ImageJsonMode::OrganizationLimits) {
                        self.organization_path.push(key.clone());
                    }
                    let lifecycle_policy =
                        matches!(self.image_mode, ImageJsonMode::SandboxLifecycle)
                            && depth == 0
                            && key == "lifecycle_policy"
                            && self.input.get(self.pos) == Some(&b'{');
                    if lifecycle_policy {
                        self.in_lifecycle_policy = true;
                    }
                    let network_policy =
                        matches!(self.image_mode, ImageJsonMode::SandboxNetworkPolicy)
                            && depth == 0
                            && matches!(key.as_str(), "desired" | "applied")
                            && self.input.get(self.pos) == Some(&b'{');
                    if network_policy {
                        self.in_network_policy = true;
                    }
                    let port_array = matches!(
                        self.image_mode,
                        ImageJsonMode::PortInspection | ImageJsonMode::PreviewEndpoints
                    ) && depth == 0
                        && key == "ports"
                        && self.input.get(self.pos) == Some(&b'[');
                    let computer_use_array = depth == 0
                        && self.input.get(self.pos) == Some(&b'[')
                        && ((matches!(self.image_mode, ImageJsonMode::ComputerUseDisplays)
                            && key == "displays")
                            || (matches!(self.image_mode, ImageJsonMode::ComputerUseWindows)
                                && key == "windows"));
                    if port_array || computer_use_array {
                        self.in_port_array = true;
                    }
                    // Validate the full JSON number grammar without converting through f64:
                    // oversized but syntactically valid item numbers must be deferred until
                    // after the envelope's entry-count check.
                    let computer_use_number = matches!(
                        self.image_mode,
                        ImageJsonMode::ComputerUseDisplays | ImageJsonMode::ComputerUseWindows
                    ) && self.in_port_array
                        && depth == 2
                        && matches!(key.as_str(), "id" | "x" | "y" | "width" | "height")
                        && matches!(self.input.get(self.pos), Some(b'-' | b'0'..=b'9'));
                    let lifecycle_status =
                        matches!(self.image_mode, ImageJsonMode::ComputerUseDesktopLifecycle)
                            && depth == 0
                            && key == "status"
                            && self.input.get(self.pos) == Some(&b'{');
                    if lifecycle_status {
                        self.in_desktop_lifecycle_status = true;
                    }
                    let lifecycle_entry = self.in_desktop_lifecycle_status
                        && depth == 1
                        && self.input.get(self.pos) == Some(&b'{');
                    if lifecycle_entry {
                        self.in_desktop_lifecycle_entry = true;
                    }
                    let process_map_number =
                        (matches!(self.image_mode, ImageJsonMode::ComputerUseProcessMap)
                            && depth == 1
                            || matches!(
                                self.image_mode,
                                ImageJsonMode::ComputerUseDesktopLifecycle
                            ) && self.in_desktop_lifecycle_entry
                                && depth == 2)
                            && self
                                .input
                                .iter()
                                .find(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
                                == Some(&b'{')
                            && matches!(
                                key.as_str(),
                                "Priority" | "Pid" | "RestartAttempts" | "RestartBackoffMs"
                            )
                            && matches!(self.input.get(self.pos), Some(b'-' | b'0'..=b'9'));
                    let screenshot_mode =
                        matches!(self.image_mode, ImageJsonMode::ComputerUseScreenshot);
                    let screenshot_cursor = screenshot_mode
                        && depth == 0
                        && key == "cursorPosition"
                        && self.input.get(self.pos) == Some(&b'{');
                    if screenshot_cursor {
                        self.in_screenshot_cursor = true;
                    }
                    let screenshot_size = screenshot_mode && depth == 0 && key == "sizeBytes";
                    let screenshot_coordinate = screenshot_mode
                        && self.in_screenshot_cursor
                        && depth == 1
                        && matches!(key.as_str(), "x" | "y");
                    let screenshot_number = (screenshot_size || screenshot_coordinate)
                        && matches!(self.input.get(self.pos), Some(b'-' | b'0'..=b'9'));
                    let mut value =
                        if computer_use_number || process_map_number || screenshot_number {
                            self.deferred_computer_use_number()?
                        } else {
                            self.value(depth + 1)?
                        };
                    if screenshot_cursor {
                        self.in_screenshot_cursor = false;
                    }
                    if lifecycle_status {
                        self.in_desktop_lifecycle_status = false;
                    }
                    if lifecycle_entry {
                        self.in_desktop_lifecycle_entry = false;
                    }
                    if screenshot_number {
                        let token = std::str::from_utf8(&self.input[start..self.pos])
                            .map_err(|_| Error::InvalidResponse)?;
                        let digits = token.strip_prefix('-').unwrap_or(token);
                        let number =
                            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                                None
                            } else if token == "-0" {
                                Some(serde_json::Number::from(0))
                            } else if screenshot_size {
                                token.parse::<u64>().ok().map(serde_json::Number::from)
                            } else {
                                token.parse::<i32>().ok().map(serde_json::Number::from)
                            };
                        value = number.map_or(Value::Null, Value::Number);
                    }
                    if process_map_number {
                        let token = &self.input[start..self.pos];
                        let number = std::str::from_utf8(token).ok().and_then(|s| {
                            let digits = s.strip_prefix('-').unwrap_or(s);
                            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                                return None;
                            }
                            s.parse::<i64>().ok().map(serde_json::Number::from)
                        });
                        value = number.map_or(Value::Bool(false), Value::Number);
                    }
                    if port_array || computer_use_array {
                        self.in_port_array = false;
                    }
                    if matches!(
                        self.image_mode,
                        ImageJsonMode::ComputerUseDisplays | ImageJsonMode::ComputerUseWindows
                    ) && self.in_port_array
                        && depth == 2
                        && matches!(key.as_str(), "id" | "x" | "y" | "width" | "height")
                    {
                        let token = &self.input[start..self.pos];
                        let number = std::str::from_utf8(token).ok().and_then(|s| {
                            let digits = s.strip_prefix('-').unwrap_or(s);
                            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                                return None;
                            }
                            if s == "-0" {
                                Some(serde_json::Number::from(0))
                            } else if key == "id" {
                                s.parse::<u64>().ok().map(serde_json::Number::from)
                            } else {
                                s.parse::<i32>().ok().map(serde_json::Number::from)
                            }
                        });
                        value = number.map_or(Value::Null, Value::Number);
                    }
                    if network_policy {
                        self.in_network_policy = false;
                    }
                    if matches!(self.image_mode, ImageJsonMode::PreviewEndpoints)
                        && self.in_port_array
                        && depth == 2
                        && key == "port"
                        && &self.input[start..self.pos] == b"-0"
                    {
                        value = Value::Number(0.into());
                    }
                    let network_integer =
                        matches!(self.image_mode, ImageJsonMode::SandboxNetworkPolicy)
                            && ((depth == 0
                                && matches!(
                                    key.as_str(),
                                    "desired_revision" | "applied_revision"
                                ))
                                || (depth == 1 && self.in_network_policy && key == "version"));
                    let secrets_integer = matches!(self.image_mode, ImageJsonMode::SandboxSecrets)
                        && depth == 0
                        && matches!(
                            key.as_str(),
                            "desired_revision" | "applied_revision" | "capture_unresolved_count"
                        );
                    if (network_integer || secrets_integer) && value.is_number() {
                        let token = std::str::from_utf8(&self.input[start..self.pos])
                            .map_err(|_| Error::InvalidResponse)?;
                        let digits = token.strip_prefix('-').unwrap_or(token);
                        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(Error::InvalidResponse);
                        }
                        let number = token.parse::<i64>().map_err(|_| Error::InvalidResponse)?;
                        value = Value::Number(number.into());
                    }
                    if lifecycle_policy {
                        self.in_lifecycle_policy = false;
                    }
                    let metrics_integer = matches!(self.image_mode, ImageJsonMode::SystemMetrics)
                        && depth == 0
                        && matches!(
                            key.as_str(),
                            "cpuCount"
                                | "memoryUsageBytes"
                                | "memoryTotalBytes"
                                | "diskUsageBytes"
                                | "diskTotalBytes"
                        );
                    let lifecycle_integer = self.in_lifecycle_policy
                        && depth == 1
                        && matches!(key.as_str(), "timeout_seconds" | "idle_expiry_seconds");
                    if (metrics_integer || lifecycle_integer) && value.is_number() {
                        let token = std::str::from_utf8(&self.input[start..self.pos])
                            .map_err(|_| Error::InvalidResponse)?;
                        let digits = token.strip_prefix('-').unwrap_or(token);
                        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(Error::InvalidResponse);
                        }
                        value = if metrics_integer {
                            let number = if token == "-0" {
                                0
                            } else {
                                token.parse::<u64>().map_err(|_| Error::InvalidResponse)?
                            };
                            Value::Number(number.into())
                        } else {
                            let number =
                                token.parse::<i32>().map_err(|_| Error::InvalidResponse)?;
                            Value::Number(number.into())
                        };
                    }
                    let organization_integer =
                        matches!(self.image_mode, ImageJsonMode::OrganizationLimits)
                            && organization_integer_path(&self.organization_path);
                    if matches!(self.image_mode, ImageJsonMode::OrganizationLimits) {
                        self.organization_path.pop();
                    }
                    if (organization_integer
                        || (matches!(self.image_mode, ImageJsonMode::SandboxName)
                            && depth == 0
                            && key == "total"))
                        && &self.input[start..self.pos] == b"-0"
                    {
                        value = Value::Number(0.into());
                    }
                    if catalog_regions {
                        self.catalog_regions = false;
                    }
                    if catalog_models {
                        self.catalog_models = false;
                    }
                    if catalog_model {
                        self.catalog_model = false;
                    }
                    if catalog_price {
                        self.catalog_price = false;
                    }
                    if catalog_default {
                        self.catalog_default = false;
                    }
                    let catalog_integer = (self.catalog_entry && depth == 4 && key == "available")
                        || (self.catalog_price
                            && depth == 5
                            && matches!(key.as_str(), "period_cents" | "period_seconds"))
                        || (self.catalog_model
                            && depth == 5
                            && matches!(
                                key.as_str(),
                                "cores"
                                    | "memory_mib"
                                    | "disk_mib"
                                    | "max_sandboxes"
                                    | "sandbox_disk_mib"
                            ))
                        || (self.catalog_default
                            && depth == 6
                            && matches!(key.as_str(), "cores" | "memory_mib" | "disk_mib"));
                    let budget_integer = matches!(self.image_mode, ImageJsonMode::ProjectBudget)
                        && depth == 0
                        && matches!(key.as_str(), "monthly_limit_cents" | "spent_cents");
                    if (catalog_integer || budget_integer) && &self.input[start..self.pos] == b"-0"
                    {
                        value = Value::Number(0.into());
                    }
                    if mac_default {
                        self.in_mac_default = false;
                    }
                    if mac_array.is_some() {
                        self.mac_array = None;
                    }
                    let mac_integer = self.in_mac_item
                        && match self.mac_array {
                            Some(MacArray::Models) if depth == 2 => matches!(
                                key.as_str(),
                                "cores"
                                    | "memory_mib"
                                    | "disk_mib"
                                    | "max_sandboxes"
                                    | "sandbox_disk_mib"
                            ),
                            Some(MacArray::Models) if depth == 3 && self.in_mac_default => {
                                matches!(key.as_str(), "cores" | "memory_mib" | "disk_mib")
                            }
                            Some(MacArray::Reservations) if depth == 2 => {
                                matches!(key.as_str(), "period_n" | "period_seconds" | "slots_used")
                            }
                            _ => false,
                        };
                    let mac_detail_integer =
                        matches!(self.image_mode, ImageJsonMode::MacReservationDetail)
                            && depth == 0
                            && matches!(key.as_str(), "period_n" | "period_seconds" | "slots_used");
                    if (mac_integer || mac_detail_integer) && &self.input[start..self.pos] == b"-0"
                    {
                        value = Value::Number(0.into());
                    }
                    // Preserve integer-token provenance in this mode without validating
                    // items before the batch's length check. Invalid values project as null.
                    let batch_count = matches!(self.image_mode, ImageJsonMode::MacReservationBatch)
                        && depth == 0
                        && matches!(key.as_str(), "requested" | "reserved");
                    let batch_item_integer =
                        matches!(self.image_mode, ImageJsonMode::MacReservationBatch)
                            && mac_integer;
                    if batch_count || batch_item_integer {
                        let token = &self.input[start..self.pos];
                        let number = std::str::from_utf8(token).ok().and_then(|s| {
                            let digits = s.strip_prefix('-').unwrap_or(s);
                            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                                return None;
                            }
                            if batch_count {
                                s.parse::<i32>().ok().map(i64::from)
                            } else {
                                s.parse::<i64>().ok()
                            }
                        });
                        value = number.map_or(Value::Null, |n| Value::Number(n.into()));
                    }
                    if is_image_array {
                        self.in_image_array = false;
                    }
                    if key == "format_version"
                        && ((matches!(self.image_mode, ImageJsonMode::Detail) && depth == 0)
                            || (matches!(self.image_mode, ImageJsonMode::Page)
                                && self.in_image_item
                                && depth == 2))
                    {
                        let token = &self.input[start..self.pos];
                        let number = std::str::from_utf8(token).ok().and_then(|s| {
                            let digits = s.strip_prefix('-').unwrap_or(s);
                            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                                None
                            } else {
                                s.parse::<i32>().ok()
                            }
                        });
                        value = number.map_or(Value::Null, |n| Value::Number(n.into()));
                    }
                    if is_bulk_files {
                        self.in_bulk_files = false;
                    }
                    if is_list_items {
                        self.list_items_array = false;
                    }
                    if is_frames {
                        self.in_log_frames = false;
                    }
                    // Normalize lexical -0 only for the scoped integer fields.
                    // Preserve the shared parser's existing representation everywhere else.
                    if ((self.process_exit_code && depth == 0 && key == "exitCode")
                        || (self.log_page
                            && self.in_log_frames
                            && depth == 2
                            && key == "timestamp")
                        || (matches!(self.image_mode, ImageJsonMode::ComputerUseMousePosition)
                            && depth == 0
                            && matches!(key.as_str(), "x" | "y")))
                        && &self.input[start..self.pos] == b"-0"
                    {
                        value = Value::Number(0.into());
                    }
                    // Preserve lexical integer provenance only for the two status
                    // counters. Invalid projection values remain deferred until
                    // after the file count check; parser errors still win.
                    if self.git_status && depth == 0 && (key == "ahead" || key == "behind") {
                        let token = &self.input[start..self.pos];
                        let n = std::str::from_utf8(token).ok().and_then(|s| {
                            let digits = s.strip_prefix('-').unwrap_or(s);
                            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                                None
                            } else {
                                s.parse::<i64>().ok()
                            }
                        });
                        value = n.map_or(Value::Null, |n| Value::Number(n.into()));
                    }
                    if self.watch_event && depth == 0 && key == "timestamp" {
                        let token = std::str::from_utf8(&self.input[start..self.pos])
                            .map_err(|_| Error::InvalidResponse)?;
                        let digits = token.strip_prefix('-').unwrap_or(token);
                        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(Error::InvalidResponse);
                        }
                        let number = token.parse::<i64>().map_err(|_| Error::InvalidResponse)?;
                        value = Value::Number(number.into());
                    }
                    if self.file_metadata && depth == 0 && key == "size" {
                        let token = &self.input[start..self.pos];
                        let size = if token == b"-0" {
                            Some(0)
                        } else {
                            std::str::from_utf8(token)
                                .ok()
                                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                                .and_then(|s| s.parse::<i64>().ok())
                        }
                        .ok_or(Error::InvalidResponse)?;
                        value = Value::Number(size.into());
                    }
                    if ((self.file_list && key == "size") || (self.file_grep && key == "line"))
                        && self.list_item_depth == Some(depth)
                    {
                        let token = &self.input[start..self.pos];
                        let size = if token == b"-0" {
                            Some(0)
                        } else {
                            std::str::from_utf8(token)
                                .ok()
                                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                                .and_then(|s| s.parse::<i64>().ok())
                        };
                        // Invalid sizes are rejected during projection, after envelope and count checks.
                        value = size.map_or(Value::Null, |n| Value::Number(n.into()));
                    }
                    if self.bulk_write && self.in_bulk_files && depth == 2 && key == "bytes" {
                        let token = &self.input[start..self.pos];
                        let n = if token == b"-0" {
                            Some(0)
                        } else {
                            std::str::from_utf8(token)
                                .ok()
                                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                                .and_then(|s| s.parse::<i64>().ok())
                        };
                        value = n.map_or(Value::Null, |v| Value::Number(v.into()));
                    }
                    map.insert(key, value);
                    self.whitespace();
                    match self.input.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err(Error::InvalidResponse),
                    }
                }
                Ok(Value::Object(map))
            }
            Some(b'[') => {
                if depth >= 128 {
                    return Err(Error::InvalidResponse);
                }
                self.pos += 1;
                let list_array = (self.file_list || self.file_grep)
                    && (depth == 0 || (depth == 1 && self.list_items_array));
                let previous_depth = self.list_item_depth;
                if list_array {
                    self.list_item_depth = Some(depth + 1);
                }
                let mut items = Vec::new();
                self.whitespace();
                if self.input.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    self.list_item_depth = previous_depth;
                    return Ok(Value::Array(items));
                }
                loop {
                    if self.log_page && self.in_log_frames && depth == 1 && items.len() == 256 {
                        return Err(Error::ResponseTooLarge);
                    }
                    self.whitespace();
                    let image_item = self.in_image_array
                        && depth == 1
                        && self.input.get(self.pos) == Some(&b'{');
                    if image_item {
                        self.in_image_item = true;
                    }
                    let mac_item = self.mac_array.is_some()
                        && depth == 1
                        && self.input.get(self.pos) == Some(&b'{');
                    if mac_item {
                        self.in_mac_item = true;
                    }
                    let catalog_region = self.catalog_regions
                        && depth == 1
                        && self.input.get(self.pos) == Some(&b'{');
                    let catalog_entry = self.catalog_models
                        && depth == 3
                        && self.input.get(self.pos) == Some(&b'{');
                    if catalog_region {
                        self.catalog_region = true;
                    }
                    if catalog_entry {
                        self.catalog_entry = true;
                    }
                    if matches!(self.image_mode, ImageJsonMode::OrganizationLimits) {
                        self.organization_path.push(String::new());
                    }
                    let start = self.pos;
                    let mut item = self.value(depth + 1)?;
                    if matches!(self.image_mode, ImageJsonMode::PortInspection)
                        && self.in_port_array
                        && depth == 1
                        && item.is_number()
                    {
                        let token = &self.input[start..self.pos];
                        let number = std::str::from_utf8(token).ok().and_then(|s| {
                            let digits = s.strip_prefix('-').unwrap_or(s);
                            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                                None
                            } else {
                                s.parse::<i64>().ok()
                            }
                        });
                        item = number.map_or(Value::Null, |n| Value::Number(n.into()));
                    }
                    items.push(item);
                    if matches!(self.image_mode, ImageJsonMode::OrganizationLimits) {
                        self.organization_path.pop();
                    }
                    if catalog_region {
                        self.catalog_region = false;
                    }
                    if catalog_entry {
                        self.catalog_entry = false;
                    }
                    if mac_item {
                        self.in_mac_item = false;
                    }
                    if image_item {
                        self.in_image_item = false;
                    }
                    self.whitespace();
                    match self.input.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err(Error::InvalidResponse),
                    }
                }
                self.list_item_depth = previous_depth;
                Ok(Value::Array(items))
            }
            Some(b'"') => self.string().map(Value::String),
            Some(_) => {
                let start = self.pos;
                while self.input.get(self.pos).is_some_and(|c| {
                    !matches!(c, b' ' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}')
                }) {
                    self.pos += 1;
                }
                if start == self.pos {
                    return Err(Error::InvalidResponse);
                }
                let value: Value = if matches!(
                    self.image_mode,
                    ImageJsonMode::ComputerUseA11y | ImageJsonMode::ComputerUseRecordings
                ) && &self.input[start..self.pos] == b"-0"
                {
                    Value::Number(0.into())
                } else {
                    serde_json::from_slice(&self.input[start..self.pos])
                        .map_err(|_| Error::InvalidResponse)?
                };
                if let Value::Number(ref n) = value {
                    if !n.as_f64().is_some_and(f64::is_finite) {
                        return Err(Error::InvalidResponse);
                    }
                } else if !matches!(value, Value::Null | Value::Bool(_)) {
                    return Err(Error::InvalidResponse);
                }
                Ok(value)
            }
            None => Err(Error::InvalidResponse),
        }
    }
}
// Each entry is an object key; arrays insert a sentinel so they cannot match.
fn organization_integer_path(path: &[String]) -> bool {
    let p: Vec<&str> = path.iter().map(String::as_str).collect();
    matches!(
        p.as_slice(),
        ["sandboxes", "concurrent" | "total", "limit" | "usage"]
            | ["image_builds", "concurrent", "limit" | "usage"]
            | [
                "storage",
                "volumes" | "images" | "snapshots",
                "limit" | "usage"
            ]
            | [
                "secrets_per_project"
                    | "api_keys_per_project"
                    | "api_keys_per_organization"
                    | "mac_reservations",
                "limit" | "usage"
            ]
            | ["sandbox_timeout", "ceiling_seconds" | "max_seconds"]
            | ["sandbox_resources", "max_memory_mib"]
            | ["members", "limit" | "usage" | "pending_invitations"]
    )
}
fn take_string(m: &mut Map<String, Value>, k: &str) -> Result<String, Error> {
    match m.remove(k) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(Error::InvalidResponse),
    }
}
fn take_num(m: &mut Map<String, Value>, k: &str) -> Result<f64, Error> {
    m.remove(k)
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .ok_or(Error::InvalidResponse)
}
fn take_int(m: &mut Map<String, Value>, k: &str) -> Result<i64, Error> {
    m.remove(k)
        .and_then(|v| v.as_i64())
        .ok_or(Error::InvalidResponse)
}
fn parse_detail(v: Value) -> Result<SandboxDetail, Error> {
    let mut m = match v {
        Value::Object(m) => m,
        _ => return Err(Error::InvalidResponse),
    };
    let id = take_string(&mut m, "id")?;
    let name = take_string(&mut m, "name")?;
    let status = take_string(&mut m, "status")?;
    let class = take_string(&mut m, "class")?;
    if python_strip(&id).is_empty() || python_strip(&class).is_empty() {
        return Err(Error::InvalidResponse);
    }
    let mut region_id = take_string(&mut m, "region_id")?;
    if region_id.is_empty() {
        let derived = region(&id);
        region_id = if derived == "_" { "" } else { derived }.to_owned();
    }
    let cpu = take_num(&mut m, "cpu")?;
    let cores_max = take_num(&mut m, "cores_max")?;
    let memory_mib = take_int(&mut m, "memory_mib")?;
    let disk_mib = take_int(&mut m, "disk_mib")?;
    let ports = match m.remove("port_map") {
        Some(Value::Array(a)) => a,
        _ => return Err(Error::InvalidResponse),
    };
    let mut port_map = Vec::new();
    for p in ports {
        let mut p = match p {
            Value::Object(m) => m,
            _ => return Err(Error::InvalidResponse),
        };
        let host_port = u16::try_from(take_int(&mut p, "host_port")?)
            .ok()
            .filter(|n| *n != 0)
            .ok_or(Error::InvalidResponse)?;
        let vm_port = u16::try_from(take_int(&mut p, "vm_port")?)
            .ok()
            .filter(|n| *n != 0)
            .ok_or(Error::InvalidResponse)?;
        let proto = take_string(&mut p, "proto")?;
        port_map.push(PortAssignment {
            host_port,
            vm_port,
            proto,
            extra: p.into_iter().collect(),
        });
    }
    Ok(SandboxDetail {
        id,
        name,
        state: state(&status),
        status,
        class,
        region_id,
        cpu,
        cores_max,
        memory_mib,
        disk_mib,
        port_map,
        extra: m.into_iter().collect(),
    })
}
fn region(id: &str) -> &str {
    let bytes = id.strip_suffix('\n').unwrap_or(id).as_bytes();
    if bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
    {
        return "";
    }
    match id.find('-') {
        Some(i) if i > 0 && i + 1 < id.len() => &id[i + 1..],
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };

    fn config(url: &str) -> DaytonaConfig {
        DaytonaConfig {
            api_key: Some("secret-key".into()),
            api_url: Some(url.into()),
        }
    }
    fn valid() -> Value {
        json!({"id":"abc-eu", "name":"", "status":"running", "class":"future", "region_id":"", "cpu":1.5, "cores_max":2, "memory_mib":1024, "disk_mib":3, "port_map":[{"host_port":42,"vm_port":80,"proto":"unknown","extra":true}], "optional": {"x": 1}})
    }
    async fn server(reply: Vec<u8>) -> (String, JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 4096];
            loop {
                let n = socket.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
                if request.windows(4).any(|s| s == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = socket.write_all(&reply).await;
            request
        });
        (format!("http://{addr}"), task)
    }
    fn response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
        let mut r = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
        r.extend_from_slice(body);
        r
    }
    async fn get_response(body: &[u8], content_type: &str) -> Result<SandboxDetail, Error> {
        let (url, task) = server(response("200 OK", content_type, body)).await;
        let result = DaytonaClient::new(config(&url))
            .unwrap()
            .get_sandbox("id")
            .await;
        task.await.unwrap();
        result
    }
    #[tokio::test]
    async fn request_and_detail() {
        let body = serde_json::to_vec(&valid()).unwrap();
        let (url, task) = server(response(
            "201 Created",
            "Application/Problem+JSON; charset=utf-8",
            &body,
        ))
        .await;
        let client = DaytonaClient::new(config(&format!("{url}/prefix///"))).unwrap();
        let result = client.get_sandbox("a /%?#é😀").await.unwrap();
        assert_eq!(result.state, SandboxState::Started);
        assert_eq!(result.region_id, "eu");
        assert_eq!(result.class, "future");
        assert_eq!(result.extra["optional"], json!({"x":1}));
        assert_eq!(result.port_map[0].extra["extra"], true);
        let request = String::from_utf8(task.await.unwrap()).unwrap();
        assert!(request
            .starts_with("GET /prefix/sandboxes/a%20%2F%25%3F%23%C3%A9%F0%9F%98%80 HTTP/1.1\r\n"));
        let lower = request.to_ascii_lowercase();
        for expected in [
            "authorization: bearer secret-key",
            "accept: application/json",
            "accept-encoding: identity",
            "x-daytona-source: sdk-rust",
            &format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            &format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(expected), "missing {expected}");
        }
        assert!(request.ends_with("\r\n\r\n"));
    }
    #[tokio::test]
    async fn region_underscore_sentinel_over_http() {
        for (id, supplied_region, expected) in [
            ("box-_", "", ""),
            ("box-_east", "", "_east"),
            ("box-east_", "", "east_"),
            ("box-_", "_", "_"),
        ] {
            let mut body = valid();
            body["id"] = json!(id);
            body["region_id"] = json!(supplied_region);
            let detail = get_response(&serde_json::to_vec(&body).unwrap(), "application/json")
                .await
                .unwrap();
            assert_eq!(detail.id, id);
            assert_eq!(detail.region_id, expected);
        }
    }
    #[tokio::test]
    async fn control_characters_in_nonblank_id_are_encoded() {
        let (url, task) = server(response(
            "200 OK",
            "application/json",
            &serde_json::to_vec(&valid()).unwrap(),
        ))
        .await;
        DaytonaClient::new(config(&url))
            .unwrap()
            .get_sandbox("\u{1c}x\u{1d}\u{1e}\u{1f}")
            .await
            .unwrap();
        let request = String::from_utf8(task.await.unwrap()).unwrap();
        assert!(request.starts_with("GET /sandboxes/%1Cx%1D%1E%1F HTTP/1.1\r\n"));
    }
    #[tokio::test]
    async fn invalid_ids_and_transport_redaction() {
        let c = DaytonaClient::new(config("http://127.0.0.1:1")).unwrap();
        for id in [
            "",
            " \u{2003}",
            ".",
            "..",
            "\u{1c}",
            "\u{1d}",
            "\u{1e}",
            "\u{1f}",
            " \u{1c}\u{2003}\u{1f}",
        ] {
            assert_eq!(
                c.get_sandbox(id).await.unwrap_err(),
                Error::InvalidSandboxId
            );
        }
        let err = c.get_sandbox("secret-path").await.unwrap_err();
        assert_eq!(err, Error::Transport);
        assert!(!format!("{err:?} {err}").contains("secret"));
        assert!(!format!("{c:?} {:?}", config("http://secret-url")).contains("secret"));
    }
    #[test]
    fn configuration_validation() {
        for key in ["", " ", "a b", "a\n", "é", "\u{7f}"] {
            let mut c = config("http://localhost");
            c.api_key = Some(key.into());
            assert!(matches!(DaytonaClient::new(c), Err(Error::InvalidConfig)));
        }
        for url in [
            "",
            "///",
            "ftp://example.com",
            "http://",
            "http://user:pass@host",
            "http://@host",
            "http://host/?q=x",
            "http://host/#f",
        ] {
            assert!(
                matches!(DaytonaClient::new(config(url)), Err(Error::InvalidConfig)),
                "{url}"
            );
        }
        assert_eq!(MAX_BODY, 1_073_741_824);
        assert_eq!(TIMEOUT, Duration::from_secs(60));
    }
    #[test]
    fn states_and_regions() {
        for (s, expected) in [
            ("queued", SandboxState::Queued),
            ("pending", SandboxState::Creating),
            ("assigned", SandboxState::Creating),
            ("booting", SandboxState::Starting),
            ("running", SandboxState::Started),
            ("pausing", SandboxState::Pausing),
            ("paused", SandboxState::Paused),
            ("stopping", SandboxState::Stopping),
            ("stopped", SandboxState::Stopped),
            ("deleting", SandboxState::Destroying),
            ("deleted", SandboxState::Destroyed),
            ("failed", SandboxState::Error),
            ("lost", SandboxState::Error),
            ("RUNNING", SandboxState::Unknown),
            ("future", SandboxState::Unknown),
        ] {
            assert_eq!(state(s), expected);
        }
        for (id, expected) in [
            ("ABCDEF12-3456-7890-ABCD-123456789ABC", ""),
            ("abcdef12-3456-7890-abcd-123456789abc", ""),
            ("abcdef12-3456-7890-abcd-123456789abc\n", ""),
            (
                "abcdef12-3456-7890-abcd-123456789abc\r\n",
                "3456-7890-abcd-123456789abc\r\n",
            ),
            (
                "abcdef12-3456-7890-abcd-123456789abc\n\n",
                "3456-7890-abcd-123456789abc\n\n",
            ),
            ("x-us-east", "us-east"),
            ("-abc", ""),
            ("abc-", ""),
            ("abc", ""),
            ("non-uuid", "uuid"),
        ] {
            assert_eq!(region(id), expected);
            let mut detail = valid();
            detail["id"] = json!(id);
            assert_eq!(parse_detail(detail).unwrap().region_id, expected);
        }
        let mut v = valid();
        v["region_id"] = json!("explicit");
        v["status"] = json!("RUNNING");
        let d = parse_detail(v).unwrap();
        assert_eq!(d.region_id, "explicit");
        assert_eq!(d.status, "RUNNING");
        assert_eq!(d.state, SandboxState::Unknown);
    }
    #[tokio::test]
    async fn malformed_fields() {
        for key in [
            "id",
            "name",
            "status",
            "class",
            "region_id",
            "cpu",
            "cores_max",
            "memory_mib",
            "disk_mib",
            "port_map",
        ] {
            for bad in [None, Some(Value::Null), Some(json!({}))] {
                let mut v = valid();
                let obj = v.as_object_mut().unwrap();
                if let Some(bad) = bad {
                    obj.insert(key.into(), bad);
                } else {
                    obj.remove(key);
                }
                assert_eq!(
                    get_response(&serde_json::to_vec(&v).unwrap(), "application/json")
                        .await
                        .unwrap_err(),
                    Error::InvalidResponse,
                    "{key}"
                );
            }
        }
        for (key, value) in [
            ("id", json!(" \u{2003}")),
            ("class", json!("")),
            ("cpu", json!(true)),
            ("cores_max", json!(false)),
            ("memory_mib", json!(1.2)),
            ("disk_mib", json!(u64::MAX)),
            ("port_map", json!([null])),
        ] {
            let mut v = valid();
            v[key] = value;
            assert!(parse_detail(v).is_err(), "{key}");
        }
        for key in ["id", "class"] {
            for whitespace in [
                "\u{1c}",
                "\u{1d}",
                "\u{1e}",
                "\u{1f}",
                " \u{1c}\u{2003}\u{1f}",
            ] {
                let mut v = valid();
                v[key] = json!(whitespace);
                assert_eq!(parse_detail(v).unwrap_err(), Error::InvalidResponse);
            }
            let mut v = valid();
            v[key] = json!("\u{1c}x\u{1f}");
            let detail = parse_detail(v).unwrap();
            assert_eq!(
                if key == "id" {
                    &detail.id
                } else {
                    &detail.class
                },
                "\u{1c}x\u{1f}"
            );
        }
        for key in ["host_port", "vm_port", "proto"] {
            for bad in [None, Some(Value::Null), Some(json!({}))] {
                let mut v = valid();
                let p = v["port_map"][0].as_object_mut().unwrap();
                if let Some(bad) = bad {
                    p.insert(key.into(), bad);
                } else {
                    p.remove(key);
                }
                assert!(parse_detail(v).is_err(), "{key}");
            }
        }
        for n in [json!(0), json!(-1), json!(65536), json!(1.5), json!(true)] {
            let mut v = valid();
            v["port_map"][0]["host_port"] = n;
            assert!(parse_detail(v).is_err());
        }
        let mut v = valid();
        v["toolbox_url"] = json!({"bad": true});
        assert_eq!(
            parse_detail(v).unwrap().extra["toolbox_url"],
            json!({"bad":true})
        );
    }
    #[tokio::test]
    async fn json_validation() {
        for body in [
            &b""[..],
            &b"{"[..],
            &b"\xff"[..],
            &b"{\"x\":1,\"x\":2}"[..],
            &b"{\"x\":{\"a\":1,\"a\":2}}"[..],
        ] {
            assert_eq!(
                get_response(body, "application/json").await.unwrap_err(),
                Error::InvalidResponse
            );
        }
        for typ in [
            "text/json",
            "application/jsonp",
            "",
            "text/plain",
            "application/a/b+json",
            "application/x y+json",
        ] {
            assert_eq!(
                get_response(&serde_json::to_vec(&valid()).unwrap(), typ)
                    .await
                    .unwrap_err(),
                Error::InvalidResponse
            );
        }
        let mut v = valid();
        v["extra"] = json!(0);
        let prefix = serde_json::to_string(&v).unwrap();
        for (depth, ok) in [(127, true), (128, false)] {
            let nested = format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
            let body = prefix.replace("\"extra\":0", &format!("\"extra\":{nested}"));
            assert_eq!(
                get_response(body.as_bytes(), "application/json")
                    .await
                    .is_ok(),
                ok,
                "depth {depth}"
            );
        }
    }
    #[tokio::test]
    async fn statuses_and_redirect() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap();
        for status in [301, 401, 403, 404, 500] {
            let reply = format!("HTTP/1.1 {status} X\r\nLocation: http://{addr}/secret\r\nContent-Length: 14\r\n\r\nsecret-key-xyz").into_bytes();
            let (url, task) = server(reply).await;
            let err = DaytonaClient::new(config(&url))
                .unwrap()
                .get_sandbox("id")
                .await
                .unwrap_err();
            task.await.unwrap();
            assert_eq!(err, Error::HttpStatus { status });
            assert!(!format!("{err:?} {err}").contains("secret"));
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(40), target.accept())
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn cap_and_timeout() {
        let body = serde_json::to_vec(&valid()).unwrap();
        for extra in [0, 1] {
            let (url, task) = server(response("200 OK", "application/json", &body)).await;
            let c = DaytonaClient::build(config(&url), TIMEOUT, body.len() - extra).unwrap();
            let r = c.get_sandbox("id").await;
            task.await.unwrap();
            if extra == 0 {
                assert!(r.is_ok());
            } else {
                assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
        });
        let c = DaytonaClient::build(config(&url), Duration::from_millis(30), MAX_BODY).unwrap();
        assert_eq!(c.get_sandbox("id").await.unwrap_err(), Error::Timeout);
        task.await.unwrap();
    }
    #[test]
    fn environment_isolation() {
        use std::process::Command;
        if let Ok(case) = env::var("TEST_CASE") {
            let c = match case.as_str() {
                "explicit" => DaytonaConfig {
                    api_key: Some("explicit".into()),
                    api_url: Some("http://localhost/base/".into()),
                },
                "empty" => DaytonaConfig {
                    api_key: Some("".into()),
                    api_url: None,
                },
                _ => DaytonaConfig::default(),
            };
            let result = DaytonaClient::new(c);
            match case.as_str() {
                "explicit" => {
                    let c = result.unwrap();
                    assert_eq!(c.key, "explicit");
                    assert_eq!(c.base, "http://localhost/base");
                }
                "ambient" => {
                    let c = result.unwrap();
                    assert_eq!(c.key, "ambient");
                    assert_eq!(c.base, "http://localhost/prefix");
                }
                "default" => {
                    let c = result.unwrap();
                    assert_eq!(c.base, "https://api.daytona.com");
                }
                _ => assert!(matches!(result, Err(Error::InvalidConfig))),
            }
            return;
        }
        let run = |case: &str, vars: &[(&str, &str)]| {
            let mut cmd = Command::new(env::current_exe().unwrap());
            cmd.arg("--exact")
                .arg("tests::environment_isolation")
                .arg("--nocapture")
                .env_clear()
                .env("TEST_CASE", case);
            for (key, value) in vars {
                cmd.env(key, value);
            }
            assert!(cmd.status().unwrap().success(), "child case {case}");
        };
        run(
            "explicit",
            &[
                ("DAYTONA_API_KEY", "bad key"),
                ("DAYTONA_V2_API_URL", "invalid"),
            ],
        );
        run(
            "ambient",
            &[
                ("DAYTONA_API_KEY", "  ambient \n"),
                ("DAYTONA_V2_API_URL", "  http://localhost/prefix///  "),
            ],
        );
        run(
            "default",
            &[
                ("DAYTONA_API_KEY", "key"),
                ("DAYTONA_V2_API_URL", " /// "),
                ("DAYTONA_API_URL", "http://ignored"),
                ("DAYTONA_JWT_TOKEN", "ignored"),
            ],
        );
        for ch in ['\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}'] {
            let key = format!("{ch}ambient{ch}");
            let url = format!("{ch}http://localhost/prefix///{ch}");
            run(
                "ambient",
                &[("DAYTONA_API_KEY", &key), ("DAYTONA_V2_API_URL", &url)],
            );
            let slash = format!("{ch}///{ch}");
            run(
                "default",
                &[("DAYTONA_API_KEY", "key"), ("DAYTONA_V2_API_URL", &slash)],
            );
            let blank = ch.to_string();
            run("blank", &[("DAYTONA_API_KEY", &blank)]);
            let embedded = format!("a{ch}b");
            run("blank", &[("DAYTONA_API_KEY", &embedded)]);
        }
        run("missing", &[("DAYTONA_JWT_TOKEN", "ignored")]);
        run("blank", &[("DAYTONA_API_KEY", "  ")]);
        run("empty", &[("DAYTONA_API_KEY", "valid")]);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            for var in ["DAYTONA_API_KEY", "DAYTONA_V2_API_URL"] {
                let status = Command::new(env::current_exe().unwrap())
                    .arg("--exact")
                    .arg("tests::environment_isolation")
                    .env_clear()
                    .env("TEST_CASE", "nonunicode")
                    .env("DAYTONA_API_KEY", "key")
                    .env(var, std::ffi::OsString::from_vec(vec![0xff]))
                    .status()
                    .unwrap();
                assert!(status.success());
                let status = Command::new(env::current_exe().unwrap())
                    .arg("--exact")
                    .arg("tests::environment_isolation")
                    .env_clear()
                    .env("TEST_CASE", "explicit")
                    .env(var, std::ffi::OsString::from_vec(vec![0xff]))
                    .status()
                    .unwrap();
                assert!(status.success());
            }
        }
    }
    #[tokio::test]
    async fn streaming_cap_and_body_timeout() {
        let body = serde_json::to_vec(&valid()).unwrap();
        for (wire, cap, success, length_header) in [
            (
                format!(
                    "{:x}\r\n{}\r\n0\r\n\r\n",
                    body.len(),
                    String::from_utf8_lossy(&body)
                ),
                body.len(),
                true,
                "",
            ),
            (
                format!(
                    "{:x}\r\n{}\r\n0\r\n\r\n",
                    body.len(),
                    String::from_utf8_lossy(&body)
                ),
                body.len() - 1,
                false,
                "Content-Length: 1\r\n",
            ),
        ] {
            let reply=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{length_header}Connection: close\r\n\r\n{wire}").into_bytes();
            let (url, task) = server(reply).await;
            let c = DaytonaClient::build(config(&url), TIMEOUT, cap).unwrap();
            let r = c.get_sandbox("id").await;
            task.await.unwrap();
            if success {
                assert!(r.is_ok(), "{r:?}");
            } else {
                assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = [0; 1024];
            let _ = s.read(&mut b).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
        });
        let c = DaytonaClient::build(config(&url), Duration::from_millis(30), MAX_BODY).unwrap();
        assert_eq!(c.get_sandbox("id").await.unwrap_err(), Error::Timeout);
        task.await.unwrap();
    }
    #[tokio::test]
    async fn compressed_responses_are_not_decoded_under_feature_unification() {
        // A complete gzip stream whose decoded content is the minimal valid response.
        // The test dependency enables all reqwest decompression features.
        use std::io::Write;
        let raw = serde_json::to_vec(&valid()).unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&raw).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", compressed.len()).into_bytes();
        reply.extend_from_slice(&compressed);
        let (url, task) = server(reply).await;
        let c = DaytonaClient::new(config(&url)).unwrap();
        assert_eq!(
            c.get_sandbox("id").await.unwrap_err(),
            Error::InvalidResponse
        );
        task.await.unwrap();
    }
    #[tokio::test]
    async fn sandbox_negative_zero_representation_remains_serde_native() {
        let body = valid()
            .to_string()
            .replace("\"cpu\":1.5", "\"cpu\":-0")
            .replacen('{', "{\"negative_zero_extra\":-0,", 1);
        let detail = get_response(body.as_bytes(), "application/json")
            .await
            .unwrap();
        let native: Value = serde_json::from_str("-0").unwrap();
        assert_eq!(
            detail.cpu.is_sign_negative(),
            native.as_f64().unwrap().is_sign_negative()
        );
        assert_eq!(detail.extra["negative_zero_extra"], native);
        assert_eq!(
            detail.extra["negative_zero_extra"]
                .as_f64()
                .unwrap()
                .is_sign_negative(),
            native.as_f64().unwrap().is_sign_negative()
        );
    }
    #[tokio::test]
    async fn arbitrary_precision_and_private_key_are_unambiguous() {
        // Run in both normal and arbitrary_precision feature configurations.
        let mut v = valid();
        v["cpu"] = json!(1.25);
        v["cores_max"] = json!(42.125);
        v["extra"] = json!({"$serde_json::private::Number": "1.25", "nested": [1.125, {"$serde_json::private::Number":"2"}]});
        let body = serde_json::to_vec(&v).unwrap();
        let detail = get_response(&body, "application/json").await.unwrap();
        assert_eq!(detail.cpu, 1.25);
        assert_eq!(detail.cores_max, 42.125);
        assert_eq!(detail.extra["extra"], v["extra"]);
        for bad in [
            br#"{"$serde_json::private::Number":"1","$serde_json::private::Number":"2"}"#
                .as_slice(),
            br#"{"x": 1e9999}"#.as_slice(),
        ] {
            assert_eq!(
                get_response(bad, "application/json").await.unwrap_err(),
                Error::InvalidResponse
            );
        }
    }
}

#[cfg(test)]
mod list_tests;

#[cfg(test)]
mod pagination_tests;

#[cfg(test)]
mod fallback_tests;

#[cfg(test)]
mod create_tests;

#[cfg(test)]
mod wait_tests;

#[cfg(test)]
mod delete_tests;
#[cfg(test)]
mod resume_tests;
#[cfg(test)]
mod start_tests;
#[cfg(test)]
mod stop_tests;

mod interpreter_context;
mod interpreter_context_create;
mod interpreter_context_delete;
mod interpreter_context_identity;
mod interpreter_context_list;
mod interpreter_context_reconnect;
mod interpreter_context_wire;
mod interpreter_implicit;
mod interpreter_isolated;
mod interpreter_ordered;
mod interpreter_run;
mod interpreter_run_result;
mod sandbox_handle;
pub use sandbox_handle::{Sandbox, SandboxCreateError, SandboxRunError, SandboxRunResult};
mod process;
mod process_delete;
mod process_input_transport;
mod process_list;
mod process_log_follow;
mod process_log_follow_events;
mod process_log_follow_wire;
mod process_open_stdin;
mod process_pty_resize;
mod process_pty_start;
mod process_stdin_close;
mod process_stdin_write;
mod sandbox_bound_toolbox;
mod shell_session;
mod shell_session_command;
mod shell_session_create;
mod shell_session_delete;
mod shell_session_get;
mod shell_session_identity;
mod shell_session_run;
pub use interpreter_context::InterpreterContext;
pub use interpreter_context_create::InterpreterContextCreateOptions;
pub use interpreter_context_identity::InterpreterContextIdentity;
pub use interpreter_implicit::{ImplicitInterpreter, ImplicitInterpreterOptions};
pub use interpreter_isolated::{IsolatedInterpreterOptions, IsolatedInterpreterRun};
pub use interpreter_ordered::OrderedInterpreter;
pub use interpreter_run_result::{
    InterpreterCodeError, InterpreterDisplayOutput, InterpreterRunResult,
};
pub use process::{
    CollectProcessLogsOptions, CollectedProcessLogs, ExecuteProcessOptions, ExtendedProcessSignal,
    ProcessCommand, ProcessCompletion, ProcessExecutionError, ProcessExecutionPhase,
    ProcessExecutionResult, ProcessLaunchOptions, ProcessLogCollectStop, ProcessLogFrame,
    ProcessLogOptions, ProcessLogPage, ProcessSignal, ProcessSignalEscalation,
    ProcessStartAccepted, ProcessStartState, ProcessStatus, ProcessTerminalReason,
    WaitProcessOptions,
};
pub use process_list::{ProcessList, ProcessListEntry};
pub use process_log_follow::ProcessLogFollow;
pub use process_log_follow_events::ProcessLogEvent;
pub use process_log_follow_wire::ProcessLogFollowOptions;
pub use process_pty_start::PtyTerminalSize;
pub use process_stdin_write::ProcessStdin;
pub use sandbox_bound_toolbox::SandboxBoundToolbox;
pub use shell_session::ShellSession;
pub use shell_session_command::{ShellSessionCommandOptions, ShellSessionKeepLogs};
pub use shell_session_create::ShellSessionCreateOptions;
pub use shell_session_get::ShellSessionStatus;
pub use shell_session_identity::ShellSessionIdentity;

fn safe_client(timeout: Duration) -> Result<reqwest::Client, Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .retry(reqwest::retry::never())
        .timeout(timeout)
        .build()
        .map_err(|_| Error::InvalidConfig)
}

#[cfg(test)]
mod interpreter_context_capture_tests;
#[cfg(test)]
mod interpreter_context_connect_tests;
#[cfg(test)]
mod interpreter_context_create_tests;
#[cfg(test)]
mod interpreter_context_delete_tests;
#[cfg(test)]
mod interpreter_context_identity_tests;
#[cfg(test)]
mod interpreter_context_list_tests;
#[cfg(test)]
mod interpreter_context_reconnect_tests;
#[cfg(test)]
mod interpreter_implicit_deadline_tests;
#[cfg(test)]
mod interpreter_implicit_ordering_tests;
#[cfg(test)]
mod interpreter_implicit_request_tests;
#[cfg(test)]
mod interpreter_implicit_result_tests;
#[cfg(test)]
mod interpreter_isolated_cleanup_tests;
#[cfg(test)]
mod interpreter_isolated_deadline_tests;
#[cfg(test)]
mod interpreter_isolated_result_tests;
#[cfg(test)]
mod interpreter_isolated_setup_tests;
#[cfg(test)]
mod interpreter_ordered_deadline_tests;
#[cfg(test)]
mod interpreter_ordered_delete_tests;
#[cfg(test)]
mod interpreter_ordered_queue_tests;
#[cfg(test)]
mod interpreter_ordered_rebind_tests;
#[cfg(test)]
mod interpreter_run_logs_tests;
#[cfg(test)]
mod interpreter_run_projection_tests;
#[cfg(test)]
mod interpreter_run_start_tests;
#[cfg(test)]
mod interpreter_run_wait_tests;
#[cfg(test)]
mod process_collect_tests;
#[cfg(test)]
mod process_delete_tests;
#[cfg(test)]
mod process_input_transport_tests;
#[cfg(test)]
mod process_list_tests;
#[cfg(test)]
mod process_log_follow_driver_tests;
#[cfg(test)]
mod process_log_follow_event_tests;
#[cfg(test)]
mod process_log_follow_framing_tests;
#[cfg(test)]
mod process_log_follow_wire_tests;
#[cfg(test)]
mod process_log_tests;
#[cfg(test)]
mod process_pty_start_tests;
#[cfg(test)]
mod process_stdin_close_tests;
#[cfg(test)]
mod process_tests;
#[cfg(test)]
mod process_wait_tests;
#[cfg(test)]
mod sandbox_bound_toolbox_tests;
#[cfg(test)]
mod shell_session_command_tests;
#[cfg(test)]
mod shell_session_connect_tests;
#[cfg(test)]
mod shell_session_create_tests;
#[cfg(test)]
mod shell_session_delete_tests;
#[cfg(test)]
mod shell_session_get_tests;
#[cfg(test)]
mod shell_session_run_output_tests;
#[cfg(test)]
mod shell_session_run_preflight_tests;
#[cfg(test)]
mod shell_session_run_start_tests;
#[cfg(test)]
mod shell_session_run_wait_tests;
#[cfg(test)]
mod toolbox_tests;

#[cfg(test)]
mod process_signal_tests;

mod filesystem;
mod git;
pub use git::{
    GitBranchList, GitCloneOptions, GitCommit, GitCommitOptions, GitCommitResponse,
    GitConfigOptions, GitConfigScope, GitConfigValue, GitFileStatus, GitHistory, GitInitOptions,
    GitPullOptions, GitPushOptions, GitRemote, GitRemoteList, GitResetOptions, GitRestoreOptions,
    GitStatus, PreparedGit, PreparedGitConfig,
};

mod resource_json;
mod snapshots;
mod volumes;
pub use snapshots::{
    ListSnapshotsOptions, SnapshotIterator, SnapshotSearchPage, SnapshotSummary,
    WaitSnapshotOptions,
};
pub use volumes::{
    CreateVolumeOptions, ListVolumesOptions, VolumeCreateType, VolumeIterator, VolumeListPage,
    VolumeSummary,
};
#[cfg(test)]
mod snapshot_delete_tests;
#[cfg(test)]
mod snapshot_fallback_tests;
#[cfg(test)]
mod snapshot_get_tests;
#[cfg(test)]
mod snapshot_iter_tests;
#[cfg(test)]
mod snapshot_list_tests;
#[cfg(test)]
mod snapshot_wait_tests;
#[cfg(test)]
mod volume_create_tests;
#[cfg(test)]
mod volume_delete_tests;
#[cfg(test)]
mod volume_get_tests;
#[cfg(test)]
mod volume_iter_tests;
#[cfg(test)]
mod volume_list_tests;

mod filesystem_presigned;
pub use filesystem_presigned::{PresignedFileUrl, PresignedUrlOptions};
#[cfg(test)]
mod filesystem_presigned_tests;
#[cfg(test)]
mod git_add_remote_tests;
#[cfg(test)]
mod git_add_tests;
#[cfg(test)]
mod git_branch_tests;
#[cfg(test)]
mod git_checkout_branch_tests;
#[cfg(test)]
mod git_clone_tests;
#[cfg(test)]
mod git_commit_tests;
#[cfg(test)]
mod git_create_branch_tests;
#[cfg(test)]
mod git_delete_branch_tests;
#[cfg(test)]
mod git_get_config_tests;
#[cfg(test)]
mod git_history_tests;
#[cfg(test)]
mod git_init_tests;
#[cfg(test)]
mod git_list_remotes_tests;
#[cfg(test)]
mod git_pull_tests;
#[cfg(test)]
mod git_push_tests;
#[cfg(test)]
mod git_reset_tests;
#[cfg(test)]
mod git_restore_tests;
#[cfg(test)]
mod git_set_config_tests;
#[cfg(test)]
mod git_status_tests;
pub use filesystem::{
    BulkReadError, BulkReadFile, BulkReadResult, BulkWriteFile, BulkWriteResult, DirectoryWatch,
    DirectoryWatchEvent, FileBytes, FileGlobResult, FileGrepResult, FileList, FileMatch,
    FileMetadata, FileReplaceResult, FileReplaceResults, FileText, FilesystemPermissionsOptions,
    FilesystemWatchEvent, PreparedFilesystem,
};
#[cfg(test)]
mod filesystem_stat_tests;
#[cfg(test)]
mod filesystem_tests;

#[cfg(test)]
mod filesystem_bulk_read_multipart_tests;
#[cfg(test)]
mod filesystem_write_tests;

#[cfg(test)]
mod filesystem_list_depth_tests;
#[cfg(test)]
mod filesystem_list_tests;

#[cfg(test)]
mod filesystem_mkdir_tests;
#[cfg(test)]
mod filesystem_move_tests;

#[cfg(test)]
mod filesystem_permissions_tests;
#[cfg(test)]
mod filesystem_remove_tests;

#[cfg(test)]
mod filesystem_glob_tests;

#[cfg(test)]
mod filesystem_grep_tests;

#[cfg(test)]
mod filesystem_replace_tests;

#[cfg(test)]
mod filesystem_atomic_write_tests;
#[cfg(test)]
mod filesystem_text_tests;

#[cfg(test)]
mod filesystem_watch_event_tests;
#[cfg(test)]
mod filesystem_watch_wire_tests;

mod sse_decoder;

mod build_log_events;
mod build_log_follow;
mod build_log_sse;
pub use build_log_events::BuildLogEvent;
pub use build_log_follow::{BuildLogFollow, BuildLogFollowOptions};
#[cfg(test)]
mod build_log_follow_pull_tests;
#[cfg(test)]
mod build_log_follow_wire_tests;

mod images;
pub use images::{
    ImageIterator, ImagePlatformFilter, ImageSearchPage, ImageSummary, ListImagesOptions,
    WaitImageOptions,
};
mod image_build_inline;
mod image_build_logs_discovery;
mod image_build_logs_download;
mod image_builder;
#[cfg(all(test, unix))]
mod image_builder_inline_guard_tests;
mod image_context_archive;
pub use image_build_inline::{ImageBuildAccepted, ImageBuildOptions};
pub use image_build_logs_discovery::ImageBuildLogsUrl;
pub use image_build_logs_download::ImageBuildLogs;
pub use image_builder::ImageBuilder;
pub use image_context_archive::ImageContextBuildOptions;
#[cfg(test)]
mod image_context_archive_input_tests;
#[cfg(test)]
mod image_context_storage_transfer_tests;
#[cfg(test)]
mod image_context_upload_plan_tests;
#[cfg(test)]
mod image_context_verify_submit_tests;
mod image_delete;
mod image_pull;
pub use image_pull::{ImagePullAccepted, ImagePullArchitecture, ImagePullOptions};
mod mac_models;
pub use mac_models::{MacModel, MacResources};
mod mac_reservations;
pub use mac_reservations::{ListMacReservationsOptions, MacReservationPage, MacReservationSummary};
mod mac_reservation_auto_renew;
mod mac_reservation_create;
mod mac_reservation_create_bulk;
pub use mac_reservation_create::CreateMacReservationOptions;
pub use mac_reservation_create_bulk::{CreateMacReservationsBulkOptions, MacReservationBatch};
mod mac_reservation_get;
mod mac_reservation_iter;
mod mac_reservation_renew;
pub use mac_reservation_iter::MacReservationIterator;
mod secret_metadata;
mod secret_metadata_list;
pub use secret_metadata::SecretMetadata;
pub use secret_metadata_list::{ListSecretsOptions, SecretMetadataPage};
#[cfg(test)]
mod image_delete_tests;
#[cfg(test)]
mod image_fallback_tests;
#[cfg(test)]
mod image_get_tests;
#[cfg(test)]
mod image_iter_tests;
#[cfg(test)]
mod image_list_tests;
#[cfg(test)]
mod image_wait_tests;
#[cfg(test)]
mod mac_models_tests;
#[cfg(test)]
mod mac_reservation_get_tests;
#[cfg(test)]
mod mac_reservation_iter_tests;
#[cfg(test)]
mod mac_reservation_list_tests;
#[cfg(test)]
mod secret_metadata_get_tests;
#[cfg(test)]
mod secret_metadata_list_tests;

mod secret_metadata_iter;
pub use secret_metadata_iter::SecretMetadataIterator;
mod mac_catalog;
pub use mac_catalog::{MacCatalog, MacCatalogModel, MacCatalogRegion, MacPrice};
mod project_budget;
pub use project_budget::ProjectBudget;
mod project_iterators;
pub use project_iterators::{
    ProjectImageIterator, ProjectMacReservationIterator, ProjectSecretMetadataIterator,
    ProjectSnapshotIterator, ProjectVolumeIterator,
};
mod project_read_client;
mod project_secret_delete;
mod project_secret_set;
mod project_token_auth;
pub use project_read_client::ProjectReadClient;
pub use project_secret_set::SetSecretOptions;
pub use project_token_auth::{ProjectAccessToken, ProjectTokenAuth};
mod audit_actions;
pub use audit_actions::{AuditActionGroup, AuditActionList};
#[cfg(test)]
mod audit_actions_tests;
#[cfg(test)]
mod mac_catalog_tests;
#[cfg(test)]
mod project_audit_action_list_tests;
#[cfg(test)]
mod project_budget_tests;
#[cfg(test)]
mod project_catalog_flow_tests;
#[cfg(test)]
mod project_catalog_image_tests;
#[cfg(test)]
mod project_catalog_search_tests;
#[cfg(test)]
mod project_catalog_volume_tests;
#[cfg(test)]
mod project_image_iteration_tests;
#[cfg(test)]
mod project_mac_catalog_get_tests;
#[cfg(test)]
mod project_mac_model_list_tests;
#[cfg(test)]
mod project_mac_reservation_get_tests;
#[cfg(test)]
mod project_mac_reservation_iteration_tests;
#[cfg(test)]
mod project_mac_reservation_list_tests;
#[cfg(test)]
mod project_organization_limits_get_tests;
#[cfg(test)]
mod project_read_budget_tests;
#[cfg(test)]
mod project_read_deadline_tests;
#[cfg(test)]
mod project_read_resource_tests;
#[cfg(test)]
mod project_read_retry_tests;
#[cfg(test)]
mod project_secret_metadata_get_tests;
#[cfg(test)]
mod project_secret_metadata_iteration_tests;
#[cfg(test)]
mod project_secret_metadata_list_tests;
#[cfg(test)]
mod project_snapshot_detail_tests;
#[cfg(test)]
mod project_snapshot_fallback_tests;
#[cfg(test)]
mod project_snapshot_iteration_tests;
#[cfg(test)]
mod project_snapshot_page_tests;
#[cfg(test)]
mod project_token_cache_tests;
#[cfg(test)]
mod project_token_exchange_tests;
#[cfg(test)]
mod project_token_refresh_tests;
#[cfg(test)]
mod project_token_response_tests;
#[cfg(test)]
mod project_volume_iteration_tests;
#[cfg(test)]
mod project_volume_lookup_tests;
#[cfg(test)]
mod secret_metadata_iter_tests;

#[cfg(test)]
mod catalog_budget_parser_isolation_tests {
    use super::JsonParser;
    use serde_json::{json, Value};

    #[test]
    fn catalog_normalizes_only_exact_structural_integer_paths() {
        let input = br#"{"regions":[{"models":[{"available":-0,"model":{"cores":-0,"memory_mib":-0,"disk_mib":-0,"max_sandboxes":-0,"sandbox_disk_mib":-0,"default_size":{"cores":-0,"memory_mib":-0,"disk_mib":-0},"extra":{"cores":-0}},"price":{"period_cents":-0,"period_seconds":-0,"cents_per_hour":-0}}]}],"extra":{"regions":[{"models":[{"available":-0}]}]},"wrong":{"models":{"available":-0}}}"#;
        let v = JsonParser::parse_mac_catalog(input).unwrap();
        let native: Value = serde_json::from_slice(b"-0").unwrap();
        let e = &v["regions"][0]["models"][0];
        assert_eq!(e["available"], json!(0));
        for key in [
            "cores",
            "memory_mib",
            "disk_mib",
            "max_sandboxes",
            "sandbox_disk_mib",
        ] {
            assert_eq!(e["model"][key], json!(0));
        }
        for key in ["cores", "memory_mib", "disk_mib"] {
            assert_eq!(e["model"]["default_size"][key], json!(0));
        }
        for key in ["period_cents", "period_seconds"] {
            assert_eq!(e["price"][key], json!(0));
        }
        assert_eq!(e["model"]["extra"]["cores"], native);
        assert_eq!(e["price"]["cents_per_hour"], native);
        assert_eq!(v["extra"]["regions"][0]["models"][0]["available"], native);
        assert_eq!(v["wrong"]["models"]["available"], native);
        let wrong =
            JsonParser::parse_mac_catalog(br#"{"regions":{"models":[{"available":-0}]}}"#).unwrap();
        assert_eq!(wrong["regions"]["models"][0]["available"], native);
        let wrong = JsonParser::parse_mac_catalog(
            br#"{"regions":[{"models":{"available":-0,"model":{"cores":-0}}}]}"#,
        )
        .unwrap();
        assert_eq!(wrong["regions"][0]["models"]["available"], native);
        assert_eq!(wrong["regions"][0]["models"]["model"]["cores"], native);
    }

    #[test]
    fn budget_and_other_modes_preserve_unrelated_raw_numbers() {
        let input = br#"{"monthly_limit_cents":-0,"spent_cents":-0,"unknown":{"monthly_limit_cents":-0},"rate":-0,"decimal":1.0,"exponent":1e0}"#;
        let base = JsonParser::parse(input).unwrap();
        let budget = JsonParser::parse_project_budget(input).unwrap();
        assert_eq!(budget["monthly_limit_cents"], json!(0));
        assert_eq!(budget["spent_cents"], json!(0));
        for key in ["unknown", "rate", "decimal", "exponent"] {
            assert_eq!(budget[key], base[key]);
        }
        for parsed in [
            JsonParser::parse_mac_catalog(input),
            JsonParser::parse_mac(input, true),
            JsonParser::parse_mac(input, false),
            JsonParser::parse_mac_reservation_detail(input),
            JsonParser::parse_image(input, true),
            JsonParser::parse_image(input, false),
            JsonParser::parse_process_status(input),
            JsonParser::parse_log_page(input),
            JsonParser::parse_file_metadata(input),
            JsonParser::parse_file_list(input),
            JsonParser::parse_file_grep(input),
            JsonParser::parse_bulk_write(input),
            JsonParser::parse_git_status(input),
        ] {
            assert_eq!(parsed.unwrap(), base);
        }
        for token in ["1.0", "1e0", "-0.0", "-0e0"] {
            let input = format!("{{\"spent_cents\":{token}}}");
            let v = JsonParser::parse_project_budget(input.as_bytes()).unwrap();
            assert!(v["spent_cents"].as_i64().is_none(), "{token}");
        }
    }
}

mod sandbox_entrypoint_logs;
mod sandbox_fork;
mod sandbox_network_policy;
mod sandbox_network_policy_reset;
mod sandbox_network_policy_update;
mod sandbox_secret_attachments;
mod sandbox_secret_attachments_replace;
pub use sandbox_fork::{SandboxForkAccepted, SandboxForkOptions};
pub use sandbox_network_policy::{SandboxNetworkPolicy, SandboxNetworkPolicyInfo};
pub use sandbox_network_policy_update::SandboxNetworkPolicyInput;
pub use sandbox_secret_attachments::SandboxSecretsInfo;
mod sandbox_lifecycle_policy;
mod sandbox_metrics;
mod sandbox_reset_idle_timer;
pub use sandbox_lifecycle_policy::{SandboxLifecycleAction, SandboxLifecyclePolicyOptions};
pub use sandbox_metrics::SystemMetrics;
pub use sandbox_reset_idle_timer::SandboxLifecycle;
mod sandbox_find_by_name;
mod sandbox_labels;
mod sandbox_update_env;
pub use sandbox_entrypoint_logs::SandboxEntrypointLogs;
mod sandbox_long_poll;
mod sandbox_pause;
mod sandbox_start_or_resume;
mod sandbox_wait_paused;
mod sandbox_wait_targets;
pub use sandbox_find_by_name::SandboxNameMatches;
pub use sandbox_labels::SandboxLabels;
pub use sandbox_wait_targets::SandboxWaitTarget;
#[cfg(test)]
mod sandbox_labels_tests;
#[cfg(test)]
mod sandbox_pause_tests;
#[cfg(test)]
mod sandbox_wait_paused_tests;

mod current_api_key;
mod organization_limits;
mod organization_limits_default;
pub use current_api_key::{ProjectApiKey, ProjectApiKeyContext};
pub use organization_limits::{
    ImageBuildLimits, MemberLimits, OrganizationLimits, SandboxLimits, SandboxResourceLimits,
    StorageLimits, UsageLimit,
};
#[cfg(test)]
mod current_api_key_tests;
#[cfg(test)]
mod organization_limits_default_tests;
#[cfg(test)]
mod organization_limits_tests;

#[cfg(test)]
mod organization_parser_isolation_tests {
    use super::JsonParser;
    use serde_json::{json, Value};

    #[test]
    fn exact_paths_only_and_prior_modes_unchanged() {
        let input = br#"{"sandboxes":{"concurrent":{"limit":-0,"usage":-0,"extra":{"usage":-0}},"total":{"limit":-0,"usage":-0}},"image_builds":{"concurrent":{"limit":-0,"usage":-0}},"storage":{"volumes":{"limit":-0,"usage":-0},"images":{"limit":-0,"usage":-0},"snapshots":{"limit":-0,"usage":-0}},"secrets_per_project":{"limit":-0,"usage":-0},"api_keys_per_project":{"limit":-0,"usage":-0},"api_keys_per_organization":{"limit":-0,"usage":-0},"mac_reservations":{"limit":-0,"usage":-0},"sandbox_timeout":{"ceiling_seconds":-0,"max_seconds":-0},"sandbox_resources":{"max_memory_mib":-0,"max_cores":-0},"members":{"limit":-0,"usage":-0,"pending_invitations":-0},"extra":{"members":{"usage":-0}},"array":[{"members":{"usage":-0}}]}"#;
        let v = JsonParser::parse_organization_limits(input).unwrap();
        let native: Value = serde_json::from_slice(b"-0").unwrap();
        for path in [
            "/sandboxes/concurrent",
            "/sandboxes/total",
            "/image_builds/concurrent",
            "/storage/volumes",
            "/storage/images",
            "/storage/snapshots",
            "/secrets_per_project",
            "/api_keys_per_project",
            "/api_keys_per_organization",
            "/mac_reservations",
            "/members",
        ] {
            assert_eq!(v.pointer(&format!("{path}/limit")).unwrap(), &json!(0));
            assert_eq!(v.pointer(&format!("{path}/usage")).unwrap(), &json!(0));
        }
        for path in [
            "/sandbox_timeout/ceiling_seconds",
            "/sandbox_timeout/max_seconds",
            "/sandbox_resources/max_memory_mib",
            "/members/pending_invitations",
        ] {
            assert_eq!(v.pointer(path).unwrap(), &json!(0));
        }
        for path in [
            "/sandbox_resources/max_cores",
            "/extra/members/usage",
            "/array/0/members/usage",
            "/sandboxes/concurrent/extra/usage",
        ] {
            assert_eq!(v.pointer(path).unwrap(), &native);
        }
        let wrong =
            br#"{"sandboxes":[{"concurrent":{"usage":-0}}],"storage":{"volumes":[{"usage":-0}]}}"#;
        assert_eq!(
            JsonParser::parse_organization_limits(wrong).unwrap(),
            JsonParser::parse(wrong).unwrap()
        );
        let base = JsonParser::parse(input).unwrap();
        assert_eq!(JsonParser::parse_mac_catalog(input).unwrap(), base);
        assert_eq!(JsonParser::parse_project_budget(input).unwrap(), base);
        for token in ["1.0", "1e0", "-0.0", "-0e0"] {
            let input = format!(r#"{{"members":{{"usage":{token}}}}}"#);
            let v = JsonParser::parse_organization_limits(input.as_bytes()).unwrap();
            assert!(v["members"]["usage"].as_i64().is_none(), "{token}");
        }
    }
}

#[cfg(test)]
mod sandbox_name_parser_isolation_tests {
    use super::JsonParser;
    use serde_json::json;

    #[test]
    fn only_root_total_normalizes_lexical_negative_zero() {
        let input = br#"{"total":-0,"nested":{"total":-0},"items":[{"total":-0}],"cpu":-0}"#;
        let baseline = JsonParser::parse(input).unwrap();
        let parsed = JsonParser::parse_sandbox_name(input).unwrap();
        assert_eq!(parsed["total"], json!(0));
        assert_eq!(parsed["nested"], baseline["nested"]);
        assert_eq!(parsed["items"], baseline["items"]);
        assert_eq!(parsed["cpu"], baseline["cpu"]);
        for input in [
            br#"{"total":-0.0}"#.as_slice(),
            br#"{"total":-0e0}"#.as_slice(),
        ] {
            assert_eq!(
                JsonParser::parse_sandbox_name(input).unwrap(),
                JsonParser::parse(input).unwrap()
            );
        }
        assert!(JsonParser::parse_sandbox_name(br#"{"total":-0,"total":0}"#).is_err());
    }
}

#[cfg(test)]
mod metrics_lifecycle_parser_integration_tests {
    use super::JsonParser;

    #[test]
    fn metrics_integer_lexemes_are_scoped_and_preserve_u64_max() {
        let input = br#"{"cpuCount":-0,"memoryUsageBytes":18446744073709551615,"nested":{"cpuCount":-0},"list":[{"cpuCount":-0}]}"#;
        let value = JsonParser::parse_system_metrics(input).unwrap();
        let ordinary = JsonParser::parse(input).unwrap();
        assert_eq!(value["cpuCount"].as_u64(), Some(0));
        assert_eq!(value["memoryUsageBytes"].as_u64(), Some(u64::MAX));
        assert_eq!(value["nested"], ordinary["nested"]);
        assert_eq!(value["list"], ordinary["list"]);
        for token in ["1.0", "1e0", "-1", "18446744073709551616"] {
            let input = format!("{{\"cpuCount\":{token}}}");
            assert!(JsonParser::parse_system_metrics(input.as_bytes()).is_err());
        }
        assert_eq!(JsonParser::parse_sandbox_name(input).unwrap(), ordinary);
    }

    #[test]
    fn lifecycle_integer_lexemes_are_scoped_and_null_is_distinct() {
        let input = br#"{"lifecycle_policy":{"timeout_seconds":-0,"idle_expiry_seconds":null,"nested":{"timeout_seconds":-0},"list":[{"timeout_seconds":-0}]},"nested":{"lifecycle_policy":{"timeout_seconds":-0}}}"#;
        let value = JsonParser::parse_sandbox_lifecycle(input).unwrap();
        let ordinary = JsonParser::parse(input).unwrap();
        assert_eq!(
            value["lifecycle_policy"]["timeout_seconds"].as_i64(),
            Some(0)
        );
        assert!(value["lifecycle_policy"]["idle_expiry_seconds"].is_null());
        assert_eq!(
            value["lifecycle_policy"]["nested"],
            ordinary["lifecycle_policy"]["nested"]
        );
        assert_eq!(
            value["lifecycle_policy"]["list"],
            ordinary["lifecycle_policy"]["list"]
        );
        assert_eq!(value["nested"], ordinary["nested"]);
        for token in ["1.0", "1e0", "2147483648", "-2147483649"] {
            let input = format!("{{\"lifecycle_policy\":{{\"timeout_seconds\":{token}}}}}");
            assert!(JsonParser::parse_sandbox_lifecycle(input.as_bytes()).is_err());
        }
        let array = br#"{"lifecycle_policy":[{"timeout_seconds":-0}]}"#;
        assert_eq!(
            JsonParser::parse_sandbox_lifecycle(array).unwrap(),
            JsonParser::parse(array).unwrap()
        );
    }
}

#[cfg(test)]
mod sandbox_network_policy_parser_isolation_tests {
    use super::JsonParser;

    #[test]
    fn lexical_integers_are_limited_to_policy_paths() {
        let parsed = JsonParser::parse_sandbox_network_policy(br#"{"desired_revision":-0,"applied_revision":9223372036854775807,"desired":{"version":-9223372036854775808,"extra":{"version":1.5}},"applied":{"version":null},"extra":{"desired_revision":1.5}}"#).unwrap();
        assert_eq!(parsed["desired_revision"].as_i64(), Some(0));
        assert_eq!(parsed["desired"]["version"].as_i64(), Some(i64::MIN));
        assert!(parsed["applied"]["version"].is_null());
        assert_eq!(parsed["extra"]["desired_revision"].as_f64(), Some(1.5));
        for input in [
            r#"{"desired_revision":9223372036854775808}"#,
            r#"{"applied_revision":-9223372036854775809}"#,
            r#"{"desired":{"version":1.0}}"#,
            r#"{"applied":{"version":1e0}}"#,
        ] {
            assert!(JsonParser::parse_sandbox_network_policy(input.as_bytes()).is_err());
        }
        assert!(JsonParser::parse(br#"{"desired":{"version":1.0}}"#).is_ok());
        assert!(
            JsonParser::parse_sandbox_network_policy(br#"{"desired_revision":"wrong"}"#).is_ok()
        );
    }
}

#[cfg(test)]
mod sandbox_secrets_parser_isolation_tests {
    use super::JsonParser;

    #[test]
    fn scoped_signed_lexical_integers_and_nulls() {
        let input = br#"{"desired_revision":-0,"applied_revision":null,"capture_unresolved_count":-9223372036854775808,"nested":{"desired_revision":1.5,"applied_revision":-0,"capture_unresolved_count":1e0},"array":[{"desired_revision":-0}]}"#;
        let parsed = JsonParser::parse_sandbox_secrets(input).unwrap();
        let ordinary = JsonParser::parse(input).unwrap();
        assert_eq!(parsed["desired_revision"].as_i64(), Some(0));
        assert!(parsed["applied_revision"].is_null());
        assert_eq!(parsed["capture_unresolved_count"].as_i64(), Some(i64::MIN));
        assert_eq!(parsed["nested"], ordinary["nested"]);
        assert_eq!(parsed["array"], ordinary["array"]);
        for key in [
            "desired_revision",
            "applied_revision",
            "capture_unresolved_count",
        ] {
            for token in ["-0", "-42", "9223372036854775807", "-9223372036854775808"] {
                let text = format!("{{\"{key}\":{token}}}");
                assert!(
                    JsonParser::parse_sandbox_secrets(text.as_bytes()).unwrap()[key]
                        .as_i64()
                        .is_some()
                );
            }
            for token in [
                "9223372036854775808",
                "-9223372036854775809",
                "1.0",
                "1e0",
                "-0.0",
                "-0e0",
            ] {
                let text = format!("{{\"{key}\":{token}}}");
                assert!(JsonParser::parse_sandbox_secrets(text.as_bytes()).is_err());
            }
            for token in ["null", "true", "\"3\"", "[]", "{}"] {
                let text = format!("{{\"{key}\":{token}}}");
                assert_eq!(
                    JsonParser::parse_sandbox_secrets(text.as_bytes()).unwrap(),
                    JsonParser::parse(text.as_bytes()).unwrap()
                );
            }
        }
        assert!(JsonParser::parse_sandbox_secrets(br#"{"x":{"a":1,"a":2}}"#).is_err());
    }
}

mod image_promote;
mod sandbox_capture_support;
mod sandbox_image_capture;
mod sandbox_snapshot_capture;
pub use sandbox_image_capture::{SandboxImageCaptureAccepted, SandboxImageCaptureOptions};
pub use sandbox_snapshot_capture::SandboxSnapshotCaptureAccepted;

#[cfg(test)]
mod mac_reservation_batch_parser_tests {
    use super::JsonParser;
    use serde_json::{json, Value};

    #[test]
    fn scoped_integer_provenance_and_legacy_isolation() {
        let input = br#"{"requested":-0,"reserved":-0,"reservations":[{"period_n":-0,"period_seconds":-0,"slots_used":-0,"nested":{"period_n":-0},"other":-0},[{"period_n":-0}]],"nested":{"requested":-0,"reservations":[{"slots_used":-0}]}}"#;
        let batch = JsonParser::parse_mac_reservation_batch(input).unwrap();
        let generic = JsonParser::parse(input).unwrap();
        for name in ["requested", "reserved"] {
            assert_eq!(batch[name], json!(0));
        }
        for name in ["period_n", "period_seconds", "slots_used"] {
            assert_eq!(batch["reservations"][0][name], json!(0));
        }
        assert_eq!(
            batch["reservations"][0]["nested"],
            generic["reservations"][0]["nested"]
        );
        assert_eq!(
            batch["reservations"][0]["other"],
            generic["reservations"][0]["other"]
        );
        assert_eq!(batch["reservations"][1], generic["reservations"][1]);
        assert_eq!(batch["nested"], generic["nested"]);
        // Existing list and detail normalization are not changed by batch mode.
        let list = JsonParser::parse_mac(input, false).unwrap();
        assert_eq!(list["requested"], generic["requested"]);
        assert_eq!(list["reservations"][0]["period_n"], json!(0));
        let detail = JsonParser::parse_mac_reservation_detail(input).unwrap();
        assert_eq!(detail, generic);
        let wrong = br#"{"reservations":{"period_n":-0},"requested":{"reserved":-0}}"#;
        let batch = JsonParser::parse_mac_reservation_batch(wrong).unwrap();
        let generic = JsonParser::parse(wrong).unwrap();
        assert_eq!(batch["reservations"], generic["reservations"]);
        assert_eq!(batch["requested"], Value::Null);
    }

    #[test]
    fn selected_values_are_deferred_as_valid_integers_or_null() {
        for (name, valid, invalid) in [
            (
                "requested",
                vec!["-0", "-2147483648", "2147483647"],
                vec!["2147483648", "-2147483649"],
            ),
            (
                "reserved",
                vec!["-0", "-2147483648", "2147483647"],
                vec!["2147483648", "-2147483649"],
            ),
        ] {
            for token in valid {
                let text = format!("{{\"{name}\":{token}}}");
                assert!(
                    JsonParser::parse_mac_reservation_batch(text.as_bytes()).unwrap()[name]
                        .as_i64()
                        .is_some()
                );
            }
            for token in invalid
                .into_iter()
                .chain(["1.0", "1e0", "null", "true", "\"3\"", "[]", "{}", "-0.0"])
            {
                let text = format!("{{\"{name}\":{token}}}");
                assert_eq!(
                    JsonParser::parse_mac_reservation_batch(text.as_bytes()).unwrap()[name],
                    Value::Null,
                    "{token}"
                );
            }
        }
        for name in ["period_n", "period_seconds", "slots_used"] {
            for token in ["-0", "-9223372036854775808", "9223372036854775807"] {
                let text = format!("{{\"reservations\":[{{\"{name}\":{token}}}]}}");
                assert!(
                    JsonParser::parse_mac_reservation_batch(text.as_bytes()).unwrap()
                        ["reservations"][0][name]
                        .as_i64()
                        .is_some()
                );
            }
            for token in [
                "9223372036854775808",
                "-9223372036854775809",
                "1.0",
                "1e0",
                "true",
                "\"3\"",
            ] {
                let text = format!("{{\"reservations\":[{{\"{name}\":{token}}}]}}");
                assert_eq!(
                    JsonParser::parse_mac_reservation_batch(text.as_bytes()).unwrap()
                        ["reservations"][0][name],
                    Value::Null,
                    "{token}"
                );
            }
        }
    }
}

#[cfg(test)]
mod computer_use_screenshot_parser_tests {
    use super::{JsonParser, Value};

    #[test]
    fn screenshot_numbers_are_lexically_checked_only_at_exact_paths() {
        let input = br#"{"sizeBytes":-0,"cursorPosition":{"x":-0,"y":2147483647,"nested":{"x":1.0}},"nested":{"sizeBytes":1.0,"cursorPosition":{"x":1.0}}}"#;
        let value = JsonParser::parse_computer_use_screenshot(input).unwrap();
        let generic = JsonParser::parse(input).unwrap();
        assert_eq!(value["sizeBytes"].as_u64(), Some(0));
        assert_eq!(value["cursorPosition"]["x"].as_i64(), Some(0));
        assert_eq!(value["cursorPosition"]["y"].as_i64(), Some(i32::MAX as i64));
        assert_eq!(
            value["cursorPosition"]["nested"],
            generic["cursorPosition"]["nested"]
        );
        assert_eq!(value["nested"], generic["nested"]);
        for token in ["1.0", "1e0", "-1", "18446744073709551616"] {
            let input = format!(r#"{{"sizeBytes":{token}}}"#);
            assert_eq!(
                JsonParser::parse_computer_use_screenshot(input.as_bytes()).unwrap()["sizeBytes"],
                Value::Null
            );
        }
        for token in ["1.0", "1e0", "2147483648", "-2147483649"] {
            let input = format!(r#"{{"cursorPosition":{{"x":{token}}}}}"#);
            assert_eq!(
                JsonParser::parse_computer_use_screenshot(input.as_bytes()).unwrap()
                    ["cursorPosition"]["x"],
                Value::Null
            );
        }
        let max = JsonParser::parse_computer_use_screenshot(
            br#"{"sizeBytes":18446744073709551615,"cursorPosition":{"x":-2147483648}}"#,
        )
        .unwrap();
        assert_eq!(max["sizeBytes"].as_u64(), Some(u64::MAX));
        assert_eq!(max["cursorPosition"]["x"].as_i64(), Some(i32::MIN as i64));
        assert!(JsonParser::parse_computer_use_screenshot(
            br#"{"sizeBytes":0,"extra":{"a":1,"a":2}}"#
        )
        .is_err());
        assert!(JsonParser::parse_computer_use_screenshot(br#"{"sizeBytes":01}"#).is_err());
    }
}

mod computer_use;
mod computer_use_a11y;
mod computer_use_a11y_actions;
mod computer_use_desktop_lifecycle;
mod computer_use_desktop_restart;
mod computer_use_desktop_start;
mod computer_use_desktop_stop;
mod computer_use_displays;
mod computer_use_keyboard;
mod computer_use_mouse_actions;
mod computer_use_mouse_position;
mod computer_use_process_errors;
mod computer_use_process_logs;
mod computer_use_process_map;
mod computer_use_process_restart;
mod computer_use_process_running;
mod computer_use_recording_delete;
mod computer_use_recording_download;
mod computer_use_recording_lifecycle;
mod computer_use_recording_start;
mod computer_use_recording_stop;
mod computer_use_recordings;
mod computer_use_screenshot;
mod computer_use_status;
mod computer_use_windows;
mod docker_status;
mod port_inspection;
mod sandbox_build_first_boot;
mod sandbox_build_logs;
#[cfg(unix)]
mod sandbox_context_orchestration;
mod sandbox_create_environment;
mod sandbox_create_lifecycle;
#[cfg(test)]
mod sandbox_create_lifecycle_tests;
#[cfg(test)]
mod sandbox_create_network_policy_tests;
#[cfg(test)]
mod sandbox_create_policies_joint_tests;
#[cfg(test)]
mod sandbox_create_policies_test_support;
mod sandbox_create_ports;
mod sandbox_create_resources;
mod sandbox_create_secrets;
#[cfg(test)]
mod sandbox_create_secrets_tests;
mod sandbox_create_volume_mounts;
mod sandbox_filtered_search;
mod sandbox_first_boot;
mod sandbox_inline_build;
#[cfg(test)]
mod sandbox_inline_build_create_tests;
#[cfg(test)]
mod sandbox_inline_build_options_tests;
#[cfg(test)]
mod sandbox_inline_build_receipt_tests;
#[cfg(test)]
mod sandbox_inline_build_test_support;
#[cfg(test)]
mod sandbox_inline_build_wire_tests;
mod sandbox_inline_orchestration;
#[cfg(test)]
mod sandbox_inline_orchestration_create_tests;
#[cfg(test)]
mod sandbox_inline_orchestration_outcome_tests;
#[cfg(test)]
mod sandbox_inline_orchestration_preflight_tests;
#[cfg(test)]
mod sandbox_inline_orchestration_settlement_tests;
mod sandbox_macos_create;
#[cfg(test)]
mod sandbox_macos_create_image_tests;
#[cfg(test)]
mod sandbox_macos_create_persistence_tests;
#[cfg(test)]
mod sandbox_macos_create_renewal_tests;
#[cfg(test)]
mod sandbox_macos_create_reservation_tests;
#[cfg(test)]
mod sandbox_macos_create_test_support;
#[cfg(test)]
mod sandbox_macos_sizing_cpu_tests;
#[cfg(test)]
mod sandbox_macos_sizing_disk_tests;
#[cfg(test)]
mod sandbox_macos_sizing_memory_tests;
#[cfg(test)]
mod sandbox_macos_sizing_region_tests;
#[cfg(test)]
mod sandbox_macos_sizing_test_support;
mod sandbox_named_create;
mod sandbox_placement_cpu;
#[cfg(test)]
mod sandbox_placement_cpu_tests;
#[cfg(test)]
mod sandbox_placement_joint_tests;
mod sandbox_placement_region;
#[cfg(test)]
mod sandbox_placement_region_tests;
#[cfg(test)]
mod sandbox_placement_spot_tests;
#[cfg(test)]
mod sandbox_placement_test_support;
#[cfg(test)]
mod sandbox_placement_user_tests;
mod sandbox_registered_image_create;
mod sandbox_search_label_bounds;
mod sandbox_search_resource_bounds;
mod sandbox_search_timestamp_bounds;
mod sandbox_snapshot_create;
#[cfg(test)]
mod sandbox_snapshot_create_lifecycle_tests;
#[cfg(test)]
mod sandbox_snapshot_create_name_tests;
#[cfg(test)]
mod sandbox_snapshot_create_ports_tests;
#[cfg(test)]
mod sandbox_snapshot_create_region_tests;
#[cfg(test)]
mod sandbox_snapshot_create_test_support;
mod toolbox_read_json;
#[cfg(test)]
mod computer_use_parser_integration_tests {
    use super::*;

    #[test]
    fn overflowing_numbers_are_deferred_but_json_syntax_is_strict() {
        type Parser = fn(&[u8]) -> Result<Value, Error>;
        let parsers: [(&str, Parser); 2] = [
            ("displays", |body| {
                JsonParser::parse_computer_use_displays(body)
            }),
            ("windows", |body| {
                JsonParser::parse_computer_use_windows(body)
            }),
        ];
        for (name, parse) in parsers {
            for number in [
                "1e400",
                "-1e9999",
                "999999999999999999999999999999999999999999999",
            ] {
                let input = format!(r#"{{"{name}":[{{"id":{number}}}]}}"#);
                assert!(parse(input.as_bytes()).unwrap()[name][0]["id"].is_null());
            }
            for number in ["01", "-01", "1.", "1e", "1e+", "--1", "1x"] {
                let input = format!(r#"{{"{name}":[{{"id":{number}}}]}}"#);
                assert!(parse(input.as_bytes()).is_err());
            }
            let nested = format!(r#"{{"{name}":[{{"other":{{"id":1e400}}}}]}}"#);
            assert!(parse(nested.as_bytes()).is_err());
            let other = format!(r#"{{"{name}":[{{"other":1e400}}]}}"#);
            assert!(parse(other.as_bytes()).is_err());
        }
        assert!(JsonParser::parse(br#"{"id":1e400}"#).is_err());
    }

    #[test]
    fn lexical_fields_are_scoped_and_deferred_in_both_modes() {
        type Parser = fn(&[u8]) -> Result<Value, Error>;
        let parsers: [(&str, Parser); 2] = [
            ("displays", |body| {
                JsonParser::parse_computer_use_displays(body)
            }),
            ("windows", |body| {
                JsonParser::parse_computer_use_windows(body)
            }),
        ];
        for (name, parse) in parsers {
            let input = format!(
                r#"{{"{name}":[{{"id":-0,"x":-2147483648,"y":2147483648,"width":1.0,"height":1e0,"extra":{{"id":1.0}}}},{{"id":18446744073709551615}}],"other":[{{"id":1.0}}]}}"#
            );
            let value = parse(input.as_bytes()).unwrap();
            let first = &value[name][0];
            assert_eq!(first["id"], 0);
            assert_eq!(first["x"], i32::MIN);
            assert!(first["y"].is_null());
            assert!(first["width"].is_null());
            assert!(first["height"].is_null());
            assert!(first["extra"]["id"].as_f64().is_some());
            assert_eq!(value[name][1]["id"].as_u64(), Some(u64::MAX));
            assert!(value["other"][0]["id"].as_f64().is_some());
            assert!(parse(format!(r#"{{"{name}":[{{"id":01}}]}}"#).as_bytes()).is_err());
            assert!(parse(format!(r#"{{"{name}":[{{"id":1,"id":2}}]}}"#).as_bytes()).is_err());
        }
        let generic = JsonParser::parse(br#"{"displays":[{"x":1.0}]}"#).unwrap();
        assert!(generic["displays"][0]["x"].as_i64().is_none());
    }
}

#[cfg(test)]
mod computer_use_process_map_parser_tests {
    use super::{JsonParser, Value};

    #[test]
    fn numeric_deferral_is_scoped_and_preserves_null() {
        let body = br#"{"entry":{"Pid":null,"Priority":-0,"RestartAttempts":1e400,"RestartBackoffMs":9223372036854775808,"nested":{"Pid":1.0}}}"#;
        let value = JsonParser::parse_computer_use_process_map(body).unwrap();
        assert_eq!(value["entry"]["Pid"], Value::Null);
        assert_eq!(value["entry"]["Priority"], Value::Number(0.into()));
        assert_eq!(value["entry"]["RestartAttempts"], Value::Bool(false));
        assert_eq!(value["entry"]["RestartBackoffMs"], Value::Bool(false));
        assert!(value["entry"]["nested"]["Pid"].as_i64().is_none());
        assert!(JsonParser::parse_computer_use_process_map(
            br#"{"entry":{"nested":{"Pid":1e400}}}"#
        )
        .is_err());
        assert!(JsonParser::parse_computer_use_process_map(br#"[{"Pid":1e400}]"#).is_err());
        assert!(
            JsonParser::parse_computer_use_process_map(br#"{"entry":{"Pid":1,"Pid":2}}"#).is_err()
        );
        assert!(JsonParser::parse_computer_use_process_map(br#"{"entry":{"Pid":01}}"#).is_err());
    }
}

pub use computer_use::PreparedComputerUse;
pub use computer_use_a11y::{
    ComputerUseA11yFindOptions, ComputerUseA11yFindResult, ComputerUseA11yNameMatch,
    ComputerUseA11yScope, ComputerUseA11yTree, ComputerUseAccessibilityBounds,
    ComputerUseAccessibilityNode,
};
pub use computer_use_desktop_lifecycle::{DesktopLifecycleResult, DesktopResolution};
pub use computer_use_desktop_restart::DesktopRestartResult;
pub use computer_use_displays::ComputerUseDisplay;
pub use computer_use_keyboard::ComputerUseKeyboardModifier;
pub use computer_use_mouse_actions::{
    ComputerUseMouseButton, ComputerUseScrollDirection, ComputerUseScrollResult,
};
pub use computer_use_mouse_position::ComputerUseMousePosition;
pub use computer_use_process_errors::ComputerUseProcessErrors;
pub use computer_use_process_logs::ComputerUseProcessLogs;
pub use computer_use_process_map::{ComputerUseProcessStatus, ComputerUseProcessStatusMap};
pub use computer_use_process_restart::ComputerUseProcessRestartResult;
pub use computer_use_process_running::ComputerUseProcessRunningStatus;
pub use computer_use_recording_download::ComputerUseRecordingBytes;
pub use computer_use_recordings::{ComputerUseRecording, ComputerUseRecordingList};
pub use computer_use_screenshot::{
    ComputerUseScreenshot, ComputerUseScreenshotFormat, ComputerUseScreenshotOptions,
    ComputerUseScreenshotPoint, ComputerUseScreenshotRegion,
};
pub use computer_use_status::{ComputerUseFailure, ComputerUseStatus, ComputerUseStatusKind};
pub use computer_use_windows::ComputerUseWindow;
pub use docker_status::{DockerOwner, DockerState, DockerStatus};
pub use sandbox_build_first_boot::BuildSandboxCreateOptions;
#[cfg(unix)]
pub use sandbox_context_orchestration::{
    ContextSandboxBuildOptions, ContextSandboxCreateError, ContextSandboxCreateFailure,
    ContextSandboxCreatePhase,
};
pub use sandbox_create_ports::{SandboxCreatePort, SandboxCreatePortProtocol};
pub use sandbox_create_resources::LinuxSandboxResources;
pub use sandbox_create_volume_mounts::SandboxCreateVolumeMount;
pub use sandbox_filtered_search::{
    SandboxSearchBounds, SandboxSearchPage, SandboxSearchTotalRelation, SearchSandboxesOptions,
};
pub use sandbox_first_boot::{
    LinuxSandboxCreateOptions, LinuxSandboxCreatePolicies, LinuxSandboxPlacementOptions,
};
pub use sandbox_inline_build::{InlineSandboxBuildAccepted, InlineSandboxBuildOptions};
pub use sandbox_inline_orchestration::{
    InlineSandboxCreateError, InlineSandboxCreateFailure, InlineSandboxCreatePhase,
};
pub use sandbox_macos_create::{MacosSandboxCreateOptions, MacosSandboxSizingOptions};
pub use sandbox_named_create::NamedSandboxCreateSource;
pub use sandbox_placement_cpu::SandboxCreateCpuArchitecture;
pub use sandbox_search_resource_bounds::SandboxSearchResourceBounds;
pub use sandbox_search_timestamp_bounds::SandboxSearchTimestampBounds;
pub use sandbox_snapshot_create::LinuxSnapshotCreateOptions;

#[cfg(test)]
mod port_parser_integration_tests {
    use super::{JsonParser, Value};

    #[test]
    fn direct_port_numbers_are_lexical_and_other_paths_are_unchanged() {
        let input = br#"{"ports":[-0,0,-1,1.0,-0e0,{"ports":[-0]},[-0]],"other":{"ports":[-0]},"nested":-0}"#;
        let parsed = JsonParser::parse_port_inspection(input).unwrap();
        let generic = JsonParser::parse(input).unwrap();
        assert_eq!(parsed["ports"][0].as_i64(), Some(0));
        assert_eq!(parsed["ports"][1].as_i64(), Some(0));
        assert_eq!(parsed["ports"][2].as_i64(), Some(-1));
        assert_eq!(parsed["ports"][3], Value::Null);
        assert_eq!(parsed["ports"][4], Value::Null);
        // Invalid containers retain their nested values; projection rejects them.
        assert_eq!(parsed["ports"][5], generic["ports"][5]);
        assert_eq!(parsed["ports"][6], generic["ports"][6]);
        assert_eq!(parsed["other"], generic["other"]);
        assert_eq!(parsed["nested"], generic["nested"]);
        let non_array = br#"{"ports":{"ports":[-0]}}"#;
        assert_eq!(
            JsonParser::parse_port_inspection(non_array).unwrap(),
            JsonParser::parse(non_array).unwrap()
        );
    }
}

mod attached_volume_pull;
mod docker_wait;
mod preview_endpoint_iter;
mod preview_endpoint_list;
mod preview_expire;
#[cfg(test)]
mod preview_expire_tests;
mod preview_expose;
#[cfg(test)]
mod preview_expose_tests;
mod preview_link;
#[cfg(test)]
mod preview_link_tests;
mod preview_management;
mod preview_unexpose;
#[cfg(test)]
mod preview_unexpose_tests;
mod signed_preview_link;
#[cfg(test)]
mod signed_preview_link_tests;
pub use preview_link::PreviewLink;
pub use signed_preview_link::SignedPreviewLink;
mod sandbox_selector_search;
pub use attached_volume_pull::{AttachedVolumePullResult, AttachedVolumePullStatus};
pub use docker_wait::{DockerWaitError, DockerWaitErrorKind};
pub use preview_endpoint_iter::PreviewEndpointIterator;
pub use preview_endpoint_list::{PreviewEndpoint, PreviewEndpointListOptions, PreviewEndpointPage};
pub use sandbox_selector_search::{
    SandboxSearchClass, SandboxSearchOrder, SandboxSearchSelectors, SandboxSearchSort,
};

#[cfg(test)]
#[path = "preview_endpoint_list_tests.rs"]
mod preview_endpoint_list_tests;

#[cfg(test)]
mod preview_parser_integration_tests {
    use super::JsonParser;
    #[test]
    fn lexical_mode_is_scoped_to_direct_item_port() {
        let text = br#"{"ports":[{"port":-0,"other":-0,"nested":{"port":-0}},{"port":1.0},{"port":1e0},-0,{"port":-0.0}],"port":-0,"other":{"ports":[{"port":-0}]}}"#;
        let actual = JsonParser::parse_preview_endpoints(text).unwrap();
        let generic = JsonParser::parse(text).unwrap();
        assert_eq!(actual["ports"][0]["port"].as_i64(), Some(0));
        for i in [1, 2, 4] {
            assert_eq!(actual["ports"][i]["port"], generic["ports"][i]["port"]);
        }
        assert_eq!(actual["ports"][0]["other"], generic["ports"][0]["other"]);
        assert_eq!(actual["ports"][0]["nested"], generic["ports"][0]["nested"]);
        assert_eq!(actual["ports"][3], generic["ports"][3]);
        assert_eq!(actual["port"], generic["port"]);
        assert_eq!(actual["other"], generic["other"]);
    }
}
