use super::*;

/// Legacy explicit signal subset; see [`ExtendedProcessSignal`] for all seven names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSignal {
    Term,
    Kill,
    Int,
}

/// The seven statically supported process signal names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendedProcessSignal {
    Term,
    Kill,
    Int,
    Hup,
    Quit,
    Usr1,
    Usr2,
}
impl From<ProcessSignal> for ExtendedProcessSignal {
    fn from(signal: ProcessSignal) -> Self {
        match signal {
            ProcessSignal::Term => Self::Term,
            ProcessSignal::Kill => Self::Kill,
            ProcessSignal::Int => Self::Int,
        }
    }
}
impl ExtendedProcessSignal {
    fn wire(self) -> &'static str {
        match self {
            Self::Term => "SIGTERM",
            Self::Kill => "SIGKILL",
            Self::Int => "SIGINT",
            Self::Hup => "SIGHUP",
            Self::Quit => "SIGQUIT",
            Self::Usr1 => "SIGUSR1",
            Self::Usr2 => "SIGUSR2",
        }
    }
}

/// Optional server-side escalation. An omitted target means KILL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessSignalEscalation {
    pub after: Duration,
    pub target: Option<ExtendedProcessSignal>,
}

impl PreparedToolbox {
    /// Submit one explicit signal request, without waiting for completion.
    ///
    /// Choose the signal explicitly; no escalation, retry, refresh or automatic
    /// signal is performed. Trust the prepared endpoint and protect its token and
    /// the sensitive process ID. Signals may affect remote descendants. An
    /// acknowledgement does not establish delivery, termination, complete output,
    /// or cessation of costs. Timeout, cancellation, disconnect or a lost or
    /// invalid acknowledgement may occur after delivery; do not blindly retry.
    /// Live `toolbox:exec` grant sufficiency is unverified; 403 is authoritative.
    ///
    /// ```no_run
    /// # use rusty_daytona::{PreparedToolbox, ProcessSignal};
    /// # async fn example(t: &PreparedToolbox) -> Result<(), rusty_daytona::Error> {
    /// t.request_process_signal("process-id", ProcessSignal::Term).await?;
    /// # Ok(()) }
    /// ```
    /// ```compile_fail
    /// # use rusty_daytona::PreparedToolbox;
    /// # async fn example(t: &PreparedToolbox) {
    /// t.request_process_signal("id", "TERM").await;
    /// # }
    /// ```
    pub async fn request_process_signal(
        &self,
        process_id: &str,
        signal: ProcessSignal,
    ) -> Result<(), Error> {
        self.request_process_signal_inner(process_id, signal, TIMEOUT)
            .await
    }

    pub(super) async fn request_process_signal_inner(
        &self,
        process_id: &str,
        signal: ProcessSignal,
        timeout: Duration,
    ) -> Result<(), Error> {
        self.request_process_signal_options_inner(process_id, signal.into(), None, timeout)
            .await
    }

    /// Submit a signal and optionally schedule server-side escalation in the same request.
    ///
    /// The 60-second local request timeout is distinct from the server escalation
    /// delay (at most 600 seconds). Acknowledgement does not establish scheduling,
    /// delivery, termination, containment or cessation of costs. A schedule may
    /// persist after timeout or cancellation and cannot be undone here. Trust the
    /// endpoint and protect its token and IDs; do not blindly retry. No local timer,
    /// wait, retry or automatic signal is created. Live grant sufficiency is unknown.
    ///
    /// ```no_run
    /// # use rusty_daytona::{PreparedToolbox, ExtendedProcessSignal, ProcessSignalEscalation};
    /// # use std::time::Duration;
    /// # async fn example(t: &PreparedToolbox) -> Result<(), rusty_daytona::Error> {
    /// t.request_process_signal_with_options("process-id", ExtendedProcessSignal::Term,
    ///     Some(ProcessSignalEscalation { after: Duration::from_secs(5), target: Some(ExtendedProcessSignal::Kill) })).await?;
    /// # Ok(()) }
    /// ```
    /// ```compile_fail
    /// # use rusty_daytona::PreparedToolbox;
    /// # async fn example(t: &PreparedToolbox) {
    /// t.request_process_signal_with_options("id", "TERM", None).await;
    /// # }
    /// ```
    pub async fn request_process_signal_with_options(
        &self,
        process_id: &str,
        signal: ExtendedProcessSignal,
        escalation: Option<ProcessSignalEscalation>,
    ) -> Result<(), Error> {
        self.request_process_signal_options_inner(process_id, signal, escalation, TIMEOUT)
            .await
    }

    pub(super) async fn request_process_signal_options_inner(
        &self,
        process_id: &str,
        signal: ExtendedProcessSignal,
        escalation: Option<ProcessSignalEscalation>,
        timeout: Duration,
    ) -> Result<(), Error> {
        validate_process_id(process_id)?;
        let signal = signal.wire();
        let body = if let Some(options) = escalation {
            if options.after > Duration::from_secs(600) {
                return Err(Error::InvalidProcessSignalEscalation);
            }
            let nanos = options.after.as_nanos();
            let millis = nanos
                .checked_add(999_999)
                .ok_or(Error::InvalidProcessSignalEscalation)?
                / 1_000_000;
            let target = options.target.unwrap_or(ExtendedProcessSignal::Kill).wire();
            format!(r#"{{"signal":"{signal}","escalateAfterMs":{millis},"escalateTo":"{target}"}}"#)
        } else {
            format!(r#"{{"signal":"{signal}"}}"#)
        };
        let client = safe_client(timeout)?;
        let mut response = client
            .post(format!(
                "{}/processes/{}/signals",
                self.endpoint,
                encode_sandbox_id(process_id)
            ))
            .header("Authorization", format!("Bearer {}", self.token))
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
            if is_json {
                bytes.extend_from_slice(&chunk);
            }
        }
        if is_json && !bytes.is_empty() {
            JsonParser::parse(&bytes)?;
        }
        Ok(())
    }
}

/// A shell command or a literal argument vector. Shell strings execute in the
/// sandbox shell; use argv for untrusted arguments. Contents may be sensitive.
pub enum ProcessCommand {
    Shell(String),
    Argv(Vec<String>),
}
impl fmt::Debug for ProcessCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProcessCommand([REDACTED])")
    }
}

/// Optional remote working directory and spawn-time environment overrides.
///
/// Fields are sensitive and deliberately accessible to callers. Never log them.
/// None omits a field; Some(empty) is sent unchanged. The server decides the
/// meaning of an empty cwd; omitted env leaves remote defaults/inheritance to
/// the server. These inputs are not sanitized and may be dangerous. Large
/// values require correspondingly large request serialization allocations.
/// Keys and values are statically required to be strings:
///
/// ```compile_fail
/// use rusty_daytona::ProcessLaunchOptions;
/// let _ = ProcessLaunchOptions { cwd: None, env: Some([(1, 2)].into_iter().collect()) };
/// ```
#[derive(Default)]
pub struct ProcessLaunchOptions {
    pub cwd: Option<String>,
    pub env: Option<std::collections::BTreeMap<String, String>>,
}
impl fmt::Debug for ProcessLaunchOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProcessLaunchOptions([REDACTED])")
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessStartBody {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    shell_command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv: Option<Vec<String>>,
    stdin: &'static str,
    keep_logs: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<std::collections::BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u32>,
}

pub(crate) fn process_timeout_millis(timeout: Duration) -> Result<Option<u32>, Error> {
    if timeout > Duration::from_millis(2_147_483_647) {
        return Err(Error::InvalidProcessExecutionTimeout);
    }
    if timeout.is_zero() {
        return Ok(None);
    }
    Ok(Some(timeout.as_nanos().div_ceil(1_000_000) as u32))
}

fn validate_command(command: &ProcessCommand) -> Result<(), Error> {
    if matches!(command, ProcessCommand::Argv(args) if args.is_empty()) {
        return Err(Error::InvalidProcessCommand);
    }
    Ok(())
}

/// Snapshot of the server's process state, not an exit result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessStartState {
    Starting,
    Provisioning,
    Running,
    Terminal,
    Unknown,
}

/// A start acknowledgement, not a process handle or proof of successful completion.
pub struct ProcessStartAccepted {
    id: String,
    state: ProcessStartState,
}
impl fmt::Debug for ProcessStartAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessStartAccepted")
            .field("id", &"[REDACTED]")
            .field("state", &self.state)
            .finish()
    }
}
impl ProcessStartAccepted {
    /// Sensitive raw process ID; do not log it.
    pub fn process_id(&self) -> &str {
        &self.id
    }
    /// Instantaneous state; terminal does not imply a successful exit.
    pub fn state(&self) -> ProcessStartState {
        self.state
    }
}

impl PreparedToolbox {
    /// Submit one standalone process start with the prepared toolbox bearer.
    ///
    /// No output, completion, server execution deadline, options, refresh, retry,
    /// or cleanup are provided. The fixed 60-second local network timeout includes
    /// the body and does not limit execution. Cancellation, timeout, disconnect,
    /// HTTP failure or invalid response after sending can leave an unknown outcome:
    /// dropping the future does not kill a command, undo effects, delete a sandbox,
    /// or stop costs. One POST does not guarantee exactly-once server execution.
    /// Trust the endpoint; HTTP is for trusted local/private networks only. Never
    /// log commands, credentials, endpoint or the sensitive process ID accessor.
    pub async fn request_process_start(
        &self,
        command: ProcessCommand,
    ) -> Result<ProcessStartAccepted, Error> {
        self.request_process_start_inner(command, TIMEOUT).await
    }

    pub(super) async fn request_process_start_inner(
        &self,
        command: ProcessCommand,
        timeout: Duration,
    ) -> Result<ProcessStartAccepted, Error> {
        self.request_process_start_options_inner(command, ProcessLaunchOptions::default(), timeout)
            .await
    }

    /// Submit one start with caller-chosen remote cwd and environment overrides.
    ///
    /// None omits each field, while empty values are forwarded; env overrides
    /// do not attest to a sanitized remote environment. Inputs are sensitive and
    /// may be dangerous. Large inputs cause large serialization allocations.
    /// Trust the endpoint; HTTP is only for trusted networks. Cancellation or a
    /// lost acknowledgement may leave remote work, side effects and costs even
    /// without a known ID; no retry or cleanup is performed. See also
    /// [`Self::request_process_start`].
    ///
    /// ```no_run
    /// # use rusty_daytona::{PreparedToolbox, ProcessCommand, ProcessLaunchOptions};
    /// # async fn example(toolbox: &PreparedToolbox) -> Result<(), Box<dyn std::error::Error>> {
    /// let ack = toolbox.request_process_start_with_options(
    ///     ProcessCommand::Argv(vec!["echo".into(), "hello".into()]),
    ///     ProcessLaunchOptions { cwd: Some("/workspace".into()), env: None },
    /// ).await?;
    /// # let _ = ack;
    /// # Ok(()) }
    /// ```
    pub async fn request_process_start_with_options(
        &self,
        command: ProcessCommand,
        launch: ProcessLaunchOptions,
    ) -> Result<ProcessStartAccepted, Error> {
        self.request_process_start_options_inner(command, launch, TIMEOUT)
            .await
    }

    /// Start with a relative server execution timeout and optional launch settings.
    ///
    /// Zero omits the limit; positive durations round up to milliseconds, and
    /// values above 2,147,483,647 ms are rejected. The server contract intends to
    /// stop the process tree, but enforcement and standalone start timing are not
    /// verified. Acceptance is not proof of execution, termination, or cost cessation.
    /// The separate network timeout is 60 seconds. Local timeout or cancellation
    /// may leave remote work and costs, even without an ID. Trust the endpoint and
    /// never log credentials, commands, cwd, environment, IDs, or output.
    ///
    /// ```no_run
    /// # use rusty_daytona::{PreparedToolbox, ProcessCommand, ProcessLaunchOptions};
    /// # use std::time::Duration;
    /// # async fn example(t: &PreparedToolbox) -> Result<(), Box<dyn std::error::Error>> {
    /// let ack = t.request_process_start_with_deadline(ProcessCommand::Shell("echo hello".into()),
    ///     ProcessLaunchOptions::default(), Duration::from_secs(10)).await?;
    /// # let _ = ack; Ok(()) }
    /// ```
    /// ```compile_fail
    /// # use rusty_daytona::{PreparedToolbox, ProcessCommand, ProcessLaunchOptions};
    /// # async fn example(t: &PreparedToolbox) {
    /// t.request_process_start_with_deadline(ProcessCommand::Shell(String::new()), ProcessLaunchOptions::default(), -1.0).await;
    /// # }
    /// ```
    pub async fn request_process_start_with_deadline(
        &self,
        command: ProcessCommand,
        launch: ProcessLaunchOptions,
        execution_timeout: Duration,
    ) -> Result<ProcessStartAccepted, Error> {
        validate_command(&command)?;
        let timeout_ms = process_timeout_millis(execution_timeout)?;
        self.request_process_start_body_inner(command, launch, TIMEOUT, timeout_ms)
            .await
    }

    async fn request_process_start_options_inner(
        &self,
        command: ProcessCommand,
        launch: ProcessLaunchOptions,
        timeout: Duration,
    ) -> Result<ProcessStartAccepted, Error> {
        self.request_process_start_body_inner(command, launch, timeout, None)
            .await
    }

    async fn request_process_start_body_inner(
        &self,
        command: ProcessCommand,
        launch: ProcessLaunchOptions,
        timeout: Duration,
        timeout_ms: Option<u32>,
    ) -> Result<ProcessStartAccepted, Error> {
        let (shell_command, argv) = match command {
            ProcessCommand::Shell(s) => (Some(s), None),
            ProcessCommand::Argv(args) if args.is_empty() => {
                return Err(Error::InvalidProcessCommand)
            }
            ProcessCommand::Argv(args) => (None, Some(args)),
        };
        let body = ProcessStartBody {
            kind: "exec",
            shell_command,
            argv,
            stdin: "closed",
            keep_logs: "on_exit_ttl",
            cwd: launch.cwd,
            env: launch.env,
            timeout_ms,
        };
        let body = serde_json::to_vec(&body).expect("process start strings serialize");
        self.submit_process_launch(body, "exec", timeout).await
    }

    pub(crate) async fn submit_process_launch(
        &self,
        body: Vec<u8>,
        expected_kind: &str,
        timeout: Duration,
    ) -> Result<ProcessStartAccepted, Error> {
        let client = safe_client(timeout)?;
        let mut response = client
            .post(format!("{}/processes", self.endpoint))
            .header("Authorization", format!("Bearer {}", self.token))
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
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > 65_536usize.saturating_sub(bytes.len()) {
                return Err(Error::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        if !valid_type {
            return Err(Error::InvalidResponse);
        }
        parse_process_start_kind(JsonParser::parse(&bytes)?, expected_kind)
    }
}

fn parse_process_start(value: Value) -> Result<ProcessStartAccepted, Error> {
    parse_process_start_kind(value, "exec")
}

fn parse_process_start_kind(
    value: Value,
    expected_kind: &str,
) -> Result<ProcessStartAccepted, Error> {
    parse_process_start_optional_kind(value, Some(expected_kind))
}

fn parse_process_start_optional_kind(
    value: Value,
    expected_kind: Option<&str>,
) -> Result<ProcessStartAccepted, Error> {
    let Value::Object(mut obj) = value else {
        return Err(Error::InvalidResponse);
    };
    let id = take_string(&mut obj, "id")?;
    let kind = take_string(&mut obj, "kind")?;
    if id.is_empty() || expected_kind.is_some_and(|expected| kind != expected) {
        return Err(Error::InvalidResponse);
    }
    take_string(&mut obj, "cwd")?;
    take_string(&mut obj, "stdin")?;
    take_string(&mut obj, "keepLogs")?;
    let state = match take_string(&mut obj, "state")?.as_str() {
        "starting" => ProcessStartState::Starting,
        "provisioning" => ProcessStartState::Provisioning,
        "running" => ProcessStartState::Running,
        "terminal" => ProcessStartState::Terminal,
        _ => ProcessStartState::Unknown,
    };
    if !valid_toolbox_expiry(&take_string(&mut obj, "createdAt")?)
        || !matches!(obj.remove("truncatedHead"), Some(Value::Bool(_)))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(ProcessStartAccepted { id, state })
}

/// Safe classification of a terminal reason; unknown raw values are discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessTerminalReason {
    Exited,
    Signaled,
    TimedOut,
    Lost,
    Failed,
    Unknown,
}

/// Server-reported terminal metadata. A nonzero exit code is data, not an HTTP error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessCompletion {
    pub exit_code: Option<i32>,
    pub reason: Option<ProcessTerminalReason>,
}

/// An eventual, narrow status snapshot, not a bound process handle or output.
pub struct ProcessStatus {
    id: String,
    state: ProcessStartState,
    completion: Option<ProcessCompletion>,
}
impl fmt::Debug for ProcessStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessStatus")
            .field("id", &"[REDACTED]")
            .field("state", &self.state)
            .field("completion", &self.completion)
            .finish()
    }
}
impl ProcessStatus {
    /// Sensitive raw process ID; never log it.
    pub fn process_id(&self) -> &str {
        &self.id
    }
    /// State at the time of this snapshot; unknown is not terminal.
    pub fn state(&self) -> ProcessStartState {
        self.state
    }
    /// Terminal metadata, if terminal. Exit zero does not guarantee intended work succeeded.
    pub fn completion(&self) -> Option<ProcessCompletion> {
        self.completion
    }
}

/// Finite local polling budget and completion-spaced interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitProcessOptions {
    pub timeout: Duration,
    pub poll_interval: Duration,
}
impl Default for WaitProcessOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1),
        }
    }
}

pub(crate) fn validate_process_id(id: &str) -> Result<(), Error> {
    validate_sandbox_id(id).map_err(|_| Error::InvalidProcessId)
}

pub(super) async fn before_process_deadline<T>(
    deadline: tokio::time::Instant,
    future: impl std::future::Future<Output = T>,
) -> Result<T, Error> {
    if tokio::time::Instant::now() >= deadline {
        return Err(Error::ProcessWaitTimeout);
    }
    let result = tokio::time::timeout_at(deadline, future).await;
    if tokio::time::Instant::now() >= deadline {
        return Err(Error::ProcessWaitTimeout);
    }
    result.map_err(|_| Error::ProcessWaitTimeout)
}

impl PreparedToolbox {
    /// Fetch one exact-ID process snapshot using the prepared bearer only.
    ///
    /// This is a partial Python counterpart, not a handle, output, or server-side wait.
    /// The ID is sensitive. Trust the prepared endpoint. A 404 is not completion.
    pub async fn get_process_status(&self, process_id: &str) -> Result<ProcessStatus, Error> {
        validate_process_id(process_id)?;
        self.get_process_status_inner(process_id, TIMEOUT).await
    }
    pub(super) async fn get_process_status_inner(
        &self,
        id: &str,
        timeout: Duration,
    ) -> Result<ProcessStatus, Error> {
        parse_process_status(self.get_process_json_inner(id, timeout).await?, id)
    }

    pub(crate) async fn get_process_json_inner(
        &self,
        id: &str,
        timeout: Duration,
    ) -> Result<Value, Error> {
        let client = safe_client(timeout)?;
        let mut response = client
            .get(format!(
                "{}/processes/{}",
                self.endpoint,
                encode_sandbox_id(id)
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
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > 65_536usize.saturating_sub(bytes.len()) {
                return Err(Error::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        if !valid_type {
            return Err(Error::InvalidResponse);
        }
        JsonParser::parse_process_status(&bytes)
    }

    /// Poll exact-ID snapshots until terminal or the finite local deadline.
    ///
    /// Requires a Tokio time driver. This uses ordinary GET, not Python's /wait;
    /// it does not retrieve output or configure a server execution deadline. The
    /// independent network timeout is 60 seconds. Cancellation or timeout stops
    /// only local polling: it does not kill work, undo effects, delete a sandbox,
    /// stop costs, imply failure, or guarantee a GET was not received. Cooperative
    /// timers and synchronous parsing do not provide hard real-time guarantees.
    pub async fn wait_process_completion(
        &self,
        process_id: &str,
        options: WaitProcessOptions,
    ) -> Result<ProcessStatus, Error> {
        self.wait_process_completion_inner(
            process_id,
            options,
            #[cfg(test)]
            None,
        )
        .await
    }

    pub(super) async fn wait_process_completion_inner(
        &self,
        process_id: &str,
        options: WaitProcessOptions,
        #[cfg(test)] sleep_observer: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<ProcessStatus, Error> {
        self.wait_process_completion_kind_inner(
            process_id,
            options,
            "exec",
            #[cfg(test)]
            sleep_observer,
        )
        .await
    }

    async fn wait_process_completion_kind_inner(
        &self,
        process_id: &str,
        options: WaitProcessOptions,
        expected_kind: &str,
        #[cfg(test)] sleep_observer: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<ProcessStatus, Error> {
        #[cfg(test)]
        let mut sleep_observer = sleep_observer;
        validate_process_id(process_id)?;
        if !(Duration::from_millis(1)..=Duration::from_secs(86400)).contains(&options.timeout)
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
                return Err(Error::ProcessWaitTimeout);
            }
            let status = before_process_deadline(deadline, async {
                parse_process_status_kind(
                    self.get_process_json_inner(process_id, TIMEOUT).await?,
                    process_id,
                    Some(expected_kind),
                )
            })
            .await??;
            if status.state == ProcessStartState::Terminal {
                return Ok(status);
            }
            let wake = tokio::time::Instant::now()
                .checked_add(options.poll_interval)
                .unwrap_or(deadline)
                .min(deadline);
            #[cfg(test)]
            if let Some(observer) = sleep_observer.take() {
                let _ = observer.send(());
            }
            tokio::time::sleep_until(wake).await;
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::ProcessWaitTimeout);
            }
        }
    }
}

fn parse_process_status(value: Value, id: &str) -> Result<ProcessStatus, Error> {
    parse_process_status_kind(value, id, Some("exec"))
}

pub(crate) fn parse_follow_process_status(value: Value, id: &str) -> Result<ProcessStatus, Error> {
    if let Value::Object(obj) = &value {
        for key in ["startedAt", "exitedAt"] {
            match obj.get(key) {
                None | Some(Value::Null) => {}
                Some(Value::String(s)) if valid_toolbox_expiry(s) => {}
                _ => return Err(Error::InvalidResponse),
            }
        }
    }
    parse_process_status_kind(value, id, None)
}

pub(crate) fn parse_process_status_kind(
    value: Value,
    id: &str,
    expected_kind: Option<&str>,
) -> Result<ProcessStatus, Error> {
    let accepted = match expected_kind {
        Some("exec") => parse_process_start(value.clone())?,
        _ => parse_process_start_optional_kind(value.clone(), expected_kind)?,
    };
    if accepted.id != id {
        return Err(Error::InvalidResponse);
    }
    let Value::Object(mut obj) = value else {
        return Err(Error::InvalidResponse);
    };
    let exit_code = match obj.remove("exitCode") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => {
            let s = n.to_string();
            if s.contains(['.', 'e', 'E']) {
                return Err(Error::InvalidResponse);
            }
            Some(s.parse::<i32>().map_err(|_| Error::InvalidResponse)?)
        }
        _ => return Err(Error::InvalidResponse),
    };
    let reason = match obj.remove("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(match s.as_str() {
            "exited" => ProcessTerminalReason::Exited,
            "signaled" => ProcessTerminalReason::Signaled,
            "timed_out" => ProcessTerminalReason::TimedOut,
            "lost" => ProcessTerminalReason::Lost,
            "failed" => ProcessTerminalReason::Failed,
            _ => ProcessTerminalReason::Unknown,
        }),
        _ => return Err(Error::InvalidResponse),
    };
    match obj.remove("signal") {
        None | Some(Value::Null | Value::String(_)) => {}
        _ => return Err(Error::InvalidResponse),
    }
    let completion = (accepted.state == ProcessStartState::Terminal)
        .then_some(ProcessCompletion { exit_code, reason });
    Ok(ProcessStatus {
        id: accepted.id,
        state: accepted.state,
        completion,
    })
}

/// Options for a single bounded page. Cursors are sensitive.
pub struct ProcessLogOptions {
    pub cursor: Option<String>,
    pub limit: u16,
}
impl Default for ProcessLogOptions {
    fn default() -> Self {
        Self {
            cursor: None,
            limit: 128,
        }
    }
}
impl fmt::Debug for ProcessLogOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessLogOptions")
            .field("cursor", &"[REDACTED]")
            .field("limit", &self.limit)
            .finish()
    }
}
/// A server-reported page; cursors and output are sensitive.
pub struct ProcessLogPage {
    frames: Vec<ProcessLogFrame>,
    next_cursor: String,
    first_available_cursor: Option<String>,
    truncated_head: bool,
    eof: bool,
}
impl fmt::Debug for ProcessLogPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessLogPage")
            .field("frame_count", &self.frames.len())
            .field("truncated_head", &self.truncated_head)
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}
impl ProcessLogPage {
    /// Frames; their sensitive fields require explicit accessors.
    pub fn frames(&self) -> &[ProcessLogFrame] {
        &self.frames
    }
    /// Sensitive cursor; do not log.
    pub fn next_cursor(&self) -> &str {
        &self.next_cursor
    }
    /// Sensitive cursor; do not log.
    pub fn first_available_cursor(&self) -> Option<&str> {
        self.first_available_cursor.as_deref()
    }
    /// Server-reported retention eviction, not a completeness guarantee.
    pub fn truncated_head(&self) -> bool {
        self.truncated_head
    }
    /// Server-reported EOF, not independently verified process status.
    pub fn eof(&self) -> bool {
        self.eof
    }
}
/// One frame; raw values are accessible only explicitly and are sensitive.
pub struct ProcessLogFrame {
    cursor: String,
    channel: String,
    timestamp_ms: i64,
    data: Vec<u8>,
}
impl fmt::Debug for ProcessLogFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessLogFrame")
            .field("timestamp_ms", &self.timestamp_ms)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}
impl ProcessLogFrame {
    /// Sensitive cursor; do not log.
    pub fn cursor(&self) -> &str {
        &self.cursor
    }
    /// Sensitive arbitrary channel; do not log.
    pub fn channel(&self) -> &str {
        &self.channel
    }
    /// Server-reported timestamp in Unix milliseconds.
    pub fn timestamp_ms(&self) -> i64 {
        self.timestamp_ms
    }
    /// Sensitive exact bytes; do not log.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}
impl PreparedToolbox {
    /// Fetch one base64-encoded, bounded non-follow page using the prepared bearer.
    ///
    /// Trust the endpoint (HTTP only on trusted networks). IDs, cursors, channels,
    /// and output are sensitive. No identity is returned to verify the exact ID;
    /// do not rely on aliases. 403 is authoritative; live grant sufficiency is
    /// unverified. No pagination, retries, replay, refresh, or cleanup occurs.
    /// Retention may truncate or expire logs; EOF and truncation are server claims,
    /// not guarantees of complete or exactly-once output, exit success, or
    /// synchronization with waiting. The independent 60-second local timeout and
    /// 65,536-byte/256-frame caps may return no partial result. Cancellation stops
    /// local reading only; it does not kill work, delete resources or stop costs.
    /// Caller may deliberately reread. Cooperative timers are not hard real-time.
    pub async fn get_process_logs(
        &self,
        process_id: &str,
        options: ProcessLogOptions,
    ) -> Result<ProcessLogPage, Error> {
        self.get_process_logs_inner(process_id, options, TIMEOUT)
            .await
    }
    pub(super) async fn get_process_logs_inner(
        &self,
        process_id: &str,
        options: ProcessLogOptions,
        timeout: Duration,
    ) -> Result<ProcessLogPage, Error> {
        validate_process_id(process_id)?;
        if !(1..=256).contains(&options.limit)
            || options.cursor.as_ref().is_some_and(|c| c.len() > 4096)
        {
            return Err(Error::InvalidLogOptions);
        }
        let mut url = format!(
            "{}/processes/{}/logs?encoding=base64&limit={}",
            self.endpoint,
            encode_sandbox_id(process_id),
            options.limit
        );
        if let Some(cursor) = options.cursor {
            url.push_str("&cursor=");
            url.push_str(&encode_sandbox_id(&cursor));
        }
        let client = safe_client(timeout)?;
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
        if !response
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
        let valid_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(json_type);
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > 65_536usize.saturating_sub(bytes.len()) {
                return Err(Error::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        if !valid_type {
            return Err(Error::InvalidResponse);
        }
        parse_log_page(JsonParser::parse_log_page(&bytes)?)
    }
}
fn parse_log_page(value: Value) -> Result<ProcessLogPage, Error> {
    let Value::Object(mut obj) = value else {
        return Err(Error::InvalidResponse);
    };
    let next_cursor = take_string(&mut obj, "nextCursor")?;
    let first_available_cursor = match obj.remove("firstAvailableCursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        _ => return Err(Error::InvalidResponse),
    };
    let truncated_head = match obj.remove("truncatedHead") {
        Some(Value::Bool(b)) => b,
        _ => return Err(Error::InvalidResponse),
    };
    let eof = match obj.remove("eof") {
        Some(Value::Bool(b)) => b,
        _ => return Err(Error::InvalidResponse),
    };
    let Some(Value::Array(items)) = obj.remove("frames") else {
        return Err(Error::InvalidResponse);
    };
    let mut frames = Vec::with_capacity(items.len());
    for item in items {
        frames.push(parse_log_frame(item)?);
    }
    Ok(ProcessLogPage {
        frames,
        next_cursor,
        first_available_cursor,
        truncated_head,
        eof,
    })
}
pub(crate) fn parse_log_frame(value: Value) -> Result<ProcessLogFrame, Error> {
    let Value::Object(mut frame) = value else {
        return Err(Error::InvalidResponse);
    };
    let cursor = take_string(&mut frame, "cursor")?;
    let channel = take_string(&mut frame, "channel")?;
    let data = decode_log_base64(&take_string(&mut frame, "data")?)?;
    let timestamp_ms = match frame.remove("timestamp") {
        Some(Value::Number(n)) => {
            let s = n.to_string();
            if s.contains(['.', 'e', 'E']) {
                return Err(Error::InvalidResponse);
            }
            s.parse::<i64>().map_err(|_| Error::InvalidResponse)?
        }
        _ => return Err(Error::InvalidResponse),
    };
    Ok(ProcessLogFrame {
        cursor,
        channel,
        timestamp_ms,
        data,
    })
}
pub(crate) fn decode_log_base64(s: &str) -> Result<Vec<u8>, Error> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(Error::InvalidResponse);
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    fn digit(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    for (i, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let a = digit(chunk[0]).ok_or(Error::InvalidResponse)?;
        let b = digit(chunk[1]).ok_or(Error::InvalidResponse)?;
        let last = i + 1 == bytes.len() / 4;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !last || chunk[3] != b'=' || b & 15 != 0 {
                return Err(Error::InvalidResponse);
            }
        } else {
            let c = digit(chunk[2]).ok_or(Error::InvalidResponse)?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] == b'=' {
                if !last || c & 3 != 0 {
                    return Err(Error::InvalidResponse);
                }
            } else {
                let d = digit(chunk[3]).ok_or(Error::InvalidResponse)?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

/// Finite local budgets for ordered, non-follow log collection. Cursor is sensitive.
pub struct CollectProcessLogsOptions {
    pub cursor: Option<String>,
    pub page_limit: u16,
    pub max_pages: usize,
    pub max_frames: usize,
    pub max_decoded_bytes: usize,
    pub timeout: Duration,
}
impl Default for CollectProcessLogsOptions {
    fn default() -> Self {
        Self {
            cursor: None,
            page_limit: 128,
            max_pages: 8,
            max_frames: 1024,
            max_decoded_bytes: 262_144,
            timeout: Duration::from_secs(30),
        }
    }
}
impl fmt::Debug for CollectProcessLogsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CollectProcessLogsOptions")
            .field("cursor", &"[REDACTED]")
            .field("page_limit", &self.page_limit)
            .field("max_pages", &self.max_pages)
            .field("max_frames", &self.max_frames)
            .field("max_decoded_bytes", &self.max_decoded_bytes)
            .field("timeout", &self.timeout)
            .finish()
    }
}
/// Reason local collection stopped; EOF is only a server claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessLogCollectStop {
    Eof,
    EmptyCursor,
    CursorCycle,
    EmptyPage,
    CursorTooLong,
    PageBudget,
    FrameBudget,
    ByteBudget,
}
/// Whole admitted pages, not a snapshot or proof of complete history.
pub struct CollectedProcessLogs {
    pages: Vec<ProcessLogPage>,
    stop: ProcessLogCollectStop,
}
impl fmt::Debug for CollectedProcessLogs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CollectedProcessLogs")
            .field("page_count", &self.pages.len())
            .field("stop", &self.stop)
            .finish_non_exhaustive()
    }
}
impl CollectedProcessLogs {
    /// Pages and their sensitive contents, preserved in server order.
    pub fn pages(&self) -> &[ProcessLogPage] {
        &self.pages
    }
    /// Local stop reason, not process completion or success.
    pub fn stop(&self) -> ProcessLogCollectStop {
        self.stop
    }
    /// Sensitive eligible server continuation for budget stops only; not a completeness guarantee.
    pub fn resume_cursor(&self) -> Option<&str> {
        match self.stop {
            ProcessLogCollectStop::PageBudget
            | ProcessLogCollectStop::FrameBudget
            | ProcessLogCollectStop::ByteBudget => {
                self.pages.last().map(|p| p.next_cursor.as_str())
            }
            _ => None,
        }
    }
}
impl PreparedToolbox {
    /// Collect whole pages with finite budgets and one overall deadline.
    ///
    /// Output, channels, IDs and cursors are sensitive. EOF and retention are
    /// server claims, not complete history, consistency or process success.
    /// A budget continuation is not guaranteed stable; separate calls reset cycle
    /// history. Oversized pages and errors discard all pages. No automatic retry,
    /// refresh, fallback, execution, waiting, follow or cleanup. Cancellation only
    /// stops local reading, not remote work or costs. Grant sufficiency is unknown;
    /// 403 is authoritative. Parsing and cooperative timers are not hard real time.
    pub async fn collect_process_logs(
        &self,
        process_id: &str,
        options: CollectProcessLogsOptions,
    ) -> Result<CollectedProcessLogs, Error> {
        self.collect_process_logs_inner(process_id, options, TIMEOUT)
            .await
    }
    pub(super) async fn collect_process_logs_inner(
        &self,
        process_id: &str,
        options: CollectProcessLogsOptions,
        request_timeout: Duration,
    ) -> Result<CollectedProcessLogs, Error> {
        self.collect_process_logs_with_accounting_clock(
            process_id,
            options,
            request_timeout,
            tokio::time::Instant::now,
        )
        .await
    }

    pub(super) async fn collect_process_logs_with_accounting_clock(
        &self,
        process_id: &str,
        options: CollectProcessLogsOptions,
        request_timeout: Duration,
        mut accounting_clock: impl FnMut() -> tokio::time::Instant,
    ) -> Result<CollectedProcessLogs, Error> {
        validate_process_id(process_id)?;
        if !(1..=256).contains(&options.page_limit)
            || !(1..=16).contains(&options.max_pages)
            || !(1..=4096).contains(&options.max_frames)
            || !(1..=1_048_576).contains(&options.max_decoded_bytes)
            || options.cursor.as_ref().is_some_and(|c| c.len() > 4096)
            || options.timeout.is_zero()
            || options.timeout > Duration::from_secs(86400)
        {
            return Err(Error::InvalidLogCollectOptions);
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(options.timeout)
            .ok_or(Error::InvalidLogCollectOptions)?;
        let mut cursor = options.cursor;
        let mut history: Vec<String> = Vec::new();
        let mut pages = Vec::new();
        let mut frames = 0usize;
        let mut bytes = 0usize;
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::ProcessLogCollectTimeout);
            }
            history.push(cursor.as_deref().unwrap_or("").to_owned());
            let remaining = options
                .max_frames
                .checked_sub(frames)
                .ok_or(Error::ProcessLogCollectLimitExceeded)?;
            let limit = usize::from(options.page_limit).min(remaining) as u16;
            let request = self.get_process_logs_inner(
                process_id,
                ProcessLogOptions {
                    cursor: cursor.take(),
                    limit,
                },
                request_timeout,
            );
            let page = before_collect_deadline(deadline, request).await??;
            // Defer both overflow and budget errors until after the clock check:
            // synchronous accounting can finish at or after the deadline.
            let totals = (|| {
                let next_frames = frames.checked_add(page.frames.len())?;
                let next_bytes = page
                    .frames
                    .iter()
                    .try_fold(bytes, |total, frame| total.checked_add(frame.data.len()))?;
                Some((next_frames, next_bytes))
            })();
            if accounting_clock() >= deadline {
                return Err(Error::ProcessLogCollectTimeout);
            }
            let (next_frames, next_bytes) = totals.ok_or(Error::ProcessLogCollectLimitExceeded)?;
            if next_frames > options.max_frames || next_bytes > options.max_decoded_bytes {
                return Err(Error::ProcessLogCollectLimitExceeded);
            }
            frames = next_frames;
            bytes = next_bytes;
            let stop = if page.eof {
                Some(ProcessLogCollectStop::Eof)
            } else if page.next_cursor.is_empty() {
                Some(ProcessLogCollectStop::EmptyCursor)
            } else if history.iter().any(|c| c == &page.next_cursor) {
                Some(ProcessLogCollectStop::CursorCycle)
            } else if page.frames.is_empty() {
                Some(ProcessLogCollectStop::EmptyPage)
            } else if page.next_cursor.len() > 4096 {
                Some(ProcessLogCollectStop::CursorTooLong)
            } else if pages.len() + 1 == options.max_pages {
                Some(ProcessLogCollectStop::PageBudget)
            } else if frames == options.max_frames {
                Some(ProcessLogCollectStop::FrameBudget)
            } else if bytes == options.max_decoded_bytes {
                Some(ProcessLogCollectStop::ByteBudget)
            } else {
                None
            };
            if stop.is_none() {
                cursor = Some(page.next_cursor.clone());
            }
            pages.push(page);
            if let Some(stop) = stop {
                return Ok(CollectedProcessLogs { pages, stop });
            }
        }
    }
}

pub(super) async fn before_collect_deadline<T>(
    deadline: tokio::time::Instant,
    future: impl std::future::Future<Output = T>,
) -> Result<T, Error> {
    if tokio::time::Instant::now() >= deadline {
        return Err(Error::ProcessLogCollectTimeout);
    }
    let result = tokio::time::timeout_at(deadline, future).await;
    if tokio::time::Instant::now() >= deadline {
        return Err(Error::ProcessLogCollectTimeout);
    }
    result.map_err(|_| Error::ProcessLogCollectTimeout)
}

/// Overall bounded execution options. Initial log cursor must be absent.
pub struct ExecuteProcessOptions {
    pub timeout: Duration,
    pub wait: WaitProcessOptions,
    pub logs: CollectProcessLogsOptions,
}
impl Default for ExecuteProcessOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(120),
            wait: WaitProcessOptions::default(),
            logs: CollectProcessLogsOptions::default(),
        }
    }
}
impl fmt::Debug for ExecuteProcessOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExecuteProcessOptions([REDACTED])")
    }
}
/// Stage at which execution failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessExecutionPhase {
    Preflight,
    Start,
    Wait,
    Logs,
}
/// Terminal status and bounded pages, not proof of complete output.
pub struct ProcessExecutionResult {
    status: ProcessStatus,
    logs: CollectedProcessLogs,
}
impl fmt::Debug for ProcessExecutionResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProcessExecutionResult([REDACTED])")
    }
}
impl ProcessExecutionResult {
    #[cfg(test)]
    pub(crate) fn projection_test_fixture(id: &str) -> Self {
        Self {
            status: ProcessStatus {
                id: id.to_owned(),
                state: ProcessStartState::Terminal,
                completion: None,
            },
            logs: CollectedProcessLogs {
                pages: Vec::new(),
                stop: ProcessLogCollectStop::Eof,
            },
        }
    }

    pub(crate) fn projection_timeout(self) -> ProcessExecutionError {
        ProcessExecutionError {
            phase: ProcessExecutionPhase::Logs,
            error: Error::ProcessExecutionTimeout,
            id: Some(self.status.process_id().to_owned()),
            status: Some(self.status),
        }
    }

    /// Terminal status; its ID is sensitive.
    pub fn status(&self) -> &ProcessStatus {
        &self.status
    }
    /// Whole pages and collector stop; their contents are sensitive.
    pub fn logs(&self) -> &CollectedProcessLogs {
        &self.logs
    }
}
/// Safe failure, with intentionally accessible sensitive recovery metadata.
pub struct ProcessExecutionError {
    phase: ProcessExecutionPhase,
    error: Error,
    id: Option<String>,
    status: Option<ProcessStatus>,
}
impl ProcessExecutionError {
    pub(crate) fn start_timeout() -> Self {
        Self {
            phase: ProcessExecutionPhase::Start,
            error: Error::ProcessExecutionTimeout,
            id: None,
            status: None,
        }
    }

    pub(crate) fn preflight(error: Error) -> Self {
        Self {
            phase: ProcessExecutionPhase::Preflight,
            error,
            id: None,
            status: None,
        }
    }

    /// Failure phase.
    pub fn phase(&self) -> ProcessExecutionPhase {
        self.phase
    }
    /// Sanitized underlying error.
    pub fn error(&self) -> &Error {
        &self.error
    }
    /// Sensitive acknowledged process ID; never log.
    pub fn process_id(&self) -> Option<&str> {
        self.id.as_deref()
    }
    /// Terminal status if waiting completed; contains a sensitive ID.
    pub fn status(&self) -> Option<&ProcessStatus> {
        self.status.as_ref()
    }
}
impl fmt::Debug for ProcessExecutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessExecutionError")
            .field("phase", &self.phase)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}
impl fmt::Display for ProcessExecutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "process execution {:?}: {}", self.phase, self.error)
    }
}
impl std::error::Error for ProcessExecutionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
fn execution_preflight(
    command: &ProcessCommand,
    options: &ExecuteProcessOptions,
) -> Result<tokio::time::Instant, Error> {
    if matches!(command, ProcessCommand::Argv(args) if args.is_empty()) {
        return Err(Error::InvalidProcessCommand);
    }
    execution_options_preflight(options)
}

pub(crate) fn execution_options_preflight(
    options: &ExecuteProcessOptions,
) -> Result<tokio::time::Instant, Error> {
    let now = tokio::time::Instant::now();
    if !(Duration::from_millis(1)..=Duration::from_secs(86400)).contains(&options.wait.timeout)
        || !(Duration::from_millis(200)..=Duration::from_secs(60))
            .contains(&options.wait.poll_interval)
        || now.checked_add(options.wait.timeout).is_none()
    {
        return Err(Error::InvalidWaitOptions);
    }
    let l = &options.logs;
    if !(1..=256).contains(&l.page_limit)
        || !(1..=16).contains(&l.max_pages)
        || !(1..=4096).contains(&l.max_frames)
        || !(1..=1_048_576).contains(&l.max_decoded_bytes)
        || l.cursor.is_some()
        || l.timeout.is_zero()
        || l.timeout > Duration::from_secs(86400)
        || now.checked_add(l.timeout).is_none()
    {
        return Err(Error::InvalidLogCollectOptions);
    }
    if !(Duration::from_millis(1)..=Duration::from_secs(86400)).contains(&options.timeout) {
        return Err(Error::InvalidWaitOptions);
    }
    tokio::time::Instant::now()
        .checked_add(options.timeout)
        .ok_or(Error::InvalidWaitOptions)
}
impl PreparedToolbox {
    /// Start once, wait for terminal status, and collect bounded raw log pages.
    ///
    /// This is not Python run parity: no inline logs, retries, text aggregation or
    /// server execution deadline. Local timeouts are errors and never kill work.
    /// Cancellation or a lost start acknowledgement may leave a process running
    /// with no known ID and ongoing costs; no replay, cleanup or recovery occurs.
    /// Retention can expire or truncate logs; EOF is not proof of complete history.
    /// The endpoint must be trusted (HTTP only on trusted networks); live grant
    /// sufficiency is unverified and 403 is authoritative. IDs, commands, cursors,
    /// channels and output are sensitive. Timers and synchronous parsing are
    /// cooperative rather than hard real-time.
    pub async fn execute_process(
        &self,
        command: ProcessCommand,
        options: ExecuteProcessOptions,
    ) -> Result<ProcessExecutionResult, ProcessExecutionError> {
        self.execute_process_inner(
            command,
            options,
            |_: tokio::time::Instant| tokio::time::Instant::now(),
            #[cfg(test)]
            None,
        )
        .await
    }

    async fn execute_process_inner(
        &self,
        command: ProcessCommand,
        options: ExecuteProcessOptions,
        clock: impl FnMut(tokio::time::Instant) -> tokio::time::Instant,
        #[cfg(test)] sleep_observer: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<ProcessExecutionResult, ProcessExecutionError> {
        self.execute_process_options_inner(
            command,
            ProcessLaunchOptions::default(),
            options,
            clock,
            #[cfg(test)]
            sleep_observer,
        )
        .await
    }

    /// Start with explicit remote cwd/environment, then wait and collect logs.
    ///
    /// None omits a field; empty values are forwarded. Env supplies overrides,
    /// not a sanitized environment. Inputs are sensitive and potentially dangerous;
    /// large inputs can require large serialization allocations. Trust the endpoint
    /// (HTTP only on trusted networks). Cancellation, timeout or lost acknowledgement
    /// can leave remote work and costs, without a known ID. No cleanup is performed.
    /// Retention can truncate or expire output; EOF does not guarantee complete logs.
    /// See [`Self::execute_process`] for the remaining behavior and limitations.
    ///
    /// ```no_run
    /// # use rusty_daytona::{PreparedToolbox, ProcessCommand, ProcessLaunchOptions, ExecuteProcessOptions};
    /// # async fn example(toolbox: &PreparedToolbox) -> Result<(), Box<dyn std::error::Error>> {
    /// let result = toolbox.execute_process_with_options(
    ///     ProcessCommand::Shell("echo hello".into()),
    ///     ProcessLaunchOptions { cwd: None, env: Some(Default::default()) },
    ///     ExecuteProcessOptions::default(),
    /// ).await?;
    /// # let _ = result;
    /// # Ok(()) }
    /// ```
    pub async fn execute_process_with_options(
        &self,
        command: ProcessCommand,
        launch: ProcessLaunchOptions,
        execution: ExecuteProcessOptions,
    ) -> Result<ProcessExecutionResult, ProcessExecutionError> {
        self.execute_process_options_inner(
            command,
            launch,
            execution,
            |_: tokio::time::Instant| tokio::time::Instant::now(),
            #[cfg(test)]
            None,
        )
        .await
    }

    /// Start with a relative server timeout, then wait and collect bounded logs.
    ///
    /// Zero omits it; positive durations round up to whole milliseconds, up to
    /// 2,147,483,647 ms inclusive. The server intends to stop the process tree,
    /// but enforcement, start timing, termination and cost cessation are unverified.
    /// Local overall (default 120s), wait (60s), and log (30s) budgets remain
    /// independent; local expiry or cancellation may leave work alive and costly.
    /// Keep endpoint, credentials, commands, IDs, cursors and output secret.
    ///
    /// ```no_run
    /// # use rusty_daytona::{PreparedToolbox, ProcessCommand, ProcessLaunchOptions, ExecuteProcessOptions};
    /// # use std::time::Duration;
    /// # async fn example(t: &PreparedToolbox) -> Result<(), Box<dyn std::error::Error>> {
    /// let mut local = ExecuteProcessOptions::default();
    /// local.timeout = Duration::from_secs(90);
    /// let result = t.execute_process_with_deadline(ProcessCommand::Shell("echo hello".into()),
    ///     ProcessLaunchOptions::default(), Duration::from_secs(10), local).await?;
    /// # let _ = result; Ok(()) }
    /// ```
    pub async fn execute_process_with_deadline(
        &self,
        command: ProcessCommand,
        launch: ProcessLaunchOptions,
        execution_timeout: Duration,
        execution: ExecuteProcessOptions,
    ) -> Result<ProcessExecutionResult, ProcessExecutionError> {
        let preflight = || -> Result<Option<u32>, Error> {
            validate_command(&command)?;
            process_timeout_millis(execution_timeout)
        };
        let timeout_ms = preflight().map_err(|error| ProcessExecutionError {
            phase: ProcessExecutionPhase::Preflight,
            error,
            id: None,
            status: None,
        })?;
        self.execute_process_body_inner(
            command,
            launch,
            execution,
            timeout_ms,
            |_: tokio::time::Instant| tokio::time::Instant::now(),
            #[cfg(test)]
            None,
        )
        .await
    }

    async fn execute_process_options_inner(
        &self,
        command: ProcessCommand,
        launch: ProcessLaunchOptions,
        options: ExecuteProcessOptions,
        clock: impl FnMut(tokio::time::Instant) -> tokio::time::Instant,
        #[cfg(test)] sleep_observer: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<ProcessExecutionResult, ProcessExecutionError> {
        self.execute_process_body_inner(
            command,
            launch,
            options,
            None,
            clock,
            #[cfg(test)]
            sleep_observer,
        )
        .await
    }

    async fn execute_process_body_inner(
        &self,
        command: ProcessCommand,
        launch: ProcessLaunchOptions,
        options: ExecuteProcessOptions,
        timeout_ms: Option<u32>,
        clock: impl FnMut(tokio::time::Instant) -> tokio::time::Instant,
        #[cfg(test)] sleep_observer: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<ProcessExecutionResult, ProcessExecutionError> {
        let deadline =
            execution_preflight(&command, &options).map_err(ProcessExecutionError::preflight)?;
        self.execute_prepared_inner(
            options,
            deadline,
            || self.request_process_start_body_inner(command, launch, TIMEOUT, timeout_ms),
            clock,
            #[cfg(test)]
            sleep_observer,
        )
        .await
    }

    pub(crate) async fn execute_prepared_inner<F, Fut>(
        &self,
        options: ExecuteProcessOptions,
        deadline: tokio::time::Instant,
        start: F,
        clock: impl FnMut(tokio::time::Instant) -> tokio::time::Instant,
        #[cfg(test)] sleep_observer: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<ProcessExecutionResult, ProcessExecutionError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<ProcessStartAccepted, Error>>,
    {
        self.execute_prepared_kind_inner(
            options,
            deadline,
            start,
            "exec",
            clock,
            #[cfg(test)]
            sleep_observer,
        )
        .await
    }

    // Keep the existing wrapper and its injected test clock/observer unchanged.
    // The extra argument is deliberately limited to the expected wire kind.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_prepared_kind_inner<F, Fut>(
        &self,
        options: ExecuteProcessOptions,
        deadline: tokio::time::Instant,
        start: F,
        expected_kind: &str,
        mut clock: impl FnMut(tokio::time::Instant) -> tokio::time::Instant,
        #[cfg(test)] sleep_observer: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> Result<ProcessExecutionResult, ProcessExecutionError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<ProcessStartAccepted, Error>>,
    {
        let wrap = |phase, error, id, status| ProcessExecutionError {
            phase,
            error,
            id,
            status,
        };
        let mut id = None;
        let mut status = None;
        if clock(deadline) >= deadline {
            return Err(wrap(
                ProcessExecutionPhase::Start,
                Error::ProcessExecutionTimeout,
                id,
                status,
            ));
        }
        let start = tokio::time::timeout_at(deadline, start()).await;
        if let Ok(Ok(ref ack)) = start {
            id = Some(ack.process_id().to_owned());
        }
        if clock(deadline) >= deadline {
            return Err(wrap(
                ProcessExecutionPhase::Start,
                Error::ProcessExecutionTimeout,
                id,
                status,
            ));
        }
        match start {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(wrap(ProcessExecutionPhase::Start, e, id, status)),
            Err(_) => {
                return Err(wrap(
                    ProcessExecutionPhase::Start,
                    Error::ProcessExecutionTimeout,
                    id,
                    status,
                ))
            }
        }
        let process_id = id.as_deref().expect("successful start has an ID");
        if clock(deadline) >= deadline {
            return Err(wrap(
                ProcessExecutionPhase::Wait,
                Error::ProcessExecutionTimeout,
                id,
                status,
            ));
        }
        let wait = tokio::time::timeout_at(
            deadline,
            self.wait_process_completion_kind_inner(
                process_id,
                options.wait,
                expected_kind,
                #[cfg(test)]
                sleep_observer,
            ),
        )
        .await;
        let wait_error = match wait {
            Ok(Ok(s)) => {
                status = Some(s);
                None
            }
            Ok(Err(e)) => Some(e),
            Err(_) => Some(Error::ProcessExecutionTimeout),
        };
        if clock(deadline) >= deadline {
            return Err(wrap(
                ProcessExecutionPhase::Wait,
                Error::ProcessExecutionTimeout,
                id,
                status,
            ));
        }
        if let Some(e) = wait_error {
            return Err(wrap(ProcessExecutionPhase::Wait, e, id, status));
        }
        if clock(deadline) >= deadline {
            return Err(wrap(
                ProcessExecutionPhase::Logs,
                Error::ProcessExecutionTimeout,
                id,
                status,
            ));
        }
        let logs = tokio::time::timeout_at(
            deadline,
            self.collect_process_logs(id.as_deref().expect("known ID"), options.logs),
        )
        .await;
        if clock(deadline) >= deadline {
            return Err(wrap(
                ProcessExecutionPhase::Logs,
                Error::ProcessExecutionTimeout,
                id,
                status,
            ));
        }
        let logs = match logs {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => return Err(wrap(ProcessExecutionPhase::Logs, e, id, status)),
            Err(_) => {
                return Err(wrap(
                    ProcessExecutionPhase::Logs,
                    Error::ProcessExecutionTimeout,
                    id,
                    status,
                ))
            }
        };
        let result = ProcessExecutionResult {
            status: status.expect("terminal status"),
            logs,
        };
        if clock(deadline) >= deadline {
            return Err(wrap(
                ProcessExecutionPhase::Logs,
                Error::ProcessExecutionTimeout,
                id,
                Some(result.status),
            ));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod execution_tests {
    use super::*;
    use serde_json::{json, Value};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    fn dto(id: &str, state: &str) -> Value {
        json!({"id":id,"kind":"exec","cwd":"/","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-01-01T00:00:00Z","truncatedHead":false,"exitCode":7,"reason":"signaled","signal":"secret-signal"})
    }
    async fn server(
        replies: Vec<(u16, Value)>,
    ) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for (status, body) in replies {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0; 4096];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        let len = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|s| s.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + len {
                            break;
                        }
                    }
                }
                requests.push(String::from_utf8(buf).unwrap());
                let body = body.to_string();
                socket.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            }
            requests
        });
        (
            PreparedToolbox {
                endpoint,
                token: "token-secret".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
            },
            task,
        )
    }
    fn page(next: &str, eof: bool) -> Value {
        json!({"frames":[{"cursor":"frame-secret","channel":"channel-secret","timestamp":0,"data":"AP8="}],"nextCursor":next,"truncatedHead":true,"firstAvailableCursor":"first-secret","eof":eof})
    }
    #[tokio::test]
    async fn ordered_composition_and_redaction() {
        let (p, task) = server(vec![
            (200, dto("id/secret", "terminal")),
            (200, dto("id/secret", "terminal")),
            (200, page("next-secret", false)),
            (200, page("", true)),
        ])
        .await;
        let result = p
            .execute_process(
                ProcessCommand::Shell("command-secret".into()),
                ExecuteProcessOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(result.status().completion().unwrap().exit_code, Some(7));
        assert_eq!(
            result.status().completion().unwrap().reason,
            Some(ProcessTerminalReason::Signaled)
        );
        assert_eq!(result.logs().stop(), ProcessLogCollectStop::Eof);
        assert_eq!(result.logs().pages()[1].frames()[0].data(), &[0, 255]);
        assert!(result.logs().pages()[0].truncated_head());
        let requests = task.await.unwrap();
        assert!(requests[0].starts_with("POST /prefix/processes HTTP/1.1"));
        assert!(requests[0].contains("\"shellCommand\":\"command-secret\""));
        let (_, body) = requests[0].split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(body).unwrap(),
            json!({"kind":"exec","shellCommand":"command-secret","stdin":"closed","keepLogs":"on_exit_ttl"})
        );
        assert!(requests[1].starts_with("GET /prefix/processes/id%2Fsecret HTTP/1.1"));
        assert!(requests[2].starts_with(
            "GET /prefix/processes/id%2Fsecret/logs?encoding=base64&limit=128 HTTP/1.1"
        ));
        assert!(requests[3].contains("cursor=next-secret"));
        assert!(requests.iter().all(|r| r
            .to_ascii_lowercase()
            .contains("authorization: bearer token-secret")));
        let debug = format!("{result:?}");
        for secret in [
            "id/secret",
            "token-secret",
            "command-secret",
            "frame-secret",
            "channel-secret",
            "next-secret",
            "first-secret",
        ] {
            assert!(!debug.contains(secret));
        }
    }
    #[tokio::test]
    async fn preflight_precedence_and_bounds() {
        let mut o = ExecuteProcessOptions::default();
        o.wait.timeout = Duration::ZERO;
        o.logs.max_pages = 0;
        o.timeout = Duration::ZERO;
        assert_eq!(
            execution_preflight(&ProcessCommand::Argv(vec![]), &o).unwrap_err(),
            Error::InvalidProcessCommand
        );
        assert_eq!(
            execution_preflight(&ProcessCommand::Shell(String::new()), &o).unwrap_err(),
            Error::InvalidWaitOptions
        );
        o.wait = WaitProcessOptions::default();
        assert_eq!(
            execution_preflight(&ProcessCommand::Shell(String::new()), &o).unwrap_err(),
            Error::InvalidLogCollectOptions
        );
        o.logs = CollectProcessLogsOptions::default();
        assert_eq!(
            execution_preflight(&ProcessCommand::Shell(String::new()), &o).unwrap_err(),
            Error::InvalidWaitOptions
        );
        o.timeout = Duration::from_secs(120);
        for cursor in ["", "secret", &"x".repeat(4097)] {
            o.logs.cursor = Some(cursor.into());
            assert_eq!(
                execution_preflight(&ProcessCommand::Shell(String::new()), &o).unwrap_err(),
                Error::InvalidLogCollectOptions
            );
        }
        o.logs.cursor = None;
        for n in [0, 17, usize::MAX] {
            o.logs.max_pages = n;
            assert_eq!(
                execution_preflight(&ProcessCommand::Shell(String::new()), &o).unwrap_err(),
                Error::InvalidLogCollectOptions
            );
        }
        o.logs.max_pages = 16;
        o.logs.max_frames = 4096;
        o.logs.max_decoded_bytes = 1_048_576;
        o.logs.page_limit = 256;
        o.logs.timeout = Duration::from_secs(86400);
        o.wait.timeout = Duration::from_secs(86400);
        o.wait.poll_interval = Duration::from_secs(60);
        o.timeout = Duration::from_secs(86400);
        assert!(execution_preflight(&ProcessCommand::Argv(vec![String::new()]), &o).is_ok());
        o.logs.timeout = Duration::MAX;
        assert_eq!(
            execution_preflight(&ProcessCommand::Shell(String::new()), &o).unwrap_err(),
            Error::InvalidLogCollectOptions
        );
    }
    #[tokio::test]
    async fn failures_preserve_known_metadata() {
        for phase in [
            ProcessExecutionPhase::Start,
            ProcessExecutionPhase::Wait,
            ProcessExecutionPhase::Logs,
        ] {
            let mut replies = Vec::new();
            if phase != ProcessExecutionPhase::Start {
                replies.push((200, dto("id-secret", "running")));
            }
            if phase == ProcessExecutionPhase::Logs {
                replies.push((200, dto("id-secret", "terminal")));
            }
            replies.push((403, json!({"message":"body-secret"})));
            let (p, t) = server(replies).await;
            let error = p
                .execute_process(
                    ProcessCommand::Shell("command-secret".into()),
                    ExecuteProcessOptions::default(),
                )
                .await
                .unwrap_err();
            assert_eq!(error.phase(), phase);
            assert_eq!(error.error(), &Error::HttpStatus { status: 403 });
            assert_eq!(
                error.process_id(),
                if phase == ProcessExecutionPhase::Start {
                    None
                } else {
                    Some("id-secret")
                }
            );
            assert_eq!(
                error.status().is_some(),
                phase == ProcessExecutionPhase::Logs
            );
            let text = format!(
                "{error:?} {error} {}",
                std::error::Error::source(&error).unwrap()
            );
            for s in ["id-secret", "token-secret", "command-secret", "body-secret"] {
                assert!(!text.contains(s));
            }
            assert_eq!(
                t.await.unwrap().len(),
                match phase {
                    ProcessExecutionPhase::Start => 1,
                    ProcessExecutionPhase::Wait => 2,
                    _ => 3,
                }
            );
        }
    }
    #[tokio::test]
    async fn helper_preflight_never_connects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = PreparedToolbox {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            token: "token-secret".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        };
        let mut cases: Vec<(ProcessCommand, ExecuteProcessOptions, Error)> = Vec::new();
        cases.push((
            ProcessCommand::Argv(vec![]),
            ExecuteProcessOptions::default(),
            Error::InvalidProcessCommand,
        ));
        for d in [
            Duration::ZERO,
            Duration::from_micros(999),
            Duration::from_secs(86401),
            Duration::MAX,
        ] {
            let mut o = ExecuteProcessOptions::default();
            o.wait.timeout = d;
            cases.push((
                ProcessCommand::Shell(String::new()),
                o,
                Error::InvalidWaitOptions,
            ));
        }
        for d in [
            Duration::ZERO,
            Duration::from_millis(199),
            Duration::from_secs(61),
            Duration::MAX,
        ] {
            let mut o = ExecuteProcessOptions::default();
            o.wait.poll_interval = d;
            cases.push((
                ProcessCommand::Shell(String::new()),
                o,
                Error::InvalidWaitOptions,
            ));
        }
        for d in [
            Duration::ZERO,
            Duration::from_micros(999),
            Duration::from_secs(86401),
            Duration::MAX,
        ] {
            let o = ExecuteProcessOptions {
                timeout: d,
                ..ExecuteProcessOptions::default()
            };
            cases.push((
                ProcessCommand::Shell(String::new()),
                o,
                Error::InvalidWaitOptions,
            ));
        }
        for d in [Duration::ZERO, Duration::from_secs(86401), Duration::MAX] {
            let mut o = ExecuteProcessOptions::default();
            o.logs.timeout = d;
            cases.push((
                ProcessCommand::Shell(String::new()),
                o,
                Error::InvalidLogCollectOptions,
            ));
        }
        for n in [0, 257, u16::MAX] {
            let mut o = ExecuteProcessOptions::default();
            o.logs.page_limit = n;
            cases.push((
                ProcessCommand::Shell(String::new()),
                o,
                Error::InvalidLogCollectOptions,
            ));
        }
        for n in [0, 17, usize::MAX] {
            let mut o = ExecuteProcessOptions::default();
            o.logs.max_pages = n;
            cases.push((
                ProcessCommand::Shell(String::new()),
                o,
                Error::InvalidLogCollectOptions,
            ));
        }
        for n in [0, 4097, usize::MAX] {
            let mut o = ExecuteProcessOptions::default();
            o.logs.max_frames = n;
            cases.push((
                ProcessCommand::Shell(String::new()),
                o,
                Error::InvalidLogCollectOptions,
            ));
        }
        for n in [0, 1_048_577, usize::MAX] {
            let mut o = ExecuteProcessOptions::default();
            o.logs.max_decoded_bytes = n;
            cases.push((
                ProcessCommand::Shell(String::new()),
                o,
                Error::InvalidLogCollectOptions,
            ));
        }
        for cursor in ["".to_owned(), "secret".to_owned(), "☃".repeat(1366)] {
            let mut o = ExecuteProcessOptions::default();
            o.logs.cursor = Some(cursor);
            cases.push((
                ProcessCommand::Shell(String::new()),
                o,
                Error::InvalidLogCollectOptions,
            ));
        }
        for (command, options, expected) in cases {
            let e = p.execute_process(command, options).await.unwrap_err();
            assert_eq!(e.phase(), ProcessExecutionPhase::Preflight);
            assert_eq!(e.error(), &expected);
            assert_eq!(e.process_id(), None);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn malformed_and_id_mismatch_fail_without_followup() {
        for (ack, status, phase, expected, known) in [
            (
                json!({"id":"id-secret"}),
                None,
                ProcessExecutionPhase::Start,
                Error::InvalidResponse,
                None,
            ),
            (
                dto("..", "running"),
                None,
                ProcessExecutionPhase::Wait,
                Error::InvalidProcessId,
                Some(".."),
            ),
            (
                dto("id-secret", "running"),
                Some(dto("other-secret", "terminal")),
                ProcessExecutionPhase::Wait,
                Error::InvalidResponse,
                Some("id-secret"),
            ),
            (
                dto("id-secret", "running"),
                Some(json!({"secret":"bad"})),
                ProcessExecutionPhase::Wait,
                Error::InvalidResponse,
                Some("id-secret"),
            ),
        ] {
            let mut replies = vec![(200, ack)];
            if let Some(s) = status {
                replies.push((200, s));
            }
            let count = replies.len();
            let (p, t) = server(replies).await;
            let e = p
                .execute_process(
                    ProcessCommand::Shell("cmd".into()),
                    ExecuteProcessOptions::default(),
                )
                .await
                .unwrap_err();
            assert_eq!(e.phase(), phase);
            assert_eq!(e.error(), &expected);
            assert_eq!(e.process_id(), known);
            assert!(e.status().is_none());
            assert_eq!(t.await.unwrap().len(), count);
        }
    }
    #[tokio::test]
    async fn status_errors_and_late_log_error_propagate() {
        for status in [401, 403, 404, 409, 500, 503] {
            for log_phase in [false, true] {
                let mut replies = vec![(200, dto("id-secret", "running"))];
                if log_phase {
                    replies.push((200, dto("id-secret", "terminal")));
                }
                replies.push((status, json!({"secret":"body-secret"})));
                let count = replies.len();
                let (p, t) = server(replies).await;
                let e = p
                    .execute_process(
                        ProcessCommand::Shell("cmd".into()),
                        ExecuteProcessOptions::default(),
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    e.phase(),
                    if log_phase {
                        ProcessExecutionPhase::Logs
                    } else {
                        ProcessExecutionPhase::Wait
                    }
                );
                assert_eq!(e.error(), &Error::HttpStatus { status });
                assert_eq!(e.process_id(), Some("id-secret"));
                assert_eq!(e.status().is_some(), log_phase);
                assert_eq!(t.await.unwrap().len(), count);
            }
        }
        let (p, t) = server(vec![
            (200, dto("id-secret", "running")),
            (200, dto("id-secret", "terminal")),
            (200, page("next", false)),
            (200, json!({"malformed":"secret"})),
        ])
        .await;
        let e = p
            .execute_process(
                ProcessCommand::Shell("cmd".into()),
                ExecuteProcessOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(e.phase(), ProcessExecutionPhase::Logs);
        assert_eq!(e.error(), &Error::InvalidResponse);
        assert!(e.status().is_some());
        assert_eq!(t.await.unwrap().len(), 4);
    }
    #[tokio::test]
    async fn collector_budget_and_terminal_metadata_preserved() {
        for (reason, expected) in [
            ("exited", Some(ProcessTerminalReason::Exited)),
            ("signaled", Some(ProcessTerminalReason::Signaled)),
            ("timed_out", Some(ProcessTerminalReason::TimedOut)),
            ("future-secret", Some(ProcessTerminalReason::Unknown)),
        ] {
            let mut terminal = dto("id-secret", "terminal");
            terminal["reason"] = json!(reason);
            let (p, t) = server(vec![
                (200, dto("id-secret", "terminal")),
                (200, terminal),
                (200, page("resume-secret", false)),
            ])
            .await;
            let mut o = ExecuteProcessOptions::default();
            o.logs.max_pages = 1;
            let r = p
                .execute_process(ProcessCommand::Shell("cmd".into()), o)
                .await
                .unwrap();
            assert_eq!(r.status().completion().unwrap().reason, expected);
            assert_eq!(r.logs().stop(), ProcessLogCollectStop::PageBudget);
            assert_eq!(r.logs().resume_cursor(), Some("resume-secret"));
            assert!(r.logs().pages()[0].truncated_head());
            assert_eq!(t.await.unwrap().len(), 3);
        }
        for budget in [0, 1] {
            let (p, t) = server(vec![
                (200, dto("id-secret", "running")),
                (200, dto("id-secret", "terminal")),
                (200, page("resume", false)),
            ])
            .await;
            let mut o = ExecuteProcessOptions::default();
            if budget == 0 {
                o.logs.max_frames = 1;
            } else {
                o.logs.max_decoded_bytes = 2;
            }
            let r = p
                .execute_process(ProcessCommand::Shell("cmd".into()), o)
                .await
                .unwrap();
            assert_eq!(
                r.logs().stop(),
                if budget == 0 {
                    ProcessLogCollectStop::FrameBudget
                } else {
                    ProcessLogCollectStop::ByteBudget
                }
            );
            assert_eq!(r.logs().resume_cursor(), Some("resume"));
            assert_eq!(t.await.unwrap().len(), 3);
        }
    }
    #[tokio::test]
    async fn repeated_nonterminal_poll_then_terminal() {
        let (p, t) = server(vec![
            (200, dto("id-secret", "terminal")),
            (200, dto("id-secret", "running")),
            (200, dto("id-secret", "future")),
            (200, dto("id-secret", "terminal")),
            (200, page("", true)),
        ])
        .await;
        let mut o = ExecuteProcessOptions::default();
        o.wait.poll_interval = Duration::from_millis(200);
        let r = p
            .execute_process(ProcessCommand::Shell("cmd".into()), o)
            .await
            .unwrap();
        assert_eq!(r.status().state(), ProcessStartState::Terminal);
        assert_eq!(t.await.unwrap().len(), 5);
    }
    async fn stalled_server(
        phase: ProcessExecutionPhase,
        body_stall: bool,
    ) -> (
        PreparedToolbox,
        tokio::sync::oneshot::Receiver<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let target = match phase {
                ProcessExecutionPhase::Start => 0,
                ProcessExecutionPhase::Wait => 1,
                ProcessExecutionPhase::Logs => 2,
                _ => unreachable!(),
            };
            for i in 0..=target {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut buf = [0; 4096];
                loop {
                    let n = socket.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&buf[..n]);
                    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..pos]);
                        let len = headers
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|v| v.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if bytes.len() >= pos + 4 + len {
                            break;
                        }
                    }
                }
                if i == target {
                    if body_stall {
                        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n{").await.unwrap();
                    }
                    tx.send(()).unwrap();
                    let mut byte = [0];
                    let _ = socket.read(&mut byte).await;
                    assert!(
                        tokio::time::timeout(Duration::from_millis(25), listener.accept())
                            .await
                            .is_err()
                    );
                    return;
                }
                let body = if i == 0 {
                    dto("id-secret", "running")
                } else {
                    dto("id-secret", "terminal")
                }
                .to_string();
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            }
        });
        (
            PreparedToolbox {
                endpoint,
                token: "token-secret".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
            },
            rx,
            task,
        )
    }
    #[tokio::test]
    async fn cancellation_of_actual_future_in_each_http_phase() {
        for phase in [
            ProcessExecutionPhase::Start,
            ProcessExecutionPhase::Wait,
            ProcessExecutionPhase::Logs,
        ] {
            for body in [false, true] {
                let (p, observed, server) = stalled_server(phase, body).await;
                let handle = tokio::spawn(async move {
                    p.execute_process(
                        ProcessCommand::Shell("secret".into()),
                        ExecuteProcessOptions::default(),
                    )
                    .await
                });
                tokio::time::timeout(Duration::from_secs(2), observed)
                    .await
                    .unwrap()
                    .unwrap();
                handle.abort();
                assert!(handle.await.unwrap_err().is_cancelled());
                tokio::time::timeout(Duration::from_secs(2), server)
                    .await
                    .unwrap()
                    .unwrap();
            }
        }
    }
    #[tokio::test]
    async fn deadline_covers_headers_and_bodies_all_phases() {
        for phase in [
            ProcessExecutionPhase::Start,
            ProcessExecutionPhase::Wait,
            ProcessExecutionPhase::Logs,
        ] {
            for body in [false, true] {
                let (p, observed, server) = stalled_server(phase, body).await;
                let o = ExecuteProcessOptions {
                    timeout: Duration::from_millis(150),
                    ..ExecuteProcessOptions::default()
                };
                let handle = tokio::spawn(async move {
                    p.execute_process(ProcessCommand::Shell("secret".into()), o)
                        .await
                });
                tokio::time::timeout(Duration::from_secs(2), observed)
                    .await
                    .unwrap()
                    .unwrap();
                let e = tokio::time::timeout(Duration::from_secs(2), handle)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_err();
                assert_eq!(e.phase(), phase);
                assert_eq!(e.error(), &Error::ProcessExecutionTimeout);
                assert_eq!(
                    e.process_id(),
                    if phase == ProcessExecutionPhase::Start {
                        None
                    } else {
                        Some("id-secret")
                    }
                );
                assert_eq!(e.status().is_some(), phase == ProcessExecutionPhase::Logs);
                tokio::time::timeout(Duration::from_secs(2), server)
                    .await
                    .unwrap()
                    .unwrap();
            }
        }
    }
    #[tokio::test]
    async fn wait_and_collector_phase_budgets_precede_overall() {
        for phase in [ProcessExecutionPhase::Wait, ProcessExecutionPhase::Logs] {
            let (p, observed, server) = stalled_server(phase, false).await;
            let mut o = ExecuteProcessOptions::default();
            if phase == ProcessExecutionPhase::Wait {
                o.wait.timeout = Duration::from_millis(50);
            } else {
                o.logs.timeout = Duration::from_millis(50);
            }
            let handle = tokio::spawn(async move {
                p.execute_process(ProcessCommand::Shell("secret".into()), o)
                    .await
            });
            tokio::time::timeout(Duration::from_secs(2), observed)
                .await
                .unwrap()
                .unwrap();
            let e = tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(e.phase(), phase);
            assert_eq!(
                e.error(),
                if phase == ProcessExecutionPhase::Wait {
                    &Error::ProcessWaitTimeout
                } else {
                    &Error::ProcessLogCollectTimeout
                }
            );
            tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        }
    }
    #[tokio::test]
    async fn cancel_during_wait_sleep_stops_polling() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut chunk = [0; 4096];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let h = String::from_utf8_lossy(&bytes[..pos]);
                        let len = h
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|s| s.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if bytes.len() >= pos + 4 + len {
                            break;
                        }
                    }
                }
                let body = dto("id-secret", "running").to_string();
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            }
            tx.send(()).unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(300), listener.accept())
                    .await
                    .is_err()
            );
        });
        let p = PreparedToolbox {
            endpoint,
            token: "secret".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        };
        let mut o = ExecuteProcessOptions::default();
        o.wait.poll_interval = Duration::from_secs(1);
        let handle = tokio::spawn(async move {
            p.execute_process(ProcessCommand::Shell("secret".into()), o)
                .await
        });
        rx.await.unwrap();
        tokio::task::yield_now().await;
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        task.await.unwrap();
    }
    #[tokio::test]
    async fn unpolled_future_is_inert() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = PreparedToolbox {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            token: "secret".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        };
        let future = p.execute_process(
            ProcessCommand::Shell("secret".into()),
            ExecuteProcessOptions::default(),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
        drop(future);
    }
    #[tokio::test]
    async fn injected_boundary_ties_preserve_completed_metadata() {
        for (boundary, phase, known_id, known_status) in [
            (2, ProcessExecutionPhase::Start, true, false),
            (3, ProcessExecutionPhase::Wait, true, false),
            (4, ProcessExecutionPhase::Wait, true, true),
            (5, ProcessExecutionPhase::Logs, true, true),
            (6, ProcessExecutionPhase::Logs, true, true),
            (7, ProcessExecutionPhase::Logs, true, true),
        ] {
            let count = if boundary <= 3 {
                1
            } else if boundary <= 5 {
                2
            } else {
                3
            };
            let all = vec![
                (200, dto("id-secret", "terminal")),
                (200, dto("id-secret", "terminal")),
                (200, page("", true)),
            ];
            let (p, t) = server(all.into_iter().take(count).collect()).await;
            let mut n = 0;
            let e = p
                .execute_process_inner(
                    ProcessCommand::Shell("secret".into()),
                    ExecuteProcessOptions::default(),
                    |deadline| {
                        n += 1;
                        if n == boundary {
                            deadline
                        } else {
                            deadline - Duration::from_millis(1)
                        }
                    },
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(e.phase(), phase);
            assert_eq!(e.error(), &Error::ProcessExecutionTimeout);
            assert_eq!(e.process_id().is_some(), known_id);
            assert_eq!(e.status().is_some(), known_status);
            assert_eq!(t.await.unwrap().len(), count);
        }
        for (boundary, phase, replies) in [
            (2, ProcessExecutionPhase::Start, vec![(403, json!({}))]),
            (
                4,
                ProcessExecutionPhase::Wait,
                vec![(200, dto("id-secret", "running")), (403, json!({}))],
            ),
            (
                6,
                ProcessExecutionPhase::Logs,
                vec![
                    (200, dto("id-secret", "running")),
                    (200, dto("id-secret", "terminal")),
                    (403, json!({})),
                ],
            ),
        ] {
            let count = replies.len();
            let (p, t) = server(replies).await;
            let mut n = 0;
            let e = p
                .execute_process_inner(
                    ProcessCommand::Shell("secret".into()),
                    ExecuteProcessOptions::default(),
                    |deadline| {
                        n += 1;
                        if n == boundary {
                            deadline
                        } else {
                            deadline - Duration::from_millis(1)
                        }
                    },
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(e.phase(), phase);
            assert_eq!(e.error(), &Error::ProcessExecutionTimeout);
            assert_eq!(t.await.unwrap().len(), count);
        }
    }
    #[tokio::test]
    async fn actual_future_is_cancelled_after_observed_sleep() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
        let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut chunk = [0; 4096];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&bytes[..pos]);
                        let len = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|s| s.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if bytes.len() >= pos + 4 + len {
                            break;
                        }
                    }
                }
                let body = dto("id-secret", "running").to_string();
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            }
            cancelled_rx.await.unwrap();
            // Exceeds the configured 200ms polling interval after actual cancellation.
            assert!(
                tokio::time::timeout(Duration::from_millis(400), listener.accept())
                    .await
                    .is_err()
            );
        });
        let p = PreparedToolbox {
            endpoint,
            token: "secret".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut options = ExecuteProcessOptions::default();
        options.wait.poll_interval = Duration::from_millis(200);
        let handle = tokio::spawn(async move {
            p.execute_process_inner(
                ProcessCommand::Shell("secret".into()),
                options,
                |_| tokio::time::Instant::now(),
                Some(tx),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .unwrap()
            .unwrap();
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        cancelled_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }
    #[tokio::test]
    async fn overall_deadline_expires_during_observed_sleep() {
        let (p, t) = server(vec![
            (200, dto("id-secret", "running")),
            (200, dto("id-secret", "running")),
        ])
        .await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let o = ExecuteProcessOptions {
            timeout: Duration::from_millis(150),
            ..ExecuteProcessOptions::default()
        };
        let handle = tokio::spawn(async move {
            p.execute_process_inner(
                ProcessCommand::Shell("secret".into()),
                o,
                |_| tokio::time::Instant::now(),
                Some(tx),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .unwrap()
            .unwrap();
        let e = handle.await.unwrap().unwrap_err();
        assert_eq!(e.phase(), ProcessExecutionPhase::Wait);
        assert_eq!(e.error(), &Error::ProcessExecutionTimeout);
        assert_eq!(e.process_id(), Some("id-secret"));
        assert_eq!(t.await.unwrap().len(), 2);
    }
    #[tokio::test]
    async fn lower_bounds_fractional_and_absent_completion() {
        let mut o = ExecuteProcessOptions::default();
        o.wait.timeout = Duration::from_millis(1);
        o.wait.poll_interval = Duration::from_millis(200);
        o.timeout = Duration::from_millis(1);
        o.logs.timeout = Duration::from_nanos(1);
        o.logs.page_limit = 1;
        o.logs.max_pages = 1;
        o.logs.max_frames = 1;
        o.logs.max_decoded_bytes = 1;
        assert!(execution_preflight(&ProcessCommand::Argv(vec![String::new()]), &o).is_ok());
        o.wait.timeout = Duration::from_micros(1500);
        o.wait.poll_interval = Duration::from_micros(200_001);
        o.timeout = Duration::from_micros(1001);
        assert!(execution_preflight(&ProcessCommand::Shell(String::new()), &o).is_ok());
        let mut terminal = dto("id-secret", "terminal");
        terminal.as_object_mut().unwrap().remove("exitCode");
        terminal.as_object_mut().unwrap().remove("reason");
        terminal.as_object_mut().unwrap().remove("signal");
        let (p, t) = server(vec![
            (200, dto("id-secret", "terminal")),
            (200, terminal),
            (200, page("", true)),
        ])
        .await;
        let r = p
            .execute_process(
                ProcessCommand::Shell(String::new()),
                ExecuteProcessOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status().completion().unwrap(),
            ProcessCompletion {
                exit_code: None,
                reason: None
            }
        );
        assert_eq!(t.await.unwrap().len(), 3);
    }
    #[tokio::test]
    async fn collector_overshoot_and_connection_error_keep_status() {
        let (p, t) = server(vec![
            (200, dto("id-secret", "running")),
            (200, dto("id-secret", "terminal")),
            (200, page("next", false)),
        ])
        .await;
        let mut o = ExecuteProcessOptions::default();
        o.logs.max_decoded_bytes = 1;
        let e = p
            .execute_process(ProcessCommand::Shell("cmd".into()), o)
            .await
            .unwrap_err();
        assert_eq!(e.phase(), ProcessExecutionPhase::Logs);
        assert_eq!(e.error(), &Error::ProcessLogCollectLimitExceeded);
        assert_eq!(e.process_id(), Some("id-secret"));
        assert!(e.status().is_some());
        assert_eq!(t.await.unwrap().len(), 3);
        let (p, t) = server(vec![
            (200, dto("id-secret", "running")),
            (200, dto("id-secret", "terminal")),
        ])
        .await;
        let e = p
            .execute_process(
                ProcessCommand::Shell("cmd".into()),
                ExecuteProcessOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(e.phase(), ProcessExecutionPhase::Logs);
        assert_eq!(e.error(), &Error::Transport);
        assert!(e.status().is_some());
        assert_eq!(t.await.unwrap().len(), 2);
    }
    #[tokio::test]
    async fn redirects_are_not_followed_at_any_phase() {
        for phase in [
            ProcessExecutionPhase::Start,
            ProcessExecutionPhase::Wait,
            ProcessExecutionPhase::Logs,
        ] {
            let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
            let target = match phase {
                ProcessExecutionPhase::Start => 0,
                ProcessExecutionPhase::Wait => 1,
                _ => 2,
            };
            let task = tokio::spawn(async move {
                for i in 0..=target {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut request = Vec::new();
                    let mut buf = [0; 4096];
                    loop {
                        let n = socket.read(&mut buf).await.unwrap();
                        assert!(n > 0);
                        request.extend_from_slice(&buf[..n]);
                        if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            let h = String::from_utf8_lossy(&request[..pos]);
                            let len = h
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length: ")
                                        .and_then(|v| v.parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if request.len() >= pos + 4 + len {
                                break;
                            }
                        }
                    }
                    if i == target {
                        socket.write_all(format!("HTTP/1.1 302 Found\r\nLocation: http://{}/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",destination.local_addr().unwrap()).as_bytes()).await.unwrap();
                    } else {
                        let body = dto("id-secret", if i == 0 { "running" } else { "terminal" })
                            .to_string();
                        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
                    }
                }
                assert!(
                    tokio::time::timeout(Duration::from_millis(30), destination.accept())
                        .await
                        .is_err()
                );
            });
            let p = PreparedToolbox {
                endpoint,
                token: "token-secret".into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
            };
            let e = p
                .execute_process(
                    ProcessCommand::Shell("secret".into()),
                    ExecuteProcessOptions::default(),
                )
                .await
                .unwrap_err();
            assert_eq!(e.phase(), phase);
            assert_eq!(e.error(), &Error::HttpStatus { status: 302 });
            task.await.unwrap();
        }
    }
    #[tokio::test]
    async fn oversized_log_response_drops_partial_pages() {
        let (p, t) = server(vec![
            (200, dto("id-secret", "running")),
            (200, dto("id-secret", "terminal")),
            (200, page("next", false)),
            (200, json!({"secret":"x".repeat(70_000)})),
        ])
        .await;
        let e = p
            .execute_process(
                ProcessCommand::Shell("cmd".into()),
                ExecuteProcessOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(e.phase(), ProcessExecutionPhase::Logs);
        assert_eq!(e.error(), &Error::ResponseTooLarge);
        assert_eq!(e.process_id(), Some("id-secret"));
        assert!(e.status().is_some());
        assert_eq!(t.await.unwrap().len(), 4);
    }
}

#[cfg(test)]
mod launch_execution_tests {
    use super::*;
    use serde_json::{json, Value};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    #[tokio::test]
    async fn launch_composes_post_wait_logs() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = PreparedToolbox {
            endpoint: format!("http://{}/prefix", l.local_addr().unwrap()),
            token: "token-secret".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        };
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for n in 0..3 {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = Vec::new();
                let mut buf = [0; 4096];
                loop {
                    let count = s.read(&mut buf).await.unwrap();
                    assert!(count > 0);
                    b.extend_from_slice(&buf[..count]);
                    if let Some(pos) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&b[..pos]);
                        let len = head
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|v| v.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if b.len() >= pos + 4 + len {
                            break;
                        }
                    }
                }
                requests.push(String::from_utf8(b).unwrap());
                let response = if n < 2 {json!({"id":"id-secret","kind":"exec","cwd":"/","stdin":"closed","keepLogs":"on_exit_ttl","state":"terminal","createdAt":"2030-01-01T00:00:00Z","truncatedHead":false,"exitCode":7})} else {json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true})}.to_string();
                s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",response.len()).as_bytes()).await.unwrap();
            }
            assert!(tokio::time::timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
            requests
        });
        let launch = ProcessLaunchOptions {
            cwd: Some("/remote".into()),
            env: Some(std::collections::BTreeMap::from([("k".into(), "v".into())])),
        };
        let result = p
            .execute_process_with_options(
                ProcessCommand::Argv(vec!["a b".into()]),
                launch,
                ExecuteProcessOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(result.status().completion().unwrap().exit_code, Some(7));
        assert_eq!(result.logs().stop(), ProcessLogCollectStop::Eof);
        let req = task.await.unwrap();
        assert!(req[0].starts_with("POST /prefix/processes HTTP/1.1\r\n"));
        assert_eq!(
            serde_json::from_str::<Value>(req[0].split_once("\r\n\r\n").unwrap().1).unwrap(),
            json!({"kind":"exec","argv":["a b"],"stdin":"closed","keepLogs":"on_exit_ttl","cwd":"/remote","env":{"k":"v"}})
        );
        assert!(req[1].starts_with("GET /prefix/processes/id-secret HTTP/1.1"));
        assert!(req[2].starts_with(
            "GET /prefix/processes/id-secret/logs?encoding=base64&limit=128 HTTP/1.1"
        ));
        assert!(req.iter().all(|r| r
            .to_ascii_lowercase()
            .contains("authorization: bearer token-secret")));
    }
}
