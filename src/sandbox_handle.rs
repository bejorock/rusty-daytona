use crate::{
    validate_sandbox_id, CreateSandboxRequest, DaytonaClient, Error, ExecuteProcessOptions,
    FileText, ProcessCommand, ProcessExecutionError, ProcessExecutionResult, SandboxCreateAccepted,
    SandboxCreateSource, SandboxDetail, SandboxState, WaitSandboxOptions,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{fmt, future::Future, task::Poll, time::Duration};
use tokio::time::Instant;

#[cfg(test)]
#[path = "sandbox_handle_create_tests.rs"]
mod create_tests;
#[cfg(test)]
#[path = "sandbox_handle_filesystem_tests.rs"]
mod filesystem_tests;
#[cfg(test)]
#[path = "sandbox_handle_lifecycle_tests.rs"]
mod lifecycle_tests;
#[cfg(test)]
#[path = "sandbox_handle_process_tests.rs"]
mod process_tests;

/// An owned exact-ID sandbox reference. It does not cache state or credentials.
/// Dropping it performs no remote cleanup; its ID is sensitive.
pub struct Sandbox {
    client: DaytonaClient,
    id: String,
}
impl fmt::Debug for Sandbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sandbox([REDACTED])")
    }
}

/// A sanitized failure with optional sensitive reconciliation metadata.
pub struct SandboxCreateError {
    error: Error,
    key: Option<String>,
    id: Option<String>,
}
impl SandboxCreateError {
    pub fn error(&self) -> &Error {
        &self.error
    }
    /// Sensitive generated key; never log it.
    pub fn idempotency_key(&self) -> Option<&str> {
        self.key.as_deref()
    }
    /// Sensitive acknowledged ID; never log it.
    pub fn sandbox_id(&self) -> Option<&str> {
        self.id.as_deref()
    }
}
impl fmt::Debug for SandboxCreateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxCreateError")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}
impl fmt::Display for SandboxCreateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sandbox creation: {}", self.error)
    }
}
impl std::error::Error for SandboxCreateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Preparation or execution failure; execution metadata remains accessible.
pub enum SandboxRunError {
    Prepare(Error),
    Execute(ProcessExecutionError),
}
impl fmt::Debug for SandboxRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prepare(e) => f.debug_tuple("Prepare").field(e).finish(),
            Self::Execute(e) => f.debug_tuple("Execute").field(e).finish(),
        }
    }
}
impl fmt::Display for SandboxRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prepare(e) => write!(f, "sandbox process preparation: {e}"),
            Self::Execute(e) => write!(f, "sandbox process execution: {e}"),
        }
    }
}
impl std::error::Error for SandboxRunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Prepare(e) => Some(e),
            Self::Execute(e) => Some(e),
        }
    }
}

/// Bounded raw execution and lossy whole-channel text projections. Output is sensitive.
pub struct SandboxRunResult {
    stdout: String,
    stderr: String,
    execution: ProcessExecutionResult,
}
impl fmt::Debug for SandboxRunResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxRunResult([REDACTED])")
    }
}
impl SandboxRunResult {
    pub fn stdout(&self) -> &str {
        &self.stdout
    }
    pub fn stderr(&self) -> &str {
        &self.stderr
    }
    pub fn exit_code(&self) -> Option<i32> {
        self.execution
            .status()
            .completion()
            .and_then(|c| c.exit_code)
    }
    pub fn execution(&self) -> &ProcessExecutionResult {
        &self.execution
    }
}

fn checked_handle_deadline(
    timeout: Duration,
    checked_add: impl FnOnce(Duration) -> Option<Instant>,
) -> Result<Instant, Error> {
    checked_add(timeout).ok_or(Error::InvalidWaitOptions)
}
fn deadline(options: WaitSandboxOptions) -> Result<Instant, Error> {
    if !(Duration::from_millis(1)..=Duration::from_secs(86400)).contains(&options.timeout)
        || !(Duration::from_millis(200)..=Duration::from_secs(60)).contains(&options.poll_interval)
    {
        return Err(Error::InvalidWaitOptions);
    }
    let now = Instant::now();
    checked_handle_deadline(options.timeout, |timeout| now.checked_add(timeout))
}

// A completed receipt on the expiry poll is retained, but never makes the operation successful.
async fn create_ack_before(
    deadline: Instant,
    request: impl Future<Output = Result<SandboxCreateAccepted, Error>>,
) -> Result<SandboxCreateAccepted, (Error, Option<String>)> {
    if Instant::now() >= deadline {
        return Err((Error::WaitTimeout, None));
    }
    let mut request = std::pin::pin!(request);
    let mut timer = std::pin::pin!(tokio::time::sleep_until(deadline));
    std::future::poll_fn(|cx| match request.as_mut().poll(cx) {
        Poll::Ready(result) => {
            if Instant::now() >= deadline {
                Poll::Ready(Err((Error::WaitTimeout, result.ok().map(|ack| ack.id))))
            } else {
                Poll::Ready(result.map_err(|e| (e, None)))
            }
        }
        Poll::Pending => {
            if Instant::now() >= deadline || timer.as_mut().poll(cx).is_ready() {
                Poll::Ready(Err((Error::WaitTimeout, None)))
            } else {
                Poll::Pending
            }
        }
    })
    .await
}

impl DaytonaClient {
    /// Open one fresh exact-ID detail, without mutation or toolbox preparation.
    pub async fn open_sandbox(&self, id: &str) -> Result<Sandbox, Error> {
        validate_sandbox_id(id)?;
        let detail = self.get_sandbox(id).await?;
        if detail.id != id {
            return Err(Error::InvalidResponse);
        }
        Ok(Sandbox {
            client: self.clone(),
            id: id.to_owned(),
        })
    }

    /// Create with a fresh key and bounded local wait. Failure or cancellation can
    /// follow remote creation and charges; reconcile deliberately, never blindly replay.
    pub async fn create_sandbox(&self) -> Result<Sandbox, SandboxCreateError> {
        self.create_sandbox_with(WaitSandboxOptions::default(), |bytes| {
            SystemRandom::new()
                .fill(bytes)
                .map_err(|_| Error::InvalidConfig)
        })
        .await
    }

    async fn create_sandbox_with(
        &self,
        options: WaitSandboxOptions,
        fill: impl FnOnce(&mut [u8; 16]) -> Result<(), Error>,
    ) -> Result<Sandbox, SandboxCreateError> {
        self.create_sandbox_with_submit(options, fill, |request| {
            self.request_sandbox_create(request)
        })
        .await
    }

    async fn create_sandbox_with_submit<F>(
        &self,
        options: WaitSandboxOptions,
        fill: impl FnOnce(&mut [u8; 16]) -> Result<(), Error>,
        submit: impl FnOnce(CreateSandboxRequest) -> F,
    ) -> Result<Sandbox, SandboxCreateError>
    where
        F: Future<Output = Result<SandboxCreateAccepted, Error>>,
    {
        self.create_sandbox_with_requests(options, fill, submit, |id| {
            let id = id.to_owned();
            async move { self.get_sandbox(&id).await }
        })
        .await
    }

    async fn create_sandbox_with_requests<F, G>(
        &self,
        options: WaitSandboxOptions,
        fill: impl FnOnce(&mut [u8; 16]) -> Result<(), Error>,
        submit: impl FnOnce(CreateSandboxRequest) -> F,
        mut get: impl FnMut(&str) -> G,
    ) -> Result<Sandbox, SandboxCreateError>
    where
        F: Future<Output = Result<SandboxCreateAccepted, Error>>,
        G: Future<Output = Result<SandboxDetail, Error>>,
    {
        let mut bytes = [0; 16];
        fill(&mut bytes).map_err(|error| SandboxCreateError {
            error,
            key: None,
            id: None,
        })?;
        use std::fmt::Write;
        let mut key = String::with_capacity(32);
        for byte in bytes {
            let _ = write!(key, "{byte:02x}");
        }
        let deadline = deadline(options).map_err(|error| SandboxCreateError {
            error,
            key: Some(key.clone()),
            id: None,
        })?;
        let request = CreateSandboxRequest {
            source: SandboxCreateSource::DefaultImage,
            idempotency_key: key.clone(),
        };
        let ack = create_ack_before(deadline, submit(request))
            .await
            .map_err(|(error, id)| SandboxCreateError {
                error,
                key: Some(key.clone()),
                id,
            })?;
        let id = ack.id;
        self.wait_handle_state_with(&id, options, deadline, false, || get(&id))
            .await
            .map_err(|error| SandboxCreateError {
                error,
                key: Some(key),
                id: Some(id.clone()),
            })?;
        Ok(Sandbox {
            client: self.clone(),
            id,
        })
    }

    async fn wait_handle_state_with<F>(
        &self,
        id: &str,
        options: WaitSandboxOptions,
        deadline: Instant,
        deleting: bool,
        mut get: impl FnMut() -> F,
    ) -> Result<(), Error>
    where
        F: Future<Output = Result<SandboxDetail, Error>>,
    {
        loop {
            let result = crate::before_deadline(deadline, async { get().await }).await?;
            if Instant::now() >= deadline {
                return Err(Error::WaitTimeout);
            }
            let detail = match result {
                Err(Error::HttpStatus { status: 404 }) if deleting => return Ok(()),
                other => other?,
            };
            let outcome = if detail.id != id {
                Some(Err(Error::InvalidResponse))
            } else if (deleting && detail.state == SandboxState::Destroyed)
                || (!deleting && detail.state == SandboxState::Started)
            {
                Some(Ok(()))
            } else if detail.state == SandboxState::Error
                || (!deleting
                    && matches!(
                        detail.state,
                        SandboxState::Destroying | SandboxState::Destroyed
                    ))
            {
                Some(Err(Error::SandboxTerminalState {
                    state: detail.state,
                }))
            } else {
                None
            };
            if Instant::now() >= deadline {
                return Err(Error::WaitTimeout);
            }
            if let Some(outcome) = outcome {
                return outcome;
            }
            let wake = Instant::now()
                .checked_add(options.poll_interval)
                .unwrap_or(deadline)
                .min(deadline);
            #[cfg(test)]
            if let Some(observer) = &self.wait_sleep_observer {
                let _ = observer.send(Instant::now());
            }
            crate::before_deadline(deadline, tokio::time::sleep_until(wake)).await?;
        }
    }
}
#[cfg(test)]
tokio::task_local! {
    static WRITE_PREFLIGHT_TRACE: std::cell::RefCell<Vec<&'static str>>;
}

#[cfg(test)]
fn trace_write_preflight(phase: &'static str) {
    let _ = WRITE_PREFLIGHT_TRACE.try_with(|trace| trace.borrow_mut().push(phase));
}

fn validate_write_preflight(
    path_is_absolute: impl FnOnce() -> bool,
    content_fits: impl FnOnce() -> bool,
) -> Result<(), Error> {
    if !path_is_absolute() || !content_fits() {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}

impl Sandbox {
    /// Sensitive exact ID; never log it.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// State-aware start/resume; remote effects may persist after failure.
    pub async fn start(&self) -> Result<SandboxDetail, Error> {
        self.client
            .start_sandbox(&self.id, WaitSandboxOptions::default())
            .await
    }
    /// Fresh filesystem discovery and mint followed by a bounded strict UTF-8 read.
    pub async fn read_text(&self, path: &str) -> Result<FileText, Error> {
        if !path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        self.client
            .prepare_filesystem(&self.id)
            .await?
            .read_text(path, 1_048_576)
            .await
    }
    /// Fresh filesystem preparation and non-atomic write; errors may follow remote changes.
    pub async fn write_text(&self, path: &str, content: &str) -> Result<(), Error> {
        validate_write_preflight(
            || {
                #[cfg(test)]
                trace_write_preflight("path");
                path.starts_with('/')
            },
            || {
                #[cfg(test)]
                trace_write_preflight("size");
                content.len() <= 1_048_576
            },
        )?;
        self.client
            .prepare_filesystem(&self.id)
            .await?
            .write_text(path, content)
            .await
    }
    /// Execute a shell command with bounded output; never pass untrusted shell text.
    /// Failure or cancellation does not stop remote execution or guarantee cleanup.
    pub async fn run(&self, command: &str) -> Result<SandboxRunResult, SandboxRunError> {
        let toolbox = self
            .client
            .prepare_toolbox(&self.id)
            .await
            .map_err(SandboxRunError::Prepare)?;
        let execution = toolbox
            .execute_process(
                ProcessCommand::Shell(command.to_owned()),
                ExecuteProcessOptions::default(),
            )
            .await
            .map_err(SandboxRunError::Execute)?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        for page in execution.logs().pages() {
            for frame in page.frames() {
                match frame.channel() {
                    "stdout" | "pty" => stdout.extend_from_slice(frame.data()),
                    "stderr" => stderr.extend_from_slice(frame.data()),
                    _ => {}
                }
            }
        }
        Ok(SandboxRunResult {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            execution,
        })
    }
    /// Delete and wait under one deadline. No rollback or cost guarantee is made.
    pub async fn delete(&self) -> Result<(), Error> {
        self.delete_with(WaitSandboxOptions::default()).await
    }
    async fn delete_with(&self, options: WaitSandboxOptions) -> Result<(), Error> {
        self.delete_with_requests(
            options,
            self.client.request_sandbox_delete(&self.id),
            || self.client.get_sandbox(&self.id),
        )
        .await
    }

    async fn delete_with_requests<F>(
        &self,
        options: WaitSandboxOptions,
        delete: impl Future<Output = Result<(), Error>>,
        get: impl FnMut() -> F,
    ) -> Result<(), Error>
    where
        F: Future<Output = Result<SandboxDetail, Error>>,
    {
        let deadline = deadline(options)?;
        crate::before_deadline(deadline, delete).await??;
        self.client
            .wait_handle_state_with(&self.id, options, deadline, true, get)
            .await
    }
}
