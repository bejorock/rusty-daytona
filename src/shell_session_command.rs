use crate::{process::process_timeout_millis, Error, ProcessStartAccepted, ShellSession, TIMEOUT};
use serde::Serialize;
use std::{fmt, time::Duration};

/// Requested server log retention for a session command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShellSessionKeepLogs {
    #[default]
    OnExitTtl,
    UntilCleanup,
    None,
}

impl ShellSessionKeepLogs {
    fn wire(self) -> &'static str {
        match self {
            Self::OnExitTtl => "on_exit_ttl",
            Self::UntilCleanup => "until_cleanup",
            Self::None => "none",
        }
    }
}

/// Options for a single request-only session command.
#[derive(Clone, Copy, Default)]
pub struct ShellSessionCommandOptions<'a> {
    pub open_stdin: bool,
    pub execution_timeout: Duration,
    pub name: Option<&'a str>,
    pub keep_logs: ShellSessionKeepLogs,
}

impl fmt::Debug for ShellSessionCommandOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellSessionCommandOptions")
            .field("open_stdin", &self.open_stdin)
            .field("execution_timeout", &self.execution_timeout)
            .field("name", &self.name.map(|_| "[REDACTED]"))
            .field("keep_logs", &self.keep_logs)
            .finish()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CommandBody<'a> {
    kind: &'static str,
    shell_command: &'a str,
    session_id: &'a str,
    stdin: &'static str,
    keep_logs: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u32>,
}

impl ShellSession<'_> {
    /// Request one session-linked command without waiting for execution or logs.
    ///
    /// The server contract describes sequential queueing and a server execution
    /// timeout starting after queueing; these effects are not verified here.
    /// An acknowledgement does not prove association, completion or success.
    /// Errors, lost acknowledgements and cancellation may follow a remote launch
    /// and costs. No retry, fallback, interrupt or cleanup is performed. Callers
    /// are responsible for command content, duration and lifecycle management.
    pub async fn request_command_start(
        &self,
        command: &str,
        options: ShellSessionCommandOptions<'_>,
    ) -> Result<ProcessStartAccepted, Error> {
        self.request_command_start_inner(command, options, TIMEOUT)
            .await
    }

    pub(crate) async fn request_command_start_inner(
        &self,
        command: &str,
        options: ShellSessionCommandOptions<'_>,
        timeout: Duration,
    ) -> Result<ProcessStartAccepted, Error> {
        let body = self.command_body(command, options)?;
        self.toolbox
            .submit_process_launch(body, "exec", timeout)
            .await
    }

    pub(crate) fn command_body(
        &self,
        command: &str,
        options: ShellSessionCommandOptions<'_>,
    ) -> Result<Vec<u8>, Error> {
        let timeout_ms = process_timeout_millis(options.execution_timeout)?;
        let body = CommandBody {
            kind: "exec",
            shell_command: command,
            session_id: &self.id,
            stdin: if options.open_stdin { "open" } else { "closed" },
            keep_logs: options.keep_logs.wire(),
            name: options.name,
            timeout_ms,
        };
        let body = serde_json::to_vec(&body).map_err(|_| Error::InvalidConfig)?;
        if body.len() > 65_536 {
            return Err(Error::InvalidConfig);
        }
        Ok(body)
    }
}
