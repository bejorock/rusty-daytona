use crate::{Error, PreparedToolbox, ProcessLaunchOptions, ProcessStartAccepted, TIMEOUT};
use serde::Serialize;
use std::{collections::BTreeMap, time::Duration};

/// Requested PTY dimensions in character cells. Each dimension must be nonzero.
/// Windows servers may reject dimensions above 32767.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PtyTerminalSize {
    pub cols: u16,
    pub rows: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LaunchBody {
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
    env: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    terminal: Option<PtyTerminalSize>,
}

fn encode(body: LaunchBody) -> Result<Vec<u8>, Error> {
    let bytes = serde_json::to_vec(&body).map_err(|_| Error::InvalidConfig)?;
    if bytes.len() > 65_536 {
        return Err(Error::InvalidConfig);
    }
    Ok(bytes)
}

impl PreparedToolbox {
    /// Request a detached PTY, without allocating or attaching a local PTY.
    /// None requests the server's default shell; no input, resize, wait or
    /// cleanup is performed. Errors or cancellation may follow remote effects
    /// and costs; neither termination nor live authorization is guaranteed.
    pub async fn request_pty_start(
        &self,
        command: Option<&str>,
        launch: ProcessLaunchOptions,
        terminal: Option<PtyTerminalSize>,
    ) -> Result<ProcessStartAccepted, Error> {
        self.pty_start_inner(command, launch, terminal, TIMEOUT)
            .await
    }

    pub(crate) async fn pty_start_inner(
        &self,
        command: Option<&str>,
        launch: ProcessLaunchOptions,
        terminal: Option<PtyTerminalSize>,
        timeout: Duration,
    ) -> Result<ProcessStartAccepted, Error> {
        let terminal = terminal.unwrap_or(PtyTerminalSize { cols: 80, rows: 24 });
        if terminal.cols == 0 || terminal.rows == 0 {
            return Err(Error::InvalidConfig);
        }
        let mut env = launch.env.unwrap_or_default();
        env.entry("TERM".into())
            .or_insert_with(|| "xterm-256color".into());
        let body = encode(LaunchBody {
            kind: "pty",
            shell_command: command.map(str::to_owned),
            argv: None,
            stdin: "open",
            keep_logs: "until_cleanup",
            cwd: launch.cwd,
            env: Some(env),
            terminal: Some(terminal),
        })?;
        self.submit_process_launch(body, "pty", timeout).await
    }
}
