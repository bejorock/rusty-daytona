use crate::{
    Error, PreparedToolbox, ProcessCommand, ProcessLaunchOptions, ProcessStartAccepted, TIMEOUT,
};
use std::{collections::BTreeMap, time::Duration};

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenExecBody {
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
}

impl PreparedToolbox {
    /// Submit one detached exec start requesting open stdin, using only the prepared bearer.
    ///
    /// This sends no input or EOF and supplies no local terminal, stdin-writing API,
    /// server execution deadline, wait, retry, or cleanup. The 60-second HTTP timeout
    /// includes the response body, not process execution. An acknowledgement is not
    /// proof of execution, completion, or an open stream, and is not a process handle.
    /// Live grant sufficiency is unverified; a 403 is authoritative.
    ///
    /// Commands, cwd, environment, endpoint, bearer and the explicitly accessible
    /// process ID are sensitive. Trust the endpoint; HTTP is for trusted networks
    /// and endpoint validation is not SSRF protection. Serializing allocates before
    /// the 65,536-byte outbound limit is checked. Timeout, error, lost acknowledgement
    /// or cancellation may follow remote effects and leave work running and costs
    /// accruing. Dropping the future does not send EOF, terminate the process, roll
    /// back, or guarantee exactly-once execution. Do not blindly retry.
    pub async fn request_process_start_with_open_stdin(
        &self,
        command: ProcessCommand,
        launch: ProcessLaunchOptions,
    ) -> Result<ProcessStartAccepted, Error> {
        self.request_process_start_open_inner(command, launch, TIMEOUT)
            .await
    }

    pub(crate) async fn request_process_start_open_inner(
        &self,
        command: ProcessCommand,
        launch: ProcessLaunchOptions,
        timeout: Duration,
    ) -> Result<ProcessStartAccepted, Error> {
        let (shell_command, argv) = match command {
            ProcessCommand::Shell(s) => (Some(s), None),
            ProcessCommand::Argv(args) if args.is_empty() => {
                return Err(Error::InvalidProcessCommand)
            }
            ProcessCommand::Argv(args) => (None, Some(args)),
        };
        let body = OpenExecBody {
            kind: "exec",
            shell_command,
            argv,
            stdin: "open",
            keep_logs: "on_exit_ttl",
            cwd: launch.cwd,
            env: launch.env,
        };
        let body = serde_json::to_vec(&body).map_err(|_| Error::InvalidConfig)?;
        if body.len() > 65_536 {
            return Err(Error::InvalidConfig);
        }
        self.submit_process_launch(body, "exec", timeout).await
    }
}

#[cfg(test)]
#[path = "process_open_stdin_tests.rs"]
mod tests;
