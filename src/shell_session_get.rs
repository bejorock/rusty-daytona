use crate::{
    process::parse_process_status_kind, shell_session::ShellSession, Error, ProcessStatus, TIMEOUT,
};
use std::{fmt, time::Duration};

/// A narrow server-reported session snapshot. Its cwd and process ID are sensitive.
/// It is not a guarantee that the directory or state remains current.
pub struct ShellSessionStatus {
    status: ProcessStatus,
    cwd: String,
}

impl fmt::Debug for ShellSessionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellSessionStatus")
            .field("status", &self.status)
            .field("cwd", &"[REDACTED]")
            .finish()
    }
}

impl ShellSessionStatus {
    /// The narrow process state and terminal metadata at this snapshot.
    pub fn status(&self) -> &ProcessStatus {
        &self.status
    }

    /// The exact sensitive cwd reported by the server. Do not log it.
    pub fn expose_cwd(&self) -> &str {
        &self.cwd
    }
}

impl ShellSession<'_> {
    /// Fetch one exact-ID session snapshot using the selected prepared bearer.
    ///
    /// This does not establish ongoing readiness or validate every Python DTO field.
    /// The endpoint must be trusted; IDs and cwd are sensitive. A 404 is an error.
    /// Cancellation and timeout stop only local work, with no retry or cleanup.
    pub async fn get(&self) -> Result<ShellSessionStatus, Error> {
        self.get_inner(TIMEOUT).await
    }

    pub(crate) async fn get_inner(&self, timeout: Duration) -> Result<ShellSessionStatus, Error> {
        let value = self
            .toolbox
            .get_process_json_inner(&self.id, timeout)
            .await?;
        let cwd = value
            .get("cwd")
            .and_then(|v| v.as_str())
            .ok_or(Error::InvalidResponse)?
            .to_owned();
        let status = parse_process_status_kind(value, &self.id, Some("session"))?;
        Ok(ShellSessionStatus { status, cwd })
    }
}
