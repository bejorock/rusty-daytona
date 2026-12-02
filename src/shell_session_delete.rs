use crate::{shell_session::ShellSession, Error};

impl ShellSession<'_> {
    /// Request deletion of the process identified by this session handle.
    ///
    /// This is a single generic process DELETE, without a kind check. The caller
    /// must supply the actual session ID when connecting: an arbitrary process ID
    /// may identify a different kind. Acknowledgement does not prove that the
    /// shell, its descendants, records or logs are gone, or that costs have ended.
    /// Errors or cancellation can follow remote effects; do not blindly replay.
    /// No preflight, retry, wait, follow-up or automatic drop cleanup is performed.
    pub async fn request_delete(&self) -> Result<(), Error> {
        self.toolbox.request_process_delete(&self.id).await
    }
}
