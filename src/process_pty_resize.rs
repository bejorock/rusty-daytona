use crate::{
    process::validate_process_id,
    process_input_transport::{submit_process_input, ProcessInputAction},
    Error, PreparedToolbox, PtyTerminalSize, TIMEOUT,
};

impl PreparedToolbox {
    /// Request one PTY resize using the prepared bearer, without discovering process kind.
    ///
    /// Both dimensions must be nonzero; Windows servers may reject values above
    /// 32767. The endpoint must be trusted and live grant sufficiency is unverified.
    /// An acknowledgement does not prove resizing or process identity. Timeout,
    /// cancellation, or error may follow remote effects; no retry, rollback, probe,
    /// attach, signal, or cleanup is performed. Do not blindly replay the request.
    pub async fn request_pty_resize(
        &self,
        process_id: &str,
        terminal: PtyTerminalSize,
    ) -> Result<(), Error> {
        validate_process_id(process_id)?;
        if terminal.cols == 0 || terminal.rows == 0 {
            return Err(Error::InvalidConfig);
        }
        let body = serde_json::to_vec(&terminal).map_err(|_| Error::InvalidConfig)?;
        submit_process_input(self, process_id, ProcessInputAction::Resize, body, TIMEOUT).await
    }
}

#[cfg(test)]
#[path = "process_pty_resize_tests.rs"]
mod process_pty_resize_tests;
