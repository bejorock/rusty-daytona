use crate::{
    process::validate_process_id,
    process_input_transport::{submit_process_input, ProcessInputAction},
    Error, PreparedToolbox, TIMEOUT,
};

impl PreparedToolbox {
    /// Request EOF on a process's stdin with the prepared toolbox bearer.
    ///
    /// Each call sends a new request, including after a previous close. A successful
    /// acknowledgement does not guarantee that stdin was closed. Error, timeout or
    /// cancellation may occur after a remote effect; no retry, replay or cleanup is
    /// performed. Unlike a Python process handle, this method does not check the
    /// process kind locally; the service decides whether the request is permitted.
    pub async fn request_process_stdin_close(&self, process_id: &str) -> Result<(), Error> {
        validate_process_id(process_id)?;
        submit_process_input(
            self,
            process_id,
            ProcessInputAction::Stdin,
            br#"{"eof":true,"data":""}"#.to_vec(),
            TIMEOUT,
        )
        .await
    }
}
