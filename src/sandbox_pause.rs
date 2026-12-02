use crate::{DaytonaClient, Error};

impl DaytonaClient {
    /// Submit one unconditional pause request by ID, without waiting for a paused state.
    ///
    /// A processed acknowledgement does not establish pause completion, memory
    /// preservation, retained sessions, stopped work, or cessation of costs. Timeout,
    /// cancellation, disconnect, decode failure, or an HTTP error may follow an
    /// accepted request: do not assume rollback or blindly replay; reconcile deliberately.
    /// Each explicit call can issue a new mutation. No state lookup, event endpoint
    /// learning, wait, retry, redirect, credential refresh, signal, or cleanup occurs.
    ///
    /// Unlike Python's handle-based pause, this method accepts only an ID and does
    /// not wait. Rust additionally parses `application/*+json` as JSON, rejects empty
    /// JSON, duplicate keys, excessive depth and invalid numbers, limits successful
    /// bodies to 1 GiB, and refuses nonidentity content encoding.
    pub async fn request_sandbox_pause(&self, sandbox_id: &str) -> Result<(), Error> {
        self.request_sandbox_lifecycle_mutation(sandbox_id, "pause")
            .await
    }
}
