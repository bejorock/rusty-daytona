use crate::{DaytonaClient, Error, SandboxDetail, SandboxState, WaitSandboxOptions};

impl DaytonaClient {
    /// Poll fresh platform details until paused; this method does not pause anything.
    ///
    /// A fresh running state is terminal, including immediately after a separate
    /// pause request. This is not an atomic pause-and-wait operation. The returned
    /// detail is an observation, not a handle or a guarantee of memory durability,
    /// future state, or cost cessation. No mutation, reconciliation, or cleanup is
    /// performed. Timeout or cancellation stops only local polling; a transmitted
    /// GET or earlier mutation need not be cancelled. Requires a Tokio time driver;
    /// the bounded overall deadline covers reads and sleeps.
    pub async fn wait_sandbox_paused(
        &self,
        sandbox_id: &str,
        options: WaitSandboxOptions,
    ) -> Result<SandboxDetail, Error> {
        self.wait_sandbox_state(sandbox_id, options, SandboxState::Paused)
            .await
    }
}
