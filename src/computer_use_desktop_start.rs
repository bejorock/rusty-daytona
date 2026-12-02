//! Explicit, single-request desktop start.
use crate::{
    computer_use_desktop_lifecycle::{
        request_lifecycle, resolution_body, DesktopLifecycleResult, DesktopResolution,
    },
    Error, PreparedComputerUse,
};
use std::time::Duration;

impl PreparedComputerUse {
    /// Request a desktop start using the prepared desktop bearer.
    ///
    /// This sends exactly one request, with no retry, refresh, wait or follow-up.
    /// Acknowledgement is not independent proof of readiness or durable state.
    /// Failure, timeout or cancellation after sending may follow remote mutation;
    /// do not assume rollback or blindly replay. Live grant sufficiency is unverified.
    pub async fn start_desktop(
        &self,
        resolution: Option<DesktopResolution>,
    ) -> Result<DesktopLifecycleResult, Error> {
        self.start_desktop_with_timeout(resolution, Duration::from_secs(60))
            .await
    }

    async fn start_desktop_with_timeout(
        &self,
        resolution: Option<DesktopResolution>,
        timeout: Duration,
    ) -> Result<DesktopLifecycleResult, Error> {
        request_lifecycle(
            self,
            "/computeruse/start",
            resolution_body(resolution),
            timeout,
        )
        .await
    }
}

#[cfg(test)]
#[path = "computer_use_desktop_start_tests.rs"]
mod tests;
