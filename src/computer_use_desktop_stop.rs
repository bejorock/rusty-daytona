use crate::{
    computer_use_desktop_lifecycle::{request_lifecycle, DesktopLifecycleResult},
    Error, PreparedComputerUse,
};
use std::time::Duration;

impl PreparedComputerUse {
    /// Request a desktop stop with one bodyless POST using the prepared bearer.
    ///
    /// The acknowledgement is not proof of quiescence or durable state. Errors,
    /// timeouts and cancellation may occur after remote mutation; they do not
    /// imply rollback or make a blind retry safe. No wait, refresh or retry occurs.
    pub async fn stop_desktop(&self) -> Result<DesktopLifecycleResult, Error> {
        self.stop_desktop_with_timeout(Duration::from_secs(60))
            .await
    }

    async fn stop_desktop_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<DesktopLifecycleResult, Error> {
        request_lifecycle(self, "/computeruse/stop", None, timeout).await
    }
}

#[cfg(test)]
#[path = "computer_use_desktop_stop_tests.rs"]
mod tests;
