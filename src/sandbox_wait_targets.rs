use crate::{
    before_deadline, validate_sandbox_id, DaytonaClient, Error, SandboxDetail, SandboxState,
    WaitSandboxOptions,
};
use std::time::Duration;
use tokio::time::Instant;

/// A selectable platform state for [`DaytonaClient::wait_sandbox_until`].
///
/// Creating, error and unknown states are not selectable targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxWaitTarget {
    Queued,
    Starting,
    Started,
    Pausing,
    Paused,
    Stopping,
    Stopped,
    Destroying,
    Destroyed,
}

// Nine bits regardless of the length or number of duplicates in the input.
struct WaitTargetSet(u16);

impl WaitTargetSet {
    fn from_targets(targets: &[SandboxWaitTarget]) -> Self {
        let mut bits = 0;
        for target in targets {
            bits |= 1 << (*target as u16);
        }
        Self(bits)
    }

    fn contains(&self, target: SandboxWaitTarget) -> bool {
        self.0 & (1 << (target as u16)) != 0
    }

    fn contains_state(&self, state: SandboxState) -> bool {
        let target = match state {
            SandboxState::Queued => SandboxWaitTarget::Queued,
            SandboxState::Starting => SandboxWaitTarget::Starting,
            SandboxState::Started => SandboxWaitTarget::Started,
            SandboxState::Pausing => SandboxWaitTarget::Pausing,
            SandboxState::Paused => SandboxWaitTarget::Paused,
            SandboxState::Stopping => SandboxWaitTarget::Stopping,
            SandboxState::Stopped => SandboxWaitTarget::Stopped,
            SandboxState::Destroying => SandboxWaitTarget::Destroying,
            SandboxState::Destroyed => SandboxWaitTarget::Destroyed,
            SandboxState::Creating | SandboxState::Error | SandboxState::Unknown => return false,
        };
        self.contains(target)
    }
}

#[cfg(test)]
tokio::task_local! {
    static WAIT_TARGET_TRACE: std::cell::RefCell<Vec<&'static str>>;
}

#[cfg(test)]
fn trace_wait_target_phase(phase: &'static str) {
    let _ = WAIT_TARGET_TRACE.try_with(|trace| trace.borrow_mut().push(phase));
}

fn checked_wait_target_deadline(
    timeout: Duration,
    checked_add: impl FnOnce(Duration) -> Option<Instant>,
) -> Result<Instant, Error> {
    checked_add(timeout).ok_or(Error::InvalidWaitOptions)
}

impl DaytonaClient {
    /// Poll fresh platform details until any requested state is observed.
    ///
    /// Targets are an unordered set; duplicates have no effect. Destroying and
    /// destroyed may themselves be targets. When destroyed is requested, an
    /// unmatched destroying state is allowed to continue; otherwise destroying,
    /// destroyed and error are terminal unless requested. Other states continue.
    ///
    /// This is read-only ordinary polling, not events or long polling. The result
    /// is a wire observation, not a mutable handle, identity guarantee, proof of
    /// liveness, cleanup, or cost cessation. Each request uses the original ID.
    /// Requires a Tokio time driver. A bounded monotonic deadline covers requests,
    /// bodies, parsing and completion-spaced sleeps, in addition to the independent
    /// network timeout. Cancellation stops only local polling, not a transmitted
    /// request or any prior external action.
    ///
    /// Targets must be typed, not wire strings:
    ///
    /// ```compile_fail
    /// use rusty_daytona::{DaytonaClient, WaitSandboxOptions};
    /// fn wait(client: &DaytonaClient) {
    ///     let _ = client.wait_sandbox_until("sandbox", &["running"], WaitSandboxOptions::default());
    /// }
    /// ```
    ///
    /// Not every observable state is a selectable target:
    ///
    /// ```compile_fail
    /// use rusty_daytona::SandboxWaitTarget;
    /// let _ = SandboxWaitTarget::Error;
    /// ```
    pub async fn wait_sandbox_until(
        &self,
        sandbox_id: &str,
        targets: &[SandboxWaitTarget],
        options: WaitSandboxOptions,
    ) -> Result<SandboxDetail, Error> {
        #[cfg(test)]
        trace_wait_target_phase("id");
        validate_sandbox_id(sandbox_id)?;
        #[cfg(test)]
        trace_wait_target_phase("nonempty");
        if targets.is_empty() {
            return Err(Error::InvalidWaitOptions);
        }
        #[cfg(test)]
        trace_wait_target_phase("options");
        if !(Duration::from_millis(1)..=Duration::from_secs(24 * 60 * 60))
            .contains(&options.timeout)
            || !(Duration::from_millis(200)..=Duration::from_secs(60))
                .contains(&options.poll_interval)
        {
            return Err(Error::InvalidWaitOptions);
        }
        #[cfg(test)]
        trace_wait_target_phase("membership");
        let targets = WaitTargetSet::from_targets(targets);
        #[cfg(test)]
        trace_wait_target_phase("deadline");
        let now = Instant::now();
        let deadline =
            checked_wait_target_deadline(options.timeout, |timeout| now.checked_add(timeout))?;
        loop {
            if Instant::now() >= deadline {
                return Err(Error::WaitTimeout);
            }
            let detail = before_deadline(deadline, self.get_sandbox(sandbox_id)).await??;
            if targets.contains_state(detail.state) {
                return Ok(detail);
            }
            match detail.state {
                SandboxState::Destroying if targets.contains(SandboxWaitTarget::Destroyed) => {}
                SandboxState::Destroying | SandboxState::Destroyed | SandboxState::Error => {
                    return Err(Error::SandboxTerminalState {
                        state: detail.state,
                    });
                }
                _ => {}
            }
            let wake = Instant::now()
                .checked_add(options.poll_interval)
                .unwrap_or(deadline)
                .min(deadline);
            #[cfg(test)]
            if let Some(observer) = &self.wait_sleep_observer {
                let _ = observer.send(Instant::now());
            }
            tokio::time::sleep_until(wake).await;
            if Instant::now() >= deadline {
                return Err(Error::WaitTimeout);
            }
        }
    }
}

#[cfg(test)]
#[path = "sandbox_wait_targets_membership_tests.rs"]
mod membership_tests;
#[cfg(test)]
#[path = "sandbox_wait_targets_preflight_tests.rs"]
mod preflight_tests;
#[cfg(test)]
#[path = "sandbox_wait_targets_timing_tests.rs"]
mod timing_tests;
#[cfg(test)]
#[path = "sandbox_wait_targets_wire_tests.rs"]
mod wire_tests;
