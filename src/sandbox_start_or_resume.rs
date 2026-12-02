use crate::{
    before_deadline, validate_sandbox_id, DaytonaClient, Error, SandboxDetail, SandboxState,
    WaitSandboxOptions,
};
use std::time::Duration;
use tokio::time::Instant;

#[cfg(test)]
#[path = "sandbox_start_or_resume_state_tests.rs"]
mod state_tests;
#[cfg(test)]
#[path = "sandbox_start_or_resume_timing_tests.rs"]
mod timing_tests;
#[cfg(test)]
#[path = "sandbox_start_or_resume_transition_tests.rs"]
mod transition_tests;
#[cfg(test)]
#[path = "sandbox_start_or_resume_transport_tests.rs"]
mod transport_tests;

fn checked_start_deadline(
    timeout: Duration,
    checked_add: impl FnOnce(Duration) -> Option<Instant>,
) -> Result<Instant, Error> {
    checked_add(timeout).ok_or(Error::InvalidWaitOptions)
}

#[derive(Clone, Copy)]
enum Phase {
    Initial,
    Settle,
    Observe,
    ObserveAfterStart,
    ObserveAfterResume,
}

#[derive(Clone, Copy)]
enum Action {
    Return,
    Terminal,
    Start,
    Resume,
    Sleep,
}

fn classify(phase: Phase, state: SandboxState) -> Action {
    match state {
        SandboxState::Started => Action::Return,
        SandboxState::Destroying | SandboxState::Destroyed | SandboxState::Error => {
            Action::Terminal
        }
        SandboxState::Stopped if matches!(phase, Phase::ObserveAfterResume) => Action::Terminal,
        SandboxState::Stopped if matches!(phase, Phase::Initial | Phase::Settle) => Action::Start,
        SandboxState::Paused if matches!(phase, Phase::Initial | Phase::Settle) => Action::Resume,
        _ => Action::Sleep,
    }
}

impl DaytonaClient {
    /// Observe the sandbox and, if appropriate, submit one start or resume request.
    ///
    /// This returns a fresh platform detail, not a mutable handle or a guarantee of
    /// durable readiness, restored sessions, identity, authorization, or cost. Every
    /// returned ID must exactly match the original ID; aliases are not resolved.
    /// Unlike Python, polling uses one bounded, completion-spaced deadline and no
    /// events. Requires a Tokio time driver.
    ///
    /// Starting or resuming can execute work and incur charges, including reservation
    /// purchases. State can race with the mutation. Errors, timeouts or cancellation
    /// may follow remote effects; never assume rollback or blindly replay. Reconcile
    /// deliberately. No retry, fallback, cleanup or toolbox readiness check is made.
    pub async fn start_sandbox(
        &self,
        sandbox_id: &str,
        options: WaitSandboxOptions,
    ) -> Result<SandboxDetail, Error> {
        validate_sandbox_id(sandbox_id)?;
        if !(Duration::from_millis(1)..=Duration::from_secs(24 * 60 * 60))
            .contains(&options.timeout)
            || !(Duration::from_millis(200)..=Duration::from_secs(60))
                .contains(&options.poll_interval)
        {
            return Err(Error::InvalidWaitOptions);
        }
        let now = Instant::now();
        let deadline = checked_start_deadline(options.timeout, |timeout| now.checked_add(timeout))?;
        let mut phase = Phase::Initial;
        loop {
            let detail = before_deadline(deadline, self.get_sandbox(sandbox_id)).await??;
            let action = if detail.id != sandbox_id {
                None
            } else {
                Some(classify(phase, detail.state))
            };
            // Classification and ID comparison are synchronous and cooperative.
            if Instant::now() >= deadline {
                return Err(Error::WaitTimeout);
            }
            match action.ok_or(Error::InvalidResponse)? {
                Action::Return => return Ok(detail),
                Action::Terminal => {
                    return Err(Error::SandboxTerminalState {
                        state: detail.state,
                    })
                }
                Action::Start => {
                    before_deadline(deadline, self.request_sandbox_start(sandbox_id)).await??;
                    phase = Phase::ObserveAfterStart;
                }
                Action::Resume => {
                    before_deadline(deadline, self.request_sandbox_resume(sandbox_id)).await??;
                    phase = Phase::ObserveAfterResume;
                }
                Action::Sleep => {
                    if matches!(phase, Phase::Initial) {
                        phase = if matches!(
                            detail.state,
                            SandboxState::Stopping | SandboxState::Pausing
                        ) {
                            Phase::Settle
                        } else {
                            Phase::Observe
                        };
                    }
                    let wake = Instant::now()
                        .checked_add(options.poll_interval)
                        .unwrap_or(deadline)
                        .min(deadline);
                    #[cfg(test)]
                    if let Some(observer) = &self.wait_sleep_observer {
                        let _ = observer.send(Instant::now());
                    }
                    before_deadline(deadline, tokio::time::sleep_until(wake)).await?;
                }
            }
        }
    }
}
