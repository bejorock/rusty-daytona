use crate::{
    encode_sandbox_id, parse_detail, validate_sandbox_id, DaytonaClient, Error, SandboxDetail,
    SandboxState, SandboxWaitTarget, WaitSandboxOptions,
};
use std::time::Duration;
use tokio::time::Instant;

#[cfg(test)]
tokio::task_local! {
    static LONG_POLL_PREFLIGHT: std::cell::RefCell<Vec<&'static str>>;
}

#[cfg(test)]
fn trace_preflight(phase: &'static str) {
    let _ = LONG_POLL_PREFLIGHT.try_with(|trace| trace.borrow_mut().push(phase));
}

// Production calls this only with a positive remaining budget. Perform the
// ceiling in u128 and clamp before narrowing to the wire integer.
fn hold_millis(remaining: Duration) -> u64 {
    remaining.as_nanos().div_ceil(1_000_000).clamp(1, 30_000) as u64
}

fn checked_overall_deadline(
    timeout: Duration,
    checked_add: impl FnOnce(Duration) -> Option<Instant>,
) -> Result<Instant, Error> {
    checked_add(timeout).ok_or(Error::InvalidWaitOptions)
}

fn capped_add(
    overall: Instant,
    step: Duration,
    checked_add: impl FnOnce(Duration) -> Option<Instant>,
) -> Instant {
    checked_add(step).unwrap_or(overall).min(overall)
}

fn deadline_error(overall: Instant, effective: Instant) -> Option<Error> {
    let now = Instant::now();
    if now >= overall {
        Some(Error::WaitTimeout)
    } else if effective < overall && now >= effective {
        Some(Error::Timeout)
    } else {
        None
    }
}

async fn read_before<T>(
    overall: Instant,
    effective: Instant,
    read: impl std::future::Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    if let Some(error) = deadline_error(overall, effective) {
        return Err(error);
    }
    let result = tokio::time::timeout_at(effective, read).await;
    if let Some(error) = deadline_error(overall, effective) {
        return Err(error);
    }
    result.unwrap_or(Err(Error::Timeout))
}

fn target_query(target: SandboxWaitTarget) -> (&'static str, &'static str, SandboxState) {
    match target {
        SandboxWaitTarget::Queued => ("wait", "queued", SandboxState::Queued),
        SandboxWaitTarget::Starting => ("wait", "booting", SandboxState::Starting),
        SandboxWaitTarget::Started => ("wait", "running", SandboxState::Started),
        SandboxWaitTarget::Pausing => ("wait", "pausing", SandboxState::Pausing),
        SandboxWaitTarget::Paused => ("wait", "paused", SandboxState::Paused),
        SandboxWaitTarget::Stopping => ("wait", "stopping", SandboxState::Stopping),
        SandboxWaitTarget::Stopped => ("wait", "stopped", SandboxState::Stopped),
        SandboxWaitTarget::Destroying => ("wait", "deleting", SandboxState::Destroying),
        SandboxWaitTarget::Destroyed => ("wait_exact", "deleted", SandboxState::Destroyed),
    }
}

impl DaytonaClient {
    /// Wait for one platform state using bounded server-held reads.
    ///
    /// Each request uses the original ID and an integer hold of at most 30 seconds.
    /// Starts are paced by `poll_interval`; the overall monotonic deadline covers
    /// each request, body, parsing and sleep, alongside the independent network
    /// timeout. A Tokio time driver is required. No retries, event subscription,
    /// queryless fallback, mutation or cleanup are performed.
    ///
    /// The returned detail is only a wire observation, not an identity, liveness,
    /// deletion, readiness, quiescence or cost guarantee. Dropping the future
    /// stops local polling but does not prove cancellation of a transmitted request.
    /// Real server hold and terminal behavior are not verified by this client.
    pub async fn wait_sandbox_long_poll(
        &self,
        sandbox_id: &str,
        target: SandboxWaitTarget,
        options: WaitSandboxOptions,
    ) -> Result<SandboxDetail, Error> {
        #[cfg(test)]
        trace_preflight("id");
        validate_sandbox_id(sandbox_id)?;
        #[cfg(test)]
        trace_preflight("options");
        if !(Duration::from_millis(1)..=Duration::from_secs(24 * 60 * 60))
            .contains(&options.timeout)
            || !(Duration::from_millis(200)..=Duration::from_secs(60))
                .contains(&options.poll_interval)
        {
            return Err(Error::InvalidWaitOptions);
        }
        #[cfg(test)]
        trace_preflight("deadline");
        let start = Instant::now();
        let overall =
            checked_overall_deadline(options.timeout, |timeout| start.checked_add(timeout))?;
        let (query_key, query_value, target_state) = target_query(target);

        loop {
            let launch = Instant::now();
            if launch >= overall {
                return Err(Error::WaitTimeout);
            }
            let hold = hold_millis(overall.duration_since(launch));
            let slice = Duration::from_millis(hold) + Duration::from_secs(5);
            let effective = capped_add(overall, slice, |step| launch.checked_add(step));
            let url = format!(
                "{}/sandboxes/{}?{}={}&timeout_ms={}",
                self.base,
                encode_sandbox_id(sandbox_id),
                query_key,
                query_value,
                hold
            );
            let detail = read_before(overall, effective, async {
                parse_detail(self.get_json(url).await?)
            })
            .await?;
            if detail.state == target_state {
                return Ok(detail);
            }
            match detail.state {
                SandboxState::Destroying if target == SandboxWaitTarget::Destroyed => {}
                SandboxState::Destroying | SandboxState::Destroyed | SandboxState::Error => {
                    return Err(Error::SandboxTerminalState {
                        state: detail.state,
                    });
                }
                _ => {}
            }
            let floor = capped_add(overall, options.poll_interval, |step| {
                launch.checked_add(step)
            });
            let now = Instant::now();
            if now >= overall {
                return Err(Error::WaitTimeout);
            }
            if now < floor {
                #[cfg(test)]
                if let Some(observer) = &self.wait_sleep_observer {
                    let _ = observer.send(Instant::now());
                }
                tokio::time::sleep_until(floor).await;
            }
        }
    }
}

#[cfg(test)]
#[path = "sandbox_long_poll_classification_tests.rs"]
mod classification_tests;
#[cfg(test)]
#[path = "sandbox_long_poll_pacing_tests.rs"]
mod pacing_tests;
#[cfg(test)]
#[path = "sandbox_long_poll_timers_tests.rs"]
mod timers_tests;
#[cfg(test)]
#[path = "sandbox_long_poll_wire_tests.rs"]
mod wire_tests;
