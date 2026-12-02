//! Bounded, read-only Docker readiness observation.
use crate::{
    docker_status::project, toolbox_read_json::read_toolbox_json, DockerState, DockerStatus, Error,
    JsonParser, PreparedToolbox,
};
use std::{fmt, time::Duration};
use tokio::time::{sleep_until, timeout_at, Instant};

/// Category of a Docker readiness failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DockerWaitErrorKind {
    InvalidTimeout,
    WaitTimeout,
    NotReady,
    Request,
}

/// A redacted failure. Status and request details require explicit accessors.
pub struct DockerWaitError {
    kind: DockerWaitErrorKind,
    last: Option<DockerStatus>,
    request: Option<Error>,
}

impl DockerWaitError {
    /// Failure category.
    pub fn kind(&self) -> DockerWaitErrorKind {
        self.kind
    }
    /// Last fully parsed, pre-deadline observation, potentially sensitive.
    pub fn last_status(&self) -> Option<&DockerStatus> {
        self.last.as_ref()
    }
    /// Sanitized underlying request error, only for request failures.
    pub fn request_error(&self) -> Option<&Error> {
        self.request.as_ref()
    }
    fn new(kind: DockerWaitErrorKind, last: Option<DockerStatus>, request: Option<Error>) -> Self {
        Self {
            kind,
            last,
            request,
        }
    }
}

impl fmt::Display for DockerWaitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Docker readiness wait failed: {:?}", self.kind)
    }
}
impl fmt::Debug for DockerWaitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DockerWaitError")
            .field("kind", &self.kind)
            .finish()
    }
}
impl std::error::Error for DockerWaitError {}

#[cfg(test)]
thread_local! {
    static POLL_SLEEP_OBSERVER: std::cell::RefCell<Option<tokio::sync::oneshot::Sender<()>>> = const { std::cell::RefCell::new(None) };
    static POLL_START_OBSERVER: std::cell::RefCell<Option<Vec<Instant>>> = const { std::cell::RefCell::new(None) };
}

fn completed_projection(
    now: Instant,
    deadline: Instant,
    last: Option<DockerStatus>,
    result: Result<DockerStatus, Error>,
) -> Result<DockerStatus, DockerWaitError> {
    if now >= deadline {
        return Err(DockerWaitError::new(
            DockerWaitErrorKind::WaitTimeout,
            last,
            None,
        ));
    }
    result.map_err(|error| DockerWaitError::new(DockerWaitErrorKind::Request, last, Some(error)))
}

fn wait_ms(remaining: Duration) -> u64 {
    // Cap before converting; fractional milliseconds round up.
    let nanos = remaining.min(Duration::from_secs(1)).as_nanos();
    nanos.div_ceil(1_000_000) as u64
}

impl PreparedToolbox {
    /// Poll Docker status using this prepared bearer until ready or the strict local deadline.
    ///
    /// The explicit timeout must be between 1 ms and 24 hours inclusive. Unlike
    /// Python, there is no unbounded timeout or grace. This performs no startup,
    /// credential refresh, or cleanup; cancellation stops local work only. The
    /// endpoint must be trusted and this observation does not prove engine usability.
    pub async fn wait_docker_ready(
        &self,
        timeout: Duration,
    ) -> Result<DockerStatus, DockerWaitError> {
        if !(Duration::from_millis(1)..=Duration::from_secs(86_400)).contains(&timeout) {
            return Err(DockerWaitError::new(
                DockerWaitErrorKind::InvalidTimeout,
                None,
                None,
            ));
        }
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return Err(DockerWaitError::new(
                DockerWaitErrorKind::InvalidTimeout,
                None,
                None,
            ));
        };
        let mut last = None;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(DockerWaitError::new(
                    DockerWaitErrorKind::WaitTimeout,
                    last,
                    None,
                ));
            }
            let ms = wait_ms(deadline.duration_since(now));
            let route = format!("/docker/status?waitMs={ms}");
            let start = Instant::now();
            #[cfg(test)]
            POLL_START_OBSERVER.with(|slot| {
                if let Some(starts) = slot.borrow_mut().as_mut() {
                    starts.push(start);
                }
            });
            let response = timeout_at(
                deadline,
                read_toolbox_json(
                    self,
                    &route,
                    Duration::from_millis(ms) + Duration::from_secs(5),
                    |body| JsonParser::parse(body),
                ),
            )
            .await;
            if Instant::now() >= deadline {
                return Err(DockerWaitError::new(
                    DockerWaitErrorKind::WaitTimeout,
                    last,
                    None,
                ));
            }
            let result = match response {
                Ok(result) => result.and_then(project),
                Err(_) => {
                    return Err(DockerWaitError::new(
                        DockerWaitErrorKind::WaitTimeout,
                        last,
                        None,
                    ))
                }
            };
            let status = completed_projection(Instant::now(), deadline, last, result)?;
            match status.state() {
                DockerState::Ready => return Ok(status),
                DockerState::NotPresent
                | DockerState::Disabled
                | DockerState::Unmanaged
                | DockerState::Failed
                | DockerState::Unsupported => {
                    return Err(DockerWaitError::new(
                        DockerWaitErrorKind::NotReady,
                        Some(status),
                        None,
                    ));
                }
                DockerState::Starting | DockerState::Deferred | DockerState::Unknown => {
                    last = Some(status)
                }
            }
            #[cfg(test)]
            POLL_SLEEP_OBSERVER.with(|slot| {
                if let Some(sender) = slot.borrow_mut().take() {
                    let _ = sender.send(());
                }
            });
            let next = start + Duration::from_millis(500);
            sleep_until(next.min(deadline)).await;
        }
    }
}

#[cfg(test)]
#[path = "docker_wait_tests.rs"]
mod tests;
