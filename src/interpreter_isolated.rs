use crate::{
    interpreter_context_create::InterpreterContextCreateOptions,
    interpreter_run::{build_code_body, build_code_body_with_checkpoint},
    process::execution_options_preflight,
    Error, ExecuteProcessOptions, InterpreterRunResult, PreparedToolbox, ProcessExecutionError,
    TIMEOUT,
};
use std::{collections::BTreeMap, fmt, time::Duration};
use tokio::time::Instant;

// Advance the real paused clock without yielding, so the completed inner
// operation and deadline become ready in the same timeout_at poll.
#[cfg(test)]
fn advance_in_poll(duration: Duration) {
    use std::{future::Future, task::Context};
    let mut future = std::pin::pin!(tokio::time::advance(duration));
    let mut context = Context::from_waker(std::task::Waker::noop());
    let _ = future.as_mut().poll(&mut context);
}

#[cfg(test)]
type CheckpointObserver<'a> = &'a (dyn Fn(IsolatedRunCheckpoint, Instant) -> Instant + Sync);

/// Test-only observations of the real shared isolated-run path.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct IsolatedRunObservation<'a> {
    pub(crate) checkpoint: Option<CheckpointObserver<'a>>,
    pub(crate) cleanup_chunk: Option<&'a tokio::sync::mpsc::UnboundedSender<usize>>,
    // Advance the real paused Tokio clock inside the corresponding future,
    // only after the actual operation has completed.
    pub(crate) after_lower_body: Option<Duration>,
    pub(crate) after_setup_result: Option<Duration>,
    pub(crate) after_cleanup_result: Option<Duration>,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IsolatedRunCheckpoint {
    AfterSetup,
    BeforeSerialization,
    AfterSerialization,
}

/// Literal isolated-context settings. No local environment is imported.
#[derive(Default)]
pub struct IsolatedInterpreterOptions<'a> {
    pub cwd: Option<&'a str>,
    pub env: Option<&'a BTreeMap<String, String>>,
    pub execution: ExecuteProcessOptions,
}

impl fmt::Debug for IsolatedInterpreterOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IsolatedInterpreterOptions([REDACTED])")
    }
}

/// Separate execution and cleanup outcomes. Contents are sensitive.
pub struct IsolatedInterpreterRun {
    execution: Result<InterpreterRunResult, ProcessExecutionError>,
    cleanup: Result<(), Error>,
}

impl fmt::Debug for IsolatedInterpreterRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IsolatedInterpreterRun([REDACTED])")
    }
}

impl IsolatedInterpreterRun {
    /// The execution outcome, independent of cleanup.
    pub fn execution(&self) -> Result<&InterpreterRunResult, &ProcessExecutionError> {
        self.execution.as_ref()
    }

    /// The independently bounded cleanup acknowledgement.
    pub fn cleanup(&self) -> Result<(), &Error> {
        self.cleanup.as_ref().map(|_| ())
    }

    /// Consume the result and retain both outcomes.
    pub fn into_parts(
        self,
    ) -> (
        Result<InterpreterRunResult, ProcessExecutionError>,
        Result<(), Error>,
    ) {
        (self.execution, self.cleanup)
    }
}

impl PreparedToolbox {
    /// Create a server-assigned context, attempt one run, then request deletion.
    ///
    /// Setup errors can follow remote creation but do not trigger a guessed-ID
    /// deletion. Unlike Python, cleanup failures are returned separately. Dropping
    /// this future stops local work, including pending cleanup; a request already
    /// sent may still take effect. Acknowledgements do not prove readiness,
    /// deletion, termination or cessation of costs. There is no retry, signal,
    /// polling cleanup, implicit default language, or Drop I/O. Body limits are
    /// checked after serialization, not an allocation ceiling.
    pub async fn run_isolated_interpreter(
        &self,
        code: &str,
        language: &str,
        options: IsolatedInterpreterOptions<'_>,
    ) -> Result<IsolatedInterpreterRun, Error> {
        self.run_isolated_interpreter_impl(
            code,
            language,
            options,
            #[cfg(test)]
            IsolatedRunObservation::default(),
        )
        .await
    }

    /// Observe synchronous checkpoints and cleanup chunks without replacing the
    /// real execution deadline. Only test builds expose this instrumentation.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) async fn run_isolated_interpreter_observed(
        &self,
        code: &str,
        language: &str,
        options: IsolatedInterpreterOptions<'_>,
        observation: IsolatedRunObservation<'_>,
    ) -> Result<IsolatedInterpreterRun, Error> {
        self.run_isolated_interpreter_impl(code, language, options, observation)
            .await
    }

    async fn run_isolated_interpreter_impl(
        &self,
        code: &str,
        language: &str,
        options: IsolatedInterpreterOptions<'_>,
        #[cfg(test)] observation: IsolatedRunObservation<'_>,
    ) -> Result<IsolatedInterpreterRun, Error> {
        if language.is_empty() || language == "shell" {
            return Err(Error::InvalidConfig);
        }
        let deadline = execution_options_preflight(&options.execution)?;
        build_code_body_with_checkpoint(code, language, "", options.cwd, || {
            #[cfg(test)]
            if let Some(duration) = observation.after_lower_body {
                advance_in_poll(duration);
            }
        })?;
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        // timeout_at polls the setup future first, preserving a fully validated
        // context if it returns at the deadline. Only that identity may be deleted.
        let context = tokio::time::timeout_at(deadline, async {
            let result = self
                .request_interpreter_context_create_inner(
                    language,
                    InterpreterContextCreateOptions {
                        context_id: None,
                        cwd: options.cwd,
                        env: options.env,
                    },
                    TIMEOUT,
                )
                .await;
            #[cfg(test)]
            if let Some(duration) = observation.after_setup_result {
                advance_in_poll(duration);
            }
            result
        })
        .await
        .map_err(|_| Error::Timeout)?;
        let context = match context {
            Ok(context) => context,
            Err(_) if Instant::now() >= deadline => return Err(Error::Timeout),
            Err(error) => return Err(error),
        };

        let now = Instant::now();
        #[cfg(test)]
        let now = observation.checkpoint.map_or(now, |checkpoint| {
            checkpoint(IsolatedRunCheckpoint::AfterSetup, now)
        });
        let execution = if now >= deadline {
            Err(ProcessExecutionError::start_timeout())
        } else {
            #[cfg(test)]
            if let Some(checkpoint) = observation.checkpoint {
                let _ = checkpoint(IsolatedRunCheckpoint::BeforeSerialization, Instant::now());
            }
            let body = build_code_body(code, language, &context.id, options.cwd);
            let now = Instant::now();
            #[cfg(test)]
            let now = observation.checkpoint.map_or(now, |checkpoint| {
                checkpoint(IsolatedRunCheckpoint::AfterSerialization, now)
            });
            if now >= deadline {
                Err(ProcessExecutionError::start_timeout())
            } else {
                match body {
                    Ok(body) => {
                        context
                            .run_prepared(body, deadline, options.execution, |_| Instant::now())
                            .await
                    }
                    Err(error) => Err(ProcessExecutionError::preflight(error)),
                }
            }
        };

        let cleanup_deadline = Instant::now() + Duration::from_secs(5);
        let cleanup = crate::before_deadline(cleanup_deadline, async {
            #[cfg(test)]
            let outcome = if let Some(observer) = observation.cleanup_chunk {
                self.request_interpreter_context_delete_observed(&context.id, TIMEOUT, observer)
                    .await
            } else {
                self.request_interpreter_context_delete_inner(&context.id, TIMEOUT)
                    .await
            };
            #[cfg(not(test))]
            let outcome = self
                .request_interpreter_context_delete_inner(&context.id, TIMEOUT)
                .await;
            #[cfg(test)]
            if let Some(duration) = observation.after_cleanup_result {
                advance_in_poll(duration);
            }
            outcome
        })
        .await
        .map_err(|_| Error::Timeout)
        .and_then(|outcome| outcome);
        Ok(IsolatedInterpreterRun { execution, cleanup })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_debug_redacts_values() {
        let mut env = BTreeMap::new();
        env.insert("key-secret".to_owned(), "value-secret".to_owned());
        let options = IsolatedInterpreterOptions {
            cwd: Some("cwd-secret"),
            env: Some(&env),
            execution: ExecuteProcessOptions::default(),
        };
        let debug = format!("{options:?}");
        for secret in ["key-secret", "value-secret", "cwd-secret"] {
            assert!(!debug.contains(secret));
        }
    }

    #[test]
    fn code_body_inclusive_cap_and_literal_fields() {
        let base = build_code_body("", "literal", "", Some("")).unwrap();
        let code = "x".repeat(65_536 - base.len());
        let body = build_code_body(&code, "literal", "", Some("")).unwrap();
        assert_eq!(body.len(), 65_536);
        assert!(matches!(
            build_code_body(&code, "literal", "id", Some("")),
            Err(Error::InvalidConfig)
        ));
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["sessionId"], "");
        assert_eq!(value["language"], "literal");
        assert_eq!(value["cwd"], "");
    }
}
