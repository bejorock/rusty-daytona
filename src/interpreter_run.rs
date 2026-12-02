use crate::{
    interpreter_run_result::InterpreterRunResult,
    process::{execution_options_preflight, validate_process_id},
    Error, ExecuteProcessOptions, InterpreterContext, ProcessExecutionError, TIMEOUT,
};

#[derive(serde::Serialize)]
struct CodeBody<'a> {
    kind: &'static str,
    code: &'a str,
    language: &'a str,
    #[serde(rename = "sessionId")]
    session_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    stdin: &'static str,
    #[serde(rename = "keepLogs")]
    keep_logs: &'static str,
}

pub(crate) fn build_code_body(
    code: &str,
    language: &str,
    session_id: &str,
    cwd: Option<&str>,
) -> Result<Vec<u8>, Error> {
    build_code_body_with_checkpoint(code, language, session_id, cwd, || {})
}

pub(crate) fn build_code_body_with_checkpoint(
    code: &str,
    language: &str,
    session_id: &str,
    cwd: Option<&str>,
    checkpoint: impl FnOnce(),
) -> Result<Vec<u8>, Error> {
    let body = serde_json::to_vec(&CodeBody {
        kind: "code",
        code,
        language,
        session_id,
        cwd,
        stdin: "closed",
        keep_logs: "on_exit_ttl",
    })
    .map_err(|_| Error::InvalidConfig)?;
    checkpoint();
    if body.len() > 65_536 {
        return Err(Error::InvalidConfig);
    }
    Ok(body)
}

impl InterpreterContext<'_> {
    /// Run code in this borrowed context, wait for a fresh terminal snapshot,
    /// and project bounded retained logs. The caller must serialize runs if
    /// ordering matters. Output is untrusted and may be incomplete.
    ///
    /// Cancellation, timeout or a lost acknowledgement can leave remote work
    /// running and incurring costs. No retry, interrupt, cleanup, association
    /// verification or per-context queue is provided. Timers are cooperative.
    pub async fn run(
        &self,
        code: &str,
        cwd: Option<&str>,
        options: ExecuteProcessOptions,
    ) -> Result<InterpreterRunResult, ProcessExecutionError> {
        self.run_with_projection_clock(code, cwd, options, |_| tokio::time::Instant::now())
            .await
    }

    // Injection is scoped to the synchronous projection checkpoint. The
    // inherited execution deadlines always use the real monotonic clock.
    pub(crate) async fn run_with_projection_clock(
        &self,
        code: &str,
        cwd: Option<&str>,
        options: ExecuteProcessOptions,
        projection_clock: impl FnOnce(tokio::time::Instant) -> tokio::time::Instant,
    ) -> Result<InterpreterRunResult, ProcessExecutionError> {
        let body = build_code_body(code, &self.language, &self.id, cwd)
            .map_err(ProcessExecutionError::preflight)?;
        let deadline =
            execution_options_preflight(&options).map_err(ProcessExecutionError::preflight)?;
        self.run_prepared(body, deadline, options, projection_clock)
            .await
    }

    pub(crate) async fn run_prepared(
        &self,
        body: Vec<u8>,
        deadline: tokio::time::Instant,
        options: ExecuteProcessOptions,
        projection_clock: impl FnOnce(tokio::time::Instant) -> tokio::time::Instant,
    ) -> Result<InterpreterRunResult, ProcessExecutionError> {
        let execution = self
            .toolbox
            .execute_prepared_kind_inner(
                options,
                deadline,
                || async {
                    let ack = self
                        .toolbox
                        .submit_process_launch(body, "code", TIMEOUT)
                        .await?;
                    if validate_process_id(ack.process_id()).is_err() || ack.process_id() == self.id
                    {
                        return Err(Error::InvalidResponse);
                    }
                    Ok(ack)
                },
                "code",
                |_| tokio::time::Instant::now(),
                #[cfg(test)]
                None,
            )
            .await?;
        let result = InterpreterRunResult::project(execution);
        finish_projection(result, deadline, projection_clock(deadline))
    }
}

pub(crate) fn finish_projection(
    result: InterpreterRunResult,
    deadline: tokio::time::Instant,
    now: tokio::time::Instant,
) -> Result<InterpreterRunResult, ProcessExecutionError> {
    if now >= deadline {
        Err(result.into_execution().projection_timeout())
    } else {
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{process::ProcessExecutionResult, ProcessExecutionPhase};
    use std::time::Duration;

    #[test]
    fn projection_deadline_tie_and_predeadline() {
        let deadline = tokio::time::Instant::now();
        let result = || {
            InterpreterRunResult::project(ProcessExecutionResult::projection_test_fixture(
                "sensitive-child",
            ))
        };
        let err = finish_projection(result(), deadline, deadline).unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Logs);
        assert!(matches!(err.error(), Error::ProcessExecutionTimeout));
        assert_eq!(err.process_id(), Some("sensitive-child"));
        assert_eq!(err.status().unwrap().process_id(), "sensitive-child");
        assert!(!format!("{err:?} {err}").contains("sensitive-child"));
        assert!(finish_projection(result(), deadline, deadline - Duration::from_millis(1)).is_ok());
    }
}
