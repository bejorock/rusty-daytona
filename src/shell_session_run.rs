use crate::{
    process::{execution_options_preflight, validate_process_id},
    Error, ExecuteProcessOptions, ProcessExecutionError, ProcessExecutionResult, ShellSession,
    ShellSessionCommandOptions, ShellSessionKeepLogs, TIMEOUT,
};

// Opt-in, thread-local observation of the synchronous preflight stages. The
// public future is polled on the observing thread and cannot yield in preflight.
#[cfg(test)]
pub(crate) mod preflight_observation {
    use std::cell::RefCell;

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Stage {
        OpenStdin,
        Retention,
        Body,
    }

    thread_local! {
        static STAGES: RefCell<Option<Vec<Stage>>> = const { RefCell::new(None) };
    }

    pub(crate) fn begin() {
        STAGES.with(|stages| *stages.borrow_mut() = Some(Vec::new()));
    }

    pub(crate) fn record(stage: Stage) {
        STAGES.with(|stages| {
            if let Some(stages) = stages.borrow_mut().as_mut() {
                stages.push(stage);
            }
        });
    }

    pub(crate) fn take() -> Vec<Stage> {
        STAGES.with(|stages| stages.borrow_mut().take().expect("observation not started"))
    }
}

impl ShellSession<'_> {
    /// Start a command in this session, wait for its terminal status and collect
    /// bounded whole binary log pages. This always re-reads the acknowledged child.
    ///
    /// This is not Python's inline/text result: local expiry is an error without
    /// partial logs. Retention metadata and EOF do not guarantee completeness.
    /// Cancellation, a timeout or a lost acknowledgement is local only and may
    /// follow a remote launch and costs, even without a known ID. No retry, kill,
    /// cleanup or association verification is performed. Server execution timeout
    /// escalation can end the shell; survival is not guaranteed. IDs, commands,
    /// credentials, cursors and output are sensitive. Timers are cooperative.
    pub async fn run(
        &self,
        command: &str,
        command_options: ShellSessionCommandOptions<'_>,
        options: ExecuteProcessOptions,
    ) -> Result<ProcessExecutionResult, ProcessExecutionError> {
        self.run_inner(
            command,
            command_options,
            options,
            |_: tokio::time::Instant| tokio::time::Instant::now(),
        )
        .await
    }

    async fn run_inner(
        &self,
        command: &str,
        command_options: ShellSessionCommandOptions<'_>,
        options: ExecuteProcessOptions,
        clock: impl FnMut(tokio::time::Instant) -> tokio::time::Instant,
    ) -> Result<ProcessExecutionResult, ProcessExecutionError> {
        #[cfg(test)]
        preflight_observation::record(preflight_observation::Stage::OpenStdin);
        if command_options.open_stdin {
            return Err(ProcessExecutionError::preflight(Error::InvalidConfig));
        }
        #[cfg(test)]
        preflight_observation::record(preflight_observation::Stage::Retention);
        if command_options.keep_logs == ShellSessionKeepLogs::None {
            return Err(ProcessExecutionError::preflight(Error::InvalidConfig));
        }
        #[cfg(test)]
        preflight_observation::record(preflight_observation::Stage::Body);
        let body = self
            .command_body(command, command_options)
            .map_err(ProcessExecutionError::preflight)?;
        let deadline =
            execution_options_preflight(&options).map_err(ProcessExecutionError::preflight)?;
        self.toolbox
            .execute_prepared_inner(
                options,
                deadline,
                || async {
                    let ack = self
                        .toolbox
                        .submit_process_launch(body, "exec", TIMEOUT)
                        .await?;
                    if validate_process_id(ack.process_id()).is_err() || ack.process_id() == self.id
                    {
                        return Err(Error::InvalidResponse);
                    }
                    Ok(ack)
                },
                clock,
                #[cfg(test)]
                None,
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PreparedToolbox, ProcessExecutionPhase, ProcessLogCollectStop, ProcessTerminalReason,
    };
    use serde_json::{json, Value};
    use std::{error::Error as _, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    const SESSION: &str = "session/\"☃\nsecret";
    const CHILD: &str = "child/☃secret";
    const TOKEN: &str = "toolbox-secret";
    const WATCHDOG: Duration = Duration::from_secs(5);

    fn dto(id: &str, state: &str) -> Value {
        json!({"id": id, "kind": "exec", "cwd": "/", "stdin": "closed", "keepLogs": "on_exit_ttl", "state": state, "createdAt": "2030-01-01T00:00:00Z", "truncatedHead": false, "exitCode": 9, "reason": "timed_out", "sessionId": "ignored-association"})
    }
    fn page(next: &str, eof: bool) -> Value {
        json!({"frames": [{"cursor":"frame-secret", "channel":"channel-secret", "timestamp":0, "data":"AP8="}], "nextCursor":next, "truncatedHead":true, "firstAvailableCursor":"first-secret", "eof":eof})
    }
    async fn read_request(socket: &mut TcpStream) -> String {
        timeout(WATCHDOG, async {
            let mut data = Vec::new();
            let mut buf = [0; 8192];
            loop {
                let n = socket.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                data.extend_from_slice(&buf[..n]);
                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&data[..pos]).unwrap();
                    let len = headers
                        .lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if data.len() >= pos + 4 + len {
                        return String::from_utf8(data).unwrap();
                    }
                }
            }
        })
        .await
        .unwrap()
    }
    async fn fixture(
        replies: Vec<(u16, String)>,
    ) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/prefix%2Fsecret", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for (status, body) in replies {
                let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
                requests.push(read_request(&mut socket).await);
                let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                timeout(WATCHDOG, socket.write_all(response.as_bytes()))
                    .await
                    .unwrap()
                    .unwrap();
            }
            requests
        });
        (
            PreparedToolbox {
                endpoint,
                token: TOKEN.into(),
                expires_at: "2030-01-01T00:00:00Z".into(),
            },
            task,
        )
    }
    fn ok(value: Value) -> (u16, String) {
        (200, value.to_string())
    }
    async fn finish(task: tokio::task::JoinHandle<Vec<String>>) -> Vec<String> {
        timeout(WATCHDOG, task).await.unwrap().unwrap()
    }
    fn header_check(request: &str) {
        let h = request.split_once("\r\n\r\n").unwrap().0.to_lowercase();
        for expected in [
            format!("authorization: bearer {TOKEN}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(h.contains(&expected), "missing header {expected}");
        }
        assert!(!h.contains("platform-secret"));
    }

    #[tokio::test]
    async fn terminal_ack_is_reread_then_binary_pages_with_binding_and_redaction() {
        for state in ["terminal", "future-state"] {
            let (toolbox, server) = fixture(vec![
                ok(dto(CHILD, state)),
                ok(dto(CHILD, "terminal")),
                ok(page("next/☃secret", false)),
                ok(page("", true)),
            ])
            .await;
            let session = toolbox.connect_shell_session(SESSION).unwrap();
            let opts = ShellSessionCommandOptions {
                name: Some("name-secret"),
                keep_logs: ShellSessionKeepLogs::UntilCleanup,
                execution_timeout: Duration::from_nanos(1),
                ..Default::default()
            };
            let result = session
                .run("command-\"☃secret", opts, ExecuteProcessOptions::default())
                .await
                .unwrap();
            let requests = finish(server).await;
            assert!(requests[0].starts_with("POST /prefix%2Fsecret/processes HTTP/1.1\r\n"));
            let body: Value =
                serde_json::from_str(requests[0].split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(
                body,
                json!({"kind":"exec", "shellCommand":"command-\"☃secret", "sessionId":SESSION, "stdin":"closed", "keepLogs":"until_cleanup", "name":"name-secret", "timeoutMs":1})
            );
            assert!(requests[1].starts_with(
                "GET /prefix%2Fsecret/processes/child%2F%E2%98%83secret HTTP/1.1\r\n"
            ));
            assert!(requests[2].starts_with("GET /prefix%2Fsecret/processes/child%2F%E2%98%83secret/logs?encoding=base64&limit=128 HTTP/1.1\r\n"));
            assert!(requests[3].starts_with("GET /prefix%2Fsecret/processes/child%2F%E2%98%83secret/logs?encoding=base64&limit=128&cursor=next%2F%E2%98%83secret HTTP/1.1\r\n"));
            for r in &requests {
                header_check(r);
            }
            assert_eq!(result.status().completion().unwrap().exit_code, Some(9));
            assert_eq!(
                result.status().completion().unwrap().reason,
                Some(ProcessTerminalReason::TimedOut)
            );
            assert_eq!(result.logs().stop(), ProcessLogCollectStop::Eof);
            assert_eq!(result.logs().resume_cursor(), None);
            assert_eq!(result.logs().pages()[0].frames()[0].data(), &[0, 255]);
            assert_eq!(
                result.logs().pages()[0].first_available_cursor(),
                Some("first-secret")
            );
            assert!(result.logs().pages()[0].truncated_head());
            let formatted = format!(
                "{result:?} {:?} {:?} {:?} {session:?} {opts:?}",
                result.status(),
                result.logs().pages()[0],
                result.logs().pages()[0].frames()[0]
            );
            for secret in [
                SESSION,
                CHILD,
                TOKEN,
                "command-",
                "name-secret",
                "frame-secret",
                "channel-secret",
                "first-secret",
            ] {
                assert!(!formatted.contains(secret));
            }
        }
    }

    #[tokio::test]
    async fn preflight_precedence_and_compact_body_cap() {
        let (toolbox, server) = fixture(vec![
            ok(dto(CHILD, "terminal")),
            ok(dto(CHILD, "terminal")),
            ok(page("", true)),
        ])
        .await;
        let session = toolbox.connect_shell_session(SESSION).unwrap();
        let invalid = ShellSessionCommandOptions {
            open_stdin: true,
            keep_logs: ShellSessionKeepLogs::None,
            execution_timeout: Duration::MAX,
            ..Default::default()
        };
        let error = session
            .run("", invalid, ExecuteProcessOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.phase(), ProcessExecutionPhase::Preflight);
        assert!(matches!(error.error(), Error::InvalidConfig));
        let invalid = ShellSessionCommandOptions {
            open_stdin: false,
            ..invalid
        };
        assert!(matches!(
            session
                .run("", invalid, ExecuteProcessOptions::default())
                .await
                .unwrap_err()
                .error(),
            Error::InvalidConfig
        ));
        let invalid = ShellSessionCommandOptions {
            keep_logs: ShellSessionKeepLogs::OnExitTtl,
            ..invalid
        };
        assert!(matches!(
            session
                .run(
                    &"x".repeat(65_537),
                    invalid,
                    ExecuteProcessOptions::default()
                )
                .await
                .unwrap_err()
                .error(),
            Error::InvalidProcessExecutionTimeout
        ));
        let mut options = ExecuteProcessOptions::default();
        options.wait.timeout = Duration::ZERO;
        assert!(matches!(
            session
                .run(&"x".repeat(65_537), Default::default(), options)
                .await
                .unwrap_err()
                .error(),
            Error::InvalidConfig
        ));
        let mut options = ExecuteProcessOptions::default();
        options.wait.timeout = Duration::ZERO;
        options.logs.cursor = Some(String::new());
        options.timeout = Duration::ZERO;
        assert!(matches!(
            session
                .run("", Default::default(), options)
                .await
                .unwrap_err()
                .error(),
            Error::InvalidWaitOptions
        ));
        let mut options = ExecuteProcessOptions::default();
        options.logs.cursor = Some(String::new());
        options.timeout = Duration::ZERO;
        let error = session
            .run("", Default::default(), options)
            .await
            .unwrap_err();
        assert!(matches!(error.error(), Error::InvalidLogCollectOptions));
        assert!(error.process_id().is_none() && error.status().is_none());
        let base = session
            .command_body("\"☃", Default::default())
            .unwrap()
            .len();
        let command = format!("\"☃{}", "x".repeat(65_536 - base));
        assert!(matches!(
            session
                .run(
                    &format!("{command}x"),
                    Default::default(),
                    Default::default()
                )
                .await
                .unwrap_err()
                .error(),
            Error::InvalidConfig
        ));
        session
            .run(&command, Default::default(), Default::default())
            .await
            .unwrap();
        let requests = finish(server).await;
        assert_eq!(requests[0].split_once("\r\n\r\n").unwrap().1.len(), 65_536);
    }

    #[tokio::test]
    async fn invalid_ack_and_wait_errors_preserve_correct_metadata() {
        for id in ["", " ", ".", "..", SESSION] {
            let (toolbox, server) = fixture(vec![ok(dto(id, "terminal"))]).await;
            let session = toolbox.connect_shell_session(SESSION).unwrap();
            let err = session
                .run("command-secret", Default::default(), Default::default())
                .await
                .unwrap_err();
            assert_eq!(err.phase(), ProcessExecutionPhase::Start);
            assert!(matches!(err.error(), Error::InvalidResponse));
            assert!(err.process_id().is_none() && err.status().is_none());
            finish(server).await;
        }
        for response in [dto("another-id", "terminal"), {
            let mut value = dto(CHILD, "terminal");
            value["kind"] = json!("session");
            value
        }] {
            let (toolbox, server) = fixture(vec![ok(dto(CHILD, "terminal")), ok(response)]).await;
            let err = toolbox
                .connect_shell_session(SESSION)
                .unwrap()
                .run("command-secret", Default::default(), Default::default())
                .await
                .unwrap_err();
            assert_eq!(err.phase(), ProcessExecutionPhase::Wait);
            assert!(matches!(err.error(), Error::InvalidResponse));
            assert_eq!(err.process_id(), Some(CHILD));
            assert!(err.status().is_none());
            let formatted = format!("{err:?} {err} {}", err.source().unwrap());
            for secret in [SESSION, CHILD, TOKEN, "command-secret"] {
                assert!(!formatted.contains(secret));
            }
            finish(server).await;
        }
    }

    #[tokio::test]
    async fn budget_stop_and_late_log_error_keep_terminal_status() {
        let (toolbox, server) = fixture(vec![
            ok(dto(CHILD, "running")),
            ok(dto(CHILD, "terminal")),
            ok(page("next-secret", false)),
        ])
        .await;
        let mut options = ExecuteProcessOptions::default();
        options.logs.max_pages = 1;
        let result = toolbox
            .connect_shell_session(SESSION)
            .unwrap()
            .run("", Default::default(), options)
            .await
            .unwrap();
        assert_eq!(result.logs().stop(), ProcessLogCollectStop::PageBudget);
        assert_eq!(result.logs().resume_cursor(), Some("next-secret"));
        assert_eq!(result.logs().pages()[0].frames()[0].data(), &[0, 255]);
        finish(server).await;
        let (toolbox, server) = fixture(vec![
            ok(dto(CHILD, "running")),
            ok(dto(CHILD, "terminal")),
            ok(page("next-secret", false)),
            (200, "not-json".into()),
        ])
        .await;
        let err = toolbox
            .connect_shell_session(SESSION)
            .unwrap()
            .run("command-secret", Default::default(), Default::default())
            .await
            .unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Logs);
        assert!(matches!(err.error(), Error::InvalidResponse));
        assert_eq!(err.process_id(), Some(CHILD));
        assert_eq!(
            err.status().unwrap().completion().unwrap().exit_code,
            Some(9)
        );
        let formatted = format!("{err:?} {err} {}", err.source().unwrap());
        for secret in [SESSION, CHILD, TOKEN, "command-secret", "next-secret"] {
            assert!(!formatted.contains(secret));
        }
        finish(server).await;
    }

    #[tokio::test]
    async fn strict_ties_capture_only_usable_child_and_terminal_status() {
        for (id, boundary, phase, has_id, has_status, count) in [
            (CHILD, 2, ProcessExecutionPhase::Start, true, false, 1),
            (SESSION, 2, ProcessExecutionPhase::Start, false, false, 1),
            (CHILD, 4, ProcessExecutionPhase::Wait, true, true, 2),
            (CHILD, 6, ProcessExecutionPhase::Logs, true, true, 3),
        ] {
            let responses = vec![
                ok(dto(id, "terminal")),
                ok(dto(CHILD, "terminal")),
                ok(page("", true)),
            ];
            let (toolbox, server) = fixture(responses.into_iter().take(count).collect()).await;
            let session = toolbox.connect_shell_session(SESSION).unwrap();
            let mut calls = 0;
            let err = session
                .run_inner(
                    "secret",
                    Default::default(),
                    Default::default(),
                    |deadline| {
                        calls += 1;
                        if calls == boundary {
                            deadline
                        } else {
                            deadline - Duration::from_millis(1)
                        }
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(err.phase(), phase);
            assert!(matches!(err.error(), Error::ProcessExecutionTimeout));
            assert_eq!(err.process_id().is_some(), has_id);
            assert_eq!(err.status().is_some(), has_status);
            assert_eq!(finish(server).await.len(), count);
        }
    }

    #[tokio::test]
    async fn cancellation_after_observed_start_wait_or_log_is_local() {
        for phase in 0..3 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
            let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let mut observed_tx = Some(observed_tx);
                let mut release_rx = Some(release_rx);
                for index in 0..=phase {
                    let (mut socket, _) =
                        timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
                    let request = read_request(&mut socket).await;
                    if index == phase {
                        assert!(request.starts_with(if phase == 0 { "POST " } else { "GET " }));
                        observed_tx.take().unwrap().send(()).unwrap();
                        timeout(WATCHDOG, release_rx.take().unwrap())
                            .await
                            .unwrap()
                            .unwrap();
                        let mut byte = [0; 1];
                        assert_eq!(
                            timeout(WATCHDOG, socket.read(&mut byte))
                                .await
                                .unwrap()
                                .unwrap(),
                            0
                        );
                        // The listener stays alive through cancellation, and pending queued work is checked without a timing race.
                        let waker = std::task::Waker::noop();
                        let mut cx = std::task::Context::from_waker(waker);
                        assert!(listener.poll_accept(&mut cx).is_pending());
                        return;
                    }
                    let body =
                        dto(CHILD, if index == 0 { "running" } else { "terminal" }).to_string();
                    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    socket.write_all(response.as_bytes()).await.unwrap();
                }
            });
            let handle = tokio::spawn(async move {
                let toolbox = PreparedToolbox {
                    endpoint,
                    token: TOKEN.into(),
                    expires_at: "2030-01-01T00:00:00Z".into(),
                };
                toolbox
                    .connect_shell_session(SESSION)
                    .unwrap()
                    .run("command-secret", Default::default(), Default::default())
                    .await
            });
            timeout(WATCHDOG, observed_rx).await.unwrap().unwrap();
            handle.abort();
            assert!(timeout(WATCHDOG, handle)
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled());
            release_tx.send(()).unwrap();
            timeout(WATCHDOG, server).await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn continuation_reduces_remaining_frame_limit_and_stops_whole() {
        let (toolbox, server) = fixture(vec![
            ok(dto(CHILD, "running")),
            ok(dto(CHILD, "terminal")),
            ok(page("cursor/secret", false)),
            ok(page("resume-secret", false)),
        ])
        .await;
        let mut options = ExecuteProcessOptions::default();
        options.logs.page_limit = 3;
        options.logs.max_frames = 2;
        let result = toolbox
            .connect_shell_session(SESSION)
            .unwrap()
            .run("", Default::default(), options)
            .await
            .unwrap();
        assert_eq!(result.logs().stop(), ProcessLogCollectStop::FrameBudget);
        assert_eq!(result.logs().pages().len(), 2);
        assert_eq!(result.logs().resume_cursor(), Some("resume-secret"));
        let requests = finish(server).await;
        assert!(requests[2].starts_with("GET /prefix%2Fsecret/processes/child%2F%E2%98%83secret/logs?encoding=base64&limit=2 HTTP/1.1"));
        assert!(requests[3].starts_with("GET /prefix%2Fsecret/processes/child%2F%E2%98%83secret/logs?encoding=base64&limit=1&cursor=cursor%2Fsecret HTTP/1.1"));
    }

    #[tokio::test]
    async fn start_http_and_malformed_ack_remain_typed() {
        for (reply, expected) in [
            (
                (403, "bad-secret".to_string()),
                Error::HttpStatus { status: 403 },
            ),
            ((200, "bad-secret".to_string()), Error::InvalidResponse),
            (
                ok(json!({"id": CHILD, "kind":"session"})),
                Error::InvalidResponse,
            ),
        ] {
            let (toolbox, server) = fixture(vec![reply]).await;
            let err = toolbox
                .connect_shell_session(SESSION)
                .unwrap()
                .run("command-secret", Default::default(), Default::default())
                .await
                .unwrap_err();
            assert_eq!(err.phase(), ProcessExecutionPhase::Start);
            assert_eq!(err.error(), &expected);
            assert!(err.process_id().is_none());
            assert!(err.status().is_none());
            assert!(!format!("{err:?} {err}").contains("bad-secret"));
            finish(server).await;
        }
    }

    #[tokio::test]
    async fn timeout_conversion_and_empty_values_on_wire() {
        for (duration, expected) in [
            (Duration::ZERO, None),
            (Duration::from_nanos(1), Some(1_u64)),
            (Duration::from_millis(1) + Duration::from_nanos(1), Some(2)),
            (Duration::from_millis(2_147_483_647), Some(2_147_483_647)),
        ] {
            let (toolbox, server) = fixture(vec![
                ok(dto(CHILD, "terminal")),
                ok(dto(CHILD, "terminal")),
                ok(page("", true)),
            ])
            .await;
            let command_options = ShellSessionCommandOptions {
                execution_timeout: duration,
                name: Some(""),
                ..Default::default()
            };
            toolbox
                .connect_shell_session(SESSION)
                .unwrap()
                .run("", command_options, Default::default())
                .await
                .unwrap();
            let requests = finish(server).await;
            let body: Value =
                serde_json::from_str(requests[0].split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["shellCommand"], "");
            assert_eq!(body["name"], "");
            assert_eq!(body.get("timeoutMs").and_then(Value::as_u64), expected);
        }
        let (toolbox, server) = fixture(vec![]).await;
        let command_options = ShellSessionCommandOptions {
            execution_timeout: Duration::from_millis(2_147_483_647) + Duration::from_nanos(1),
            ..Default::default()
        };
        let err = toolbox
            .connect_shell_session(SESSION)
            .unwrap()
            .run("", command_options, Default::default())
            .await
            .unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Preflight);
        assert_eq!(err.error(), &Error::InvalidProcessExecutionTimeout);
        finish(server).await;
    }
}
