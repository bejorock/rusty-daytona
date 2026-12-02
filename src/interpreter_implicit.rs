use crate::{
    interpreter_run::finish_projection,
    process::{execution_options_preflight, validate_process_id},
    Error, ExecuteProcessOptions, InterpreterRunResult, PreparedToolbox, ProcessExecutionError,
    TIMEOUT,
};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    sync::{Arc, Mutex, Weak},
};
use tokio::{sync::Mutex as AsyncMutex, time::Instant};

/// Literal context-free execution settings; no local environment is imported.
#[derive(Default)]
pub struct ImplicitInterpreterOptions<'a> {
    pub language: Option<&'a str>,
    pub cwd: Option<&'a str>,
    pub env: Option<&'a BTreeMap<String, String>>,
    pub execution: ExecuteProcessOptions,
}

impl fmt::Debug for ImplicitInterpreterOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImplicitInterpreterOptions([REDACTED])")
    }
}

/// A local, per-language ordering service borrowing a prepared toolbox.
///
/// Reuse the same service to order local runs. Separate services and other
/// interpreter APIs do not share gates. Cancellation releases the local gate,
/// but may leave remote work running and incurring costs. Local ordering is not
/// proof of remote serialization, termination, language support or kernel state.
pub struct ImplicitInterpreter<'a> {
    toolbox: &'a PreparedToolbox,
    gates: Mutex<HashMap<String, Weak<AsyncMutex<()>>>>,
}

impl fmt::Debug for ImplicitInterpreter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImplicitInterpreter([REDACTED])")
    }
}

#[derive(serde::Serialize)]
struct CodeBody<'a> {
    kind: &'static str,
    code: &'a str,
    language: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<&'a BTreeMap<String, String>>,
    stdin: &'static str,
    #[serde(rename = "keepLogs")]
    keep_logs: &'static str,
}

fn build_body(
    code: &str,
    language: &str,
    options: &ImplicitInterpreterOptions<'_>,
) -> Result<Vec<u8>, Error> {
    let body = serde_json::to_vec(&CodeBody {
        kind: "code",
        code,
        language,
        cwd: options.cwd,
        env: options.env,
        stdin: "closed",
        keep_logs: "on_exit_ttl",
    })
    .map_err(|_| Error::InvalidConfig)?;
    if body.len() > 65_536 {
        return Err(Error::InvalidConfig);
    }
    Ok(body)
}

impl PreparedToolbox {
    /// Construct an independent, initially empty local ordering service without I/O.
    pub fn implicit_interpreter(&self) -> ImplicitInterpreter<'_> {
        ImplicitInterpreter {
            toolbox: self,
            gates: Mutex::new(HashMap::new()),
        }
    }
}

impl ImplicitInterpreter<'_> {
    fn gate(&self, language: &str) -> Arc<AsyncMutex<()>> {
        let mut gates = self
            .gates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        gates.retain(|_, gate| gate.strong_count() != 0);
        if let Some(gate) = gates.get(language).and_then(Weak::upgrade) {
            return gate;
        }
        let gate = Arc::new(AsyncMutex::new(()));
        gates.insert(language.to_owned(), Arc::downgrade(&gate));
        gate
    }

    /// Submit one context-free code process and collect bounded retained logs.
    ///
    /// The absolute local deadline includes serialization, queueing, execution
    /// and projection. No retries, interrupts, session cleanup, remote locking or
    /// unbounded waits are performed. Lost acknowledgements are ambiguous; do
    /// not infer exactly-once execution or cessation of costs. Serialized body
    /// size is bounded after allocation, not a hard allocation ceiling.
    pub async fn run(
        &self,
        code: &str,
        options: ImplicitInterpreterOptions<'_>,
    ) -> Result<InterpreterRunResult, ProcessExecutionError> {
        let language = options.language.unwrap_or("python");
        if language.is_empty() || language == "shell" {
            return Err(ProcessExecutionError::preflight(Error::InvalidConfig));
        }
        let deadline = execution_options_preflight(&options.execution)
            .map_err(ProcessExecutionError::preflight)?;
        let body =
            build_body(code, language, &options).map_err(ProcessExecutionError::preflight)?;
        if Instant::now() >= deadline {
            return Err(ProcessExecutionError::start_timeout());
        }
        let gate = self.gate(language);
        if Instant::now() >= deadline {
            return Err(ProcessExecutionError::start_timeout());
        }
        let _guard = tokio::time::timeout_at(deadline, gate.lock())
            .await
            .map_err(|_| ProcessExecutionError::start_timeout())?;
        if Instant::now() >= deadline {
            return Err(ProcessExecutionError::start_timeout());
        }
        let execution = self
            .toolbox
            .execute_prepared_kind_inner(
                options.execution,
                deadline,
                || async {
                    let ack = self
                        .toolbox
                        .submit_process_launch(body, "code", TIMEOUT)
                        .await?;
                    if validate_process_id(ack.process_id()).is_err() {
                        return Err(Error::InvalidResponse);
                    }
                    Ok(ack)
                },
                "code",
                |_| Instant::now(),
                #[cfg(test)]
                None,
            )
            .await?;
        let result = InterpreterRunResult::project(execution);
        finish_projection(result, deadline, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_bytes_and_boundaries() {
        let mut env = BTreeMap::new();
        env.insert("a\"".to_string(), "☃\\".to_string());
        let options = ImplicitInterpreterOptions {
            cwd: Some(""),
            env: Some(&env),
            ..Default::default()
        };
        let body = build_body("\n", "py", &options).unwrap();
        assert_eq!(std::str::from_utf8(&body).unwrap(), "{\"kind\":\"code\",\"code\":\"\\n\",\"language\":\"py\",\"cwd\":\"\",\"env\":{\"a\\\"\":\"☃\\\\\"},\"stdin\":\"closed\",\"keepLogs\":\"on_exit_ttl\"}");
        let defaults = ImplicitInterpreterOptions::default();
        let base = build_body("", "python", &defaults).unwrap().len();
        assert_eq!(
            build_body(&"x".repeat(65_536 - base), "python", &defaults)
                .unwrap()
                .len(),
            65_536
        );
        assert!(matches!(
            build_body(&"x".repeat(65_537 - base), "python", &defaults),
            Err(Error::InvalidConfig)
        ));
        assert!(!format!("{options:?}").contains("☃"));
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use crate::ProcessExecutionPhase;
    use std::{
        future::Future,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    const WATCHDOG: Duration = Duration::from_secs(5);

    fn toolbox(listener: &TcpListener) -> PreparedToolbox {
        PreparedToolbox {
            endpoint: format!("http://{}/prefix", listener.local_addr().unwrap()),
            token: "bearer-sentinel".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        }
    }
    async fn request(stream: &mut TcpStream) -> String {
        let mut bytes = Vec::new();
        loop {
            let mut buf = [0; 4096];
            let n = timeout(WATCHDOG, stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
            if let Some(end) = bytes.windows(4).position(|x| x == b"\r\n\r\n") {
                let head = std::str::from_utf8(&bytes[..end]).unwrap();
                let len = head
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if bytes.len() >= end + 4 + len {
                    return String::from_utf8(bytes).unwrap();
                }
            }
        }
    }
    async fn respond(stream: &mut TcpStream, body: &str) {
        let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        stream.write_all(reply.as_bytes()).await.unwrap();
    }
    const DTO: &str = r#"{"id":"child","kind":"code","cwd":".","stdin":"closed","keepLogs":"on_exit_ttl","state":"terminal","createdAt":"2030-02-28T12:34:56Z","truncatedHead":false}"#;
    const LOGS: &str = r#"{"frames":[],"nextCursor":"","truncatedHead":false,"eof":true}"#;
    async fn accept(listener: &TcpListener) -> TcpStream {
        timeout(WATCHDOG, listener.accept())
            .await
            .unwrap()
            .unwrap()
            .0
    }
    async fn accept_while_driving<F: Future>(
        listener: &TcpListener,
        mut future: std::pin::Pin<&mut F>,
    ) -> TcpStream {
        tokio::select! {
            socket = accept(listener) => socket,
            _ = &mut future => panic!("run completed before request"),
        }
    }
    async fn request_while_driving<F: Future>(
        stream: &mut TcpStream,
        mut future: std::pin::Pin<&mut F>,
    ) -> String {
        tokio::select! {
            bytes = request(stream) => bytes,
            _ = &mut future => panic!("run completed before request bytes"),
        }
    }
    fn assert_pending<F: Future>(future: std::pin::Pin<&mut F>) {
        let waker = std::task::Waker::noop();
        assert!(matches!(
            future.poll(&mut Context::from_waker(waker)),
            Poll::Pending
        ));
    }

    #[tokio::test]
    async fn public_wire_and_gate_through_held_logs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = toolbox(&listener);
        let service = toolbox.implicit_interpreter();
        let mut first = Box::pin(service.run("inert-code", ImplicitInterpreterOptions::default()));
        assert_pending(first.as_mut());
        let mut post = accept_while_driving(&listener, first.as_mut()).await;
        let req = request_while_driving(&mut post, first.as_mut()).await;
        let (headers, body) = req.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            headers.lines().next().unwrap(),
            "POST /prefix/processes HTTP/1.1"
        );
        assert_eq!(
            body,
            r#"{"kind":"code","code":"inert-code","language":"python","stdin":"closed","keepLogs":"on_exit_ttl"}"#
        );
        let lower = headers.to_ascii_lowercase();
        for header in [
            "authorization: bearer bearer-sentinel".to_string(),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.lines().any(|line| line == header));
        }
        respond(&mut post, DTO).await;
        assert_pending(first.as_mut());
        let mut status = accept_while_driving(&listener, first.as_mut()).await;
        assert!(request_while_driving(&mut status, first.as_mut())
            .await
            .starts_with("GET /prefix/processes/child HTTP/1.1\r\n"));
        let mut second = Box::pin(service.run(
            "second",
            ImplicitInterpreterOptions {
                language: Some("python"),
                ..Default::default()
            },
        ));
        assert_pending(second.as_mut());
        respond(&mut status, DTO).await;
        assert_pending(first.as_mut());
        let mut logs = accept_while_driving(&listener, first.as_mut()).await;
        assert!(request_while_driving(&mut logs, first.as_mut())
            .await
            .starts_with("GET /prefix/processes/child/logs?"));
        assert_pending(second.as_mut());
        assert!(timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err());
        respond(&mut logs, LOGS).await;
        timeout(WATCHDOG, &mut first).await.unwrap().unwrap();
        assert_pending(second.as_mut());
        let mut post2 = accept_while_driving(&listener, second.as_mut()).await;
        assert!(request_while_driving(&mut post2, second.as_mut())
            .await
            .starts_with("POST /prefix/processes HTTP/1.1\r\n"));
        drop(second);
    }

    #[tokio::test]
    async fn queued_deadline_and_cancellation_release() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = toolbox(&listener);
        let service = toolbox.implicit_interpreter();
        let mut holder = Box::pin(service.run("first", ImplicitInterpreterOptions::default()));
        let mut post = accept_while_driving(&listener, holder.as_mut()).await;
        let _ = request_while_driving(&mut post, holder.as_mut()).await;
        tokio::time::pause();
        let runnable = tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        let execution = ExecuteProcessOptions {
            timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let mut queued = Box::pin(service.run(
            "queued",
            ImplicitInterpreterOptions {
                execution,
                ..Default::default()
            },
        ));
        assert_pending(queued.as_mut());
        // Move past the deadline rather than relying on timer-wheel behavior at
        // equality; the separate ready-gate test covers the equality boundary.
        tokio::time::advance(Duration::from_millis(2_001)).await;
        let (stop, stopped) = std::sync::mpsc::channel();
        let (alarm, alarm_rx) = tokio::sync::oneshot::channel();
        let watchdog = std::thread::spawn(move || {
            if stopped.recv_timeout(WATCHDOG).is_err() {
                let _ = alarm.send(());
            }
        });
        let result = tokio::select! {
            result = &mut queued => Some(result),
            _ = alarm_rx => None,
        };
        let _ = stop.send(());
        watchdog.join().unwrap();
        let err = result
            .expect("queued timeout wall-clock watchdog")
            .unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Start);
        assert_eq!(err.error(), &Error::ProcessExecutionTimeout);
        assert!(err.process_id().is_none());
        assert!(err.status().is_none());
        drop(holder);
        runnable.abort();
        tokio::time::resume();
        let mut next = Box::pin(service.run("next", ImplicitInterpreterOptions::default()));
        let mut next_post = accept_while_driving(&listener, next.as_mut()).await;
        let req = request_while_driving(&mut next_post, next.as_mut()).await;
        assert!(req.contains("\"code\":\"next\""));
        drop(next);
        drop(post);
    }

    #[tokio::test]
    async fn distinct_language_and_service_do_not_block() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = toolbox(&listener);
        let service = toolbox.implicit_interpreter();
        let other = toolbox.implicit_interpreter();
        let mut first = Box::pin(service.run("one", ImplicitInterpreterOptions::default()));
        let mut post = accept_while_driving(&listener, first.as_mut()).await;
        let _ = request_while_driving(&mut post, first.as_mut()).await;
        let mut different = Box::pin(service.run(
            "two",
            ImplicitInterpreterOptions {
                language: Some("Python"),
                ..Default::default()
            },
        ));
        let mut post2 = accept_while_driving(&listener, different.as_mut()).await;
        assert!(request_while_driving(&mut post2, different.as_mut())
            .await
            .contains("\"language\":\"Python\""));
        let mut independent = Box::pin(other.run("three", ImplicitInterpreterOptions::default()));
        let mut post3 = accept_while_driving(&listener, independent.as_mut()).await;
        assert!(request_while_driving(&mut post3, independent.as_mut())
            .await
            .contains("\"code\":\"three\""));
    }

    #[tokio::test]
    async fn preflight_and_weak_registry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = toolbox(&listener);
        let service = toolbox.implicit_interpreter();
        assert!(!format!("{service:?}").contains("bearer-sentinel"));
        let mut execution = ExecuteProcessOptions::default();
        execution.wait.timeout = Duration::ZERO;
        let err = service
            .run(
                &"x".repeat(70_000),
                ImplicitInterpreterOptions {
                    language: Some("shell"),
                    execution,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Preflight);
        assert_eq!(err.error(), &Error::InvalidConfig);
        assert!(service.gates.lock().unwrap().is_empty());
        assert!(timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err());
        let a = service.gate("python");
        let b = service.gate("python");
        assert!(Arc::ptr_eq(&a, &b));
        let c = service.gate("Python");
        assert!(!Arc::ptr_eq(&a, &c));
        drop((a, b, c));
        let _d = service.gate("other");
        assert_eq!(service.gates.lock().unwrap().len(), 1);
    }
}
