use crate::{
    interpreter_run::build_code_body, process::execution_options_preflight, Error,
    ExecuteProcessOptions, InterpreterContext, InterpreterRunResult, PreparedToolbox,
    ProcessExecutionError,
};
use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, Weak},
};
use tokio::{sync::Mutex as AsyncMutex, time::Instant};

/// Local, opt-in ordering for explicit interpreter contexts on one toolbox.
///
/// Reuse one instance to order runs by exact context ID. Different instances,
/// direct runs, implicit runs and isolated runs do not share this registry.
/// This is not remote serialization or an authorization guarantee. Dropping a
/// run releases its local gate but already submitted work may continue remotely.
pub struct OrderedInterpreter<'a> {
    toolbox: &'a PreparedToolbox,
    gates: Mutex<HashMap<String, Weak<AsyncMutex<()>>>>,
}

impl fmt::Debug for OrderedInterpreter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OrderedInterpreter([REDACTED])")
    }
}

impl PreparedToolbox {
    /// Create an independent, empty local ordering service without I/O.
    pub fn ordered_interpreter(&self) -> OrderedInterpreter<'_> {
        OrderedInterpreter {
            toolbox: self,
            gates: Mutex::new(HashMap::new()),
        }
    }
}

impl OrderedInterpreter<'_> {
    fn gate(&self, id: &str) -> Arc<AsyncMutex<()>> {
        let mut gates = self.gates.lock().unwrap_or_else(|e| e.into_inner());
        gates.retain(|_, gate| gate.strong_count() != 0);
        if let Some(gate) = gates.get(id).and_then(Weak::upgrade) {
            return gate;
        }
        let gate = Arc::new(AsyncMutex::new(()));
        gates.insert(id.to_owned(), Arc::downgrade(&gate));
        gate
    }

    /// Run using this handle's literal language and ID, ordered locally by ID.
    ///
    /// One cooperative absolute deadline covers serialization, queueing and
    /// all existing execution phases. The body cap is applied after allocation.
    /// No FIFO, remote ordering, retry, signal or cleanup is promised; timeout,
    /// cancellation or a lost acknowledgement can leave remote work running.
    /// Pointer identity checks local scope only, not remote provenance.
    pub async fn run(
        &self,
        context: &InterpreterContext<'_>,
        code: &str,
        cwd: Option<&str>,
        options: ExecuteProcessOptions,
    ) -> Result<InterpreterRunResult, ProcessExecutionError> {
        if !std::ptr::eq(context.toolbox, self.toolbox) {
            return Err(ProcessExecutionError::preflight(Error::InvalidConfig));
        }
        let deadline =
            execution_options_preflight(&options).map_err(ProcessExecutionError::preflight)?;
        let body = build_code_body(code, &context.language, &context.id, cwd)
            .map_err(ProcessExecutionError::preflight)?;
        if Instant::now() >= deadline {
            return Err(ProcessExecutionError::start_timeout());
        }
        let gate = self.gate(&context.id);
        if Instant::now() >= deadline {
            return Err(ProcessExecutionError::start_timeout());
        }
        let _guard = tokio::time::timeout_at(deadline, gate.lock())
            .await
            .map_err(|_| ProcessExecutionError::start_timeout())?;
        if Instant::now() >= deadline {
            return Err(ProcessExecutionError::start_timeout());
        }
        context
            .run_prepared(body, deadline, options, |_| Instant::now())
            .await
    }

    /// Request deletion without affecting this service's local run gates.
    ///
    /// An acknowledgement does not prove deletion, termination or erasure.
    /// Errors or cancellation may follow remote effects. No retries, polling,
    /// tombstone, cancellation or cleanup are performed.
    pub async fn request_delete(&self, context: &InterpreterContext<'_>) -> Result<(), Error> {
        if !std::ptr::eq(context.toolbox, self.toolbox) {
            return Err(Error::InvalidConfig);
        }
        self.toolbox
            .request_interpreter_context_delete(&context.id)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProcessExecutionPhase;
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    const WATCHDOG: Duration = Duration::from_secs(8);
    const DTO: &str = r#"{"id":"child","kind":"code","cwd":".","stdin":"closed","keepLogs":"on_exit_ttl","state":"terminal","createdAt":"2030-02-28T12:34:56Z","truncatedHead":false}"#;
    const LOGS: &str = r#"{"frames":[],"nextCursor":"","truncatedHead":false,"eof":true}"#;

    fn toolbox(listener: &TcpListener) -> PreparedToolbox {
        PreparedToolbox {
            endpoint: format!("http://{}/prefix", listener.local_addr().unwrap()),
            token: "bearer-sentinel".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        }
    }
    fn pending<F: Future>(future: Pin<&mut F>) {
        let waker = std::task::Waker::noop();
        assert!(matches!(
            future.poll(&mut Context::from_waker(waker)),
            Poll::Pending
        ));
    }
    async fn accept<F: Future>(listener: &TcpListener, mut future: Pin<&mut F>) -> TcpStream {
        tokio::select! {
            socket = timeout(WATCHDOG, listener.accept()) => socket.unwrap().unwrap().0,
            _ = &mut future => panic!("operation completed before request"),
        }
    }
    async fn read_request(stream: &mut TcpStream) -> String {
        let mut bytes = Vec::new();
        loop {
            let mut chunk = [0; 4096];
            let n = timeout(WATCHDOG, stream.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&chunk[..n]);
            if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = std::str::from_utf8(&bytes[..end]).unwrap();
                let len = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if bytes.len() >= end + 4 + len {
                    return String::from_utf8(bytes).unwrap();
                }
            }
        }
    }
    async fn read_driving<F: Future>(stream: &mut TcpStream, mut future: Pin<&mut F>) -> String {
        tokio::select! {
            req = read_request(stream) => req,
            _ = &mut future => panic!("operation completed before request bytes"),
        }
    }
    async fn reply(stream: &mut TcpStream, status: &str, body: &str) {
        let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        stream.write_all(response.as_bytes()).await.unwrap();
    }
    async fn no_request(listener: &TcpListener) {
        assert!(timeout(Duration::from_millis(60), listener.accept())
            .await
            .is_err());
    }
    async fn complete<F: Future>(
        listener: &TcpListener,
        future: &mut Pin<Box<F>>,
        post: &mut TcpStream,
    ) -> F::Output {
        reply(post, "200 OK", DTO).await;
        let mut status = accept(listener, future.as_mut()).await;
        let req = read_driving(&mut status, future.as_mut()).await;
        assert!(req.starts_with("GET /prefix/processes/child HTTP/1.1\r\n"));
        reply(&mut status, "200 OK", DTO).await;
        let mut logs = accept(listener, future.as_mut()).await;
        let req = read_driving(&mut logs, future.as_mut()).await;
        assert!(req.starts_with("GET /prefix/processes/child/logs?"));
        reply(&mut logs, "200 OK", LOGS).await;
        timeout(WATCHDOG, future).await.unwrap()
    }

    #[tokio::test]
    async fn ownership_preflight_and_registry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = toolbox(&listener);
        let toolbox = toolbox(&listener);
        let service = toolbox.ordered_interpreter();
        let foreign = other
            .connect_interpreter_context("id-secret", "python")
            .unwrap();
        let owned = toolbox
            .connect_interpreter_context("id-secret", "python")
            .unwrap();
        assert!(!format!("{service:?}").contains("bearer-sentinel"));
        let mut options = ExecuteProcessOptions::default();
        options.wait.timeout = Duration::ZERO;
        options.logs.page_limit = 0;
        options.timeout = Duration::ZERO;
        let err = service
            .run(&foreign, &"x".repeat(70_000), None, options)
            .await
            .unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Preflight);
        assert_eq!(err.error(), &Error::InvalidConfig);
        assert!(err.process_id().is_none() && err.status().is_none());
        assert!(!format!("{err:?} {err}").contains("id-secret"));
        assert_eq!(
            service.request_delete(&foreign).await.unwrap_err(),
            Error::InvalidConfig
        );
        let mut options = ExecuteProcessOptions::default();
        options.wait.timeout = Duration::ZERO;
        options.logs.page_limit = 0;
        options.timeout = Duration::ZERO;
        assert_eq!(
            service
                .run(&owned, &"x".repeat(70_000), None, options)
                .await
                .unwrap_err()
                .error(),
            &Error::InvalidWaitOptions
        );
        let mut options = ExecuteProcessOptions::default();
        options.logs.page_limit = 0;
        options.timeout = Duration::ZERO;
        assert_eq!(
            service
                .run(&owned, &"x".repeat(70_000), None, options)
                .await
                .unwrap_err()
                .error(),
            &Error::InvalidLogCollectOptions
        );
        let options = ExecuteProcessOptions {
            timeout: Duration::ZERO,
            ..Default::default()
        };
        assert_eq!(
            service
                .run(&owned, &"x".repeat(70_000), None, options)
                .await
                .unwrap_err()
                .error(),
            &Error::InvalidWaitOptions
        );
        assert_eq!(
            service
                .run(&owned, &"x".repeat(70_000), None, Default::default())
                .await
                .unwrap_err()
                .error(),
            &Error::InvalidConfig
        );
        assert!(service.gates.lock().unwrap().is_empty());
        no_request(&listener).await;
        let gate = service.gate("one");
        let same = service.gate("one");
        assert!(Arc::ptr_eq(&gate, &same));
        drop(gate);
        drop(same);
        let live = service.gate("two");
        let gates = service.gates.lock().unwrap();
        assert!(!gates.contains_key("one"));
        assert!(Arc::ptr_eq(
            &live,
            &gates.get("two").unwrap().upgrade().unwrap()
        ));
    }

    #[tokio::test]
    async fn wire_gate_held_through_logs_and_different_language() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = toolbox(&listener);
        let service = toolbox.ordered_interpreter();
        let first_context = toolbox
            .connect_interpreter_context("id/☃", "python")
            .unwrap();
        let second_context = toolbox
            .connect_interpreter_context("id/☃", "other")
            .unwrap();
        let mut first =
            Box::pin(service.run(&first_context, "inert-one", Some(""), Default::default()));
        let mut post = accept(&listener, first.as_mut()).await;
        let req = read_driving(&mut post, first.as_mut()).await;
        let (headers, body) = req.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("POST /prefix/processes HTTP/1.1\r\n"));
        let headers = headers.to_ascii_lowercase();
        for h in [
            "authorization: bearer bearer-sentinel",
            "accept: application/json",
            "accept-encoding: identity",
            "content-type: application/json",
            "x-daytona-source: sdk-rust",
        ] {
            assert!(headers.lines().any(|line| line == h));
        }
        assert!(
            body == r#"{"kind":"code","code":"inert-one","language":"python","sessionId":"id/☃","cwd":"","stdin":"closed","keepLogs":"on_exit_ttl"}"#
        );
        reply(&mut post, "200 OK", DTO).await;
        let mut status = accept(&listener, first.as_mut()).await;
        let _ = read_driving(&mut status, first.as_mut()).await;
        let mut second =
            Box::pin(service.run(&second_context, "inert-two", None, Default::default()));
        pending(second.as_mut());
        no_request(&listener).await;
        reply(&mut status, "200 OK", DTO).await;
        let mut logs = accept(&listener, first.as_mut()).await;
        let _ = read_driving(&mut logs, first.as_mut()).await;
        pending(second.as_mut());
        no_request(&listener).await;
        reply(&mut logs, "200 OK", LOGS).await;
        timeout(WATCHDOG, &mut first).await.unwrap().unwrap();
        let mut post2 = accept(&listener, second.as_mut()).await;
        let req = read_driving(&mut post2, second.as_mut()).await;
        assert!(req.ends_with(r#"{"kind":"code","code":"inert-two","language":"other","sessionId":"id/☃","stdin":"closed","keepLogs":"on_exit_ttl"}"#));
        complete(&listener, &mut second, &mut post2).await.unwrap();
        no_request(&listener).await;
    }

    #[tokio::test]
    async fn deletion_does_not_evict_live_gate_on_success_or_404() {
        for status_code in ["204 No Content", "404 Not Found"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let toolbox = toolbox(&listener);
            let service = toolbox.ordered_interpreter();
            let context = toolbox
                .connect_interpreter_context("a/☃%?#", "python")
                .unwrap();
            let rebound = toolbox
                .connect_interpreter_context("a/☃%?#", "other")
                .unwrap();
            let mut holder = Box::pin(service.run(&context, "first", None, Default::default()));
            let mut first_post = accept(&listener, holder.as_mut()).await;
            let _ = read_driving(&mut first_post, holder.as_mut()).await;
            let mut queued = Box::pin(service.run(&rebound, "second", None, Default::default()));
            pending(queued.as_mut());
            let mut delete = Box::pin(service.request_delete(&context));
            let mut socket = accept(&listener, delete.as_mut()).await;
            let req = read_driving(&mut socket, delete.as_mut()).await;
            assert!(req.starts_with("DELETE /prefix/sessions/a%2F%E2%98%83%25%3F%23 HTTP/1.1\r\n"));
            assert!(req
                .to_ascii_lowercase()
                .contains("authorization: bearer bearer-sentinel\r\n"));
            assert!(req.ends_with("\r\n\r\n"));
            if status_code.starts_with("204") {
                socket.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                timeout(WATCHDOG, &mut delete).await.unwrap().unwrap();
            } else {
                reply(&mut socket, status_code, "sensitive-response").await;
                let err = timeout(WATCHDOG, &mut delete).await.unwrap().unwrap_err();
                assert_eq!(err, Error::HttpStatus { status: 404 });
                assert!(!format!("{err:?} {err}").contains("sensitive-response"));
            }
            pending(queued.as_mut());
            no_request(&listener).await;
            complete(&listener, &mut holder, &mut first_post)
                .await
                .unwrap();
            let mut next = accept(&listener, queued.as_mut()).await;
            let req = read_driving(&mut next, queued.as_mut()).await;
            assert!(req.contains("\"language\":\"other\""));
            complete(&listener, &mut queued, &mut next).await.unwrap();
            let mut reuse = Box::pin(service.run(&context, "reuse", None, Default::default()));
            let mut reuse_post = accept(&listener, reuse.as_mut()).await;
            let _ = read_driving(&mut reuse_post, reuse.as_mut()).await;
            complete(&listener, &mut reuse, &mut reuse_post)
                .await
                .unwrap();
            no_request(&listener).await;
        }
    }

    #[tokio::test]
    async fn same_id_queue_budget_is_not_reset_on_admission() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = toolbox(&listener);
        let service = toolbox.ordered_interpreter();
        let context = toolbox.connect_interpreter_context("id", "python").unwrap();
        let mut holder = Box::pin(service.run(&context, "one", None, Default::default()));
        let mut first = accept(&listener, holder.as_mut()).await;
        let _ = read_driving(&mut first, holder.as_mut()).await;
        tokio::time::pause();
        // Prevent paused time from advancing itself while driving sockets.
        let runnable = tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        let options = ExecuteProcessOptions {
            timeout: Duration::from_secs(10),
            ..Default::default()
        };
        let mut queued = Box::pin(service.run(&context, "two", None, options));
        pending(queued.as_mut());
        tokio::time::advance(Duration::from_secs(7)).await;
        pending(queued.as_mut());
        complete(&listener, &mut holder, &mut first).await.unwrap();
        let mut second = accept(&listener, queued.as_mut()).await;
        let _ = read_driving(&mut second, queued.as_mut()).await;
        tokio::time::advance(Duration::from_millis(3_001)).await;
        // The reset deadline would be at 17 seconds, well after this point.
        let (stop, stopped) = std::sync::mpsc::channel();
        let (alarm, alarm_rx) = tokio::sync::oneshot::channel();
        let watchdog = std::thread::spawn(move || {
            if stopped.recv_timeout(WATCHDOG).is_err() {
                let _ = alarm.send(());
            }
        });
        let outcome = tokio::select! { value = &mut queued => Some(value), _ = alarm_rx => None };
        let _ = stop.send(());
        watchdog.join().unwrap();
        let err = outcome.expect("wall-clock watchdog").unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Start);
        assert_eq!(err.error(), &Error::ProcessExecutionTimeout);
        assert!(err.process_id().is_none() && err.status().is_none());
        runnable.abort();
        tokio::time::resume();
        no_request(&listener).await;
    }

    #[tokio::test]
    async fn separate_ids_and_services_and_dropped_waiter() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = toolbox(&listener);
        let service = toolbox.ordered_interpreter();
        let independent = toolbox.ordered_interpreter();
        let context = toolbox.connect_interpreter_context("id", "python").unwrap();
        let different = toolbox.connect_interpreter_context("ID", "python").unwrap();
        let mut holder = Box::pin(service.run(&context, "first", None, Default::default()));
        let mut first = accept(&listener, holder.as_mut()).await;
        let _ = read_driving(&mut first, holder.as_mut()).await;
        let mut waiter = Box::pin(service.run(&context, "dropped", None, Default::default()));
        pending(waiter.as_mut());
        drop(waiter);
        let mut other_id = Box::pin(service.run(&different, "other-id", None, Default::default()));
        let mut other_post = accept(&listener, other_id.as_mut()).await;
        let _ = read_driving(&mut other_post, other_id.as_mut()).await;
        complete(&listener, &mut other_id, &mut other_post)
            .await
            .unwrap();
        let mut other_service =
            Box::pin(independent.run(&context, "other-service", None, Default::default()));
        let mut independent_post = accept(&listener, other_service.as_mut()).await;
        let _ = read_driving(&mut independent_post, other_service.as_mut()).await;
        complete(&listener, &mut other_service, &mut independent_post)
            .await
            .unwrap();
        let mut successor = Box::pin(service.run(&context, "successor", None, Default::default()));
        pending(successor.as_mut());
        complete(&listener, &mut holder, &mut first).await.unwrap();
        let mut successor_post = accept(&listener, successor.as_mut()).await;
        let req = read_driving(&mut successor_post, successor.as_mut()).await;
        assert!(req.contains("\"code\":\"successor\""));
        complete(&listener, &mut successor, &mut successor_post)
            .await
            .unwrap();
        no_request(&listener).await;
    }

    #[tokio::test]
    async fn queue_expiry_and_holder_drop_release() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = toolbox(&listener);
        let service = toolbox.ordered_interpreter();
        let context = toolbox.connect_interpreter_context("id", "python").unwrap();
        let mut holder = Box::pin(service.run(&context, "first", None, Default::default()));
        let mut post = accept(&listener, holder.as_mut()).await;
        let _ = read_driving(&mut post, holder.as_mut()).await;
        let options = ExecuteProcessOptions {
            timeout: Duration::from_millis(100),
            ..Default::default()
        };
        let mut expired = Box::pin(service.run(&context, "expired", None, options));
        pending(expired.as_mut());
        let err = timeout(WATCHDOG, &mut expired).await.unwrap().unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Start);
        assert_eq!(err.error(), &Error::ProcessExecutionTimeout);
        assert!(err.process_id().is_none() && err.status().is_none());
        no_request(&listener).await;
        drop(holder);
        let mut next = Box::pin(service.run(&context, "next", None, Default::default()));
        let mut next_post = accept(&listener, next.as_mut()).await;
        let req = read_driving(&mut next_post, next.as_mut()).await;
        assert!(req.contains("\"code\":\"next\""));
        complete(&listener, &mut next, &mut next_post)
            .await
            .unwrap();
        no_request(&listener).await;
    }

    #[tokio::test]
    async fn inclusive_body_cap_and_invalid_child_failure_release() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = toolbox(&listener);
        let service = toolbox.ordered_interpreter();
        let context = toolbox.connect_interpreter_context("id", "python").unwrap();
        let base = build_code_body("", "python", "id", None).unwrap().len();
        let accepted = "x".repeat(65_536 - base);
        let rejected = "x".repeat(65_537 - base);
        let err = service
            .run(&context, &rejected, None, Default::default())
            .await
            .unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Preflight);
        assert_eq!(err.error(), &Error::InvalidConfig);
        assert!(service.gates.lock().unwrap().is_empty());
        let mut first = Box::pin(service.run(&context, &accepted, None, Default::default()));
        let mut post = accept(&listener, first.as_mut()).await;
        let request = read_driving(&mut post, first.as_mut()).await;
        assert_eq!(request.split_once("\r\n\r\n").unwrap().1.len(), 65_536);
        let bad = DTO.replace("\"id\":\"child\"", "\"id\":\"id\"");
        reply(&mut post, "200 OK", &bad).await;
        let err = timeout(WATCHDOG, &mut first).await.unwrap().unwrap_err();
        assert_eq!(err.phase(), ProcessExecutionPhase::Start);
        assert_eq!(err.error(), &Error::InvalidResponse);
        let mut next = Box::pin(service.run(&context, "next", None, Default::default()));
        let mut next_post = accept(&listener, next.as_mut()).await;
        let _ = read_driving(&mut next_post, next.as_mut()).await;
        complete(&listener, &mut next, &mut next_post)
            .await
            .unwrap();
        no_request(&listener).await;
    }
}
