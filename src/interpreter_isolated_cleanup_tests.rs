//! Offline cleanup/composition regressions. The code and responses are inert fixtures.
use crate::{
    interpreter_isolated::IsolatedRunObservation, Error, IsolatedInterpreterOptions,
    PreparedToolbox, ProcessExecutionPhase,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(30);
const ID: &str = "context-secret /雪?#%";
const DELETE: &str =
    "DELETE /prefix%2Fsecret/sessions/context-secret%20%2F%E9%9B%AA%3F%23%25 HTTP/1.1";

fn toolbox(listener: &TcpListener) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!("http://{}/prefix%2Fsecret", listener.local_addr().unwrap()),
        token: "bearer-secret".into(),
        expires_at: "expiry".into(),
    }
}
async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WATCHDOG, listener.accept())
        .await
        .unwrap()
        .unwrap()
        .0
}
async fn request(socket: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCHDOG, socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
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
fn check(request: &str, method: &str) {
    assert!(request.starts_with(method), "unexpected request line");
    let head = request
        .split_once("\r\n\r\n")
        .unwrap()
        .0
        .to_ascii_lowercase();
    for line in [
        "authorization: bearer bearer-secret".to_owned(),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(head.lines().any(|v| v == line), "missing {line}");
    }
    assert!(!request.contains("platform-secret"));
}
async fn respond(socket: &mut TcpStream, status: u16, headers: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(head.as_bytes()).await.unwrap();
    socket.write_all(body).await.unwrap();
}
async fn send_json(socket: &mut TcpStream, value: Value) {
    respond(
        socket,
        200,
        "Content-Type: application/json\r\n",
        value.to_string().as_bytes(),
    )
    .await;
}
async fn setup(listener: &TcpListener) {
    let mut socket = accept(listener).await;
    let r = request(&mut socket).await;
    check(&r, "POST /prefix%2Fsecret/sessions HTTP/1.1");
    let body: Value = serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body, json!({"kernel":"language-secret"}));
    send_json(&mut socket, json!({"id": ID, "kernel":"language-secret"})).await;
}
fn dto() -> Value {
    json!({"id":"child-secret","kind":"code","cwd":"cwd-secret","stdin":"closed","keepLogs":"on_exit_ttl","state":"terminal","createdAt":"2030-02-28T12:34:56Z","truncatedHead":false,"exitCode":7})
}
async fn run_success(listener: &TcpListener) {
    let mut socket = accept(listener).await;
    let r = request(&mut socket).await;
    check(&r, "POST /prefix%2Fsecret/processes HTTP/1.1");
    let body: Value = serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["sessionId"], ID);
    assert_eq!(body["code"], "code-secret");
    assert!(body.get("env").is_none());
    send_json(&mut socket, dto()).await;
    drop(socket);
    let mut socket = accept(listener).await;
    let r = request(&mut socket).await;
    check(&r, "GET /prefix%2Fsecret/processes/child-secret HTTP/1.1");
    send_json(&mut socket, dto()).await;
    drop(socket);
    let mut socket = accept(listener).await;
    let r = request(&mut socket).await;
    check(&r, "GET /prefix%2Fsecret/processes/child-secret/logs?");
    send_json(
        &mut socket,
        json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true}),
    )
    .await;
}
async fn run_failure(listener: &TcpListener) {
    let mut socket = accept(listener).await;
    let r = request(&mut socket).await;
    check(&r, "POST /prefix%2Fsecret/processes HTTP/1.1");
    respond(&mut socket, 500, "", b"response-secret").await;
}
async fn delete(listener: &TcpListener) -> TcpStream {
    let mut socket = accept(listener).await;
    let r = request(&mut socket).await;
    check(&r, DELETE);
    let (head, body) = r.split_once("\r\n\r\n").unwrap();
    assert_eq!(head.lines().next(), Some(DELETE));
    assert!(body.is_empty());
    assert!(!head.to_ascii_lowercase().contains("content-type:"));
    socket
}
// A control connection establishes that the retained listener remains runnable.
// Any queued SDK request is accepted first and fails the marker assertion.
async fn expect_control(listener: &TcpListener) {
    let mut socket = accept(listener).await;
    let mut marker = [0; 7];
    timeout(WATCHDOG, socket.read_exact(&mut marker))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&marker, b"control", "unexpected follow-up request");
    socket.write_all(b"ok").await.unwrap();
}
async fn control(addr: std::net::SocketAddr) {
    let mut stream = timeout(WATCHDOG, TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"control").await.unwrap();
    let mut answer = [0; 2];
    timeout(WATCHDOG, stream.read_exact(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&answer, b"ok");
}
fn safe(text: &str) {
    for secret in [
        "context-secret",
        "child-secret",
        "language-secret",
        "code-secret",
        "cwd-secret",
        "bearer-secret",
        "response-secret",
        "prefix%2Fsecret",
    ] {
        assert!(!text.contains(secret), "leaked {secret}");
    }
}

#[tokio::test]
async fn independent_execution_and_cleanup_outcomes() {
    for execution_ok in [false, true] {
        for cleanup_ok in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let p = toolbox(&listener);
            let server = tokio::spawn(async move {
                setup(&listener).await;
                if execution_ok {
                    run_success(&listener).await;
                } else {
                    run_failure(&listener).await;
                }
                let mut socket = delete(&listener).await;
                if cleanup_ok {
                    respond(&mut socket, 204, "", b"").await;
                } else {
                    respond(&mut socket, 403, "", b"response-secret").await;
                }
                drop(socket);
                expect_control(&listener).await;
            });
            let options = IsolatedInterpreterOptions::default();
            safe(&format!("{options:?}"));
            let outcome = timeout(
                WATCHDOG,
                p.run_isolated_interpreter("code-secret", "language-secret", options),
            )
            .await
            .unwrap()
            .unwrap();
            safe(&format!("{outcome:?}"));
            assert_eq!(outcome.execution().is_ok(), execution_ok);
            assert_eq!(outcome.cleanup().is_ok(), cleanup_ok);
            if let Ok(result) = outcome.execution() {
                assert_eq!(result.status().completion().unwrap().exit_code, Some(7));
            }
            if let Err(e) = outcome.execution() {
                assert_eq!(e.phase(), ProcessExecutionPhase::Start);
                assert_eq!(e.error(), &Error::HttpStatus { status: 500 });
                safe(&format!("{e:?} {e}"));
            }
            if let Err(e) = outcome.cleanup() {
                assert_eq!(e, &Error::HttpStatus { status: 403 });
                safe(&format!("{e:?} {e}"));
            }
            let (execution, cleanup) = outcome.into_parts();
            assert_eq!(execution.is_ok(), execution_ok);
            assert_eq!(cleanup.is_ok(), cleanup_ok);
            control(addr).await;
            timeout(WATCHDOG, server).await.unwrap().unwrap();
        }
    }
}

#[tokio::test]
async fn cleanup_acknowledgement_policy_and_actual_streamed_cap() {
    // The status takes precedence over even a non-identity encoding. Opaque
    // bodies and malformed media are handled by the existing acknowledgement policy.
    for (status, headers, body, expected) in [
        (
            301,
            "Content-Encoding: gzip\r\n",
            b"response-secret".to_vec(),
            Err(Error::HttpStatus { status: 301 }),
        ),
        (200, "", Vec::new(), Ok(())),
        (
            200,
            "Content-Type: text/plain\r\n",
            b"response-secret".to_vec(),
            Ok(()),
        ),
        (
            200,
            "Content-Type: invalid media\r\n",
            b"response-secret".to_vec(),
            Ok(()),
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            br#"{"x":1}"#.to_vec(),
            Ok(()),
        ),
        (
            200,
            "Content-Type: application/problem+json\r\n",
            b"response-secret".to_vec(),
            Err(Error::InvalidResponse),
        ),
        (
            200,
            "Content-Encoding: gzip\r\n",
            b"response-secret".to_vec(),
            Err(Error::InvalidResponse),
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = toolbox(&listener);
        let server = tokio::spawn(async move {
            setup(&listener).await;
            run_failure(&listener).await;
            let mut socket = delete(&listener).await;
            respond(&mut socket, status, headers, &body).await;
            drop(socket);
            expect_control(&listener).await;
        });
        let result = timeout(
            WATCHDOG,
            p.run_isolated_interpreter(
                "code-secret",
                "language-secret",
                IsolatedInterpreterOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            result.execution().unwrap_err().error(),
            &Error::HttpStatus { status: 500 }
        );
        assert_eq!(result.cleanup(), expected.as_ref().map(|_| ()));
        safe(&format!("{result:?}"));
        control(addr).await;
        timeout(WATCHDOG, server).await.unwrap().unwrap();
    }
    for size in [65_536usize, 65_537] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = toolbox(&listener);
        let server = tokio::spawn(async move {
            setup(&listener).await;
            run_failure(&listener).await;
            let mut socket = delete(&listener).await;
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            let bytes = vec![b'x'; size];
            for chunk in bytes.chunks(4096) {
                if socket
                    .write_all(format!("{:X}\r\n", chunk.len()).as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if socket.write_all(chunk).await.is_err() {
                    break;
                }
                if socket.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
            drop(socket);
            expect_control(&listener).await;
        });
        let result = timeout(
            WATCHDOG,
            p.run_isolated_interpreter(
                "code-secret",
                "language-secret",
                IsolatedInterpreterOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            result.execution().unwrap_err().error(),
            &Error::HttpStatus { status: 500 }
        );
        assert_eq!(
            result.cleanup(),
            if size == 65_536 {
                Ok(())
            } else {
                Err(&Error::ResponseTooLarge)
            }
        );
        control(addr).await;
        timeout(WATCHDOG, server).await.unwrap().unwrap();
    }
}

#[derive(Clone, Copy)]
enum HeldStage {
    Setup,
    Code,
    CleanupBody,
}

async fn closed(socket: &mut TcpStream) {
    let mut byte = [0];
    let result = timeout(WATCHDOG, socket.read(&mut byte)).await.unwrap();
    assert!(
        matches!(result, Ok(0))
            || result.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
    );
}

#[tokio::test]
async fn dropping_public_future_at_each_observed_stage_does_not_resume_or_retry() {
    for stage in [HeldStage::Setup, HeldStage::Code, HeldStage::CleanupBody] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = toolbox(&listener);
        let (seen_tx, seen_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let mut socket = match stage {
                HeldStage::Setup => {
                    let mut socket = accept(&listener).await;
                    let r = request(&mut socket).await;
                    check(&r, "POST /prefix%2Fsecret/sessions HTTP/1.1");
                    socket
                }
                HeldStage::Code => {
                    setup(&listener).await;
                    let mut socket = accept(&listener).await;
                    let r = request(&mut socket).await;
                    check(&r, "POST /prefix%2Fsecret/processes HTTP/1.1");
                    socket
                }
                HeldStage::CleanupBody => {
                    setup(&listener).await;
                    run_failure(&listener).await;
                    let mut socket = delete(&listener).await;
                    socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\nresponse-secret").await.unwrap();
                    socket
                }
            };
            seen_tx.send(()).unwrap();
            closed(&mut socket).await;
            timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
            // The remote endpoint may have acted on the already observed DELETE.
            // Releasing this gate cannot restart the dropped local future.
            let _ = socket.write_all(b"response-secret").await;
            drop(socket);
            expect_control(&listener).await;
        });
        let call = tokio::spawn(async move {
            if matches!(stage, HeldStage::CleanupBody) {
                crate::interpreter_context_delete::DELETE_CHUNK_OBSERVER
                    .scope(
                        chunk_tx,
                        p.run_isolated_interpreter(
                            "code-secret",
                            "language-secret",
                            IsolatedInterpreterOptions::default(),
                        ),
                    )
                    .await
            } else {
                p.run_isolated_interpreter(
                    "code-secret",
                    "language-secret",
                    IsolatedInterpreterOptions::default(),
                )
                .await
            }
        });
        timeout(WATCHDOG, seen_rx).await.unwrap().unwrap();
        if matches!(stage, HeldStage::CleanupBody) {
            // This is a client-side body-consumption observation, not just a
            // successful server write of the first incomplete chunk.
            assert!(timeout(WATCHDOG, chunk_rx.recv()).await.unwrap().unwrap() > 0);
        }
        assert!(!call.is_finished());
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        release_tx.send(()).unwrap();
        control(addr).await;
        timeout(WATCHDOG, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn cleanup_independent_deadline_covers_held_headers_and_body() {
    for (body_phase, execution_ok) in [(false, false), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = toolbox(&listener);
        let (seen_tx, seen_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
        // Freeze before execution settles, so the actual cleanup deadline is
        // exactly five virtual seconds from this instant. Keep runnable work
        // alive to prevent Tokio's idle-clock auto-advance during loopback I/O.
        let (stop_watchdog, watchdog_stop) = std::sync::mpsc::channel::<()>();
        let (watchdog_tx, mut watchdog_rx) = oneshot::channel();
        let watchdog = std::thread::spawn(move || {
            if watchdog_stop.recv_timeout(WATCHDOG).is_err() {
                let _ = watchdog_tx.send(());
            }
        });
        tokio::time::pause();
        let clock_start = tokio::time::Instant::now();
        let runnable = tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        let server = tokio::spawn(async move {
            setup(&listener).await;
            if execution_ok {
                run_success(&listener).await;
            } else {
                run_failure(&listener).await;
            }
            let mut socket = delete(&listener).await;
            if body_phase {
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 100\r\nConnection: close\r\n\r\nresponse-secret").await.unwrap();
            }
            seen_tx.send(()).unwrap();
            release_rx.await.unwrap();
            // Release a valid acknowledgement at the tie; the client may have
            // already closed if its timeout was polled first.
            if body_phase {
                let _ = socket
                    .write_all(&vec![b' '; 100 - b"response-secret".len()])
                    .await;
            } else {
                let _ = socket.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            }
            closed(&mut socket).await;
            drop(socket);
            expect_control(&listener).await;
        });
        let call = tokio::spawn(async move {
            p.run_isolated_interpreter_observed(
                "code-secret",
                "language-secret",
                IsolatedInterpreterOptions::default(),
                IsolatedRunObservation {
                    cleanup_chunk: Some(&chunk_tx),
                    ..Default::default()
                },
            )
            .await
        });
        tokio::select! {
            result = async {
                seen_rx.await.unwrap();
                if body_phase {
                    assert!(chunk_rx.recv().await.unwrap() > 0);
                }
            } => result,
            _ = &mut watchdog_rx => panic!("real-time watchdog waiting for held cleanup response"),
        }
        assert_eq!(tokio::time::Instant::now(), clock_start);
        assert!(!call.is_finished());
        // Held response is a negative control: it remains pending strictly
        // before the independent cleanup deadline, including body reading.
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(!call.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            tokio::time::Instant::now(),
            clock_start + Duration::from_secs(5)
        );
        release_tx.send(()).unwrap();
        // Wait at exactly the deadline with runnable work preventing auto-advance.
        // The real-time watchdog is only a hang guard, not the timeout cause.
        let result = tokio::select! {
            result = call => result.unwrap().unwrap(),
            _ = &mut watchdog_rx => panic!("real-time watchdog waiting for cleanup deadline"),
        };
        assert_eq!(
            tokio::time::Instant::now(),
            clock_start + Duration::from_secs(5)
        );
        tokio::time::resume();
        runnable.abort();
        stop_watchdog.send(()).unwrap();
        watchdog.join().unwrap();
        if execution_ok {
            assert_eq!(
                result
                    .execution()
                    .unwrap()
                    .status()
                    .completion()
                    .unwrap()
                    .exit_code,
                Some(7)
            );
        } else {
            assert_eq!(
                result.execution().unwrap_err().error(),
                &Error::HttpStatus { status: 500 }
            );
        }
        assert_eq!(result.cleanup(), Err(&Error::Timeout));
        control(addr).await;
        timeout(WATCHDOG, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn status_and_log_errors_still_delete_acknowledged_context() {
    for fail_logs in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = toolbox(&listener);
        let server = tokio::spawn(async move {
            setup(&listener).await;
            let mut socket = accept(&listener).await;
            let r = request(&mut socket).await;
            check(&r, "POST /prefix%2Fsecret/processes HTTP/1.1");
            send_json(&mut socket, dto()).await;
            drop(socket);
            let mut socket = accept(&listener).await;
            let r = request(&mut socket).await;
            check(&r, "GET /prefix%2Fsecret/processes/child-secret HTTP/1.1");
            if fail_logs {
                send_json(&mut socket, dto()).await;
                drop(socket);
                let mut socket = accept(&listener).await;
                let r = request(&mut socket).await;
                check(&r, "GET /prefix%2Fsecret/processes/child-secret/logs?");
                respond(&mut socket, 503, "", b"response-secret").await;
            } else {
                respond(&mut socket, 503, "", b"response-secret").await;
            }
            let mut socket = delete(&listener).await;
            respond(&mut socket, 204, "", b"").await;
            drop(socket);
            expect_control(&listener).await;
        });
        let result = timeout(
            WATCHDOG,
            p.run_isolated_interpreter(
                "code-secret",
                "language-secret",
                IsolatedInterpreterOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let error = result.execution().unwrap_err();
        assert_eq!(
            error.phase(),
            if fail_logs {
                ProcessExecutionPhase::Logs
            } else {
                ProcessExecutionPhase::Wait
            }
        );
        assert_eq!(error.error(), &Error::HttpStatus { status: 503 });
        assert_eq!(error.process_id(), Some("child-secret"));
        assert_eq!(error.status().is_some(), fail_logs);
        assert_eq!(result.cleanup(), Ok(()));
        safe(&format!("{error:?} {error} {result:?}"));
        control(addr).await;
        timeout(WATCHDOG, server).await.unwrap().unwrap();
    }
}
