use crate::{DaytonaClient, DaytonaConfig, Error, SandboxState, WaitSandboxOptions};
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Instant},
};

const WATCHDOG: Duration = Duration::from_secs(6);
const QUIET: Duration = Duration::from_millis(60);
const KEY: &str = "lifecycle-secret-key";
const ID: &str = "lifecycle-id";

fn client(listener: &TcpListener) -> DaytonaClient {
    DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
    })
    .unwrap()
}

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(3),
        poll_interval: Duration::from_millis(200),
    }
}

fn detail(id: &str, status: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&json!({
        "id": id, "name": "n", "status": status, "class": "c", "region_id": "r",
        "cpu": 1, "cores_max": 2, "memory_mib": 3, "disk_mib": 4, "port_map": []
    }))
    .unwrap();
    response("200 OK", "application/json", &body)
}

fn response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn ack() -> Vec<u8> {
    response("202 Accepted", "application/json", b"{}")
}

async fn request(listener: &TcpListener) -> (TcpStream, String) {
    let (mut stream, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
    let bytes = timeout(WATCHDOG, async {
        let mut bytes = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
            if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                break bytes;
            }
        }
    })
    .await
    .unwrap();
    (stream, String::from_utf8(bytes).unwrap())
}

fn check_request(request: &str, expected: &str) {
    assert_eq!(request.lines().next().unwrap(), expected);
    let lower = request.to_ascii_lowercase();
    assert!(lower.contains(&format!(
        "authorization: bearer {}\r\n",
        KEY.to_ascii_lowercase()
    )));
    assert!(lower.contains("accept: application/json\r\n"));
    assert!(lower.contains("accept-encoding: identity\r\n"));
    assert!(request.ends_with("\r\n\r\n"));
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
}

async fn serve(listener: TcpListener, steps: Vec<(String, Vec<u8>)>) {
    for (expected, reply) in steps {
        let (mut stream, req) = request(&listener).await;
        check_request(&req, &expected);
        stream.write_all(&reply).await.unwrap();
    }
    quiet(&listener).await;
}

async fn finish(task: tokio::task::JoinHandle<()>) {
    timeout(WATCHDOG, task).await.unwrap().unwrap();
}

fn line(method: &str, suffix: &str) -> String {
    format!("{method} /prefix/sandboxes/{suffix} HTTP/1.1")
}

#[tokio::test]
async fn open_validates_before_io_and_is_lazy() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = client(&listener);
    drop(client.open_sandbox(ID));
    for id in ["", " \t\n\u{2003}", ".", ".."] {
        assert!(matches!(
            client.open_sandbox(id).await,
            Err(Error::InvalidSandboxId)
        ));
    }
    quiet(&listener).await;
}

#[tokio::test]
async fn open_preserves_escaped_exact_id_and_accepts_every_state() {
    let id = "a/b ?#%";
    let segment = "a%2Fb%20%3F%23%25";
    for status in [
        "queued", "pending", "assigned", "booting", "running", "pausing", "paused", "stopping",
        "stopped", "deleting", "deleted", "failed", "lost", "FUTURE",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(&listener);
        let server = tokio::spawn(serve(
            listener,
            vec![(line("GET", segment), detail(id, status))],
        ));
        let handle = timeout(WATCHDOG, client.open_sandbox(id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(handle.id(), id);
        let debug = format!("{handle:?}");
        assert!(!debug.contains(id));
        assert!(!debug.contains(KEY));
        finish(server).await;
    }
}

#[tokio::test]
async fn open_rejects_mismatch_and_malformed_or_redirected_detail_without_followup() {
    for reply in [
        detail("different-secret-id", "running"),
        detail("different-secret-id", "deleted"),
        response("200 OK", "application/json", b"{\"id\":\"lifecycle-id\"}"),
        response("302 Found", "text/plain", b"secret-body"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(&listener);
        let server = tokio::spawn(serve(listener, vec![(line("GET", ID), reply)]));
        let err = client.open_sandbox(ID).await.unwrap_err();
        assert!(matches!(
            err,
            Error::InvalidResponse | Error::HttpStatus { status: 302 }
        ));
        for text in [format!("{err:?}"), err.to_string()] {
            for secret in [ID, "different-secret-id", KEY, "secret-body"] {
                assert!(!text.contains(secret));
            }
        }
        finish(server).await;
    }
}

#[tokio::test]
async fn start_observes_fresh_state_and_selects_start_or_resume() {
    for (initial, route) in [("stopped", "start"), ("paused", "resume")] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(&listener);
        let server = tokio::spawn(serve(
            listener,
            vec![
                (line("GET", ID), detail(ID, "running")),
                (line("GET", ID), detail(ID, initial)),
                (line("POST", &format!("{ID}/{route}")), ack()),
                (line("GET", ID), detail(ID, "running")),
            ],
        ));
        let handle = client.open_sandbox(ID).await.unwrap();
        let result = timeout(WATCHDOG, handle.start()).await.unwrap().unwrap();
        assert_eq!(result.id, ID);
        assert_eq!(result.state, SandboxState::Started);
        finish(server).await;
    }
}

#[tokio::test]
async fn delete_ack_then_immediate_get_and_get_404_or_destroyed_succeeds() {
    for last in [
        detail(ID, "deleted"),
        response("404 Not Found", "text/plain", b"not found"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(&listener);
        let server = tokio::spawn(serve(
            listener,
            vec![
                (line("GET", ID), detail(ID, "running")),
                (line("DELETE", ID), ack()),
                (line("GET", ID), last),
            ],
        ));
        let handle = client.open_sandbox(ID).await.unwrap();
        timeout(WATCHDOG, handle.delete()).await.unwrap().unwrap();
        finish(server).await;
    }
}

#[tokio::test]
async fn delete_status_mismatch_and_malformed_responses_are_not_success() {
    for (delete_reply, get_reply, expected) in [
        (
            response("404 Not Found", "text/plain", b"secret"),
            None,
            Error::HttpStatus { status: 404 },
        ),
        (
            response("302 Found", "text/plain", b"secret"),
            None,
            Error::HttpStatus { status: 302 },
        ),
        (
            response("200 OK", "application/json", b"{"),
            None,
            Error::InvalidResponse,
        ),
        (
            ack(),
            Some(detail("other-secret-id", "deleted")),
            Error::InvalidResponse,
        ),
        (
            ack(),
            Some(detail("other-secret-id", "failed")),
            Error::InvalidResponse,
        ),
        (
            ack(),
            Some(detail(ID, "failed")),
            Error::SandboxTerminalState {
                state: SandboxState::Error,
            },
        ),
        (
            ack(),
            Some(detail(ID, "lost")),
            Error::SandboxTerminalState {
                state: SandboxState::Error,
            },
        ),
        (
            ack(),
            Some(response("200 OK", "application/json", b"{")),
            Error::InvalidResponse,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(&listener);
        let mut steps = vec![
            (line("GET", ID), detail(ID, "running")),
            (line("DELETE", ID), delete_reply),
        ];
        if let Some(reply) = get_reply {
            steps.push((line("GET", ID), reply));
        }
        let server = tokio::spawn(serve(listener, steps));
        let handle = client.open_sandbox(ID).await.unwrap();
        let err = timeout(WATCHDOG, handle.delete_with(options()))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err, expected);
        for text in [format!("{err:?}"), err.to_string()] {
            for secret in [ID, KEY, "other-secret-id", "secret"] {
                assert!(!text.contains(secret));
            }
        }
        finish(server).await;
    }
}

#[tokio::test]
async fn delete_waits_after_every_nondecisive_state() {
    for status in [
        "queued",
        "pending",
        "assigned",
        "booting",
        "running",
        "pausing",
        "paused",
        "stopping",
        "stopped",
        "deleting",
        "future-state",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(&listener);
        let server = tokio::spawn(async move {
            for (method, reply) in [
                ("GET", detail(ID, "running")),
                ("DELETE", ack()),
                ("GET", detail(ID, status)),
            ] {
                let (mut stream, req) = request(&listener).await;
                check_request(&req, &line(method, ID));
                stream.write_all(&reply).await.unwrap();
            }
            let first_complete = Instant::now();
            let (mut stream, req) = request(&listener).await;
            check_request(&req, &line("GET", ID));
            assert!(Instant::now().duration_since(first_complete) >= Duration::from_millis(180));
            stream.write_all(&detail(ID, "deleted")).await.unwrap();
            quiet(&listener).await;
        });
        let handle = client.open_sandbox(ID).await.unwrap();
        timeout(WATCHDOG, handle.delete_with(options()))
            .await
            .unwrap()
            .unwrap();
        finish(server).await;
    }
}

#[tokio::test]
async fn delete_deadline_covers_stalled_ack_and_get_bodies() {
    for stall_get in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(&listener);
        let server = tokio::spawn(async move {
            let (mut stream, req) = request(&listener).await;
            check_request(&req, &line("GET", ID));
            stream.write_all(&detail(ID, "running")).await.unwrap();
            let (mut stream, req) = request(&listener).await;
            check_request(&req, &line("DELETE", ID));
            if stall_get {
                stream.write_all(&ack()).await.unwrap();
                let (next, req) = request(&listener).await;
                check_request(&req, &line("GET", ID));
                stream = next;
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{").await.unwrap();
            let mut byte = [0; 1];
            assert_eq!(
                timeout(WATCHDOG, stream.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            quiet(&listener).await;
        });
        let handle = client.open_sandbox(ID).await.unwrap();
        let opts = WaitSandboxOptions {
            timeout: Duration::from_millis(300),
            poll_interval: Duration::from_millis(200),
        };
        assert_eq!(
            timeout(WATCHDOG, handle.delete_with(opts))
                .await
                .unwrap()
                .unwrap_err(),
            Error::WaitTimeout
        );
        finish(server).await;
    }
}

#[tokio::test]
async fn deleting_future_can_be_cancelled_in_flight_without_extra_work() {
    for stall_get in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(&listener);
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, req) = request(&listener).await;
            check_request(&req, &line("GET", ID));
            stream.write_all(&detail(ID, "running")).await.unwrap();
            let (mut stream, req) = request(&listener).await;
            check_request(&req, &line("DELETE", ID));
            if stall_get {
                stream.write_all(&ack()).await.unwrap();
                let (next, req) = request(&listener).await;
                check_request(&req, &line("GET", ID));
                stream = next;
            }
            observed_tx.send(true).unwrap();
            let mut byte = [0; 1];
            assert_eq!(
                timeout(WATCHDOG, stream.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            quiet(&listener).await;
        });
        let handle = client.open_sandbox(ID).await.unwrap();
        let operation = tokio::spawn(async move { handle.delete_with(options()).await });
        timeout(WATCHDOG, observed_rx).await.unwrap().unwrap();
        operation.abort();
        assert!(operation.await.unwrap_err().is_cancelled());
        finish(server).await;
    }
}

#[tokio::test]
async fn deletion_sleep_is_observed_and_cancellation_does_not_probe_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = client(&listener);
    let (sleep_tx, mut sleep_rx) = tokio::sync::mpsc::unbounded_channel();
    client.wait_sleep_observer = Some(sleep_tx);
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for (method, reply) in [
            ("GET", detail(ID, "running")),
            ("DELETE", ack()),
            ("GET", detail(ID, "deleting")),
        ] {
            let (mut stream, req) = request(&listener).await;
            check_request(&req, &line(method, ID));
            stream.write_all(&reply).await.unwrap();
        }
        timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
        quiet(&listener).await;
    });
    let handle = client.open_sandbox(ID).await.unwrap();
    let operation = tokio::spawn(async move {
        handle
            .delete_with(WaitSandboxOptions {
                timeout: Duration::from_secs(3),
                poll_interval: Duration::from_secs(1),
            })
            .await
    });
    timeout(WATCHDOG, sleep_rx.recv()).await.unwrap().unwrap();
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    release_tx.send(true).unwrap();
    finish(server).await;
}

#[tokio::test]
async fn deletion_sleep_is_capped_by_overall_deadline_without_extra_get() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = client(&listener);
    let (sleep_tx, mut sleep_rx) = tokio::sync::mpsc::unbounded_channel();
    client.wait_sleep_observer = Some(sleep_tx);
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for (method, reply) in [
            ("GET", detail(ID, "running")),
            ("DELETE", ack()),
            ("GET", detail(ID, "deleting")),
        ] {
            let (mut stream, req) = request(&listener).await;
            check_request(&req, &line(method, ID));
            stream.write_all(&reply).await.unwrap();
        }
        timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
        quiet(&listener).await;
    });
    let handle = client.open_sandbox(ID).await.unwrap();
    let operation = tokio::spawn(async move {
        handle
            .delete_with(WaitSandboxOptions {
                timeout: Duration::from_millis(300),
                poll_interval: Duration::from_secs(1),
            })
            .await
    });
    timeout(WATCHDOG, sleep_rx.recv()).await.unwrap().unwrap();
    assert_eq!(
        timeout(WATCHDOG, operation)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err(),
        Error::WaitTimeout
    );
    release_tx.send(true).unwrap();
    finish(server).await;
}

#[tokio::test]
async fn delete_and_confirmation_share_original_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = client(&listener);
    let handle = super::Sandbox {
        client,
        id: ID.into(),
    };
    let server = async {
        let (mut stream, req) = request(&listener).await;
        check_request(&req, &line("DELETE", ID));
        tokio::time::sleep(Duration::from_millis(350)).await;
        stream.write_all(&ack()).await.unwrap();
        let (mut stream, req) = request(&listener).await;
        check_request(&req, &line("GET", ID));
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{",
            )
            .await
            .unwrap();
        let mut byte = [0];
        assert_eq!(
            timeout(WATCHDOG, stream.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    };
    let opts = WaitSandboxOptions {
        timeout: Duration::from_millis(600),
        poll_interval: Duration::from_millis(200),
    };
    let start = Instant::now();
    let (result, ()) = timeout(WATCHDOG, async {
        tokio::join!(handle.delete_with(opts), server)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err(), Error::WaitTimeout);
    assert!(start.elapsed() < Duration::from_millis(850));
    quiet(&listener).await;
}

#[tokio::test]
async fn first_delete_confirmation_precedes_any_poll_sleep() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = client(&listener);
    let handle = super::Sandbox {
        client,
        id: ID.into(),
    };
    let server = async {
        let (mut stream, req) = request(&listener).await;
        check_request(&req, &line("DELETE", ID));
        stream.write_all(&ack()).await.unwrap();
        let (mut stream, req) = request(&listener).await;
        check_request(&req, &line("GET", ID));
        stream.write_all(&detail(ID, "deleted")).await.unwrap();
    };
    let (result, ()) = timeout(WATCHDOG, async {
        tokio::join!(
            handle.delete_with(WaitSandboxOptions {
                timeout: Duration::from_secs(2),
                poll_interval: Duration::from_secs(60),
            }),
            server
        )
    })
    .await
    .unwrap();
    result.unwrap();
    quiet(&listener).await;
}

// These futures model the request boundary, not the delete implementation: they
// remain pending until explicitly released and record every poll and completion.
// Manually polling the *composition* prevents a spawned task from racing the
// clock advancement or Tokio's paused-clock auto-advance.
fn held<T: Clone>(
    ready: std::rc::Rc<std::cell::Cell<bool>>,
    polls: std::rc::Rc<std::cell::Cell<usize>>,
    completions: std::rc::Rc<std::cell::Cell<usize>>,
    result: T,
) -> impl std::future::Future<Output = T> {
    std::future::poll_fn(move |_| {
        polls.set(polls.get() + 1);
        if ready.get() {
            completions.set(completions.get() + 1);
            std::task::Poll::Ready(result.clone())
        } else {
            std::task::Poll::Pending
        }
    })
}

struct DropCount(std::rc::Rc<std::cell::Cell<usize>>);

impl Drop for DropCount {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

fn held_with_drop<T: Clone>(
    ready: std::rc::Rc<std::cell::Cell<bool>>,
    polls: std::rc::Rc<std::cell::Cell<usize>>,
    completions: std::rc::Rc<std::cell::Cell<usize>>,
    drops: std::rc::Rc<std::cell::Cell<usize>>,
    result: T,
) -> impl std::future::Future<Output = T> {
    let guard = DropCount(drops);
    async move {
        let _guard = guard;
        held(ready, polls, completions, result).await
    }
}

async fn poll_once<F: std::future::Future>(
    mut future: std::pin::Pin<&mut F>,
) -> std::task::Poll<F::Output> {
    std::future::poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx))).await
}

fn destroyed_detail() -> crate::SandboxDetail {
    crate::SandboxDetail {
        id: ID.into(),
        name: "n".into(),
        status: "deleted".into(),
        state: SandboxState::Destroyed,
        class: "c".into(),
        region_id: "r".into(),
        cpu: 1.0,
        cores_max: 2.0,
        memory_mib: 3,
        disk_mib: 4,
        port_map: vec![],
        extra: Default::default(),
    }
}

fn short_options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(1),
        poll_interval: Duration::from_millis(200),
    }
}

#[tokio::test(start_paused = true)]
async fn delete_composition_ack_ready_at_deadline_never_confirms() {
    use std::{cell::Cell, rc::Rc, task::Poll};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handle = super::Sandbox {
        client: client(&listener),
        id: ID.into(),
    };
    for ack in [Ok(()), Err(Error::HttpStatus { status: 409 })] {
        // The just-before case proves both that the held future can complete
        // and that a timely successful acknowledgement starts confirmation.
        for elapsed in [Duration::from_millis(999), Duration::from_secs(1)] {
            let ready = Rc::new(Cell::new(false));
            let polls = Rc::new(Cell::new(0));
            let completions = Rc::new(Cell::new(0));
            let gets = Rc::new(Cell::new(0));
            let get_count = gets.clone();
            let operation = handle.delete_with_requests(
                short_options(),
                held(
                    ready.clone(),
                    polls.clone(),
                    completions.clone(),
                    ack.clone(),
                ),
                move || {
                    get_count.set(get_count.get() + 1);
                    std::future::ready(Ok(destroyed_detail()))
                },
            );
            let mut operation = Box::pin(operation);
            assert!(matches!(poll_once(operation.as_mut()).await, Poll::Pending));
            assert_eq!(polls.get(), 1);
            assert_eq!(gets.get(), 0);
            tokio::time::advance(elapsed).await;
            ready.set(true);
            let expected = if elapsed < Duration::from_secs(1) {
                ack.clone()
            } else {
                Err(Error::WaitTimeout)
            };
            assert_eq!(poll_once(operation.as_mut()).await, Poll::Ready(expected));
            assert_eq!(
                gets.get(),
                usize::from(elapsed < Duration::from_secs(1) && ack.is_ok())
            );
            if elapsed < Duration::from_secs(1) {
                assert_eq!(polls.get(), 2);
                assert_eq!(completions.get(), 1);
            } else {
                assert_eq!(polls.get(), 2, "in-flight request is polled at expiry");
                assert_eq!(completions.get(), 1);
            }
            drop(operation);
            tokio::task::yield_now().await;
            assert_eq!(
                gets.get(),
                usize::from(elapsed < Duration::from_secs(1) && ack.is_ok())
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn delete_composition_confirmation_ready_at_original_deadline_times_out() {
    use std::{cell::Cell, rc::Rc, task::Poll};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handle = super::Sandbox {
        client: client(&listener),
        id: ID.into(),
    };
    for outcome in [
        Ok(destroyed_detail()),
        Err(Error::HttpStatus { status: 404 }),
        Err(Error::HttpStatus { status: 409 }),
        Err(Error::InvalidResponse),
        Ok(crate::SandboxDetail {
            state: SandboxState::Error,
            status: "failed".into(),
            ..destroyed_detail()
        }),
    ] {
        for elapsed in [Duration::from_millis(999), Duration::from_secs(1)] {
            let ack_ready = Rc::new(Cell::new(false));
            let ack_polls = Rc::new(Cell::new(0));
            let ack_completed = Rc::new(Cell::new(0));
            let get_ready = Rc::new(Cell::new(false));
            let get_polls = Rc::new(Cell::new(0));
            let get_completed = Rc::new(Cell::new(0));
            let gets = Rc::new(Cell::new(0));
            let (r, p, c, count) = (
                get_ready.clone(),
                get_polls.clone(),
                get_completed.clone(),
                gets.clone(),
            );
            let result = outcome.clone();
            let operation = handle.delete_with_requests(
                short_options(),
                held(
                    ack_ready.clone(),
                    ack_polls.clone(),
                    ack_completed.clone(),
                    Ok(()),
                ),
                move || {
                    count.set(count.get() + 1);
                    held(r.clone(), p.clone(), c.clone(), result.clone())
                },
            );
            let mut operation = Box::pin(operation);
            assert!(matches!(poll_once(operation.as_mut()).await, Poll::Pending));
            assert_eq!(ack_polls.get(), 1);
            assert_eq!(gets.get(), 0);
            tokio::time::advance(Duration::from_millis(600)).await;
            ack_ready.set(true);
            assert!(matches!(poll_once(operation.as_mut()).await, Poll::Pending));
            assert_eq!(ack_polls.get(), 2);
            assert_eq!(ack_completed.get(), 1);
            assert_eq!(gets.get(), 1, "confirmation must start immediately");
            assert_eq!(get_polls.get(), 1);
            tokio::time::advance(elapsed - Duration::from_millis(600)).await;
            get_ready.set(true);
            let expected = if elapsed == Duration::from_secs(1) {
                Err(Error::WaitTimeout)
            } else {
                match &outcome {
                    Ok(detail) if detail.state == SandboxState::Error => {
                        Err(Error::SandboxTerminalState {
                            state: SandboxState::Error,
                        })
                    }
                    Ok(_) | Err(Error::HttpStatus { status: 404 }) => Ok(()),
                    Err(error) => Err(error.clone()),
                }
            };
            assert_eq!(poll_once(operation.as_mut()).await, Poll::Ready(expected));
            assert_eq!(gets.get(), 1);
            if elapsed < Duration::from_secs(1) {
                assert_eq!(get_polls.get(), 2);
                assert_eq!(get_completed.get(), 1);
            } else {
                assert_eq!(
                    get_polls.get(),
                    2,
                    "in-flight confirmation is polled at expiry"
                );
                assert_eq!(get_completed.get(), 1);
            }
            drop(operation);
            tokio::task::yield_now().await;
            assert_eq!(gets.get(), 1, "no follow-up after completion or timeout");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn delete_composition_pending_request_is_dropped_at_deadline() {
    use std::{cell::Cell, rc::Rc, task::Poll};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handle = super::Sandbox {
        client: client(&listener),
        id: ID.into(),
    };
    for pending_get in [false, true] {
        let ready = Rc::new(Cell::new(false));
        let polls = Rc::new(Cell::new(0));
        let completions = Rc::new(Cell::new(0));
        let gets = Rc::new(Cell::new(0));
        let drops = Rc::new(Cell::new(0));
        let (r, p, c, count) = (
            ready.clone(),
            polls.clone(),
            completions.clone(),
            gets.clone(),
        );
        let delete = held_with_drop(
            if pending_get {
                Rc::new(Cell::new(true))
            } else {
                ready.clone()
            },
            if pending_get {
                Rc::new(Cell::new(0))
            } else {
                polls.clone()
            },
            if pending_get {
                Rc::new(Cell::new(0))
            } else {
                completions.clone()
            },
            if pending_get {
                Rc::new(Cell::new(0))
            } else {
                drops.clone()
            },
            Ok(()),
        );
        let get_drops = drops.clone();
        let operation = handle.delete_with_requests(short_options(), delete, move || {
            count.set(count.get() + 1);
            held_with_drop(
                r.clone(),
                p.clone(),
                c.clone(),
                get_drops.clone(),
                Ok(destroyed_detail()),
            )
        });
        let mut operation = Box::pin(operation);
        assert!(matches!(poll_once(operation.as_mut()).await, Poll::Pending));
        assert_eq!(polls.get(), 1);
        assert_eq!(gets.get(), usize::from(pending_get));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            poll_once(operation.as_mut()).await,
            Poll::Ready(Err(Error::WaitTimeout))
        );
        let polls_at_timeout = polls.get();
        assert_eq!(polls_at_timeout, 2, "in-flight request is polled at expiry");
        assert_eq!(completions.get(), 0);
        drop(operation);
        assert_eq!(
            drops.get(),
            1,
            "the in-flight request future must be dropped"
        );
        ready.set(true);
        tokio::task::yield_now().await;
        assert_eq!(polls.get(), polls_at_timeout);
        assert_eq!(completions.get(), 0);
        assert_eq!(gets.get(), usize::from(pending_get));
    }
}
