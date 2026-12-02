//! Create handle fixtures. All peers are local, and remain open to catch retries.
use super::create_ack_before;
use crate::{
    sandbox_inline_build_test_support::{idle, read_request, reply},
    DaytonaClient, DaytonaConfig, Error, SandboxCreateAccepted, SandboxState, WaitSandboxOptions,
};
use std::{
    cell::Cell,
    error::Error as StdError,
    future::{poll_fn, Future},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpListener,
    time::{timeout, Instant},
};

const KEY: &str = "000102030405060708090a0b0c0d0e0f";
const ID: &str = "private /?% id";
const WATCH: Duration = Duration::from_secs(8);

fn fill(bytes: &mut [u8; 16]) -> Result<(), Error> {
    for (n, byte) in bytes.iter_mut().enumerate() {
        *byte = n as u8;
    }
    Ok(())
}

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(3),
        poll_interval: Duration::from_millis(200),
    }
}

async fn setup() -> (DaytonaClient, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("platform-secret-marker".into()),
            api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
        },
        Duration::from_secs(5),
        65_536,
    )
    .unwrap();
    (client, listener)
}

fn detail(id: &str, status: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"id":id,"name":"n","status":status,"class":"c","region_id":"r","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[]})).unwrap()
}

fn ack(id: &str, status: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(
        &serde_json::json!({"id":id,"status":status,"token":"response-secret-marker"}),
    )
    .unwrap()
}

async fn post(listener: &TcpListener, body: &[u8], status: u16) {
    let (head, sent, stream) = read_request(listener).await;
    assert!(head.starts_with("POST /prefix/sandboxes HTTP/1.1\r\n"));
    let lower = head.to_ascii_lowercase();
    for expected in [
        "authorization: bearer platform-secret-marker",
        "accept: application/json",
        "accept-encoding: identity",
        "content-type: application/json",
        "idempotency-key: 000102030405060708090a0b0c0d0e0f",
    ] {
        assert!(lower.contains(expected), "missing {expected}: {head}");
    }
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&sent).unwrap(),
        serde_json::json!({"wait_seconds":0})
    );
    reply(stream, status, "Content-Type: application/json\r\n", body).await;
}

async fn get(listener: &TcpListener, body: &[u8], status: u16) {
    let (head, sent, stream) = read_request(listener).await;
    assert!(
        head.starts_with("GET /prefix/sandboxes/private%20%2F%3F%25%20id HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(sent.is_empty());
    reply(stream, status, "Content-Type: application/json\r\n", body).await;
}

fn check_failure(error: &super::SandboxCreateError, expected: Error, id: Option<&str>) {
    assert_eq!(error.error(), &expected);
    assert_eq!(error.idempotency_key(), Some(KEY));
    assert_eq!(error.sandbox_id(), id);
    let source = error.source().unwrap();
    assert_eq!(source.downcast_ref::<Error>(), Some(&expected));
    for text in [
        format!("{error:?}"),
        error.to_string(),
        source.to_string(),
        format!("{source:?}"),
    ] {
        for secret in [
            KEY,
            ID,
            "platform-secret-marker",
            "response-secret-marker",
            "/prefix",
            "127.0.0.1",
        ] {
            assert!(!text.contains(secret), "leaked {secret}: {text}");
        }
    }
}

#[tokio::test]
async fn create_wire_and_running_ack_still_requires_fresh_exact_read() {
    let (client, listener) = setup().await;
    let peer = async {
        post(&listener, &ack(ID, "running".into()), 202).await;
        get(&listener, &detail(ID, "running"), 200).await;
    };
    let (result, ()) = timeout(WATCH, async {
        tokio::join!(client.create_sandbox_with(options(), fill), peer)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap().id(), ID);
    idle(&listener).await;
}

#[tokio::test]
async fn rng_failure_and_unpolled_future_never_connect() {
    let (client, listener) = setup().await;
    let future = client.create_sandbox_with(options(), |_| {
        panic!("unpolled future generated random bytes")
    });
    drop(future);
    let err = client
        .create_sandbox_with(options(), |_| Err(Error::InvalidConfig))
        .await
        .unwrap_err();
    assert_eq!(err.error(), &Error::InvalidConfig);
    assert_eq!(err.idempotency_key(), None);
    assert_eq!(err.sandbox_id(), None);
    idle(&listener).await;
}

#[tokio::test]
async fn distinct_fills_produce_distinct_keys() {
    let (client, listener) = setup().await;
    let operation = async {
        let a = client
            .create_sandbox_with(options(), |bytes| {
                bytes.fill(0xab);
                Ok(())
            })
            .await
            .unwrap_err();
        let b = client
            .create_sandbox_with(options(), |bytes| {
                bytes.fill(0xcd);
                Ok(())
            })
            .await
            .unwrap_err();
        assert_eq!(
            a.idempotency_key(),
            Some("abababababababababababababababab")
        );
        assert_eq!(
            b.idempotency_key(),
            Some("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd")
        );
    };
    let peer = async {
        for key in [
            "abababababababababababababababab",
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        ] {
            let (head, _, stream) = read_request(&listener).await;
            assert!(head
                .to_ascii_lowercase()
                .contains(&format!("idempotency-key: {key}")));
            reply(stream, 503, "", b"private-error").await;
        }
    };
    timeout(WATCH, async { tokio::join!(operation, peer) })
        .await
        .unwrap();
    idle(&listener).await;
}

#[tokio::test]
async fn bad_ack_is_never_mined_for_id_and_http_errors_are_preserved() {
    for (body, status, expected) in [
        (
            br#"{"id":"private /?% id""#.as_slice(),
            202,
            Error::InvalidResponse,
        ),
        (br#"{"id":""}"#.as_slice(), 202, Error::InvalidResponse),
        (br#"{"id":".."}"#.as_slice(), 202, Error::InvalidResponse),
        (br#"{"id":123}"#.as_slice(), 202, Error::InvalidResponse),
        (
            br#"{"id":"private /?% id"}"#.as_slice(),
            403,
            Error::HttpStatus { status: 403 },
        ),
    ] {
        let (client, listener) = setup().await;
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(
                client.create_sandbox_with(options(), fill),
                post(&listener, body, status)
            )
        })
        .await
        .unwrap();
        check_failure(&result.unwrap_err(), expected, None);
        idle(&listener).await;
    }
}

#[tokio::test]
async fn receipt_survives_wait_errors_and_identity_is_checked_first() {
    for (id, state, status, expected) in [
        ("other-secret-id", "running", 200, Error::InvalidResponse),
        ("other-secret-id", "failed", 200, Error::InvalidResponse),
        (
            ID,
            "deleting",
            200,
            Error::SandboxTerminalState {
                state: SandboxState::Destroying,
            },
        ),
        (
            ID,
            "deleted",
            200,
            Error::SandboxTerminalState {
                state: SandboxState::Destroyed,
            },
        ),
        (
            ID,
            "failed",
            200,
            Error::SandboxTerminalState {
                state: SandboxState::Error,
            },
        ),
        (
            ID,
            "lost",
            200,
            Error::SandboxTerminalState {
                state: SandboxState::Error,
            },
        ),
        (ID, "running", 404, Error::HttpStatus { status: 404 }),
    ] {
        let (client, listener) = setup().await;
        let peer = async {
            post(&listener, &ack(ID, serde_json::Value::Null), 202).await;
            get(&listener, &detail(id, state), status).await;
        };
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(client.create_sandbox_with(options(), fill), peer)
        })
        .await
        .unwrap();
        check_failure(&result.unwrap_err(), expected, Some(ID));
        idle(&listener).await;
    }
}

#[tokio::test]
async fn intermediate_states_wait_before_fresh_started_detail() {
    for state in [
        "queued",
        "pending",
        "assigned",
        "booting",
        "pausing",
        "paused",
        "stopping",
        "stopped",
        "future-state",
    ] {
        let (client, listener) = setup().await;
        let peer = async {
            post(&listener, &ack(ID, 123.into()), 202).await;
            get(&listener, &detail(ID, state), 200).await;
            let since = Instant::now();
            get(&listener, &detail(ID, "running"), 200).await;
            assert!(since.elapsed() >= Duration::from_millis(180));
        };
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(client.create_sandbox_with(options(), fill), peer)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap().id(), ID);
        idle(&listener).await;
    }
}

fn receipt() -> SandboxCreateAccepted {
    SandboxCreateAccepted {
        id: ID.into(),
        name: None,
        status: None,
        state: SandboxState::Unknown,
    }
}

// Manually drive the real deadline combinator: this makes the operation/timer tie
// deterministic rather than relying on task scheduling or wall-clock races.
#[tokio::test(start_paused = true)]
async fn acknowledgement_tie_preserves_receipt_but_never_success() {
    for mode in 0..3 {
        let calls = Cell::new(0);
        let request = poll_fn(|_| {
            let count = calls.get();
            calls.set(count + 1);
            if count == 0 {
                Poll::Pending
            } else if mode == 0 {
                Poll::Ready(Ok(receipt()))
            } else if mode == 1 {
                Poll::Ready(Err(Error::Transport))
            } else {
                Poll::Pending
            }
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut future = Box::pin(create_ack_before(deadline, request));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut cx).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        let result = future.as_mut().poll(&mut cx);
        match result {
            Poll::Ready(Err((Error::WaitTimeout, id))) => {
                assert_eq!(id.as_deref(), (mode == 0).then_some(ID))
            }
            other => panic!("unexpected result: {other:?}"),
        }
        assert_eq!(calls.get(), 2);
    }
}

// Exercise the complete create error envelope, not only the deadline helper.
// The submitted future is already pending before the clock is advanced; neither
// the create future nor the submit future is driven by a spawned task.
#[tokio::test(start_paused = true)]
async fn create_in_flight_receipt_and_error_at_and_after_deadline() {
    #[derive(Clone, Copy)]
    enum Outcome {
        Receipt,
        Error,
        Pending,
    }

    for elapsed in [Duration::from_secs(3), Duration::from_millis(3001)] {
        for outcome in [Outcome::Receipt, Outcome::Error, Outcome::Pending] {
            let (client, listener) = setup().await;
            let submits = Cell::new(0);
            let polls = Cell::new(0);
            let start = Instant::now();
            let mut create =
                Box::pin(
                    client.create_sandbox_with_submit(options(), fill, |request| {
                        submits.set(submits.get() + 1);
                        assert_eq!(request.idempotency_key, KEY);
                        assert!(matches!(
                            request.source,
                            crate::SandboxCreateSource::DefaultImage
                        ));
                        poll_fn(|_| {
                            let count = polls.get();
                            polls.set(count + 1);
                            if count == 0 || matches!(outcome, Outcome::Pending) {
                                Poll::Pending
                            } else {
                                match outcome {
                                    Outcome::Receipt => Poll::Ready(Ok(receipt())),
                                    Outcome::Error => Poll::Ready(Err(Error::Transport)),
                                    Outcome::Pending => unreachable!(),
                                }
                            }
                        })
                    }),
                );
            let mut cx = Context::from_waker(Waker::noop());
            assert!(create.as_mut().poll(&mut cx).is_pending());
            assert_eq!(Instant::now(), start);
            assert_eq!(submits.get(), 1);
            assert_eq!(polls.get(), 1, "submit must already be in flight");

            tokio::time::advance(elapsed).await;
            assert_eq!(Instant::now(), start + elapsed);
            let error = match create.as_mut().poll(&mut cx) {
                Poll::Ready(Err(error)) => error,
                _ => panic!("expired create must return an error immediately"),
            };
            check_failure(
                &error,
                Error::WaitTimeout,
                matches!(outcome, Outcome::Receipt).then_some(ID),
            );
            assert_eq!(polls.get(), 2, "expiry permits exactly one final poll");
            drop(create);
            // Keep the real client's listener alive through the no-GET check.
            // No create future remains when idle's watchdog advances paused time.
            idle(&listener).await;
            assert_eq!(submits.get(), 1);
            assert_eq!(polls.get(), 2);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn acknowledgement_precheck_and_before_deadline_results() {
    let calls = Cell::new(0);
    let request = poll_fn(|_| {
        calls.set(calls.get() + 1);
        Poll::Ready(Ok(receipt()))
    });
    assert!(matches!(
        create_ack_before(Instant::now(), request).await,
        Err((Error::WaitTimeout, None))
    ));
    assert_eq!(calls.get(), 0);
    let received = create_ack_before(Instant::now() + Duration::from_secs(1), async {
        Ok(receipt())
    })
    .await
    .unwrap();
    assert_eq!(received.id, ID);
    let failed = create_ack_before(Instant::now() + Duration::from_secs(1), async {
        Err(Error::Transport)
    })
    .await
    .unwrap_err();
    assert_eq!(failed, (Error::Transport, None));
}

#[tokio::test]
async fn incomplete_post_body_times_out_and_has_no_receipt_or_retry() {
    let (client, listener) = setup().await;
    let short = WaitSandboxOptions {
        timeout: Duration::from_millis(300),
        poll_interval: Duration::from_millis(200),
    };
    let peer = async {
        let (_, _, mut stream) = read_request(&listener).await;
        stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 60\r\n\r\n{\"id\":\"private /?% id\"").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let (result, ()) = timeout(WATCH, async {
        tokio::join!(client.create_sandbox_with(short, fill), peer)
    })
    .await
    .unwrap();
    check_failure(&result.unwrap_err(), Error::WaitTimeout, None);
    idle(&listener).await;
}

#[tokio::test]
async fn cancellation_after_actual_post_has_no_retry_or_cleanup() {
    let (client, listener) = setup().await;
    let task = tokio::spawn(async move { client.create_sandbox_with(options(), fill).await });
    let (_, _, stream) = read_request(&listener).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    drop(stream);
    idle(&listener).await;
}

#[tokio::test]
async fn disconnected_post_and_oversized_ack_retain_key_not_id() {
    for oversized in [false, true] {
        let (client, listener) = setup().await;
        let peer = async {
            let (_, _, mut stream) = read_request(&listener).await;
            if oversized {
                let body = vec![b'x'; 65_537];
                let headers = format!("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                stream.write_all(headers.as_bytes()).await.unwrap();
                let _ = stream.write_all(&body).await;
            }
        };
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(client.create_sandbox_with(options(), fill), peer)
        })
        .await
        .unwrap();
        let error = result.unwrap_err();
        if oversized {
            check_failure(&error, Error::ResponseTooLarge, None);
        } else {
            check_failure(&error, Error::Transport, None);
        }
        idle(&listener).await;
    }
}

#[tokio::test]
async fn cancellation_after_actual_wait_get_has_no_cleanup() {
    let (client, listener) = setup().await;
    let task = tokio::spawn(async move { client.create_sandbox_with(options(), fill).await });
    post(&listener, &ack(ID, "running".into()), 202).await;
    let (head, _, stream) = read_request(&listener).await;
    assert!(head.starts_with("GET /prefix/sandboxes/private%20%2F%3F%25%20id HTTP/1.1\r\n"));
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    drop(stream);
    idle(&listener).await;
}

#[tokio::test]
async fn wait_body_timeout_preserves_receipt_and_does_not_retry() {
    let (client, listener) = setup().await;
    let short = WaitSandboxOptions {
        timeout: Duration::from_millis(300),
        poll_interval: Duration::from_millis(200),
    };
    let peer = async {
        post(&listener, &ack(ID, "running".into()), 202).await;
        let (_, _, mut stream) = read_request(&listener).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let (result, ()) = timeout(WATCH, async {
        tokio::join!(client.create_sandbox_with(short, fill), peer)
    })
    .await
    .unwrap();
    check_failure(&result.unwrap_err(), Error::WaitTimeout, Some(ID));
    idle(&listener).await;
}

#[tokio::test]
async fn sleep_capped_at_deadline_after_observed_intermediate_state() {
    let (mut client, listener) = setup().await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    client.wait_sleep_observer = Some(tx);
    let short = WaitSandboxOptions {
        timeout: Duration::from_millis(250),
        poll_interval: Duration::from_secs(1),
    };
    let operation = async {
        let error = client.create_sandbox_with(short, fill).await.unwrap_err();
        check_failure(&error, Error::WaitTimeout, Some(ID));
    };
    let peer = async {
        post(&listener, &ack(ID, "running".into()), 202).await;
        get(&listener, &detail(ID, "queued"), 200).await;
        timeout(WATCH, rx.recv())
            .await
            .unwrap()
            .expect("real wait sleep");
    };
    timeout(WATCH, async { tokio::join!(operation, peer) })
        .await
        .unwrap();
    idle(&listener).await;
}

#[test]
fn checked_deadline_overflow_is_invalid_wait_options() {
    let called = Cell::new(false);
    let result = super::checked_handle_deadline(Duration::from_secs(7), |duration| {
        assert_eq!(duration, Duration::from_secs(7));
        called.set(true);
        None
    });
    assert!(called.get());
    assert_eq!(result.unwrap_err(), Error::InvalidWaitOptions);
}

#[tokio::test]
async fn invalid_wait_options_after_rng_keep_key_and_do_not_connect() {
    let (client, listener) = setup().await;
    let bad = WaitSandboxOptions {
        timeout: Duration::ZERO,
        poll_interval: Duration::from_secs(1),
    };
    let error = client.create_sandbox_with(bad, fill).await.unwrap_err();
    check_failure(&error, Error::InvalidWaitOptions, None);
    idle(&listener).await;
}

#[tokio::test]
async fn cancel_during_observed_sleep_never_probes_again() {
    let (mut client, listener) = setup().await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    client.wait_sleep_observer = Some(tx);
    let task = tokio::spawn(async move { client.create_sandbox_with(options(), fill).await });
    post(&listener, &ack(ID, "running".into()), 202).await;
    get(&listener, &detail(ID, "queued"), 200).await;
    timeout(WATCH, rx.recv())
        .await
        .unwrap()
        .expect("real wait sleep");
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    idle(&listener).await;
}

#[tokio::test]
async fn post_and_get_share_budget_and_earlier_request_timeout_wins() {
    for earlier_request_timeout in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = DaytonaClient::build(
            DaytonaConfig {
                api_key: Some("platform-secret-marker".into()),
                api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
            },
            if earlier_request_timeout {
                Duration::from_millis(150)
            } else {
                Duration::from_secs(5)
            },
            65_536,
        )
        .unwrap();
        let opts = WaitSandboxOptions {
            timeout: Duration::from_millis(600),
            poll_interval: Duration::from_millis(200),
        };
        let peer = async {
            let (_, _, mut stream) = read_request(&listener).await;
            tokio::time::sleep(Duration::from_millis(if earlier_request_timeout {
                30
            } else {
                350
            }))
            .await;
            let body = ack(ID, "running".into());
            let head = format!("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            let (head, body, mut stream) = read_request(&listener).await;
            assert!(
                head.starts_with("GET /prefix/sandboxes/private%20%2F%3F%25%20id HTTP/1.1\r\n"),
                "{head}"
            );
            assert!(body.is_empty());
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            use tokio::io::AsyncReadExt;
            let mut byte = [0];
            assert_eq!(
                timeout(WATCH, stream.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        };
        let started = Instant::now();
        let (result, ()) = timeout(WATCH, async {
            tokio::join!(client.create_sandbox_with(opts, fill), peer)
        })
        .await
        .unwrap();
        check_failure(
            &result.unwrap_err(),
            if earlier_request_timeout {
                Error::Timeout
            } else {
                Error::WaitTimeout
            },
            Some(ID),
        );
        if !earlier_request_timeout {
            assert!(started.elapsed() < Duration::from_millis(850));
        }
        idle(&listener).await;
    }
}

// Drive the full create composition with a receipt and a GET already in flight.
// The listener remains bound to detect unexpected actual requests or cleanup.
#[tokio::test(start_paused = true)]
async fn create_wait_get_ready_before_at_and_after_deadline() {
    for elapsed in [
        Duration::from_millis(2999),
        Duration::from_secs(3),
        Duration::from_millis(3001),
    ] {
        for successful in [true, false] {
            let (client, listener) = setup().await;
            let submits = Cell::new(0);
            let gets = Cell::new(0);
            let polls = Cell::new(0);
            let ready = Cell::new(false);
            let parsed =
                crate::parse_detail(serde_json::from_slice(&detail(ID, "running")).unwrap())
                    .unwrap();
            let mut create = Box::pin(client.create_sandbox_with_requests(
                options(),
                fill,
                |request| {
                    submits.set(submits.get() + 1);
                    assert_eq!(request.idempotency_key, KEY);
                    std::future::ready(Ok(receipt()))
                },
                |id| {
                    assert_eq!(id, ID);
                    gets.set(gets.get() + 1);
                    let (polls, ready, parsed) = (&polls, &ready, &parsed);
                    poll_fn(move |_| {
                        polls.set(polls.get() + 1);
                        if !ready.get() {
                            Poll::Pending
                        } else if successful {
                            Poll::Ready(Ok(parsed.clone()))
                        } else {
                            Poll::Ready(Err(Error::HttpStatus { status: 409 }))
                        }
                    })
                },
            ));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(create.as_mut().poll(&mut cx).is_pending());
            assert_eq!((submits.get(), gets.get(), polls.get()), (1, 1, 1));
            tokio::time::advance(elapsed).await;
            ready.set(true);
            let result = match create.as_mut().poll(&mut cx) {
                Poll::Ready(result) => result,
                Poll::Pending => panic!("held GET must complete"),
            };
            if elapsed < options().timeout && successful {
                assert_eq!(result.unwrap().id(), ID);
            } else {
                let expected = if elapsed < options().timeout {
                    Error::HttpStatus { status: 409 }
                } else {
                    Error::WaitTimeout
                };
                check_failure(&result.unwrap_err(), expected, Some(ID));
            }
            assert_eq!((submits.get(), gets.get(), polls.get()), (1, 1, 2));
            drop(create);
            idle(&listener).await;
            assert_eq!((submits.get(), gets.get(), polls.get()), (1, 1, 2));
        }
    }
}
