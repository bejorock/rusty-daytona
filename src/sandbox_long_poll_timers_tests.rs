use super::{capped_add, checked_overall_deadline, hold_millis, read_before, LONG_POLL_PREFLIGHT};
use crate::{
    DaytonaClient, DaytonaConfig, Error, SandboxDetail, SandboxState, SandboxWaitTarget,
    WaitSandboxOptions, MAX_BODY,
};
use std::{
    cell::{Cell, RefCell},
    future::Future,
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::{timeout, Instant},
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(250);
const KEY: &str = "timer-synthetic-secret";

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(3),
        poll_interval: Duration::from_millis(200),
    }
}

async fn local_client() -> (TcpListener, DaytonaClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(format!("http://{}", listener.local_addr().unwrap())),
    })
    .unwrap();
    (listener, client)
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
}

async fn trace(
    client: &DaytonaClient,
    id: &str,
    opts: WaitSandboxOptions,
) -> (Result<SandboxDetail, Error>, Vec<&'static str>) {
    LONG_POLL_PREFLIGHT
        .scope(RefCell::new(Vec::new()), async {
            let result = client
                .wait_sandbox_long_poll(id, SandboxWaitTarget::Started, opts)
                .await;
            (
                result,
                LONG_POLL_PREFLIGHT.with(|phases| phases.borrow().clone()),
            )
        })
        .await
}

#[tokio::test]
async fn preflight_order_and_invalid_options_never_connect() {
    let (listener, client) = local_client().await;
    let invalid = WaitSandboxOptions {
        timeout: Duration::ZERO,
        poll_interval: Duration::ZERO,
    };
    for id in ["", " \t\n\u{2003}", ".", ".."] {
        let (result, phases) = trace(&client, id, invalid).await;
        assert_eq!(result.unwrap_err(), Error::InvalidSandboxId);
        assert_eq!(phases, ["id"]);
    }
    let ns = Duration::from_nanos(1);
    for bad in [
        invalid,
        WaitSandboxOptions {
            timeout: Duration::from_millis(1) - ns,
            ..options()
        },
        WaitSandboxOptions {
            timeout: Duration::from_secs(24 * 60 * 60) + ns,
            ..options()
        },
        WaitSandboxOptions {
            poll_interval: Duration::from_millis(200) - ns,
            ..options()
        },
        WaitSandboxOptions {
            poll_interval: Duration::from_secs(60) + ns,
            ..options()
        },
        WaitSandboxOptions {
            timeout: Duration::MAX,
            ..options()
        },
        WaitSandboxOptions {
            poll_interval: Duration::MAX,
            ..options()
        },
    ] {
        let (result, phases) = trace(&client, "valid", bad).await;
        assert_eq!(result.unwrap_err(), Error::InvalidWaitOptions);
        assert_eq!(phases, ["id", "options"]);
    }
    quiet(&listener).await;
}

#[tokio::test(start_paused = true)]
async fn inclusive_options_and_first_poll_budget() {
    assert_eq!(
        WaitSandboxOptions::default(),
        WaitSandboxOptions {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1)
        }
    );
    let (_listener, client) = local_client().await;
    for opts in [
        WaitSandboxOptions {
            timeout: Duration::from_millis(1),
            poll_interval: Duration::from_millis(200),
        },
        WaitSandboxOptions {
            timeout: Duration::from_secs(24 * 60 * 60),
            poll_interval: Duration::from_secs(60),
        },
    ] {
        LONG_POLL_PREFLIGHT
            .scope(RefCell::new(Vec::new()), async {
                let future = client.wait_sandbox_long_poll(" . ", SandboxWaitTarget::Started, opts);
                tokio::pin!(future);
                assert!(LONG_POLL_PREFLIGHT.with(|phases| phases.borrow().is_empty()));
                tokio::time::advance(Duration::from_secs(24 * 60 * 60 + 1)).await;
                assert!(LONG_POLL_PREFLIGHT.with(|phases| phases.borrow().is_empty()));
                let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
                assert!(matches!(first, Poll::Pending));
                assert_eq!(
                    LONG_POLL_PREFLIGHT.with(|phases| phases.borrow().clone()),
                    ["id", "options", "deadline"]
                );
            })
            .await;
    }
}

#[test]
fn checked_arithmetic_passes_step_and_caps_overflow() {
    let now = Instant::now();
    let overall = now + Duration::from_secs(100);
    let duration = Duration::from_secs(7);
    let called = Cell::new(false);
    let result = checked_overall_deadline(duration, |step| {
        called.set(true);
        assert_eq!(step, duration);
        None
    });
    assert!(called.get());
    assert_eq!(result.unwrap_err(), Error::InvalidWaitOptions);
    assert_eq!(
        checked_overall_deadline(duration, |step| now.checked_add(step)).unwrap(),
        now + duration
    );
    // Exercise the overflow fallback for both the read slice and pacing floor.
    for step in [Duration::from_secs(35), Duration::from_secs(60)] {
        let called = Cell::new(false);
        assert_eq!(
            capped_add(overall, step, |actual| {
                called.set(true);
                assert_eq!(actual, step);
                None
            }),
            overall
        );
        assert!(called.get());
        assert_eq!(
            capped_add(overall, step, |actual| now.checked_add(actual)),
            now + step
        );
        assert_eq!(
            capped_add(overall, step, |_| Some(overall + Duration::from_secs(1))),
            overall
        );
    }
}

#[test]
fn hold_rounds_up_and_caps_without_overflow() {
    for (input, expected) in [
        (Duration::from_nanos(1), 1),
        (Duration::from_millis(1), 1),
        (Duration::from_millis(1) + Duration::from_nanos(1), 2),
        (
            Duration::from_millis(29_999) + Duration::from_nanos(1),
            30_000,
        ),
        (Duration::from_millis(30_000), 30_000),
        (
            Duration::from_millis(30_000) + Duration::from_nanos(1),
            30_000,
        ),
        (Duration::MAX, 30_000),
    ] {
        assert_eq!(hold_millis(input), expected, "{input:?}");
    }
}

// Advancing from within the polled read models a non-preemptible synchronous
// projection: even its completed result must be checked after it returns.
#[tokio::test(start_paused = true)]
async fn read_priority_before_at_and_after_both_deadlines_for_all_outcomes() {
    let outcomes = [
        Ok(()),
        Err(Error::SandboxTerminalState {
            state: SandboxState::Error,
        }),
        Err(Error::HttpStatus { status: 404 }),
        Err(Error::Transport),
        Err(Error::Timeout),
        Err(Error::ResponseTooLarge),
        Err(Error::InvalidResponse),
    ];
    for outcome in outcomes {
        for (total, effective) in [
            (Duration::from_secs(2), Duration::from_secs(1)),
            (Duration::from_secs(1), Duration::from_secs(1)),
        ] {
            for elapsed in [
                Duration::from_millis(999),
                Duration::from_secs(1),
                Duration::from_millis(1001),
                Duration::from_secs(2),
                Duration::from_millis(2001),
            ] {
                let start = Instant::now();
                let result = read_before(start + total, start + effective, async {
                    tokio::time::advance(elapsed).await;
                    outcome.clone()
                })
                .await;
                let expected = if elapsed >= total {
                    Err(Error::WaitTimeout)
                } else if effective < total && elapsed >= effective {
                    Err(Error::Timeout)
                } else {
                    outcome.clone()
                };
                assert_eq!(result, expected, "total={total:?} effective={effective:?} elapsed={elapsed:?} outcome={outcome:?}");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn already_expired_read_is_not_polled_and_equal_deadlines_prioritize_overall() {
    let now = Instant::now();
    let polled = Cell::new(false);
    let result = read_before(now, now, async {
        polled.set(true);
        Ok(())
    })
    .await;
    assert_eq!(result, Err(Error::WaitTimeout));
    assert!(!polled.get());
    let result = read_before(now + Duration::from_secs(1), now, async {
        polled.set(true);
        Ok(())
    })
    .await;
    assert_eq!(result, Err(Error::Timeout));
    assert!(!polled.get());
}

#[tokio::test(start_paused = true)]
async fn actual_detail_projection_is_checked_after_completion() {
    for (status, expected_state) in [
        ("running", Some(SandboxState::Started)),
        ("failed", Some(SandboxState::Error)),
        ("", None),
    ] {
        for elapsed in [Duration::from_millis(999), Duration::from_secs(1)] {
            let deadline = Instant::now() + Duration::from_secs(1);
            let projected = read_before(deadline, deadline, async {
                let value = if expected_state.is_some() {
                    serde_json::json!({"id":"id", "name":"n", "status":status, "class":"c", "region_id":"", "cpu":1, "cores_max":2, "memory_mib":3, "disk_mib":4, "port_map":[]})
                } else { serde_json::json!({"id":"id"}) };
                let detail = crate::parse_detail(value);
                tokio::time::advance(elapsed).await;
                detail
            }).await;
            if elapsed >= Duration::from_secs(1) {
                assert_eq!(projected.unwrap_err(), Error::WaitTimeout);
            } else if let Some(state) = expected_state {
                assert_eq!(projected.unwrap().state, state);
            } else {
                assert_eq!(projected.unwrap_err(), Error::InvalidResponse);
            }
        }
    }
}

async fn request(socket: &mut TcpStream) -> String {
    timeout(WATCHDOG, async {
        let mut bytes = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let count = socket.read(&mut buf).await.unwrap();
            assert_ne!(count, 0);
            bytes.extend_from_slice(&buf[..count]);
            if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(bytes).unwrap()
    })
    .await
    .expect("request watchdog")
}

fn response(status: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&serde_json::json!({"id":"id", "name":"n", "status":status, "class":"c", "region_id":"", "cpu":1, "cores_max":2, "memory_mib":3, "disk_mib":4, "port_map":[]})).unwrap();
    let mut bytes = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    bytes.extend_from_slice(&body);
    bytes
}

fn wire_hold(request: &str) -> u64 {
    let path = request
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap();
    let query = path.split_once('?').unwrap().1;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("timeout_ms="))
        .unwrap()
        .parse()
        .unwrap()
}

#[tokio::test]
async fn successive_launches_recompute_wire_hold() {
    let (listener, client) = local_client().await;
    let server = tokio::spawn(async move {
        let (mut first, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
        let first_hold = wire_hold(&request(&mut first).await);
        first.write_all(&response("queued")).await.unwrap();
        let (mut second, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
        let second_hold = wire_hold(&request(&mut second).await);
        second.write_all(&response("running")).await.unwrap();
        quiet(&listener).await;
        (first_hold, second_hold)
    });
    let detail = timeout(
        WATCHDOG,
        client.wait_sandbox_long_poll("id", SandboxWaitTarget::Started, options()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(detail.state, SandboxState::Started);
    let (first, second) = timeout(WATCHDOG, server).await.unwrap().unwrap();
    assert!((1..=3000).contains(&first));
    assert!(
        second > 0 && second < first,
        "first={first}, second={second}"
    );
}

#[tokio::test]
async fn observed_incomplete_body_obeys_independent_and_overall_timers() {
    for network_shorter in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            // Valid framing with a withheld final byte; if completed this body is malformed JSON.
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{").await.unwrap();
            timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
            quiet(&listener).await;
        });
        let network = if network_shorter {
            Duration::from_millis(350)
        } else {
            Duration::from_secs(3)
        };
        let overall = if network_shorter {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(350)
        };
        let mut client = DaytonaClient::build(
            DaytonaConfig {
                api_key: Some(KEY.into()),
                api_url: Some(url.clone()),
            },
            network,
            MAX_BODY,
        )
        .unwrap();
        let (body_tx, mut body_rx) = mpsc::unbounded_channel();
        client.test_body_chunk_observer = Some(body_tx);
        let task = tokio::spawn(async move {
            client
                .wait_sandbox_long_poll(
                    "id",
                    SandboxWaitTarget::Started,
                    WaitSandboxOptions {
                        timeout: overall,
                        poll_interval: Duration::from_millis(200),
                    },
                )
                .await
        });
        timeout(WATCHDOG, body_rx.recv()).await.unwrap().unwrap();
        let error = timeout(WATCHDOG, task).await.unwrap().unwrap().unwrap_err();
        assert_eq!(
            error,
            if network_shorter {
                Error::Timeout
            } else {
                Error::WaitTimeout
            }
        );
        for rendered in [format!("{error:?}"), error.to_string()] {
            assert!(!rendered.contains(KEY));
            assert!(!rendered.contains(&url));
        }
        release_tx.send(()).unwrap();
        timeout(WATCHDOG, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn observed_delayed_complete_body_propagates_decode_error_before_deadline() {
    let (listener, mut client) = local_client().await;
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
        request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{").await.unwrap();
        timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
        stream.write_all(b"!").await.unwrap();
        quiet(&listener).await;
    });
    let (body_tx, mut body_rx) = mpsc::unbounded_channel();
    client.test_body_chunk_observer = Some(body_tx);
    let task = tokio::spawn(async move {
        client
            .wait_sandbox_long_poll("id", SandboxWaitTarget::Started, options())
            .await
    });
    timeout(WATCHDOG, body_rx.recv()).await.unwrap().unwrap();
    release_tx.send(()).unwrap();
    assert_eq!(
        timeout(WATCHDOG, task).await.unwrap().unwrap().unwrap_err(),
        Error::InvalidResponse
    );
    timeout(WATCHDOG, server).await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn pending_read_is_actively_stopped_by_earlier_slice_or_overall() {
    for (overall_delay, effective_delay, expected) in [
        (
            Duration::from_secs(2),
            Duration::from_secs(1),
            Error::Timeout,
        ),
        (
            Duration::from_secs(1),
            Duration::from_secs(1),
            Error::WaitTimeout,
        ),
    ] {
        let start = Instant::now();
        let result: Result<(), Error> = read_before(
            start + overall_delay,
            start + effective_delay,
            std::future::pending(),
        )
        .await;
        assert_eq!(result, Err(expected));
        assert!(Instant::now() >= start + effective_delay);
    }
}
