use super::{checked_wait_target_deadline, SandboxWaitTarget, WaitTargetSet, WAIT_TARGET_TRACE};
use crate::{DaytonaClient, DaytonaConfig, Error, SandboxDetail, WaitSandboxOptions};
use std::{cell::RefCell, future::Future, mem::size_of, task::Poll, time::Duration};
use tokio::{net::TcpListener, time::timeout};

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(2),
        poll_interval: Duration::from_millis(200),
    }
}

async fn local_client() -> (TcpListener, DaytonaClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("preflight-secret".into()),
        api_url: Some(format!("http://{}", listener.local_addr().unwrap())),
    })
    .unwrap();
    (listener, client)
}

async fn traced_wait(
    client: &DaytonaClient,
    id: &str,
    targets: &[SandboxWaitTarget],
    options: WaitSandboxOptions,
) -> (Result<SandboxDetail, Error>, Vec<&'static str>) {
    WAIT_TARGET_TRACE
        .scope(RefCell::new(Vec::new()), async {
            let result = client.wait_sandbox_until(id, targets, options).await;
            let trace = WAIT_TARGET_TRACE.with(|value| value.borrow().clone());
            (result, trace)
        })
        .await
}

#[tokio::test]
async fn validation_order_is_observed_and_rejected_inputs_never_connect() {
    let (listener, client) = local_client().await;
    let invalid = WaitSandboxOptions {
        timeout: Duration::ZERO,
        poll_interval: Duration::ZERO,
    };
    for id in ["", " \t\n\u{2003}", ".", ".."] {
        let (result, trace) = traced_wait(&client, id, &[], invalid).await;
        assert_eq!(result.unwrap_err(), Error::InvalidSandboxId);
        assert_eq!(trace, ["id"]);
    }
    let (result, trace) = traced_wait(&client, "valid", &[], invalid).await;
    assert_eq!(result.unwrap_err(), Error::InvalidWaitOptions);
    assert_eq!(trace, ["id", "nonempty"]);

    let (result, trace) =
        traced_wait(&client, "valid", &[SandboxWaitTarget::Started], invalid).await;
    assert_eq!(result.unwrap_err(), Error::InvalidWaitOptions);
    assert_eq!(trace, ["id", "nonempty", "options"]);
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn options_default_and_adjacent_out_of_range_values() {
    assert_eq!(
        WaitSandboxOptions::default(),
        WaitSandboxOptions {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1),
        }
    );
    let (listener, client) = local_client().await;
    let nanosecond = Duration::from_nanos(1);
    let invalid = [
        WaitSandboxOptions {
            timeout: Duration::from_millis(1) - nanosecond,
            ..options()
        },
        WaitSandboxOptions {
            timeout: Duration::from_secs(24 * 60 * 60) + nanosecond,
            ..options()
        },
        WaitSandboxOptions {
            poll_interval: Duration::from_millis(200) - nanosecond,
            ..options()
        },
        WaitSandboxOptions {
            poll_interval: Duration::from_secs(60) + nanosecond,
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
    ];
    for bad in invalid {
        let (result, trace) = traced_wait(&client, "id", &[SandboxWaitTarget::Queued], bad).await;
        assert_eq!(result.unwrap_err(), Error::InvalidWaitOptions);
        assert_eq!(trace, ["id", "nonempty", "options"]);
    }
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}

#[tokio::test(start_paused = true)]
async fn inclusive_bounds_complete_preflight_before_io() {
    let (_listener, client) = local_client().await;
    let targets = [SandboxWaitTarget::Started];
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
        WAIT_TARGET_TRACE
            .scope(RefCell::new(Vec::new()), async {
                let future = client.wait_sandbox_until(" . ", &targets, opts);
                tokio::pin!(future);
                let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
                assert!(matches!(first, Poll::Pending));
                assert_eq!(
                    WAIT_TARGET_TRACE.with(|trace| trace.borrow().clone()),
                    ["id", "nonempty", "options", "membership", "deadline"]
                );
            })
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn constructing_future_does_not_run_preflight_or_start_budget() {
    let (_listener, client) = local_client().await;
    let targets = [SandboxWaitTarget::Started];
    WAIT_TARGET_TRACE
        .scope(RefCell::new(Vec::new()), async {
            let future = client.wait_sandbox_until("id", &targets, options());
            tokio::pin!(future);
            assert!(WAIT_TARGET_TRACE.with(|trace| trace.borrow().is_empty()));
            tokio::time::advance(Duration::from_secs(24 * 60 * 60 + 1)).await;
            assert!(WAIT_TARGET_TRACE.with(|trace| trace.borrow().is_empty()));
            let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
            assert!(matches!(first, Poll::Pending));
            assert_eq!(
                WAIT_TARGET_TRACE.with(|trace| trace.borrow().clone()),
                ["id", "nonempty", "options", "membership", "deadline"]
            );
        })
        .await;
}

#[test]
fn checked_deadline_reports_overflow_and_passes_timeout_to_checked_add() {
    let duration = Duration::from_secs(123);
    let called = std::cell::Cell::new(false);
    let result = checked_wait_target_deadline(duration, |actual| {
        assert_eq!(actual, duration);
        called.set(true);
        None
    });
    assert!(called.get());
    assert!(matches!(result, Err(Error::InvalidWaitOptions)));

    let now = tokio::time::Instant::now();
    let result = checked_wait_target_deadline(duration, |actual| now.checked_add(actual));
    assert_eq!(result.unwrap(), now + duration);
}

#[test]
fn membership_is_fixed_size_independent_of_duplicates_and_order() {
    use SandboxWaitTarget::*;
    let all = [
        Queued, Starting, Started, Pausing, Paused, Stopping, Stopped, Destroying, Destroyed,
    ];
    assert_eq!(size_of::<WaitTargetSet>(), size_of::<u16>());
    let mut union = 0_u16;
    for target in all {
        let bit = WaitTargetSet::from_targets(&[target]).0;
        assert_eq!(bit.count_ones(), 1);
        assert_eq!(union & bit, 0);
        union |= bit;
    }
    assert_eq!(union.count_ones(), 9);
    assert_eq!(WaitTargetSet::from_targets(&all).0, union);
    let mut reversed = all;
    reversed.reverse();
    assert_eq!(WaitTargetSet::from_targets(&reversed).0, union);
    let duplicates = vec![Started; 100_000];
    assert_eq!(
        WaitTargetSet::from_targets(&duplicates).0,
        WaitTargetSet::from_targets(&[Started]).0
    );
    assert_eq!(WaitTargetSet::from_targets(&[]).0, 0);
}

#[test]
fn public_wait_types_have_expected_signatures() {
    fn accepts_targets(_: &[SandboxWaitTarget]) {}
    fn accepts_options(_: WaitSandboxOptions) {}
    accepts_targets(&[SandboxWaitTarget::Queued, SandboxWaitTarget::Destroyed]);
    accepts_options(WaitSandboxOptions::default());
    fn accepts_waiter<'a>(
        client: &'a DaytonaClient,
        id: &'a str,
        targets: &'a [SandboxWaitTarget],
        options: WaitSandboxOptions,
    ) -> impl Future<Output = Result<SandboxDetail, Error>> + 'a {
        client.wait_sandbox_until(id, targets, options)
    }
    let _ = accepts_waiter;
}
