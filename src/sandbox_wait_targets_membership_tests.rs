use super::{SandboxWaitTarget, WaitTargetSet};
use crate::{
    DaytonaClient, DaytonaConfig, Error, PortAssignment, SandboxDetail, SandboxState,
    WaitSandboxOptions,
};
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(8);
const QUIET: Duration = Duration::from_millis(300);

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(5),
        poll_interval: Duration::from_millis(200),
    }
}

fn detail_body(status: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": "fresh-id", "name": "fresh-name", "status": status,
        "class": "fresh-class", "region_id": "fresh-region",
        "cpu": 1.5, "cores_max": 2.25, "memory_mib": 1024, "disk_mib": 42,
        "port_map": [{"host_port": 1234, "vm_port": 80, "proto": "tcp", "port-extra": "value"}],
        "extra-field": {"nested": true}
    }))
    .unwrap()
}

fn expected_detail(status: &str, state: SandboxState) -> SandboxDetail {
    SandboxDetail {
        id: "fresh-id".into(),
        name: "fresh-name".into(),
        status: status.into(),
        state,
        class: "fresh-class".into(),
        region_id: "fresh-region".into(),
        cpu: 1.5,
        cores_max: 2.25,
        memory_mib: 1024,
        disk_mib: 42,
        port_map: vec![PortAssignment {
            host_port: 1234,
            vm_port: 80,
            proto: "tcp".into(),
            extra: [("port-extra".into(), json!("value"))]
                .into_iter()
                .collect(),
        }],
        extra: [("extra-field".into(), json!({"nested": true}))]
            .into_iter()
            .collect(),
    }
}

async fn read_request(stream: &mut TcpStream) {
    timeout(WATCHDOG, async {
        let mut bytes = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            assert_ne!(n, 0, "request ended before headers");
            bytes.extend_from_slice(&chunk[..n]);
            if bytes.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
    })
    .await
    .expect("request watchdog");
}

// The listener remains open after the last scripted response. Any extra
// connection, including an unwanted mutation, is an immediate fixture failure.
async fn scripted(statuses: &[&str]) -> (String, tokio::task::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let bodies: Vec<_> = statuses.iter().map(|status| detail_body(status)).collect();
    let server = tokio::spawn(async move {
        let count = bodies.len();
        for body in bodies {
            let (mut stream, _) = timeout(WATCHDOG, listener.accept())
                .await
                .expect("accept watchdog")
                .unwrap();
            read_request(&mut stream).await;
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(headers.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
        }
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected extra connection"
        );
        count
    });
    (url, server)
}

fn client(url: &str) -> DaytonaClient {
    DaytonaClient::new(DaytonaConfig {
        api_key: Some("synthetic-membership-secret".into()),
        api_url: Some(url.into()),
    })
    .unwrap()
}

async fn finish(server: tokio::task::JoinHandle<usize>, expected: usize) {
    assert_eq!(
        timeout(WATCHDOG, server)
            .await
            .expect("server watchdog")
            .unwrap(),
        expected
    );
}

const TARGETS: [(SandboxWaitTarget, &str, SandboxState); 9] = [
    (SandboxWaitTarget::Queued, "queued", SandboxState::Queued),
    (
        SandboxWaitTarget::Starting,
        "booting",
        SandboxState::Starting,
    ),
    (SandboxWaitTarget::Started, "running", SandboxState::Started),
    (SandboxWaitTarget::Pausing, "pausing", SandboxState::Pausing),
    (SandboxWaitTarget::Paused, "paused", SandboxState::Paused),
    (
        SandboxWaitTarget::Stopping,
        "stopping",
        SandboxState::Stopping,
    ),
    (SandboxWaitTarget::Stopped, "stopped", SandboxState::Stopped),
    (
        SandboxWaitTarget::Destroying,
        "deleting",
        SandboxState::Destroying,
    ),
    (
        SandboxWaitTarget::Destroyed,
        "deleted",
        SandboxState::Destroyed,
    ),
];

#[test]
fn membership_is_a_fixed_size_deduplicated_set() {
    assert_eq!(
        std::mem::size_of::<WaitTargetSet>(),
        std::mem::size_of::<u16>()
    );
    let mut accumulated = 0u16;
    for (target, _, _) in TARGETS {
        let bit = WaitTargetSet::from_targets(&[target]).0;
        assert_eq!(bit.count_ones(), 1);
        assert_eq!(accumulated & bit, 0, "different targets must not alias");
        accumulated |= bit;
    }
    let forward: Vec<_> = TARGETS.iter().map(|(target, _, _)| *target).collect();
    let reverse: Vec<_> = forward.iter().rev().copied().collect();
    assert_eq!(WaitTargetSet::from_targets(&forward).0, accumulated);
    assert_eq!(WaitTargetSet::from_targets(&reverse).0, accumulated);
    let mut long = Vec::with_capacity(90_000);
    for _ in 0..10_000 {
        long.extend_from_slice(&reverse);
    }
    assert_eq!(WaitTargetSet::from_targets(&long).0, accumulated);
    assert_eq!(WaitTargetSet::from_targets(&[]).0, 0);
}

#[tokio::test]
async fn every_singleton_returns_the_complete_fresh_detail_without_an_extra_read() {
    for (target, wire, state) in TARGETS {
        let (url, server) = scripted(&[wire]).await;
        let observed = client(&url)
            .wait_sandbox_until("input-id", &[target], options())
            .await
            .unwrap();
        assert_eq!(observed, expected_detail(wire, state));
        finish(server, 1).await;
    }
}

#[tokio::test]
async fn mixed_reordered_and_long_duplicate_targets_are_membership_not_preference() {
    use SandboxWaitTarget::{Destroyed, Destroying, Started};
    for targets in [
        vec![Started, Destroying, Destroyed],
        vec![Destroyed, Destroying, Started],
    ] {
        // The first observation wins, even if another target occurs earlier in
        // the caller's list. Destruction targets also take precedence over terminals.
        for (wire, state) in [
            ("running", SandboxState::Started),
            ("deleting", SandboxState::Destroying),
            ("deleted", SandboxState::Destroyed),
        ] {
            let (url, server) = scripted(&[wire]).await;
            let observed = client(&url)
                .wait_sandbox_until("input-id", &targets, options())
                .await
                .unwrap();
            assert_eq!(observed, expected_detail(wire, state));
            finish(server, 1).await;
        }
    }
    let mut many = vec![Started; 90_000];
    many.push(Destroyed);
    many.resize(many.len() + 10_000, Started);
    let (url, server) = scripted(&["deleting", "deleted"]).await;
    let observed = client(&url)
        .wait_sandbox_until("input-id", &many, options())
        .await
        .unwrap();
    assert_eq!(
        observed,
        expected_detail("deleted", SandboxState::Destroyed)
    );
    finish(server, 2).await;
}

#[tokio::test]
async fn terminal_classification_and_destroyed_exception_follow_target_first_order() {
    use SandboxWaitTarget::{Destroyed, Destroying, Started};
    for (targets, wire, expected) in [
        (vec![Started], "deleting", SandboxState::Destroying),
        (vec![Started], "deleted", SandboxState::Destroyed),
        (
            vec![Started, Destroying],
            "deleted",
            SandboxState::Destroyed,
        ),
        (vec![Destroying], "deleted", SandboxState::Destroyed),
        (vec![Destroyed], "failed", SandboxState::Error),
        (vec![Destroyed], "lost", SandboxState::Error),
        (
            vec![Started, Destroying, Destroyed],
            "failed",
            SandboxState::Error,
        ),
        (
            vec![Started, Destroying, Destroyed],
            "lost",
            SandboxState::Error,
        ),
    ] {
        let (url, server) = scripted(&[wire]).await;
        let error = client(&url)
            .wait_sandbox_until("synthetic-id-secret", &targets, options())
            .await
            .unwrap_err();
        assert_eq!(error, Error::SandboxTerminalState { state: expected });
        for text in [format!("{error:?}"), error.to_string()] {
            for secret in [
                "synthetic-id-secret",
                "synthetic-membership-secret",
                wire,
                url.as_str(),
            ] {
                assert!(!text.contains(secret));
            }
        }
        finish(server, 1).await;
    }
    for targets in [
        vec![Destroyed],
        vec![Started, Destroyed],
        vec![Destroyed, Started],
    ] {
        let (url, server) = scripted(&["deleting", "deleted"]).await;
        let observed = client(&url)
            .wait_sandbox_until("input-id", &targets, options())
            .await
            .unwrap();
        assert_eq!(
            observed,
            expected_detail("deleted", SandboxState::Destroyed)
        );
        finish(server, 2).await;
    }
    let (url, server) = scripted(&["deleting"]).await;
    let observed = client(&url)
        .wait_sandbox_until("input-id", &[Started, Destroying], options())
        .await
        .unwrap();
    assert_eq!(
        observed,
        expected_detail("deleting", SandboxState::Destroying)
    );
    finish(server, 1).await;
}

#[tokio::test]
async fn unmatched_creating_unknown_and_started_continue_for_generic_paused() {
    for first in [
        "pending",
        "assigned",
        "future-sensitive-status",
        "Running",
        "running",
    ] {
        let (url, server) = scripted(&[first, "paused"]).await;
        let observed = client(&url)
            .wait_sandbox_until("input-id", &[SandboxWaitTarget::Paused], options())
            .await
            .unwrap();
        assert_eq!(observed, expected_detail("paused", SandboxState::Paused));
        finish(server, 2).await;
    }
}

#[tokio::test]
async fn legacy_fixed_waiters_keep_their_distinct_classification() {
    // The legacy paused waiter fails on Started; the generic waiter above does not.
    // Started and stopped continue on that same unmatched state as before.
    for (method, first, next, terminal) in [
        (0, "paused", "running", false),
        (1, "running", "stopped", false),
        (2, "running", "", true),
        (0, "deleting", "", true),
        (1, "deleted", "", true),
        (2, "failed", "", true),
    ] {
        let statuses = if terminal {
            vec![first]
        } else {
            vec![first, next]
        };
        let (url, server) = scripted(&statuses).await;
        let c = client(&url);
        let result = match method {
            0 => c.wait_sandbox_started("input-id", options()).await,
            1 => c.wait_sandbox_stopped("input-id", options()).await,
            _ => c.wait_sandbox_paused("input-id", options()).await,
        };
        if terminal {
            let state = match first {
                "running" => SandboxState::Started,
                "deleting" => SandboxState::Destroying,
                "deleted" => SandboxState::Destroyed,
                _ => SandboxState::Error,
            };
            assert_eq!(result.unwrap_err(), Error::SandboxTerminalState { state });
        } else {
            let state = if method == 0 {
                SandboxState::Started
            } else {
                SandboxState::Stopped
            };
            assert_eq!(result.unwrap(), expected_detail(next, state));
        }
        finish(server, statuses.len()).await;
    }
    let (url, server) = scripted(&["paused"]).await;
    assert_eq!(
        client(&url)
            .wait_sandbox_paused("input-id", options())
            .await
            .unwrap(),
        expected_detail("paused", SandboxState::Paused)
    );
    finish(server, 1).await;
}
