use super::*;
use crate::{
    sandbox_snapshot_create_test_support::{assert_idle, capture, idle_client},
    CreateSandboxRequest, SandboxCreateSource, SandboxLifecycleAction, SandboxState,
};
use std::{
    future::Future,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

#[tokio::test]
async fn composed_wire_and_status_first() {
    let labels = BTreeMap::from([("team".into(), "alpha".into())]);
    let ports = [SandboxCreatePort::tcp(8080)];
    for status in [202, 409] {
        let (result, captured) = capture(
            "  snapshot.name  ",
            LinuxSnapshotCreateOptions {
                name: Some(" job "),
                labels: Some(&labels),
                ports: Some(&ports),
                lifecycle_policy: Some(SandboxLifecyclePolicyOptions {
                    timeout_seconds: Some(30),
                    on_timeout: Some(SandboxLifecycleAction::Delete),
                    idle_expiry_seconds: Some(12),
                    on_idle_timeout: Some(SandboxLifecycleAction::Delete),
                }),
                region: Some("test-region"),
            },
            "mock key",
            status,
        )
        .await;
        assert!(captured
            .headers
            .starts_with("POST /snapshot-create/sandboxes/from-snapshot HTTP/1.1\r\n"));
        for (key, value) in [
            ("authorization", "Bearer snapshot-mock-token"),
            ("accept", "application/json"),
            ("accept-encoding", "identity"),
            ("content-type", "application/json"),
            ("idempotency-key", "mock key"),
            ("x-daytona-region", "test-region"),
            ("x-daytona-source", "sdk-rust"),
            ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
            (
                "user-agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            ),
        ] {
            assert_eq!(header(&captured.headers, key), Some(value));
        }
        assert_eq!(header(&captured.headers, "if-match"), None);
        assert_eq!(captured.body, br#"{"snapshot":"snapshot.name","wait_seconds":0,"name":" job ","labels":{"name":" job ","team":"alpha"},"ports":[{"port":8080,"proto":"tcp"}],"lifecycle_policy":{"timeout_seconds":30,"on_timeout":"delete","idle_expiry_seconds":12,"on_idle_timeout":"delete"},"region_id":"test-region"}"#);
        if status == 202 {
            let ack = result.unwrap();
            assert_eq!(ack.id, "snapshot-mock-id");
            assert_eq!(ack.state, SandboxState::Started);
        } else {
            let error = result.unwrap_err();
            assert_eq!(error, Error::HttpStatus { status });
            assert!(!format!("{error:?} {error}").contains("deceptive-secret"));
        }
        assert_eq!(labels.get("team").unwrap(), "alpha");
    }
}

#[tokio::test]
async fn combined_body_boundary() {
    let ports = [SandboxCreatePort::tcp(80)];
    let lifecycle = SandboxLifecyclePolicyOptions {
        timeout_seconds: Some(10),
        ..Default::default()
    };
    let baseline = |value: &str| {
        format!(
            r#"{{"snapshot":"snap","wait_seconds":0,"name":"n","labels":{{"filler":"{value}","name":"n"}},"ports":[{{"port":80,"proto":"tcp"}}],"lifecycle_policy":{{"timeout_seconds":10}},"region_id":"r"}}"#
        )
    };
    let fill = "x".repeat(65_536 - baseline("").len());
    let labels = BTreeMap::from([("filler".into(), fill.clone())]);
    let opts = LinuxSnapshotCreateOptions {
        name: Some("n"),
        labels: Some(&labels),
        ports: Some(&ports),
        lifecycle_policy: Some(lifecycle.clone()),
        region: Some("r"),
    };
    let (result, captured) = capture("snap", opts, "key", 202).await;
    assert!(result.is_ok());
    assert_eq!(captured.body.len(), 65_536);
    assert_eq!(captured.body, baseline(&fill).as_bytes());
    let labels = BTreeMap::from([("filler".into(), format!("{fill}x"))]);
    let (client, listener) = idle_client().await;
    let result = client
        .request_linux_sandbox_create_from_snapshot_with_options(
            "snap",
            LinuxSnapshotCreateOptions {
                name: Some("n"),
                labels: Some(&labels),
                ports: Some(&ports),
                lifecycle_policy: Some(lifecycle),
                region: Some("r"),
            },
            "key",
        )
        .await;
    assert_eq!(baseline(&format!("{fill}x")).len(), 65_537);
    assert_eq!(result.unwrap_err(), Error::InvalidConfig);
    assert_idle(&listener).await;
}

#[tokio::test]
async fn validation_trace_first_poll_and_no_traffic() {
    let (client, listener) = idle_client().await;
    let labels = BTreeMap::from([("".into(), "secret-label".into())]);
    let bad_ports = [SandboxCreatePort::tcp(0)];
    let huge = "x".repeat(65_537);
    let huge_labels = BTreeMap::from([("large".into(), huge)]);
    let bad_lifecycle = SandboxLifecyclePolicyOptions {
        timeout_seconds: Some(0),
        ..Default::default()
    };
    let cases = [
        (
            " ",
            LinuxSnapshotCreateOptions {
                lifecycle_policy: Some(bad_lifecycle.clone()),
                name: Some(" "),
                region: Some(" padded "),
                ports: Some(&bad_ports),
                labels: Some(&labels),
            },
            " ",
            Error::InvalidCreateSource,
            vec!["snapshot"],
        ),
        (
            "snap",
            LinuxSnapshotCreateOptions {
                lifecycle_policy: Some(bad_lifecycle),
                name: Some(" "),
                region: Some(" padded "),
                ports: Some(&bad_ports),
                labels: Some(&labels),
            },
            " ",
            Error::InvalidConfig,
            vec!["snapshot", "lifecycle"],
        ),
        (
            "snap",
            LinuxSnapshotCreateOptions {
                name: Some(" "),
                region: Some(" padded "),
                ports: Some(&bad_ports),
                labels: Some(&labels),
                ..Default::default()
            },
            " ",
            Error::InvalidConfig,
            vec!["snapshot", "lifecycle", "name"],
        ),
        (
            "snap",
            LinuxSnapshotCreateOptions {
                region: Some(" padded "),
                ports: Some(&bad_ports),
                labels: Some(&labels),
                ..Default::default()
            },
            " ",
            Error::InvalidRegion,
            vec!["snapshot", "lifecycle", "name", "region"],
        ),
        (
            "snap",
            LinuxSnapshotCreateOptions {
                ports: Some(&bad_ports),
                labels: Some(&labels),
                ..Default::default()
            },
            " ",
            Error::InvalidConfig,
            vec!["snapshot", "lifecycle", "name", "region", "ports"],
        ),
        (
            "snap",
            LinuxSnapshotCreateOptions {
                labels: Some(&labels),
                ..Default::default()
            },
            " ",
            Error::InvalidConfig,
            vec!["snapshot", "lifecycle", "name", "region", "ports", "labels"],
        ),
        (
            "snap",
            LinuxSnapshotCreateOptions::default(),
            " ",
            Error::InvalidIdempotencyKey,
            vec![
                "snapshot",
                "lifecycle",
                "name",
                "region",
                "ports",
                "labels",
                "key",
            ],
        ),
    ];
    for (snapshot, opts, key, expected, trace) in cases {
        TRACE.with(|t| t.borrow_mut().clear());
        let mut future = Box::pin(
            client.request_linux_sandbox_create_from_snapshot_with_options(snapshot, opts, key),
        );
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(Err(e)) => assert_eq!(e, expected),
            other => panic!("unexpected first poll {other:?}"),
        }
        TRACE.with(|t| assert_eq!(*t.borrow(), trace));
        drop(future);
        assert_idle(&listener).await;
    }
    for (key, expected, trace) in [
        (
            " ",
            Error::InvalidIdempotencyKey,
            vec![
                "snapshot",
                "lifecycle",
                "name",
                "region",
                "ports",
                "labels",
                "key",
            ],
        ),
        (
            "key",
            Error::InvalidConfig,
            vec![
                "snapshot",
                "lifecycle",
                "name",
                "region",
                "ports",
                "labels",
                "key",
                "body",
            ],
        ),
    ] {
        TRACE.with(|t| t.borrow_mut().clear());
        let mut future = Box::pin(
            client.request_linux_sandbox_create_from_snapshot_with_options(
                "snap",
                LinuxSnapshotCreateOptions {
                    labels: Some(&huge_labels),
                    ..Default::default()
                },
                key,
            ),
        );
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(Err(e)) => assert_eq!(e, expected),
            other => panic!("unexpected first poll {other:?}"),
        }
        TRACE.with(|t| assert_eq!(*t.borrow(), trace));
        drop(future);
        assert_idle(&listener).await;
    }
}

#[tokio::test]
async fn redaction_and_presence() {
    let labels = BTreeMap::from([("name".into(), "label-secret".into())]);
    let filled = LinuxSnapshotCreateOptions {
        name: Some("name-secret"),
        labels: Some(&labels),
        ports: Some(&[SandboxCreatePort::tcp(123)]),
        lifecycle_policy: Some(SandboxLifecyclePolicyOptions {
            timeout_seconds: Some(1),
            ..Default::default()
        }),
        region: Some("region-secret"),
    };
    assert_eq!(
        format!("{:?}", LinuxSnapshotCreateOptions::default()),
        format!("{filled:?}")
    );
    let (client, listener) = idle_client().await;
    let err = client
        .request_linux_sandbox_create_from_snapshot_with_options(
            "snapshot-secret",
            filled,
            "key-secret",
        )
        .await
        .unwrap_err();
    assert_eq!(err, Error::InvalidConfig);
    for secret in [
        "snapshot-secret",
        "name-secret",
        "label-secret",
        "region-secret",
        "key-secret",
        "snapshot-mock-token",
    ] {
        assert!(!format!("{err:?} {err}").contains(secret));
    }
    assert_idle(&listener).await;
}

#[tokio::test]
async fn legacy_create_wire_baseline() {
    timeout(Duration::from_secs(10), async {
        let (client, listener) = idle_client().await;
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new(); let mut buf = [0; 4096];
            let end = loop { let n = stream.read(&mut buf).await.unwrap(); assert!(n > 0); data.extend_from_slice(&buf[..n]); assert!(data.len() < 100_000); if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") { break i + 4; } };
            let head = String::from_utf8(data[..end].to_vec()).unwrap();
            let len: usize = header(&head, "content-length").unwrap().parse().unwrap();
            while data.len() < end + len { let n = stream.read(&mut buf).await.unwrap(); assert!(n > 0); data.extend_from_slice(&buf[..n]); assert!(data.len() < 100_000); }
            let body = data[end..end+len].to_vec();
            let reply = b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"id\":\"ack\"}";
            stream.write_all(reply).await.unwrap(); (head, body)
        };
        let call = client.request_sandbox_create(CreateSandboxRequest { source: SandboxCreateSource::Snapshot(" snap ".into()), idempotency_key: "legacy-key".into() });
        let ((head, body), result) = tokio::join!(server, call);
        assert!(result.is_ok()); assert!(head.starts_with("POST /snapshot-create/sandboxes/from-snapshot HTTP/1.1\r\n"));
        assert_eq!(header(&head, "authorization"), Some("Bearer snapshot-mock-token"));
        assert_eq!(header(&head, "idempotency-key"), Some("legacy-key"));
        assert_eq!(body, br#"{"snapshot":"snap","wait_seconds":0}"#); assert_idle(&listener).await;
    }).await.expect("bounded legacy fixture");
}
