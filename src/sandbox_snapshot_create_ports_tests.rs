//! Snapshot port projection tests against the shared synthetic HTTP boundary.

use crate::{
    sandbox_snapshot_create_test_support::{assert_idle, capture, idle_client},
    Error, LinuxSnapshotCreateOptions, SandboxCreatePort, SandboxCreatePortProtocol,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn assert_wire(headers: &str) {
    assert!(headers.starts_with("POST /snapshot-create/sandboxes/from-snapshot HTTP/1.1\r\n"));
    assert!(headers
        .lines()
        .any(|line| { line.eq_ignore_ascii_case("authorization: Bearer snapshot-mock-token") }));
}

#[tokio::test]
async fn snapshot_id_and_name_preserve_all_ports_for_success_and_error() {
    let ports = [
        SandboxCreatePort::tcp(1),
        SandboxCreatePort {
            port: 8080,
            proto: SandboxCreatePortProtocol::Udp,
        },
        SandboxCreatePort {
            port: 65_535,
            proto: SandboxCreatePortProtocol::Tcp,
        },
        SandboxCreatePort::tcp(1),
        SandboxCreatePort {
            port: 8080,
            proto: SandboxCreatePortProtocol::Udp,
        },
    ];
    let original = ports;
    assert_eq!(ports[0].proto, SandboxCreatePortProtocol::Tcp);
    let expected_ports = json!([
        {"port": 1, "proto": "tcp"},
        {"port": 8080, "proto": "udp"},
        {"port": 65535, "proto": "tcp"},
        {"port": 1, "proto": "tcp"},
        {"port": 8080, "proto": "udp"}
    ]);
    for snapshot in ["snap_synthetic-id", "synthetic.snapshot-name"] {
        for status in [202, 409] {
            let options = LinuxSnapshotCreateOptions {
                ports: Some(&ports),
                ..Default::default()
            };
            let (result, captured) = capture(snapshot, options, "synthetic-key", status).await;
            if status == 202 {
                assert_eq!(result.unwrap().id, "snapshot-mock-id");
            } else {
                assert_eq!(result.unwrap_err(), Error::HttpStatus { status });
            }
            assert_wire(&captured.headers);
            let body: Value = serde_json::from_slice(&captured.body).unwrap();
            assert_eq!(
                body,
                json!({"snapshot": snapshot, "wait_seconds": 0, "ports": expected_ports})
            );
            assert_eq!(ports, original);
        }
    }
}

#[tokio::test]
async fn absent_and_empty_ports_remain_distinct() {
    let empty = [];
    for ports in [None, Some(empty.as_slice())] {
        let (result, captured) = capture(
            "snapshot-name",
            LinuxSnapshotCreateOptions {
                ports,
                ..Default::default()
            },
            "synthetic-key",
            202,
        )
        .await;
        assert!(result.is_ok());
        assert_wire(&captured.headers);
        let body: Value = serde_json::from_slice(&captured.body).unwrap();
        if ports.is_some() {
            assert_eq!(
                body,
                json!({"snapshot":"snapshot-name", "wait_seconds":0, "ports":[]})
            );
        } else {
            assert_eq!(body, json!({"snapshot":"snapshot-name", "wait_seconds":0}));
        }
    }
}

#[tokio::test]
async fn zero_port_and_competing_invalid_inputs_do_not_send() {
    let (client, listener) = idle_client().await;
    let ports = [SandboxCreatePort::tcp(0)];
    let labels = BTreeMap::from([(String::new(), "invalid".to_owned())]);
    for (labels, key) in [(None, "valid-key"), (Some(&labels), " invalid-key ")] {
        let result = client
            .request_linux_sandbox_create_from_snapshot_with_options(
                "snapshot-name",
                LinuxSnapshotCreateOptions {
                    ports: Some(&ports),
                    labels,
                    ..Default::default()
                },
                key,
            )
            .await;
        // Same-variant precedence is established by the shared validation-stage trace,
        // not inferred from this error value.
        assert_eq!(result.unwrap_err(), Error::InvalidConfig);
        assert_idle(&listener).await;
    }
}

#[tokio::test]
async fn long_ports_participate_in_inclusive_whole_body_limit() {
    let ports: Vec<_> = (0..1000)
        .map(|i| SandboxCreatePort {
            port: if i % 2 == 0 { 1 } else { 65_535 },
            proto: if i % 3 == 0 {
                SandboxCreatePortProtocol::Udp
            } else {
                SandboxCreatePortProtocol::Tcp
            },
        })
        .collect();
    let original = ports.clone();
    // Compute framing and port cost independently of production serialization;
    // ASCII snapshot padding lets us hit both byte boundaries exactly.
    let minimum = serde_json::to_vec(&json!({
        "snapshot":"x", "wait_seconds":0, "ports":ports
    }))
    .unwrap()
    .len();
    assert!(minimum < 65_536);
    let snapshot = "x".repeat(1 + 65_536 - minimum);
    let expected = json!({"snapshot":snapshot, "wait_seconds":0, "ports":ports});
    assert_eq!(serde_json::to_vec(&expected).unwrap().len(), 65_536);
    let (result, captured) = capture(
        &snapshot,
        LinuxSnapshotCreateOptions {
            ports: Some(&ports),
            ..Default::default()
        },
        "synthetic-key",
        202,
    )
    .await;
    assert!(result.is_ok());
    assert_wire(&captured.headers);
    assert_eq!(captured.body.len(), 65_536);
    assert_eq!(
        serde_json::from_slice::<Value>(&captured.body).unwrap(),
        expected
    );
    assert_eq!(ports, original);

    let oversize = format!("{snapshot}x");
    let over_body = json!({"snapshot":oversize, "wait_seconds":0, "ports":ports});
    assert_eq!(serde_json::to_vec(&over_body).unwrap().len(), 65_537);
    let (client, listener) = idle_client().await;
    let result = client
        .request_linux_sandbox_create_from_snapshot_with_options(
            &oversize,
            LinuxSnapshotCreateOptions {
                ports: Some(&ports),
                ..Default::default()
            },
            "synthetic-key",
        )
        .await;
    assert_eq!(result.unwrap_err(), Error::InvalidConfig);
    assert_idle(&listener).await;
    assert_eq!(ports, original);
}
