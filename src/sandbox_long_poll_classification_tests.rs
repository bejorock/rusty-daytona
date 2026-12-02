use crate::{
    DaytonaClient, DaytonaConfig, Error, PortAssignment, SandboxDetail, SandboxState,
    SandboxWaitTarget, WaitSandboxOptions,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(8);
const QUIET: Duration = Duration::from_millis(150);
const KEY: &str = "synthetic-classification-key-secret";
const ID: &str = "synthetic-classification-id-secret";

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(5),
        poll_interval: Duration::from_millis(200),
    }
}

fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(url.into()),
    }
}

fn detail(status: &str) -> Value {
    json!({
        "id": "fresh-alias", "name": "fresh-name", "status": status,
        "class": "fresh-class", "region_id": "fresh-region",
        "cpu": 1.5, "cores_max": 2.25, "memory_mib": 1024, "disk_mib": 42,
        "port_map": [{"host_port": 1234, "vm_port": 80, "proto": "tcp", "port-extra": "value"}],
        "extra-field": {"nested": true}
    })
}

fn expected_detail(status: &str, state: SandboxState) -> SandboxDetail {
    SandboxDetail {
        id: "fresh-alias".into(),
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

fn response(status: u16, media: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} fixture\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}

fn detail_response(status: &str) -> Vec<u8> {
    response(
        200,
        "application/json",
        &serde_json::to_vec(&detail(status)).unwrap(),
    )
}

fn chunked_response(body: &[u8]) -> Vec<u8> {
    let mut result = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for chunk in body.chunks(19) {
        result.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        result.extend_from_slice(chunk);
        result.extend_from_slice(b"\r\n");
    }
    result.extend_from_slice(b"0\r\n\r\n");
    result
}

async fn read_request(stream: &mut TcpStream) {
    timeout(WATCHDOG, async {
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            let n = stream.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0, "request ended before headers");
            request.extend_from_slice(&buffer[..n]);
            if request.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
    })
    .await
    .expect("request watchdog");
}

// Keep the listener open after the decisive response to detect extra reads.
async fn scripted(replies: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let count = replies.len();
        for reply in replies {
            let (mut stream, _) = timeout(WATCHDOG, listener.accept())
                .await
                .expect("accept watchdog")
                .unwrap();
            read_request(&mut stream).await;
            stream.write_all(&reply).await.unwrap();
        }
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected extra request"
        );
        count
    });
    (url, server)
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

fn assert_redacted(error: &Error, url: &str) {
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [
            KEY,
            ID,
            url,
            "body-sensitive-secret",
            "status-sensitive-secret",
        ] {
            assert!(!text.contains(secret), "secret exposed by error");
        }
    }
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

#[tokio::test]
async fn every_target_returns_exact_wire_observation_before_terminal_classification() {
    for (target, wire, state) in TARGETS {
        let (url, server) = scripted(vec![detail_response(wire)]).await;
        let client = DaytonaClient::new(config(&url)).unwrap();
        let observed = timeout(
            WATCHDOG,
            client.wait_sandbox_long_poll(ID, target, options()),
        )
        .await
        .expect("wait watchdog")
        .unwrap();
        assert_eq!(observed, expected_detail(wire, state));
        finish(server, 1).await;
    }
}

#[tokio::test]
async fn terminals_fail_unless_targeted_and_destroyed_allows_deleting() {
    use SandboxWaitTarget::{Destroyed, Destroying, Started};
    for (target, status, state) in [
        (Started, "deleting", SandboxState::Destroying),
        (Started, "deleted", SandboxState::Destroyed),
        (Destroying, "deleted", SandboxState::Destroyed),
        (Destroying, "failed", SandboxState::Error),
        (Destroyed, "failed", SandboxState::Error),
        (Destroyed, "lost", SandboxState::Error),
        (Started, "failed", SandboxState::Error),
        (Started, "lost", SandboxState::Error),
    ] {
        let (url, server) = scripted(vec![detail_response(status)]).await;
        let client = DaytonaClient::new(config(&url)).unwrap();
        let error = timeout(
            WATCHDOG,
            client.wait_sandbox_long_poll(ID, target, options()),
        )
        .await
        .expect("wait watchdog")
        .unwrap_err();
        assert_eq!(error, Error::SandboxTerminalState { state });
        assert_redacted(&error, &url);
        finish(server, 1).await;
    }
    let (url, server) = scripted(vec![
        detail_response("deleting"),
        detail_response("deleted"),
    ])
    .await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    let observed = timeout(
        WATCHDOG,
        client.wait_sandbox_long_poll(ID, Destroyed, options()),
    )
    .await
    .expect("wait watchdog")
    .unwrap();
    assert_eq!(
        observed,
        expected_detail("deleted", SandboxState::Destroyed)
    );
    finish(server, 2).await;
}

#[tokio::test]
async fn creating_future_case_variant_and_started_continue_before_paused() {
    for status in [
        "pending",
        "assigned",
        "status-sensitive-secret",
        "Running",
        "running",
    ] {
        let (url, server) =
            scripted(vec![detail_response(status), detail_response("paused")]).await;
        let client = DaytonaClient::new(config(&url)).unwrap();
        let observed = timeout(
            WATCHDOG,
            client.wait_sandbox_long_poll(ID, SandboxWaitTarget::Paused, options()),
        )
        .await
        .expect("wait watchdog")
        .unwrap();
        assert_eq!(observed, expected_detail("paused", SandboxState::Paused));
        finish(server, 2).await;
    }
}

#[test]
fn raw_future_and_case_variant_states_are_preserved_by_inherited_projection() {
    for raw in ["status-sensitive-secret", "Running", "pending", "assigned"] {
        let observed = crate::parse_detail(detail(raw)).unwrap();
        let converted = if raw == "pending" || raw == "assigned" {
            SandboxState::Creating
        } else {
            SandboxState::Unknown
        };
        assert_eq!(observed, expected_detail(raw, converted));
    }
}

#[tokio::test]
async fn json_suffix_media_is_accepted_and_preserves_detail() {
    let body = serde_json::to_vec(&detail("running")).unwrap();
    let reply = response(200, "application/problem+json; charset=utf-8", &body);
    let (url, server) = scripted(vec![reply]).await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    let observed = timeout(
        WATCHDOG,
        client.wait_sandbox_long_poll(ID, SandboxWaitTarget::Started, options()),
    )
    .await
    .expect("wait watchdog")
    .unwrap();
    assert_eq!(observed, expected_detail("running", SandboxState::Started));
    finish(server, 1).await;
}

#[tokio::test]
async fn status_media_json_and_detail_errors_are_inherited_without_retry_or_leaks() {
    let mut cases = vec![
        (
            response(404, "text/plain", b"body-sensitive-secret"),
            Error::HttpStatus { status: 404 },
        ),
        (
            response(503, "text/plain", b"body-sensitive-secret"),
            Error::HttpStatus { status: 503 },
        ),
        (
            response(
                200,
                "text/plain",
                &serde_json::to_vec(&detail("deleted")).unwrap(),
            ),
            Error::InvalidResponse,
        ),
        (
            response(200, "application/json", b"body-sensitive-secret"),
            Error::InvalidResponse,
        ),
        (
            response(200, "application/json", br#"{}"#),
            Error::InvalidResponse,
        ),
    ];
    let mut missing = detail("deleted");
    missing.as_object_mut().unwrap().remove("name");
    let mut bad_status = detail("deleted");
    bad_status["status"] = json!(17);
    let mut bad_number = detail("deleted");
    bad_number["cpu"] = json!("not-a-number");
    let mut bad_integer = detail("deleted");
    bad_integer["memory_mib"] = json!(1.5);
    let mut bad_port = detail("status-sensitive-secret");
    bad_port["port_map"][0]["host_port"] = json!(65536);
    let mut blank_id = detail("deleted");
    blank_id["id"] = json!("   ");
    for invalid in [
        missing,
        bad_status,
        bad_number,
        bad_integer,
        bad_port,
        blank_id,
    ] {
        cases.push((
            response(
                200,
                "application/json",
                &serde_json::to_vec(&invalid).unwrap(),
            ),
            Error::InvalidResponse,
        ));
    }
    for (reply, expected) in cases {
        let (url, server) = scripted(vec![reply]).await;
        let client = DaytonaClient::new(config(&url)).unwrap();
        let error = timeout(
            WATCHDOG,
            client.wait_sandbox_long_poll(ID, SandboxWaitTarget::Destroyed, options()),
        )
        .await
        .expect("wait watchdog")
        .unwrap_err();
        assert_eq!(error, expected);
        assert_redacted(&error, &url);
        finish(server, 1).await;
    }
}

#[tokio::test]
async fn actual_chunked_body_limit_is_inclusive_and_status_precedes_decoding() {
    let body = serde_json::to_vec(&detail("running")).unwrap();
    for (limit, expected) in [(body.len(), true), (body.len() - 1, false)] {
        let (url, server) = scripted(vec![chunked_response(&body)]).await;
        let client = DaytonaClient::build(config(&url), Duration::from_secs(5), limit).unwrap();
        let result = timeout(
            WATCHDOG,
            client.wait_sandbox_long_poll(ID, SandboxWaitTarget::Started, options()),
        )
        .await
        .expect("wait watchdog");
        if expected {
            assert_eq!(
                result.unwrap(),
                expected_detail("running", SandboxState::Started)
            );
        } else {
            let error = result.unwrap_err();
            assert_eq!(error, Error::ResponseTooLarge);
            assert_redacted(&error, &url);
        }
        finish(server, 1).await;
    }
    let (url, server) = scripted(vec![response(404, "text/plain", &[b'x'; 512])]).await;
    let client = DaytonaClient::build(config(&url), Duration::from_secs(5), 1).unwrap();
    let error = timeout(
        WATCHDOG,
        client.wait_sandbox_long_poll(ID, SandboxWaitTarget::Destroyed, options()),
    )
    .await
    .expect("wait watchdog")
    .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 404 });
    assert_redacted(&error, &url);
    finish(server, 1).await;
}
