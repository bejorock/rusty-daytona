use crate::*;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);
const ID: &str = "state-test-id";

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(3),
        poll_interval: Duration::from_millis(200),
    }
}

fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some("state-test-key".into()),
        api_url: Some(url.into()),
    }
}

fn detail(id: &str, status: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": id, "name": "state-name", "status": status,
        "class": "state-class", "region_id": "state-region",
        "cpu": 1.5, "cores_max": 2.25, "memory_mib": 1024,
        "disk_mib": 42,
        "port_map": [{"host_port": 1234, "vm_port": 80, "proto": "tcp", "port-extra": "retained"}],
        "extra-field": {"nested": true}
    }))
    .unwrap()
}

fn response(body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ).into_bytes();
    result.extend_from_slice(body);
    result
}

fn ok(id: &str, status: &str) -> Vec<u8> {
    response(&detail(id, status))
}

async fn read_request(stream: &mut TcpStream) -> String {
    timeout(WATCHDOG, async {
        let mut data = Vec::new();
        let mut buf = [0; 2048];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            data.extend_from_slice(&buf[..n]);
            if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = std::str::from_utf8(&data[..end]).unwrap();
                let len = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if data.len() >= end + 4 + len {
                    return String::from_utf8(data).unwrap();
                }
            }
        }
    })
    .await
    .expect("request watchdog")
}

async fn scripted(replies: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut stream, _) = timeout(WATCHDOG, listener.accept())
                .await
                .expect("accept watchdog")
                .unwrap();
            requests.push(read_request(&mut stream).await);
            timeout(WATCHDOG, stream.write_all(&reply))
                .await
                .expect("write watchdog")
                .unwrap();
        }
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected additional request"
        );
        requests
    });
    (url, task)
}

async fn join(task: tokio::task::JoinHandle<Vec<String>>) -> Vec<String> {
    timeout(WATCHDOG, task)
        .await
        .expect("server watchdog")
        .unwrap()
}

fn assert_trace(requests: &[String], expected: &[&str]) {
    let lines: Vec<_> = requests.iter().map(|r| r.lines().next().unwrap()).collect();
    assert_eq!(lines, expected);
    for request in requests {
        assert!(request.ends_with("\r\n\r\n"), "request must be bodyless");
    }
}

fn assert_full_detail(actual: SandboxDetail, id: &str, status: &str) {
    let expected = SandboxDetail {
        id: id.into(),
        name: "state-name".into(),
        status: status.into(),
        state: SandboxState::Started,
        class: "state-class".into(),
        region_id: "state-region".into(),
        cpu: 1.5,
        cores_max: 2.25,
        memory_mib: 1024,
        disk_mib: 42,
        port_map: vec![PortAssignment {
            host_port: 1234,
            vm_port: 80,
            proto: "tcp".into(),
            extra: [("port-extra".into(), json!("retained"))]
                .into_iter()
                .collect(),
        }],
        extra: [("extra-field".into(), json!({"nested": true}))]
            .into_iter()
            .collect(),
    };
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn every_initial_state_selects_only_the_permitted_action() {
    // The mapped value and observable first-read behavior are checked separately:
    // multiple wire states deliberately share an orchestration branch.
    for (wire, mapped, action) in [
        ("running", SandboxState::Started, "done"),
        ("paused", SandboxState::Paused, "resume"),
        ("stopped", SandboxState::Stopped, "start"),
        ("pausing", SandboxState::Pausing, "poll"),
        ("stopping", SandboxState::Stopping, "poll"),
        ("queued", SandboxState::Queued, "poll"),
        ("pending", SandboxState::Creating, "poll"),
        ("assigned", SandboxState::Creating, "poll"),
        ("booting", SandboxState::Starting, "poll"),
        ("deleting", SandboxState::Destroying, "terminal"),
        ("deleted", SandboxState::Destroyed, "terminal"),
        ("failed", SandboxState::Error, "terminal"),
        ("lost", SandboxState::Error, "terminal"),
        ("future-state", SandboxState::Unknown, "poll"),
        ("Running", SandboxState::Unknown, "poll"),
        ("Paused", SandboxState::Unknown, "poll"),
    ] {
        assert_eq!(state(wire), mapped);
        let mut replies = vec![ok(ID, wire)];
        let mut trace = vec!["GET /sandboxes/state-test-id HTTP/1.1"];
        match action {
            "resume" | "start" => {
                replies.push(response(b"{}"));
                trace.push(if action == "resume" {
                    "POST /sandboxes/state-test-id/resume HTTP/1.1"
                } else {
                    "POST /sandboxes/state-test-id/start HTTP/1.1"
                });
                replies.push(ok(ID, "running"));
                trace.push("GET /sandboxes/state-test-id HTTP/1.1");
            }
            "poll" => {
                replies.push(ok(ID, "running"));
                trace.push("GET /sandboxes/state-test-id HTTP/1.1");
            }
            _ => {}
        }
        let (url, server) = scripted(replies).await;
        let result = timeout(
            WATCHDOG,
            DaytonaClient::new(config(&url))
                .unwrap()
                .start_sandbox(ID, options()),
        )
        .await
        .expect("client watchdog");
        if action == "terminal" {
            assert_eq!(
                result.unwrap_err(),
                Error::SandboxTerminalState { state: mapped },
                "{wire}"
            );
        } else {
            assert_full_detail(result.unwrap(), ID, "running");
        }
        assert_trace(&join(server).await, &trace);
    }
}

#[tokio::test]
async fn initial_identity_mismatch_precedes_every_decisive_classification() {
    for status in [
        "running", "deleting", "deleted", "failed", "lost", "paused", "stopped",
    ] {
        let original = "ID-sensitive";
        let returned = "different-sensitive";
        let (url, server) = scripted(vec![ok(returned, status)]).await;
        let result = timeout(
            WATCHDOG,
            DaytonaClient::new(config(&url))
                .unwrap()
                .start_sandbox(original, options()),
        )
        .await
        .expect("client watchdog");
        let error = result.unwrap_err();
        assert_eq!(error, Error::InvalidResponse, "{status}");
        for text in [error.to_string(), format!("{error:?}")] {
            for secret in [original, returned, "state-test-key", url.as_str()] {
                assert!(!text.contains(secret));
            }
        }
        assert_trace(
            &join(server).await,
            &["GET /sandboxes/ID-sensitive HTTP/1.1"],
        );
    }
}

#[tokio::test]
async fn initial_identity_is_exact_for_case_whitespace_and_unicode() {
    for (original, returned, path) in [
        ("Example", "example", "Example"),
        (" id ", "id", "%20id%20"),
        ("é", "e\u{301}", "%C3%A9"),
        ("e\u{301}", "é", "e%CC%81"),
    ] {
        let (url, server) = scripted(vec![ok(returned, "running")]).await;
        let result = timeout(
            WATCHDOG,
            DaytonaClient::new(config(&url))
                .unwrap()
                .start_sandbox(original, options()),
        )
        .await
        .expect("client watchdog");
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
        let requests = join(server).await;
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].lines().next().unwrap(),
            format!("GET /sandboxes/{path} HTTP/1.1")
        );
    }
}

#[tokio::test]
async fn existing_raw_requests_and_started_wait_keep_their_contracts() {
    let (url, server) = scripted(vec![response(b"{}"), response(b"{}")]).await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    timeout(WATCHDOG, async {
        client.request_sandbox_start(ID).await.unwrap();
        client.request_sandbox_resume(ID).await.unwrap();
    })
    .await
    .expect("client watchdog");
    assert_trace(
        &join(server).await,
        &[
            "POST /sandboxes/state-test-id/start HTTP/1.1",
            "POST /sandboxes/state-test-id/resume HTTP/1.1",
        ],
    );

    // Existing waiters retain alias behavior, unlike the new orchestration method.
    let (url, server) = scripted(vec![ok("canonical-id", "running")]).await;
    let result = timeout(
        WATCHDOG,
        DaytonaClient::new(config(&url))
            .unwrap()
            .wait_sandbox_started(ID, options()),
    )
    .await
    .expect("client watchdog")
    .unwrap();
    assert_full_detail(result, "canonical-id", "running");
    assert_trace(
        &join(server).await,
        &["GET /sandboxes/state-test-id HTTP/1.1"],
    );
}
