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

const ID: &str = "transition-original-id";
const OTHER_ID: &str = "transition-other-id";
const KEY: &str = "synthetic-transition-key";
const WATCHDOG: Duration = Duration::from_secs(8);
const QUIET: Duration = Duration::from_millis(150);

#[derive(Clone, Copy)]
enum Step {
    Get {
        id: &'static str,
        status: &'static str,
    },
    Post(&'static str),
}

fn get(status: &'static str) -> Step {
    Step::Get { id: ID, status }
}

fn mismatch(status: &'static str) -> Step {
    Step::Get {
        id: OTHER_ID,
        status,
    }
}

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(5),
        poll_interval: Duration::from_millis(200),
    }
}

fn body(id: &str, status: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": id, "name": "fresh-name", "status": status,
        "class": "fresh-class", "region_id": "fresh-region",
        "cpu": 1.5, "cores_max": 2.25, "memory_mib": 1024, "disk_mib": 42,
        "port_map": [{"host_port": 1234, "vm_port": 80, "proto": "tcp", "port-extra": "value"}],
        "extra-field": {"nested": true}
    }))
    .unwrap()
}

fn running_detail() -> SandboxDetail {
    SandboxDetail {
        id: ID.into(),
        name: "fresh-name".into(),
        status: "running".into(),
        state: SandboxState::Started,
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

async fn read_request(stream: &mut TcpStream) -> String {
    timeout(WATCHDOG, async {
        let mut request = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0, "connection closed before request headers");
            request.extend_from_slice(&buf[..n]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(request).unwrap()
    })
    .await
    .expect("request watchdog")
}

// A real listener scripts one response per expected request and remains bound
// after the decisive result to detect unexpected reads or additional mutations.
async fn run(steps: Vec<Step>) -> Result<SandboxDetail, Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(url),
    })
    .unwrap();
    let server = tokio::spawn(async move {
        for step in steps {
            let (mut stream, _) = timeout(WATCHDOG, listener.accept())
                .await
                .expect("accept watchdog")
                .unwrap();
            let request = read_request(&mut stream).await;
            let (line, response_body) = match step {
                Step::Get { id, status } => (
                    format!("GET /prefix/sandboxes/{ID} HTTP/1.1"),
                    body(id, status),
                ),
                Step::Post(route) => (
                    format!("POST /prefix/sandboxes/{ID}/{route} HTTP/1.1"),
                    b"{}".to_vec(),
                ),
            };
            assert_eq!(request.lines().next().unwrap(), line);
            let (headers, request_body) = request.split_once("\r\n\r\n").unwrap();
            assert!(request_body.is_empty(), "unexpected request body");
            assert!(!headers.to_ascii_lowercase().contains("transfer-encoding:"));
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response_body.len());
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.write_all(&response_body).await.unwrap();
        }
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected extra request"
        );
    });
    let result = timeout(WATCHDOG, client.start_sandbox(ID, options()))
        .await
        .expect("operation watchdog");
    timeout(WATCHDOG, server)
        .await
        .expect("server watchdog")
        .unwrap();
    result
}

fn assert_terminal(result: Result<SandboxDetail, Error>, expected: SandboxState) {
    assert!(
        matches!(result, Err(Error::SandboxTerminalState { state }) if state == expected),
        "unexpected terminal result: {result:?}"
    );
}

fn assert_mismatch(result: Result<SandboxDetail, Error>) {
    let error = result.unwrap_err();
    assert!(
        matches!(error, Error::InvalidResponse),
        "unexpected mismatch result: {error:?}"
    );
    for rendered in [format!("{error:?}"), error.to_string()] {
        for secret in [ID, OTHER_ID, KEY] {
            assert!(
                !rendered.contains(secret),
                "error revealed an identifier or credential"
            );
        }
    }
}

#[tokio::test]
async fn both_transitions_settle_through_intermediate_states_before_selection() {
    for initial in ["stopping", "pausing"] {
        for (settled, route) in [
            ("running", None),
            ("paused", Some("resume")),
            ("stopped", Some("start")),
        ] {
            let mut steps = vec![get(initial), get("booting"), get(settled)];
            if let Some(route) = route {
                steps.extend([Step::Post(route), get("booting"), get("running")]);
            }
            assert_eq!(
                run(steps).await.unwrap(),
                running_detail(),
                "{initial} to {settled}"
            );
        }
    }
}

#[tokio::test]
async fn observing_never_selects_a_mutation_even_if_paused_or_stopped() {
    for initial in ["queued", "pending", "booting", "future-state"] {
        for later in ["paused", "stopped"] {
            assert_eq!(
                run(vec![get(initial), get(later), get("running")])
                    .await
                    .unwrap(),
                running_detail(),
                "{initial} to {later}"
            );
        }
    }
}

#[tokio::test]
async fn post_start_never_mutates_again_and_post_resume_paused_keeps_observing() {
    for later in ["paused", "stopped"] {
        assert_eq!(
            run(vec![
                get("stopped"),
                Step::Post("start"),
                get(later),
                get("running")
            ])
            .await
            .unwrap(),
            running_detail()
        );
    }
    assert_eq!(
        run(vec![
            get("paused"),
            Step::Post("resume"),
            get("paused"),
            get("running")
        ])
        .await
        .unwrap(),
        running_detail()
    );
    assert_terminal(
        run(vec![get("paused"), Step::Post("resume"), get("stopped")]).await,
        SandboxState::Stopped,
    );
}

#[tokio::test]
async fn all_standard_terminals_apply_in_settle_and_every_observation_phase() {
    for (status, state) in [
        ("deleting", SandboxState::Destroying),
        ("deleted", SandboxState::Destroyed),
        ("failed", SandboxState::Error),
        ("lost", SandboxState::Error),
    ] {
        for prefix in [
            vec![get("stopping")],
            vec![get("pausing")],
            vec![get("queued")],
            vec![get("stopped"), Step::Post("start")],
            vec![get("paused"), Step::Post("resume")],
        ] {
            let mut steps = prefix;
            steps.push(get(status));
            assert_terminal(run(steps).await, state);
        }
    }
}

#[tokio::test]
async fn identity_is_checked_on_every_intermediate_and_final_get() {
    for initial in ["stopping", "pausing"] {
        for status in ["booting", "paused", "stopped", "running", "failed"] {
            assert_mismatch(run(vec![get(initial), mismatch(status)]).await);
        }
    }
    for status in ["paused", "stopped", "running", "lost"] {
        assert_mismatch(run(vec![get("queued"), mismatch(status)]).await);
    }
    for (initial, route) in [("stopped", "start"), ("paused", "resume")] {
        for status in ["booting", "paused", "stopped", "running", "failed"] {
            assert_mismatch(run(vec![get(initial), Step::Post(route), mismatch(status)]).await);
        }
        assert_mismatch(
            run(vec![
                get(initial),
                Step::Post(route),
                get("booting"),
                mismatch("running"),
            ])
            .await,
        );
    }
}
