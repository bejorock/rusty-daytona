use crate::*;
use serde_json::{json, Value};
use std::{error::Error as StdError, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(80);
const ID: &str = "handle-id/雪";
const ID_PATH: &str = "handle-id%2F%E9%9B%AA";
const KEY: &str = "platform-key-marker";
const TOKEN: &str = "toolbox-token-marker";
const PROCESS_ID: &str = "process-id/marker";
const COMMAND: &str = "command-marker '雪'\n$HOME";

fn detail(endpoint: &str) -> Value {
    json!({"id":ID,"name":"name-marker","status":"running","class":"class","region_id":"region","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
}

fn token() -> Value {
    json!({"access_token":TOKEN,"token_type":"Bearer","expires_at":"2030-02-28T12:34:56Z","operations":["toolbox:exec"],"ports":[]})
}

fn process(state: &str, exit: Option<i32>) -> Value {
    let mut value = json!({"id":PROCESS_ID,"kind":"exec","cwd":"cwd-marker","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-01-01T00:00:00Z","truncatedHead":false});
    if let Some(exit) = exit {
        value["exitCode"] = json!(exit);
        value["reason"] = json!("exited");
    }
    value
}

fn frame(channel: &str, data: &str) -> Value {
    json!({"cursor":"frame-marker","channel":channel,"timestamp":42,"data":data})
}

fn page(cursor: &str, eof: bool, frames: Vec<Value>) -> Value {
    json!({"frames":frames,"nextCursor":cursor,"truncatedHead":true,"firstAvailableCursor":"first-marker","eof":eof})
}

fn reply(status: u16, value: Value) -> Vec<u8> {
    let body = value.to_string();
    format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

async fn listener() -> (TcpListener, String) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", socket.local_addr().unwrap());
    (socket, base)
}

async fn request(socket: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = socket.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..end]).unwrap();
            let length = headers
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find_map(|(name, value)| {
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= end + 4 + length {
                return String::from_utf8(data).unwrap();
            }
        }
    }
}

async fn serve_one(listener: &TcpListener, response: &[u8]) -> String {
    let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
    let request = timeout(WATCHDOG, request(&mut socket)).await.unwrap();
    timeout(WATCHDOG, socket.write_all(response))
        .await
        .unwrap()
        .unwrap();
    request
}

async fn scripted(listener: TcpListener, responses: Vec<Vec<u8>>) -> (TcpListener, Vec<String>) {
    let mut requests = Vec::new();
    for response in responses {
        requests.push(serve_one(&listener, &response).await);
    }
    (listener, requests)
}

fn client(base: &str) -> DaytonaClient {
    DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(format!("{base}/prefix")),
    })
    .unwrap()
}

async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

fn check_platform(request: &str, method: &str, suffix: &str) {
    assert!(request.starts_with(&format!(
        "{method} /prefix/sandboxes/{ID_PATH}{suffix} HTTP/1.1\r\n"
    )));
    let lower = request.to_ascii_lowercase();
    assert!(lower.contains(&format!("authorization: bearer {KEY}")));
    assert!(!lower.contains(TOKEN));
}

fn check_toolbox(request: &str, method: &str, suffix: &str) {
    assert!(request.starts_with(&format!("{method} /toolbox/{ID_PATH}{suffix} HTTP/1.1\r\n")));
    let lower = request.to_ascii_lowercase();
    assert!(lower.contains(&format!("authorization: bearer {TOKEN}")));
    assert!(!lower.contains(KEY));
}

fn check_mint(request: &str) {
    check_platform(request, "POST", "/access-token");
    let body = request.split_once("\r\n\r\n").unwrap().1;
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({"operations":["toolbox:exec"],"ports":[]})
    );
}

fn check_command(request: &str, command: &str) {
    check_toolbox(request, "POST", "/processes");
    let body = request.split_once("\r\n\r\n").unwrap().1;
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({"kind":"exec","shellCommand":command,"stdin":"closed","keepLogs":"on_exit_ttl"})
    );
}

fn assert_secret_free(text: &str, base: &str) {
    for secret in [
        ID,
        KEY,
        TOKEN,
        PROCESS_ID,
        COMMAND,
        "secret-output",
        "frame-marker",
        "first-marker",
        "next-marker",
        "name-marker",
        "cwd-marker",
        base,
    ] {
        assert!(!text.contains(secret), "secret leaked in formatted value");
    }
}

#[tokio::test]
async fn run_uses_fresh_grants_and_projects_whole_channels_across_pages() {
    let (socket, base) = listener().await;
    let endpoint = format!("{base}/toolbox/{{sandbox_id}}");
    let detail = detail(&endpoint);
    let first = page(
        "next-marker",
        false,
        vec![
            frame("stdout", "QQ=="),
            frame("pty", "4g=="),
            frame("stderr", "/w=="),
            frame("unknown-marker", "WA=="),
        ],
    );
    let second = page(
        "",
        true,
        vec![
            frame("stdout", "gg=="),
            frame("pty", "rA=="),
            frame("stdout", "c2VjcmV0LW91dHB1dA=="),
            frame("stderr", "IQ=="),
        ],
    );
    let replies = vec![
        reply(200, detail.clone()),
        reply(200, detail.clone()),
        reply(200, token()),
        reply(200, process("running", None)),
        reply(200, process("terminal", Some(7))),
        reply(200, first),
        reply(200, second),
        reply(200, detail),
        reply(200, token()),
        reply(200, process("running", None)),
        reply(200, process("terminal", None)),
        reply(200, page("", true, vec![])),
    ];
    let server = tokio::spawn(scripted(socket, replies));
    let handle = timeout(WATCHDOG, client(&base).open_sandbox(ID))
        .await
        .unwrap()
        .unwrap();
    let result = timeout(WATCHDOG, handle.run(COMMAND))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout(), "A€secret-output");
    assert_eq!(result.stderr(), "�!");
    assert_eq!(result.exit_code(), Some(7));
    let logs = result.execution().logs();
    assert_eq!(logs.stop(), ProcessLogCollectStop::Eof);
    assert_eq!(logs.pages().len(), 2);
    assert!(logs.pages()[0].truncated_head());
    assert_eq!(
        logs.pages()[0].first_available_cursor(),
        Some("first-marker")
    );
    assert_eq!(logs.pages()[0].frames()[3].channel(), "unknown-marker");
    assert_eq!(logs.pages()[0].frames()[3].data(), b"X");
    assert_eq!(logs.pages()[0].frames()[1].data(), &[0xe2]);
    assert_eq!(logs.pages()[1].frames()[0].data(), &[0x82]);
    assert_eq!(logs.pages()[1].frames()[1].data(), &[0xac]);
    assert_secret_free(&format!("{handle:?} {result:?}"), &base);
    let empty = timeout(WATCHDOG, handle.run("")).await.unwrap().unwrap();
    assert_eq!(empty.stdout(), "");
    assert_eq!(empty.stderr(), "");
    assert_eq!(empty.exit_code(), None);
    let (socket, requests) = timeout(WATCHDOG, server).await.unwrap().unwrap();
    assert_eq!(requests.len(), 12);
    for index in [0, 1, 7] {
        check_platform(&requests[index], "GET", "");
    }
    for index in [2, 8] {
        check_mint(&requests[index]);
    }
    check_command(&requests[3], COMMAND);
    check_command(&requests[9], "");
    for index in [4, 10] {
        check_toolbox(&requests[index], "GET", "/processes/process-id%2Fmarker");
    }
    for index in [5, 11] {
        check_toolbox(
            &requests[index],
            "GET",
            "/processes/process-id%2Fmarker/logs?encoding=base64&limit=128",
        );
    }
    check_toolbox(
        &requests[6],
        "GET",
        "/processes/process-id%2Fmarker/logs?encoding=base64&limit=128&cursor=next-marker",
    );
    quiet(&socket).await;
}

#[tokio::test]
async fn preparation_and_execution_errors_preserve_phase_and_recovery_metadata() {
    for phase in 0..4 {
        let (socket, base) = listener().await;
        let detail = detail(&format!("{base}/toolbox/{{sandbox_id}}"));
        let mut replies = vec![reply(200, detail.clone()), reply(200, detail)];
        match phase {
            0 => replies.push(reply(403, json!({"body":"secret-output"}))),
            1 => {
                replies.push(reply(200, token()));
                replies.push(reply(403, json!({"body":"secret-output"})));
            }
            2 => {
                replies.push(reply(200, token()));
                replies.push(reply(200, process("running", None)));
                replies.push(reply(404, json!({"body":"secret-output"})));
            }
            _ => {
                replies.push(reply(200, token()));
                replies.push(reply(200, process("running", None)));
                replies.push(reply(200, process("terminal", Some(7))));
                replies.push(reply(500, json!({"body":"secret-output"})));
            }
        }
        let server = tokio::spawn(scripted(socket, replies));
        let handle = timeout(WATCHDOG, client(&base).open_sandbox(ID))
            .await
            .unwrap()
            .unwrap();
        let error = timeout(WATCHDOG, handle.run(COMMAND))
            .await
            .unwrap()
            .unwrap_err();
        assert_secret_free(
            &format!("{error:?} {error} {}", error.source().unwrap()),
            &base,
        );
        match &error {
            SandboxRunError::Prepare(inner) => {
                assert_eq!(phase, 0);
                assert_eq!(*inner, Error::HttpStatus { status: 403 });
            }
            SandboxRunError::Execute(inner) => {
                assert_ne!(phase, 0);
                let expected = match phase {
                    1 => ProcessExecutionPhase::Start,
                    2 => ProcessExecutionPhase::Wait,
                    _ => ProcessExecutionPhase::Logs,
                };
                assert_eq!(inner.phase(), expected);
                assert_eq!(
                    inner.error(),
                    &Error::HttpStatus {
                        status: match phase {
                            1 => 403,
                            2 => 404,
                            _ => 500,
                        }
                    }
                );
                assert_eq!(
                    inner.process_id(),
                    if phase >= 2 { Some(PROCESS_ID) } else { None }
                );
                assert_eq!(
                    inner
                        .status()
                        .and_then(|s| s.completion())
                        .and_then(|c| c.exit_code),
                    if phase == 3 { Some(7) } else { None }
                );
            }
        }
        let (socket, requests) = timeout(WATCHDOG, server).await.unwrap().unwrap();
        check_platform(&requests[0], "GET", "");
        check_platform(&requests[1], "GET", "");
        check_mint(&requests[2]);
        if phase > 0 {
            check_command(&requests[3], COMMAND);
        }
        quiet(&socket).await;
    }
}

#[tokio::test]
async fn default_page_budget_stops_without_replay_or_cleanup() {
    let (socket, base) = listener().await;
    let detail = detail(&format!("{base}/toolbox/{{sandbox_id}}"));
    let mut replies = vec![
        reply(200, detail.clone()),
        reply(200, detail),
        reply(200, token()),
        reply(200, process("running", None)),
        reply(200, process("terminal", Some(-3))),
    ];
    for index in 0..8 {
        replies.push(reply(
            200,
            page(
                &format!("cursor-{index}"),
                false,
                vec![frame("stdout", "eA==")],
            ),
        ));
    }
    let server = tokio::spawn(scripted(socket, replies));
    let handle = timeout(WATCHDOG, client(&base).open_sandbox(ID))
        .await
        .unwrap()
        .unwrap();
    let result = timeout(WATCHDOG, handle.run(COMMAND))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.stdout(), "xxxxxxxx");
    assert_eq!(result.exit_code(), Some(-3));
    assert_eq!(
        result.execution().logs().stop(),
        ProcessLogCollectStop::PageBudget
    );
    assert_eq!(result.execution().logs().pages().len(), 8);
    assert_eq!(result.execution().logs().resume_cursor(), Some("cursor-7"));
    let (socket, requests) = timeout(WATCHDOG, server).await.unwrap().unwrap();
    assert_eq!(requests.len(), 13);
    for index in 0..8 {
        let suffix = if index == 0 {
            "/processes/process-id%2Fmarker/logs?encoding=base64&limit=128".to_owned()
        } else {
            format!(
                "/processes/process-id%2Fmarker/logs?encoding=base64&limit=128&cursor=cursor-{}",
                index - 1
            )
        };
        check_toolbox(&requests[index + 5], "GET", &suffix);
    }
    quiet(&socket).await;
}

#[tokio::test]
async fn cancelling_in_flight_start_sends_no_cleanup_or_replay() {
    let (socket, base) = listener().await;
    let detail = detail(&format!("{base}/toolbox/{{sandbox_id}}"));
    let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let a = serve_one(&socket, &reply(200, detail.clone())).await;
        let b = serve_one(&socket, &reply(200, detail)).await;
        let c = serve_one(&socket, &reply(200, token())).await;
        let (mut stream, _) = timeout(WATCHDOG, socket.accept()).await.unwrap().unwrap();
        let d = timeout(WATCHDOG, request(&mut stream)).await.unwrap();
        observed_tx.send(()).unwrap();
        timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
        (socket, stream, vec![a, b, c, d])
    });
    let handle = timeout(WATCHDOG, client(&base).open_sandbox(ID))
        .await
        .unwrap()
        .unwrap();
    let running = tokio::spawn(async move { handle.run(COMMAND).await });
    timeout(WATCHDOG, observed_rx).await.unwrap().unwrap();
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    release_tx.send(()).unwrap();
    let (socket, _stream, requests) = timeout(WATCHDOG, server).await.unwrap().unwrap();
    check_platform(&requests[0], "GET", "");
    check_platform(&requests[1], "GET", "");
    check_mint(&requests[2]);
    check_command(&requests[3], COMMAND);
    quiet(&socket).await;
}
