use crate::{
    Error, ExecuteProcessOptions, PreparedToolbox, ProcessExecutionPhase,
    ShellSessionCommandOptions, ShellSessionKeepLogs,
};
use serde_json::{json, Value};
use std::{error::Error as _, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const SESSION: &str = "session /\"☃\nsecret";
const COMMAND_ID: &str = "cmd /\"☃\nsecret";
const ENCODED_ID: &str = "cmd%20%2F%22%E2%98%83%0Asecret";
const WATCHDOG: Duration = Duration::from_secs(5);

async fn listener(prefix: &str) -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}{prefix}", listener.local_addr().unwrap());
    (listener, endpoint)
}

async fn listener_for_other() -> (TcpListener, String) {
    listener("/other%2Fprefix").await
}

fn prepared(endpoint: String, token: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: token.into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    timeout(WATCHDOG, async {
        let mut bytes = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            let n = stream.read(&mut buffer).await.unwrap();
            assert!(n > 0, "connection closed before complete request");
            bytes.extend_from_slice(&buffer[..n]);
            if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                let len = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if bytes.len() >= end + 4 + len {
                    return bytes;
                }
            }
        }
    })
    .await
    .expect("request watchdog")
}

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WATCHDOG, listener.accept())
        .await
        .expect("accept watchdog")
        .unwrap()
        .0
}

async fn no_more(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "unexpected extra connection"
    );
}

fn json_reply(status: u16, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

fn dto(id: &str, state: &str) -> Value {
    json!({"id":id,"kind":"exec","cwd":"cwd-secret","stdin":"closed", "keepLogs":"on_exit_ttl", "state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false})
}

fn body(request: &[u8]) -> &[u8] {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    &request[end + 4..]
}

fn assert_request(request: &[u8], method: &str, target: &str, token: &str) {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = std::str::from_utf8(&request[..end]).unwrap();
    let mut lines = headers.lines();
    assert_eq!(lines.next().unwrap(), format!("{method} {target} HTTP/1.1"));
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_owned()))
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(
        headers.get("authorization").unwrap(),
        &format!("Bearer {token}")
    );
    assert_eq!(headers.get("accept").unwrap(), "application/json");
    assert_eq!(headers.get("accept-encoding").unwrap(), "identity");
    assert_eq!(headers.get("x-daytona-source").unwrap(), "sdk-rust");
    assert_eq!(
        headers.get("x-daytona-sdk-version").unwrap(),
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        headers.get("user-agent").unwrap(),
        &format!("sdk-rust/{}", env!("CARGO_PKG_VERSION"))
    );
    if method == "POST" {
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
    }
    assert!(!format!("{headers:?}").contains("platform-secret"));
}

// Four distinct connections expose every phase and both pages. The start DTO's
// state is deliberately not trusted as completion; returned sessionId is ignored.
async fn transcript(listener: TcpListener, ack_state: &'static str) -> Vec<Vec<u8>> {
    let mut requests = Vec::new();
    for phase in 0..4 {
        let mut stream = accept(&listener).await;
        requests.push(read_request(&mut stream).await);
        let payload = match phase {
            0 => {
                let mut value = dto(COMMAND_ID, ack_state);
                value["sessionId"] = json!("not-the-held-session");
                value
            }
            1 => {
                let mut value = dto(COMMAND_ID, "terminal");
                value["exitCode"] = json!(7);
                value["reason"] = json!("timed_out");
                value
            }
            2 => {
                json!({"frames":[{"cursor":"frame-secret","channel":"stdout","timestamp":0,"data":"AP8="}],"nextCursor":"cursor-secret","truncatedHead":true,"eof":false})
            }
            _ => json!({"frames":[],"nextCursor":"","truncatedHead":false,"eof":true}),
        };
        stream
            .write_all(&json_reply(200, payload.to_string().as_bytes()))
            .await
            .unwrap();
    }
    no_more(&listener).await;
    requests
}

#[tokio::test]
async fn bound_toolbox_ordered_transcript_and_literal_payloads() {
    // A separate retained listener catches accidental endpoint selection, while
    // two selected endpoints each exercise the entire start/wait/log sequence.
    let (unused, _) = listener("/platform").await;
    for (index, state) in ["terminal", "future-state-secret", "running"]
        .into_iter()
        .enumerate()
    {
        let (listener, endpoint) = listener(if index == 0 {
            "/first%2Fprefix"
        } else {
            "/second%2Fprefix"
        })
        .await;
        let token = if index == 0 {
            "token-one-secret"
        } else {
            "token-two-secret"
        };
        let prefix = if index == 0 {
            "/first%2Fprefix"
        } else {
            "/second%2Fprefix"
        };
        let (other_listener, other_endpoint) = listener_for_other().await;
        let _other_toolbox = prepared(other_endpoint, "other-token-secret");
        let server = tokio::spawn(transcript(listener, state));
        let toolbox = prepared(endpoint, token);
        let session = toolbox.connect_shell_session(SESSION).unwrap();
        let options = match index {
            0 => ShellSessionCommandOptions::default(),
            1 => ShellSessionCommandOptions {
                name: Some("name \"☃\nsecret"),
                keep_logs: ShellSessionKeepLogs::UntilCleanup,
                execution_timeout: Duration::from_nanos(1),
                ..Default::default()
            },
            _ => ShellSessionCommandOptions {
                name: Some(""),
                execution_timeout: Duration::from_millis(2_147_483_647),
                ..Default::default()
            },
        };
        let command = if index == 0 {
            ""
        } else {
            "literal \"☃\ncommand-secret"
        };
        let result = timeout(
            WATCHDOG,
            session.run(command, options, ExecuteProcessOptions::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result.status().process_id(), COMMAND_ID);
        assert_eq!(result.status().completion().unwrap().exit_code, Some(7));
        assert_eq!(result.logs().pages().len(), 2);
        assert_eq!(result.logs().pages()[0].frames()[0].data(), &[0, 255]);
        let requests = timeout(WATCHDOG, server).await.unwrap().unwrap();
        no_more(&other_listener).await;
        assert_request(&requests[0], "POST", &format!("{prefix}/processes"), token);
        let expected = match index {
            0 => {
                json!({"kind":"exec","shellCommand":"","sessionId":SESSION,"stdin":"closed","keepLogs":"on_exit_ttl"})
            }
            1 => {
                json!({"kind":"exec","shellCommand":command,"sessionId":SESSION,"stdin":"closed","keepLogs":"until_cleanup","name":"name \"☃\nsecret","timeoutMs":1})
            }
            _ => {
                json!({"kind":"exec","shellCommand":command,"sessionId":SESSION,"stdin":"closed","keepLogs":"on_exit_ttl","name":"","timeoutMs":2_147_483_647u32})
            }
        };
        assert_eq!(
            serde_json::from_slice::<Value>(body(&requests[0])).unwrap(),
            expected
        );
        assert_request(
            &requests[1],
            "GET",
            &format!("{prefix}/processes/{ENCODED_ID}"),
            token,
        );
        assert_request(
            &requests[2],
            "GET",
            &format!("{prefix}/processes/{ENCODED_ID}/logs?encoding=base64&limit=128"),
            token,
        );
        assert_request(&requests[3], "GET", &format!("{prefix}/processes/{ENCODED_ID}/logs?encoding=base64&limit=128&cursor=cursor-secret"), token);
        for secret in [SESSION, COMMAND_ID, token, command, "name \"☃\nsecret"] {
            if !secret.is_empty() {
                assert!(!format!("{result:?} {session:?} {options:?}").contains(secret));
            }
        }
    }
    no_more(&unused).await;
}

#[tokio::test]
async fn malformed_unusable_and_same_session_acknowledgements_stop_at_start() {
    let mut cases = Vec::new();
    for id in ["", " \t\n", ".", "..", SESSION] {
        cases.push((
            json_reply(201, dto(id, "terminal").to_string().as_bytes()),
            Error::InvalidResponse,
        ));
    }
    let mut wrong_kind = dto("command-secret", "running");
    wrong_kind["kind"] = json!("session");
    cases.push((
        json_reply(201, wrong_kind.to_string().as_bytes()),
        Error::InvalidResponse,
    ));
    let mut missing = dto("command-secret", "running");
    missing.as_object_mut().unwrap().remove("cwd");
    cases.push((
        json_reply(201, missing.to_string().as_bytes()),
        Error::InvalidResponse,
    ));
    cases.push((json_reply(201, b"{invalid"), Error::InvalidResponse));
    cases.push((json_reply(201, &[b' '; 65_537]), Error::ResponseTooLarge));
    // Status takes precedence over malformed bodies.
    cases.push((
        json_reply(403, b"{malformed-secret"),
        Error::HttpStatus { status: 403 },
    ));
    for (reply, expected) in cases {
        let (listener, endpoint) = listener("/prefix").await;
        let server = tokio::spawn(async move {
            let mut stream = accept(&listener).await;
            let req = read_request(&mut stream).await;
            stream.write_all(&reply).await.unwrap();
            no_more(&listener).await;
            req
        });
        let toolbox = prepared(endpoint, "token-secret");
        let session = toolbox.connect_shell_session(SESSION).unwrap();
        let error = timeout(
            WATCHDOG,
            session.run("command-secret", Default::default(), Default::default()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.phase(), ProcessExecutionPhase::Start);
        assert_eq!(error.error(), &expected);
        assert!(error.process_id().is_none());
        assert!(error.status().is_none());
        let rendered = format!("{error:?} {error} {:?}", error.source());
        for secret in [SESSION, "token-secret", "command-secret", "cwd-secret"] {
            assert!(!rendered.contains(secret));
        }
        let req = timeout(WATCHDOG, server).await.unwrap().unwrap();
        assert_request(&req, "POST", "/prefix/processes", "token-secret");
    }
}

#[tokio::test]
async fn lost_acknowledgement_and_cancellation_never_retry_or_cleanup() {
    for cancel in [false, true] {
        let (listener, endpoint) = listener("/prefix").await;
        let (seen_tx, seen_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut stream = accept(&listener).await;
            let req = read_request(&mut stream).await;
            seen_tx.send(req).unwrap();
            timeout(WATCHDOG, release_rx).await.unwrap().unwrap();
            // Drop without an acknowledgement only after the caller has observed
            // the POST; for cancellation, drop only after its future is dropped.
            drop(stream);
            no_more(&listener).await;
        });
        let toolbox = prepared(endpoint, "token-secret");
        let session = toolbox.connect_shell_session(SESSION).unwrap();
        let mut future =
            Box::pin(session.run("command-secret", Default::default(), Default::default()));
        let request = timeout(WATCHDOG, async {
            tokio::select! {
                request = seen_rx => request.unwrap(),
                result = &mut future => panic!("unexpected early completion: {result:?}"),
            }
        })
        .await
        .unwrap();
        assert_request(&request, "POST", "/prefix/processes", "token-secret");
        if cancel {
            drop(future);
            release_tx.send(()).unwrap();
        } else {
            release_tx.send(()).unwrap();
            let error = timeout(WATCHDOG, future).await.unwrap().unwrap_err();
            assert_eq!(error.phase(), ProcessExecutionPhase::Start);
            assert_eq!(error.error(), &Error::Transport);
            assert!(error.process_id().is_none());
            assert!(error.status().is_none());
        }
        timeout(WATCHDOG, server).await.unwrap().unwrap();
    }
}
