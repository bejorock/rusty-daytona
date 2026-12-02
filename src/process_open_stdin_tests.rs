use super::*;
use crate::{DaytonaClient, DaytonaConfig, ProcessStartState};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

fn ack() -> Value {
    json!({"id":"id-secret","kind":"exec","cwd":"server-cwd","stdin":"closed","keepLogs":"none","state":"running","createdAt":"2030-01-01T00:00:00Z","truncatedHead":false})
}
fn prepared(listener: &TcpListener, token: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!(
            "http://{}/prefix/endpoint-secret",
            listener.local_addr().unwrap()
        ),
        token: token.into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = socket.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(pos) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&bytes[..pos]).unwrap();
            let len = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if bytes.len() >= pos + 4 + len {
                return bytes;
            }
        }
    }
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
fn good() -> Vec<u8> {
    reply(
        201,
        "Content-Type: application/json\r\n",
        ack().to_string().as_bytes(),
    )
}
async fn server(
    responses: Vec<Vec<u8>>,
) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = prepared(&listener, "bearer-secret");
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for response in responses {
            let (mut socket, _) = listener.accept().await.unwrap();
            requests.push(request(&mut socket).await);
            let _ = socket.write_all(&response).await;
        }
        assert!(timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err());
        requests
    });
    (toolbox, task)
}
fn split(req: &[u8]) -> (&str, &str) {
    let text = std::str::from_utf8(req).unwrap();
    text.split_once("\r\n\r\n").unwrap()
}
async fn once(response: Vec<u8>) -> Result<ProcessStartAccepted, Error> {
    let (p, task) = server(vec![response]).await;
    let result = p
        .request_process_start_with_open_stdin(
            ProcessCommand::Shell("command-secret".into()),
            ProcessLaunchOptions::default(),
        )
        .await;
    task.await.unwrap();
    result
}

#[tokio::test]
async fn shell_argv_and_legacy_wire() {
    let (p, task) = server(vec![good(), good(), good(), good(), good(), good()]).await;
    let launch = || ProcessLaunchOptions {
        cwd: Some("cwd-secret\0☃\"\\\n".into()),
        env: Some(
            [("env-key-secret".into(), "env-value-secret\0☃\"\\\n".into())]
                .into_iter()
                .collect(),
        ),
    };
    let shell = "command-secret\0☃\"\\\n";
    let args = || vec!["argv-secret\0☃\"\\\n".into(), "".into()];
    let a = p
        .request_process_start_with_open_stdin(ProcessCommand::Shell(shell.into()), launch())
        .await
        .unwrap();
    assert_eq!(a.process_id(), "id-secret");
    assert_eq!(a.state(), ProcessStartState::Running);
    p.request_process_start_with_open_stdin(
        ProcessCommand::Argv(args()),
        ProcessLaunchOptions {
            cwd: Some("".into()),
            env: Some(BTreeMap::new()),
        },
    )
    .await
    .unwrap();
    p.request_process_start_with_open_stdin(
        ProcessCommand::Shell(String::new()),
        ProcessLaunchOptions::default(),
    )
    .await
    .unwrap();
    p.request_process_start_with_open_stdin(ProcessCommand::Argv(args()), launch())
        .await
        .unwrap();
    p.request_process_start_with_options(ProcessCommand::Shell(shell.into()), launch())
        .await
        .unwrap();
    p.request_process_start_with_options(ProcessCommand::Argv(args()), launch())
        .await
        .unwrap();
    let requests = task.await.unwrap();
    let bodies: Vec<Value> = requests
        .iter()
        .map(|r| serde_json::from_str(split(r).1).unwrap())
        .collect();
    assert_eq!(
        bodies[0],
        json!({"kind":"exec","shellCommand":shell,"stdin":"open","keepLogs":"on_exit_ttl","cwd":"cwd-secret\0☃\"\\\n","env":{"env-key-secret":"env-value-secret\0☃\"\\\n"}})
    );
    assert_eq!(
        split(&requests[0]).1,
        format!(
            "{{\"kind\":\"exec\",\"shellCommand\":{},\"stdin\":\"open\",\"keepLogs\":\"on_exit_ttl\",\"cwd\":{},\"env\":{}}}",
            serde_json::to_string(shell).unwrap(),
            serde_json::to_string(&launch().cwd.unwrap()).unwrap(),
            serde_json::to_string(&launch().env.unwrap()).unwrap()
        )
    );
    assert_eq!(
        bodies[1],
        json!({"kind":"exec","argv":args(),"stdin":"open","keepLogs":"on_exit_ttl","cwd":"","env":{}})
    );
    assert_eq!(
        split(&requests[2]).1,
        r#"{"kind":"exec","shellCommand":"","stdin":"open","keepLogs":"on_exit_ttl"}"#
    );
    assert_eq!(split(&requests[1]).1, format!("{{\"kind\":\"exec\",\"argv\":{},\"stdin\":\"open\",\"keepLogs\":\"on_exit_ttl\",\"cwd\":\"\",\"env\":{{}}}}", serde_json::to_string(&args()).unwrap()));
    let mut expected_shell = bodies[0].clone();
    expected_shell["stdin"] = json!("closed");
    let mut expected_argv = bodies[3].clone();
    expected_argv["stdin"] = json!("closed");
    assert_eq!(bodies[4], expected_shell);
    assert_eq!(bodies[5], expected_argv);
    for req in &requests {
        let (head, _) = split(req);
        let h = head.to_ascii_lowercase();
        assert!(head.starts_with("POST /prefix/endpoint-secret/processes HTTP/1.1\r\n"));
        for header in [
            "authorization: bearer bearer-secret",
            "accept: application/json",
            "content-type: application/json",
            "accept-encoding: identity",
            "x-daytona-source: sdk-rust",
            &format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            &format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(h.lines().any(|l| l == header), "missing {header}");
        }
        assert!(!h.contains("platform-secret"));
    }
    for text in [
        format!("{a:?}"),
        format!("{p:?}"),
        format!("{:?}", ProcessCommand::Argv(args())),
        format!("{:?}", launch()),
    ] {
        for marker in [
            "id-secret",
            "bearer-secret",
            "endpoint-secret",
            "argv-secret",
            "cwd-secret",
            "env-key-secret",
            "env-value-secret",
        ] {
            assert!(!text.contains(marker));
        }
    }
}

#[tokio::test]
async fn outbound_cap_and_validation_precede_io() {
    let base = r#"{"kind":"exec","shellCommand":"","stdin":"open","keepLogs":"on_exit_ttl"}"#.len();
    let make = |n: usize| format!("\"{}", "x".repeat(n - base - 2));
    let (p, task) = server(vec![good()]).await;
    let a = p
        .request_process_start_with_open_stdin(
            ProcessCommand::Shell(make(65_536)),
            ProcessLaunchOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(a.process_id(), "id-secret");
    let requests = task.await.unwrap();
    assert_eq!(split(&requests[0]).1.len(), 65_536);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener, "bearer-secret");
    assert_eq!(
        p.request_process_start_with_open_stdin(
            ProcessCommand::Shell(make(65_537)),
            ProcessLaunchOptions::default()
        )
        .await
        .unwrap_err(),
        Error::InvalidConfig
    );
    assert_eq!(
        p.request_process_start_with_open_stdin(
            ProcessCommand::Argv(vec![]),
            ProcessLaunchOptions {
                cwd: Some("x".repeat(70_000)),
                env: None
            }
        )
        .await
        .unwrap_err(),
        Error::InvalidProcessCommand
    );
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn projection_and_strict_json() {
    for field in [
        "id",
        "kind",
        "cwd",
        "stdin",
        "keepLogs",
        "state",
        "createdAt",
        "truncatedHead",
    ] {
        for value in [None, Some(Value::Null), Some(json!({}))] {
            let mut a = ack();
            if let Some(v) = value {
                a[field] = v;
            } else {
                a.as_object_mut().unwrap().remove(field);
            }
            assert_eq!(
                once(reply(
                    201,
                    "Content-Type: application/json\r\n",
                    a.to_string().as_bytes()
                ))
                .await
                .unwrap_err(),
                Error::InvalidResponse,
                "{field}"
            );
        }
    }
    for (field, value) in [
        ("id", json!("")),
        ("kind", json!("pty")),
        ("createdAt", json!("2023-02-29T00:00:00Z")),
        ("createdAt", json!("2030-01-01T00:00:00")),
    ] {
        let mut a = ack();
        a[field] = value;
        assert_eq!(
            once(reply(
                201,
                "Content-Type: application/json\r\n",
                a.to_string().as_bytes()
            ))
            .await
            .unwrap_err(),
            Error::InvalidResponse
        );
    }
    for (state, expected) in [
        ("starting", ProcessStartState::Starting),
        ("provisioning", ProcessStartState::Provisioning),
        ("running", ProcessStartState::Running),
        ("terminal", ProcessStartState::Terminal),
        ("state-secret", ProcessStartState::Unknown),
    ] {
        let mut a = ack();
        a["state"] = json!(state);
        a["exitCode"] = json!({"malformed":"body-secret"});
        let result = once(reply(
            201,
            "Content-Type: application/json\r\n",
            a.to_string().as_bytes(),
        ))
        .await
        .unwrap();
        assert_eq!(result.state(), expected);
        assert_eq!(result.process_id(), "id-secret");
        assert!(!format!("{result:?}").contains("secret"));
    }
    let a = ack().to_string();
    let prefix = a.strip_suffix('}').unwrap();
    for body in [
        format!(r#"{prefix},"extra":{{"x":1,"x":2}}}}"#),
        format!(r#"{prefix},"extra":1e9999}}"#),
        format!(
            r#"{prefix},"extra":{}0{}}}"#,
            "[".repeat(129),
            "]".repeat(129)
        ),
    ] {
        assert_eq!(
            once(reply(
                201,
                "Content-Type: application/json\r\n",
                body.as_bytes()
            ))
            .await
            .unwrap_err(),
            Error::InvalidResponse
        );
    }
}

#[tokio::test]
async fn errors_streaming_limits_and_privacy() {
    for (status, headers, body, expected) in [
        (
            403,
            "Content-Type: application/json\r\n",
            b"body-secret".to_vec(),
            Error::HttpStatus { status: 403 },
        ),
        (
            500,
            "Content-Type: application/json\r\n",
            b"body-secret".to_vec(),
            Error::HttpStatus { status: 500 },
        ),
        (
            201,
            "Content-Type: text/plain\r\n",
            ack().to_string().into_bytes(),
            Error::InvalidResponse,
        ),
        (
            201,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            ack().to_string().into_bytes(),
            Error::InvalidResponse,
        ),
        (
            201,
            "Content-Type: application/json\r\n",
            b"{\"id\":\"body-secret\"".to_vec(),
            Error::InvalidResponse,
        ),
    ] {
        let error = once(reply(status, headers, &body)).await.unwrap_err();
        assert_eq!(error, expected);
        let text = format!("{error:?} {error} {:?}", std::error::Error::source(&error));
        for s in [
            "body-secret",
            "command-secret",
            "bearer-secret",
            "endpoint-secret",
            "platform-secret",
            "id-secret",
        ] {
            assert!(!text.contains(s));
        }
    }
    for size in [65_536, 65_537] {
        let mut bytes = ack().to_string().into_bytes();
        bytes.resize(size, b' ');
        let mut wire = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in bytes.chunks(4096) {
            wire.extend_from_slice(format!("{:X}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let result = once(wire).await;
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
    let mut truncated = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n".to_vec();
    truncated.extend_from_slice(ack().to_string().as_bytes());
    assert_eq!(once(truncated).await.unwrap_err(), Error::Transport);
}

#[tokio::test]
async fn redirect_is_not_followed_and_credentials_are_isolated() {
    let dest = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let response = format!("HTTP/1.1 302 Found\r\nLocation: http://{}/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", dest.local_addr().unwrap()).into_bytes();
    assert_eq!(
        once(response).await.unwrap_err(),
        Error::HttpStatus { status: 302 }
    );
    assert!(timeout(Duration::from_millis(30), dest.accept())
        .await
        .is_err());
    let (p1, task1) = server(vec![good()]).await;
    let (mut p2, task2) = server(vec![good()]).await;
    p2.token = "other-bearer-secret".into();
    p1.request_process_start_with_open_stdin(
        ProcessCommand::Shell("one".into()),
        ProcessLaunchOptions::default(),
    )
    .await
    .unwrap();
    p2.request_process_start_with_open_stdin(
        ProcessCommand::Shell("two".into()),
        ProcessLaunchOptions::default(),
    )
    .await
    .unwrap();
    let r1 = task1.await.unwrap();
    let r2 = task2.await.unwrap();
    let h1 = split(&r1[0]).0.to_ascii_lowercase();
    let h2 = split(&r2[0]).0.to_ascii_lowercase();
    assert!(h1.contains("authorization: bearer bearer-secret"));
    assert!(!h1.contains("other-bearer-secret"));
    assert!(h2.contains("authorization: bearer other-bearer-secret"));
    assert!(!h2.contains("authorization: bearer bearer-secret"));
}

#[tokio::test]
async fn unpolled_cancelled_and_timeout_never_follow_up() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener, "bearer-secret");
    let future = p.request_process_start_with_open_stdin(
        ProcessCommand::Shell("command-secret".into()),
        ProcessLaunchOptions::default(),
    );
    assert!(timeout(Duration::from_millis(30), listener.accept())
        .await
        .is_err());
    drop(future);
    for cancel in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(&listener, "bearer-secret");
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            request(&mut socket).await;
            socket.write_all(b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n{").await.unwrap();
            tx.send(()).unwrap();
            let mut byte = [0];
            let _ = socket.read(&mut byte).await;
            assert!(timeout(Duration::from_millis(40), listener.accept())
                .await
                .is_err());
        });
        let task = tokio::spawn(async move {
            if cancel {
                p.request_process_start_with_open_stdin(
                    ProcessCommand::Shell("command-secret".into()),
                    ProcessLaunchOptions::default(),
                )
                .await
            } else {
                p.request_process_start_open_inner(
                    ProcessCommand::Shell("command-secret".into()),
                    ProcessLaunchOptions::default(),
                    Duration::from_millis(100),
                )
                .await
            }
        });
        timeout(Duration::from_secs(2), rx).await.unwrap().unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            assert_eq!(
                timeout(Duration::from_secs(2), task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_err(),
                Error::Timeout
            );
        }
        timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn real_preparations_isolate_platform_and_toolbox_credentials() {
    let mut handles = Vec::new();
    for (id, platform_key, bearer) in [
        ("one", "platform-key-one", "toolbox-token-one"),
        ("two", "platform-key-two", "toolbox-token-two"),
    ] {
        let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let platform_url = format!("http://{}", platform.local_addr().unwrap());
        let toolbox_url = format!("http://{}/toolbox", toolbox.local_addr().unwrap());
        let (release, released) = tokio::sync::oneshot::channel();
        let platform_task = tokio::spawn(async move {
            for step in 0..2 {
                let (mut socket, _) = timeout(Duration::from_secs(5), platform.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let req = request(&mut socket).await;
                let (head, body) = split(&req);
                assert!(head.lines().any(|line| line
                    .eq_ignore_ascii_case(&format!("authorization: Bearer {platform_key}"))));
                let value = if step == 0 {
                    assert!(head.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                    assert!(body.is_empty());
                    json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":toolbox_url})
                } else {
                    assert!(head
                        .starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1\r\n")));
                    assert_eq!(body, r#"{"operations":["toolbox:exec"],"ports":[]}"#);
                    json!({"access_token":bearer,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
                };
                socket
                    .write_all(&reply(
                        200,
                        "Content-Type: application/json\r\n",
                        value.to_string().as_bytes(),
                    ))
                    .await
                    .unwrap();
            }
            timeout(Duration::from_secs(5), released)
                .await
                .unwrap()
                .unwrap();
            assert!(timeout(Duration::from_millis(80), platform.accept())
                .await
                .is_err());
        });
        let toolbox_task = tokio::spawn(async move {
            let (mut socket, _) = timeout(Duration::from_secs(5), toolbox.accept())
                .await
                .unwrap()
                .unwrap();
            let req = request(&mut socket).await;
            let (head, body) = split(&req);
            assert!(head.starts_with(&format!("POST /toolbox/{id}/processes HTTP/1.1\r\n")));
            assert!(head
                .lines()
                .any(|line| line.eq_ignore_ascii_case(&format!("authorization: Bearer {bearer}"))));
            assert!(!head.contains("platform-key-one"));
            assert!(!head.contains("platform-key-two"));
            let other = if id == "one" {
                "toolbox-token-two"
            } else {
                "toolbox-token-one"
            };
            assert!(!head.contains(other));
            assert_eq!(
                serde_json::from_str::<Value>(body).unwrap(),
                json!({"kind":"exec","shellCommand":id,"stdin":"open","keepLogs":"on_exit_ttl"})
            );
            socket.write_all(&good()).await.unwrap();
            assert!(timeout(Duration::from_millis(80), toolbox.accept())
                .await
                .is_err());
        });
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some(platform_key.into()),
            api_url: Some(platform_url),
        })
        .unwrap();
        let handle = client.prepare_toolbox(id).await.unwrap();
        handles.push((id, handle, release, platform_task, toolbox_task));
    }
    for (id, handle, _, _, _) in &handles {
        handle
            .request_process_start_with_open_stdin(
                ProcessCommand::Shell((*id).into()),
                ProcessLaunchOptions::default(),
            )
            .await
            .unwrap();
    }
    for (_, _, release, platform_task, toolbox_task) in handles {
        release.send(()).unwrap();
        timeout(Duration::from_secs(5), platform_task)
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), toolbox_task)
            .await
            .unwrap()
            .unwrap();
    }
}
