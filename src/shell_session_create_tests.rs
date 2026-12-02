use crate::{DaytonaClient, DaytonaConfig, Error, PreparedToolbox, ShellSessionCreateOptions};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

fn ack() -> Value {
    json!({"id":"id-secret","kind":"session","cwd":"server-cwd-secret","stdin":"closed","keepLogs":"none","state":"running","createdAt":"2030-01-01T00:00:00Z","truncatedHead":false})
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
async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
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
}
fn split(request: &[u8]) -> (&str, &str) {
    std::str::from_utf8(request)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
}
fn reply(status: u16, body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    out.extend_from_slice(body);
    out
}
fn good(value: &Value) -> Vec<u8> {
    reply(201, value.to_string().as_bytes())
}
async fn server(
    responses: Vec<Vec<u8>>,
) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener, "bearer-secret");
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for response in responses {
            let (mut socket, _) = timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            requests.push(read_request(&mut socket).await);
            socket.write_all(&response).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(60), listener.accept())
            .await
            .is_err());
        requests
    });
    (p, task)
}
fn assert_redacted(text: &str) {
    for s in [
        "id-secret",
        "server-cwd-secret",
        "bearer-secret",
        "endpoint-secret",
        "platform-secret",
        "cwd-secret",
        "env-key-secret",
        "env-value-secret",
        "shell-secret",
        "name-secret",
        "tag-secret",
        "body-secret",
    ] {
        assert!(!text.contains(s), "leaked marker: {s}");
    }
}

#[tokio::test]
async fn defaults_and_literal_options() {
    let (p, task) = server(vec![good(&ack()), good(&ack()), good(&ack())]).await;
    let s = p
        .request_shell_session_create(ShellSessionCreateOptions::default())
        .await
        .unwrap();
    assert_eq!(s.expose_id(), "id-secret");
    assert!(std::ptr::eq(s.toolbox, &p));
    assert_redacted(&format!("{s:?} {p:?}"));
    let empty = BTreeMap::new();
    let options = ShellSessionCreateOptions {
        cwd: Some(""),
        env: Some(&empty),
        shell: Some(""),
        login: Some(false),
        name: Some(""),
        tag: Some("a"),
    };
    p.request_shell_session_create(options).await.unwrap();
    let env = BTreeMap::from([
        (
            "env-key-secret\n".to_owned(),
            " env-value-secret☃\"\\\0 ".to_owned(),
        ),
        ("".into(), "".into()),
    ]);
    let options = ShellSessionCreateOptions {
        cwd: Some(" cwd-secret\n☃ "),
        env: Some(&env),
        shell: Some(" shell-secret "),
        login: Some(true),
        name: Some(" name-secret "),
        tag: Some("tag-secret.._-"),
    };
    assert_redacted(&format!("{options:?}"));
    p.request_shell_session_create(options).await.unwrap();
    let req = task.await.unwrap();
    let bodies: Vec<Value> = req
        .iter()
        .map(|r| serde_json::from_str(split(r).1).unwrap())
        .collect();
    assert_eq!(bodies[0], json!({"kind":"session"}));
    assert_eq!(
        bodies[1],
        json!({"kind":"session","cwd":"","env":{},"shell":"","login":false,"name":"","tag":"a"})
    );
    assert_eq!(
        bodies[2],
        json!({"kind":"session","cwd":" cwd-secret\n☃ ","env":{"env-key-secret\n":" env-value-secret☃\"\\\0 ","":""},"shell":" shell-secret ","login":true,"name":" name-secret ","tag":"tag-secret.._-"})
    );
    for request in req {
        let (head, _) = split(&request);
        assert!(head.starts_with("POST /prefix/endpoint-secret/processes HTTP/1.1\r\n"));
        let head = head.to_ascii_lowercase();
        for header in [
            "authorization: bearer bearer-secret",
            "accept: application/json",
            "accept-encoding: identity",
            "content-type: application/json",
            "x-daytona-source: sdk-rust",
            &format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            &format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(head.lines().any(|line| line == header));
        }
        assert!(!head.contains("platform-secret"));
    }
}

#[tokio::test]
async fn tag_and_serialized_body_boundaries_before_io() {
    let (p, task) = server(vec![good(&ack()), good(&ack()), good(&ack())]).await;
    let long = "a".repeat(128);
    for tag in ["x", long.as_str(), "...A_-"] {
        p.request_shell_session_create(ShellSessionCreateOptions {
            tag: Some(tag),
            ..Default::default()
        })
        .await
        .unwrap();
    }
    let requests = task.await.unwrap();
    for (request, tag) in requests.iter().zip(["x", long.as_str(), "...A_-"]) {
        assert_eq!(
            serde_json::from_str::<Value>(split(request).1).unwrap(),
            json!({"kind":"session","tag":tag})
        );
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener, "bearer-secret");
    let too_long = "x".repeat(129);
    let huge = "x".repeat(70_000);
    for tag in ["", ".", "..", "a b", "a/", "é", "a+", too_long.as_str()] {
        for cwd in [None, Some(huge.as_str())] {
            let err = p
                .request_shell_session_create(ShellSessionCreateOptions {
                    tag: Some(tag),
                    cwd,
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert_eq!(err, Error::InvalidConfig);
            assert_redacted(&format!(
                "{err:?} {err} {:?}",
                std::error::Error::source(&err)
            ));
        }
    }
    assert!(timeout(Duration::from_millis(60), listener.accept())
        .await
        .is_err());
    // One literal quote expands to two serialized bytes; calculate from a fixed wire skeleton.
    let base = br#"{"kind":"session","cwd":""}"#.len();
    let make = |size: usize| format!("\"{}", "x".repeat(size - base - 2));
    let (p, task) = server(vec![good(&ack())]).await;
    let at_limit = make(65_536);
    p.request_shell_session_create(ShellSessionCreateOptions {
        cwd: Some(&at_limit),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(split(&task.await.unwrap()[0]).1.len(), 65_536);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener, "bearer-secret");
    let over = make(65_537);
    assert_eq!(
        p.request_shell_session_create(ShellSessionCreateOptions {
            cwd: Some(&over),
            ..Default::default()
        })
        .await
        .unwrap_err(),
        Error::InvalidConfig
    );
    assert!(timeout(Duration::from_millis(60), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn acknowledgements_are_strict_and_reusable() {
    for (id, state) in [(" id-secret ", "terminal"), ("id-secret", "future-state")] {
        let mut v = ack();
        v["id"] = json!(id);
        v["state"] = json!(state);
        let (p, task) = server(vec![good(&v)]).await;
        let s = p
            .request_shell_session_create(Default::default())
            .await
            .unwrap();
        assert_eq!(s.expose_id(), id);
        assert!(std::ptr::eq(s.toolbox, &p));
        task.await.unwrap();
    }
    let mut cases = Vec::new();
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
        let mut v = ack();
        v.as_object_mut().unwrap().remove(field);
        cases.push(v);
        let mut v = ack();
        v[field] = Value::Null;
        cases.push(v);
    }
    for id in ["", " ", "\n\t", ".", ".."] {
        let mut v = ack();
        v["id"] = json!(id);
        cases.push(v);
    }
    let mut wrong_kind = ack();
    wrong_kind["kind"] = json!("exec");
    cases.push(wrong_kind);
    let mut wrong_date = ack();
    wrong_date["createdAt"] = json!("not-a-date");
    cases.push(wrong_date);
    for v in cases {
        let (p, task) = server(vec![good(&v)]).await;
        let err = p
            .request_shell_session_create(Default::default())
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidResponse);
        assert_redacted(&format!(
            "{err:?} {err} {:?}",
            std::error::Error::source(&err)
        ));
        task.await.unwrap();
    }
    for (reply, expected) in [
        (
            reply(403, b"body-secret"),
            Error::HttpStatus { status: 403 },
        ),
        (reply(201, b"{\"body-secret\":"), Error::InvalidResponse),
    ] {
        let (p, task) = server(vec![reply]).await;
        let err = p
            .request_shell_session_create(Default::default())
            .await
            .unwrap_err();
        assert_eq!(err, expected);
        assert_redacted(&format!(
            "{err:?} {err} {:?}",
            std::error::Error::source(&err)
        ));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn transport_failure_is_redacted_and_does_not_retry() {
    let (p, task) = server(vec![Vec::new()]).await;
    let err = p
        .request_shell_session_create(ShellSessionCreateOptions {
            cwd: Some("cwd-secret"),
            name: Some("name-secret"),
            tag: Some("tag-secret"),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err, Error::Transport);
    assert_redacted(&format!(
        "{err:?} {err} {:?}",
        std::error::Error::source(&err)
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn observed_post_cancellation_and_timeout_do_not_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(&listener, "bearer-secret");
    let future = p.request_shell_session_create(Default::default());
    assert!(timeout(Duration::from_millis(40), listener.accept())
        .await
        .is_err());
    drop(future);
    for cancel in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(&listener, "bearer-secret");
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let req = read_request(&mut socket).await;
            assert_eq!(
                serde_json::from_str::<Value>(split(&req).1).unwrap(),
                json!({"kind":"session"})
            );
            socket.write_all(b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
            seen_tx.send(()).unwrap();
            let mut b = [0; 1];
            let closed = timeout(Duration::from_secs(3), socket.read(&mut b))
                .await
                .unwrap();
            assert!(
                matches!(closed, Ok(0))
                    || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
            );
            assert!(timeout(Duration::from_millis(80), listener.accept())
                .await
                .is_err());
        });
        let task = tokio::spawn(async move {
            if cancel {
                p.request_shell_session_create(Default::default())
                    .await
                    .map(|_| ())
            } else {
                p.request_shell_session_create_inner(Default::default(), Duration::from_millis(300))
                    .await
                    .map(|_| ())
            }
        });
        timeout(Duration::from_secs(3), seen_rx)
            .await
            .unwrap()
            .unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let err = timeout(Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(err, Error::Timeout);
            assert_redacted(&format!(
                "{err:?} {err} {:?}",
                std::error::Error::source(&err)
            ));
        }
        timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn real_preparation_keeps_selected_credentials_and_endpoint() {
    let mut fixtures = Vec::new();
    for (id, key, token) in [
        ("one", "platform-secret-one", "bearer-secret-one"),
        ("two", "platform-secret-two", "bearer-secret-two"),
    ] {
        let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let platform_url = format!("http://{}", platform.local_addr().unwrap());
        let toolbox_url = format!("http://{}/prefix", toolbox.local_addr().unwrap());
        let (release, released) = tokio::sync::oneshot::channel();
        let platform_task = tokio::spawn(async move {
            for step in 0..2 {
                let (mut socket, _) = timeout(Duration::from_secs(3), platform.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let req = read_request(&mut socket).await;
                let (head, body) = split(&req);
                assert!(
                    head.lines()
                        .any(|line| line
                            .eq_ignore_ascii_case(&format!("authorization: Bearer {key}")))
                );
                let value = if step == 0 {
                    assert!(head.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                    assert!(body.is_empty());
                    json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":toolbox_url})
                } else {
                    assert!(head
                        .starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1\r\n")));
                    assert_eq!(body, r#"{"operations":["toolbox:exec"],"ports":[]}"#);
                    json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
                };
                socket
                    .write_all(&reply(200, value.to_string().as_bytes()))
                    .await
                    .unwrap();
            }
            timeout(Duration::from_secs(3), released)
                .await
                .unwrap()
                .unwrap();
            assert!(timeout(Duration::from_millis(80), platform.accept())
                .await
                .is_err());
        });
        let toolbox_task = tokio::spawn(async move {
            let (mut socket, _) = timeout(Duration::from_secs(3), toolbox.accept())
                .await
                .unwrap()
                .unwrap();
            let req = read_request(&mut socket).await;
            let (head, body) = split(&req);
            assert!(head.starts_with(&format!("POST /prefix/{id}/processes HTTP/1.1\r\n")));
            let h = head.to_ascii_lowercase();
            for line in [
                format!("authorization: bearer {token}"),
                "accept: application/json".into(),
                "content-type: application/json".into(),
                "accept-encoding: identity".into(),
                "x-daytona-source: sdk-rust".into(),
                format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
                format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
            ] {
                assert!(h.lines().any(|actual| actual == line));
            }
            assert!(!h.contains("platform-secret"));
            let other = if id == "one" {
                "bearer-secret-two"
            } else {
                "bearer-secret-one"
            };
            assert!(!h.contains(other));
            assert_eq!(
                serde_json::from_str::<Value>(body).unwrap(),
                json!({"kind":"session","name":id})
            );
            socket.write_all(&good(&ack())).await.unwrap();
            assert!(timeout(Duration::from_millis(80), toolbox.accept())
                .await
                .is_err());
        });
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(platform_url),
        })
        .unwrap();
        let p = client.prepare_toolbox(id).await.unwrap();
        fixtures.push((id, p, release, platform_task, toolbox_task));
    }
    for (id, p, _, _, _) in &fixtures {
        let session = p
            .request_shell_session_create(ShellSessionCreateOptions {
                name: Some(id),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(session.expose_id(), "id-secret");
        assert!(std::ptr::eq(session.toolbox, p));
        assert_redacted(&format!("{session:?} {p:?}"));
    }
    for (_, _, release, platform_task, toolbox_task) in fixtures {
        release.send(()).unwrap();
        timeout(Duration::from_secs(3), platform_task)
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(3), toolbox_task)
            .await
            .unwrap()
            .unwrap();
    }
}
