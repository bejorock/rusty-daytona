use super::*;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-policy-key";
const ID: &str = "a/b %雪?#";
const JSON: &str = "Content-Type: application/json\r\n";

fn detail(class: &str, persistent: Option<Value>) -> Value {
    let mut v = json!({"id":"different-id","name":"n","status":"future-state","class":class,"region_id":"","cpu":1,"cores_max":2,"memory_mib":512,"disk_mib":1024,"port_map":[]});
    if let Some(persistent) = persistent {
        v["persistent"] = persistent;
    }
    v
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}
fn ok(value: Value) -> Vec<u8> {
    response(200, JSON, value.to_string().as_bytes())
}
fn echo() -> Vec<u8> {
    ok(json!({"id":"","lifecycle_policy":{}}))
}
fn client(url: &str, key: &str) -> DaytonaClient {
    DaytonaClient::build(
        crate::DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(url.into()),
        },
        Duration::from_secs(5),
        1_000_000,
    )
    .unwrap()
}
async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut part = [0; 4096];
    let end = loop {
        let n = timeout(Duration::from_secs(10), stream.read(&mut part))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&part[..n]);
        if let Some(i) = buf.windows(4).position(|v| v == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8(buf[..end].to_vec()).unwrap();
    let len = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while buf.len() - end < len {
        let n = timeout(Duration::from_secs(10), stream.read(&mut part))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&part[..n]);
    }
    (head, buf[end..].to_vec())
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}
async fn exchange(
    replies: Vec<Vec<u8>>,
    options: SandboxLifecyclePolicyOptions,
) -> (Result<SandboxLifecycle, Error>, Vec<(String, Vec<u8>)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    let (done, received) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut stream, _) = timeout(Duration::from_secs(10), listener.accept())
                .await
                .unwrap()
                .unwrap();
            requests.push(read_request(&mut stream).await);
            stream.write_all(&reply).await.unwrap();
        }
        received.await.unwrap();
        no_extra(&listener).await;
        requests
    });
    let result = timeout(
        Duration::from_secs(15),
        client(&url, KEY).update_sandbox_lifecycle_policy(ID, options),
    )
    .await
    .unwrap();
    done.send(()).unwrap();
    (result, server.await.unwrap())
}
fn opts() -> SandboxLifecyclePolicyOptions {
    SandboxLifecyclePolicyOptions {
        timeout_seconds: Some(1),
        ..Default::default()
    }
}
fn headers(head: &str) {
    let head = head.to_ascii_lowercase();
    for h in [
        format!("authorization: bearer {KEY}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(head.contains(&format!("\r\n{h}\r\n")), "missing header {h}");
    }
}

#[tokio::test]
async fn exact_wire_and_single_fields() {
    use SandboxLifecycleAction::Delete;
    let cases = [
        (opts(), "{\"timeout_seconds\":1}"),
        (SandboxLifecyclePolicyOptions { on_timeout: Some(Delete), ..Default::default() }, "{\"on_timeout\":\"delete\"}"),
        (SandboxLifecyclePolicyOptions { idle_expiry_seconds: Some(-1), ..Default::default() }, "{\"idle_expiry_seconds\":-1}"),
        (SandboxLifecyclePolicyOptions { on_idle_timeout: Some(Delete), ..Default::default() }, "{\"on_idle_timeout\":\"delete\"}"),
        (SandboxLifecyclePolicyOptions { timeout_seconds: Some(59), on_timeout: Some(Delete), idle_expiry_seconds: Some(60), on_idle_timeout: Some(Delete) }, "{\"timeout_seconds\":59,\"on_timeout\":\"delete\",\"idle_expiry_seconds\":60,\"on_idle_timeout\":\"delete\"}"),
    ];
    for (options, expected) in cases {
        let (result, requests) = exchange(
            vec![ok(detail("linux", Some(json!(false)))), echo()],
            options,
        )
        .await;
        let value = result.unwrap();
        assert_eq!(value.timeout_seconds(), None);
        assert_eq!(value.idle_expiry_seconds(), None);
        assert_eq!(value.on_timeout(), None);
        assert_eq!(value.on_idle_timeout(), None);
        assert_eq!(value.last_activity_source(), None);
        assert_eq!(value.timeout_at(), None);
        assert_eq!(value.idle_timeout_at(), None);
        assert_eq!(value.last_activity_at(), None);
        assert_eq!(requests.len(), 2);
        assert!(requests[0]
            .0
            .starts_with("GET /prefix/sandboxes/a%2Fb%20%25%E9%9B%AA%3F%23 HTTP/1.1\r\n"));
        assert!(requests[0].1.is_empty());
        assert!(!requests[0].0.to_ascii_lowercase().contains("content-type:"));
        assert!(requests[1].0.starts_with(
            "PATCH /prefix/sandboxes/a%2Fb%20%25%E9%9B%AA%3F%23/lifecycle-policy HTTP/1.1\r\n"
        ));
        assert!(requests[1]
            .0
            .to_ascii_lowercase()
            .contains("\r\ncontent-type: application/json\r\n"));
        headers(&requests[0].0);
        headers(&requests[1].0);
        assert_eq!(requests[1].1, expected.as_bytes());
    }
}

#[tokio::test]
async fn paired_action_wire_and_rejections_on_persistent_macos() {
    use SandboxLifecycleAction::{Delete, Pause, Stop};
    for (options, expected) in [
        (
            SandboxLifecyclePolicyOptions {
                on_timeout: Some(Stop),
                ..Default::default()
            },
            r#"{"on_timeout":"stop"}"#,
        ),
        (
            SandboxLifecyclePolicyOptions {
                on_idle_timeout: Some(Stop),
                ..Default::default()
            },
            r#"{"on_idle_timeout":"stop"}"#,
        ),
    ] {
        let (result, requests) = exchange(
            vec![ok(detail("macos", Some(json!(true)))), echo()],
            options,
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].1, expected.as_bytes());
    }
    for (on_timeout, timeout_wire) in [(Stop, "stop"), (Delete, "delete"), (Pause, "pause")] {
        for (on_idle_timeout, idle_wire) in [(Stop, "stop"), (Delete, "delete"), (Pause, "pause")] {
            let allowed = on_timeout != Pause && on_idle_timeout != Pause;
            let mut replies = vec![ok(detail("macos", Some(json!(true))))];
            if allowed {
                replies.push(echo());
            }
            let (result, requests) = exchange(
                replies,
                SandboxLifecyclePolicyOptions {
                    on_timeout: Some(on_timeout),
                    on_idle_timeout: Some(on_idle_timeout),
                    ..Default::default()
                },
            )
            .await;
            if allowed {
                assert!(result.is_ok());
                assert_eq!(requests.len(), 2);
                assert_eq!(
                    requests[1].1,
                    format!(
                        "{{\"on_timeout\":\"{timeout_wire}\",\"on_idle_timeout\":\"{idle_wire}\"}}"
                    )
                    .as_bytes()
                );
            } else {
                assert!(matches!(result, Err(Error::InvalidConfig)));
                assert_eq!(requests.len(), 1);
            }
        }
    }
}

#[tokio::test]
async fn local_validation_before_network() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = client(
        &format!("http://{}/prefix", listener.local_addr().unwrap()),
        KEY,
    );
    let bad = SandboxLifecyclePolicyOptions {
        timeout_seconds: Some(0),
        idle_expiry_seconds: Some(-1),
        on_idle_timeout: Some(SandboxLifecycleAction::Pause),
        ..Default::default()
    };
    assert!(matches!(
        client
            .update_sandbox_lifecycle_policy("..", bad.clone())
            .await,
        Err(Error::InvalidSandboxId)
    ));
    assert!(matches!(
        client.update_sandbox_lifecycle_policy(ID, bad).await,
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        client
            .update_sandbox_lifecycle_policy(ID, Default::default())
            .await,
        Err(Error::InvalidConfig)
    ));
    for n in [i64::MIN, -2, -1, 0, i64::from(i32::MAX) + 1, i64::MAX] {
        assert!(matches!(
            client
                .update_sandbox_lifecycle_policy(
                    ID,
                    SandboxLifecyclePolicyOptions {
                        timeout_seconds: Some(n),
                        ..Default::default()
                    }
                )
                .await,
            Err(Error::InvalidConfig)
        ));
    }
    for n in [i64::MIN, -2, 0, i64::from(i32::MAX) + 1, i64::MAX] {
        assert!(matches!(
            client
                .update_sandbox_lifecycle_policy(
                    ID,
                    SandboxLifecyclePolicyOptions {
                        idle_expiry_seconds: Some(n),
                        ..Default::default()
                    }
                )
                .await,
            Err(Error::InvalidConfig)
        ));
    }
    assert!(matches!(
        client
            .update_sandbox_lifecycle_policy(
                ID,
                SandboxLifecyclePolicyOptions {
                    idle_expiry_seconds: Some(-1),
                    on_idle_timeout: Some(SandboxLifecycleAction::Pause),
                    ..Default::default()
                }
            )
            .await,
        Err(Error::InvalidConfig)
    ));
    no_extra(&listener).await;
    for n in [1, 59, 60, i64::from(i32::MAX)] {
        assert!(SandboxLifecyclePolicyOptions {
            timeout_seconds: Some(n),
            idle_expiry_seconds: Some(n),
            ..Default::default()
        }
        .validate()
        .is_ok());
    }
}

#[tokio::test]
async fn preflight_classes_persistence_actions() {
    use SandboxLifecycleAction::{Delete, Pause, Stop};
    for class in ["linux", "macos", "Linux", "other"] {
        for persistent in [
            None,
            Some(Value::Null),
            Some(json!(true)),
            Some(json!(false)),
            Some(json!("bad")),
        ] {
            for action in [Stop, Pause, Delete] {
                for idle in [false, true] {
                    let valid_class = class == "linux" || class == "macos";
                    let valid_persistence = persistent != Some(json!("bad"));
                    let allowed = valid_class
                        && valid_persistence
                        && (action == Delete
                            || (action == Stop
                                && class == "macos"
                                && persistent != Some(json!(false))));
                    let mut options = SandboxLifecyclePolicyOptions::default();
                    if idle {
                        options.on_idle_timeout = Some(action);
                    } else {
                        options.on_timeout = Some(action);
                    }
                    let mut replies = vec![ok(detail(class, persistent.clone()))];
                    if allowed {
                        replies.push(echo());
                    }
                    let (result, requests) = exchange(replies, options).await;
                    assert_eq!(requests.len(), if allowed { 2 } else { 1 });
                    if allowed {
                        assert!(result.is_ok());
                    } else if !valid_persistence {
                        assert!(matches!(result, Err(Error::InvalidResponse)));
                    } else {
                        assert!(matches!(result, Err(Error::InvalidConfig)));
                    }
                }
            }
        }
    }
    let (result, requests) = exchange(
        vec![ok(detail("macos", None))],
        SandboxLifecyclePolicyOptions {
            on_timeout: Some(Delete),
            on_idle_timeout: Some(Pause),
            ..Default::default()
        },
    )
    .await;
    assert!(matches!(result, Err(Error::InvalidConfig)));
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn failures_and_echo_projection() {
    for status in [400, 401, 403, 404, 409, 500] {
        for patch in [false, true] {
            let mut replies = Vec::new();
            if patch {
                replies.push(ok(detail("linux", None)));
            }
            replies.push(response(status, "Content-Encoding: gzip\r\n", b"not json"));
            let (result, requests) = exchange(replies, opts()).await;
            assert!(matches!(result, Err(Error::HttpStatus { status: s }) if s == status));
            assert_eq!(requests.len(), if patch { 2 } else { 1 });
        }
    }
    for body in [
        "{}",
        "null",
        "{\"id\":null,\"lifecycle_policy\":{}}",
        "{\"id\":\"x\",\"lifecycle_policy\":null}",
        "{\"id\":\"x\",\"lifecycle_policy\":{\"timeout_seconds\":true}}",
        "{\"id\":\"x\",\"lifecycle_policy\":{\"timeout_seconds\":1.0}}",
        "{\"id\":\"x\",\"lifecycle_policy\":{\"timeout_at\":\"bad\"}}",
    ] {
        let (result, _) = exchange(
            vec![
                ok(detail("linux", None)),
                response(200, JSON, body.as_bytes()),
            ],
            opts(),
        )
        .await;
        assert!(matches!(result, Err(Error::InvalidResponse)), "{body}");
    }
    let echo = json!({"id":"different", "lifecycle_policy":{"timeout_seconds":i32::MIN,"idle_expiry_seconds":i32::MAX,"on_timeout":"future-action","on_idle_timeout":"", "last_activity_source":"future-source","timeout_at":"2024-02-29T00:00:00Z","idle_timeout_at":"2024-01-01t01:02:03z","last_activity_at":"2024-01-01T00:00:00+01:00"}});
    let (result, _) = exchange(vec![ok(detail("linux", None)), ok(echo)], opts()).await;
    let result = result.unwrap();
    assert_eq!(result.timeout_seconds(), Some(i32::MIN));
    assert_eq!(result.idle_expiry_seconds(), Some(i32::MAX));
    assert_eq!(result.on_timeout(), Some("future-action"));
    assert_eq!(result.on_idle_timeout(), Some(""));
    assert_eq!(result.last_activity_source(), Some("future-source"));
    assert_eq!(result.timeout_at(), Some("2024-02-29T00:00:00Z"));
    assert_eq!(result.idle_timeout_at(), Some("2024-01-01t01:02:03z"));
    assert_eq!(result.last_activity_at(), Some("2024-01-01T00:00:00+01:00"));
    assert!(!format!("{result:?}").contains("future-action"));
}

#[tokio::test]
async fn malformed_detail_and_transport_both_phases() {
    let mut cases = vec![];
    for key in [
        "id",
        "name",
        "status",
        "class",
        "region_id",
        "cpu",
        "cores_max",
        "memory_mib",
        "disk_mib",
        "port_map",
    ] {
        let mut d = detail("linux", None);
        d.as_object_mut().unwrap().remove(key);
        cases.push(d);
    }
    let mut blank = detail(" ", None);
    cases.push(blank.clone());
    blank.as_object_mut().unwrap().remove("class");
    blank["var_class"] = json!("linux");
    cases.push(blank);
    for d in cases {
        let (result, requests) = exchange(vec![ok(d)], opts()).await;
        assert!(matches!(result, Err(Error::InvalidResponse)));
        assert_eq!(requests.len(), 1);
    }
    let malformed: &[(&str, &[u8])] = &[
        ("", b"{}"),
        ("Content-Type: text/plain\r\n", b"{}"),
        ("Content-Type: application/json\r\nContent-Type: application/json\r\n", b"{}"),
        ("Content-Type: application/json; broken\r\n", b"{}"),
        ("Content-Type: application/json\r\nContent-Encoding: gzip\r\n", b"{}"),
        ("Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", b"{}"),
        (JSON, b"\xff"),
        (JSON, b"{} {}"),
        (JSON, b"{\"a\":{\"x\":1,\"x\":2}}"),
        (JSON, b"{\"x\":1e9999}"),
    ];
    for &(header, body) in malformed {
        for patch in [false, true] {
            let mut replies = vec![];
            if patch {
                replies.push(ok(detail("linux", None)));
            }
            replies.push(response(200, header, body));
            let (result, requests) = exchange(replies, opts()).await;
            assert!(matches!(result, Err(Error::InvalidResponse)));
            assert_eq!(requests.len(), if patch { 2 } else { 1 });
        }
    }
    for patch in [false, true] {
        let mut replies = vec![];
        if patch {
            replies.push(ok(detail("linux", None)));
        }
        replies.push(response(200, JSON, &vec![b' '; 65_537]));
        let (result, _) = exchange(replies, opts()).await;
        assert!(matches!(result, Err(Error::ResponseTooLarge)));
    }
}

#[tokio::test]
async fn no_class_cache_between_calls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    let (done, received) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for reply in [ok(detail("macos", None)), echo(), ok(detail("linux", None))] {
            let (mut stream, _) = timeout(Duration::from_secs(10), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let _ = read_request(&mut stream).await;
            stream.write_all(&reply).await.unwrap();
        }
        received.await.unwrap();
        no_extra(&listener).await;
    });
    let client = client(&url, KEY);
    let options = SandboxLifecyclePolicyOptions {
        on_timeout: Some(SandboxLifecycleAction::Stop),
        ..Default::default()
    };
    assert!(client
        .update_sandbox_lifecycle_policy(ID, options.clone())
        .await
        .is_ok());
    assert!(matches!(
        client.update_sandbox_lifecycle_policy(ID, options).await,
        Err(Error::InvalidConfig)
    ));
    done.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn cancellation_after_observed_request_or_body_does_not_retry() {
    for patch in [false, true] {
        for body_phase in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/prefix", listener.local_addr().unwrap());
            let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                if patch {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let _ = read_request(&mut stream).await;
                    stream.write_all(&ok(detail("linux", None))).await.unwrap();
                }
                let (mut stream, _) = listener.accept().await.unwrap();
                let (head, _) = read_request(&mut stream).await;
                assert!(head.starts_with(if patch { "PATCH " } else { "GET " }));
                if body_phase {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{").await.unwrap();
                }
                observed_tx.send(()).unwrap();
                release_rx.await.unwrap();
                let mut byte = [0u8; 1];
                match timeout(Duration::from_secs(10), stream.read(&mut byte))
                    .await
                    .unwrap()
                {
                    Ok(0) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                        ) => {}
                    other => panic!("expected peer close, got {other:?}"),
                }
                no_extra(&listener).await;
            });
            let mut client = client(&url, KEY);
            let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::unbounded_channel();
            client.test_body_chunk_observer = Some(chunk_tx);
            let task =
                tokio::spawn(
                    async move { client.update_sandbox_lifecycle_policy(ID, opts()).await },
                );
            timeout(Duration::from_secs(10), observed_rx)
                .await
                .unwrap()
                .unwrap();
            if patch {
                let mut bytes = 0;
                let expected = detail("linux", None).to_string().len();
                while bytes < expected {
                    bytes += timeout(Duration::from_secs(10), chunk_rx.recv())
                        .await
                        .unwrap()
                        .unwrap();
                }
                assert_eq!(bytes, expected);
            }
            if body_phase {
                assert_eq!(
                    timeout(Duration::from_secs(10), chunk_rx.recv())
                        .await
                        .unwrap(),
                    Some(1)
                );
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            release_tx.send(()).unwrap();
            server.await.unwrap();
        }
    }
}

// The clock is paused only after the server has seen the intended request and,
// for a body deadline, after the SDK has consumed the first body chunk.
#[tokio::test]
async fn per_request_deadlines_at_observed_phases() {
    for patch in [false, true] {
        for body_phase in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/prefix", listener.local_addr().unwrap());
            let (ready, observed) = tokio::sync::oneshot::channel();
            let (release, released) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                if patch {
                    let (mut s, _) = listener.accept().await.unwrap();
                    assert!(read_request(&mut s).await.0.starts_with("GET "));
                    s.write_all(&ok(detail("linux", None))).await.unwrap();
                }
                let (mut s, _) = listener.accept().await.unwrap();
                assert!(read_request(&mut s).await.0.starts_with(if patch {
                    "PATCH "
                } else {
                    "GET "
                }));
                if body_phase {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{").await.unwrap();
                }
                ready.send(()).unwrap();
                released.await.unwrap();
                let mut b = [0; 1];
                match timeout(Duration::from_secs(10), s.read(&mut b))
                    .await
                    .unwrap()
                {
                    Ok(0) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                        ) => {}
                    other => panic!("expected peer close: {other:?}"),
                }
                no_extra(&listener).await;
            });
            let mut c = DaytonaClient::build(
                crate::DaytonaConfig {
                    api_key: Some(KEY.into()),
                    api_url: Some(url),
                },
                Duration::from_secs(2),
                1_000_000,
            )
            .unwrap();
            let (chunk_tx, mut chunks) = tokio::sync::mpsc::unbounded_channel();
            c.test_body_chunk_observer = Some(chunk_tx);
            let task =
                tokio::spawn(async move { c.update_sandbox_lifecycle_policy(ID, opts()).await });
            timeout(Duration::from_secs(10), observed)
                .await
                .unwrap()
                .unwrap();
            if patch {
                let mut bytes = 0;
                let expected = detail("linux", None).to_string().len();
                while bytes < expected {
                    bytes += timeout(Duration::from_secs(10), chunks.recv())
                        .await
                        .unwrap()
                        .unwrap();
                }
                assert_eq!(bytes, expected);
            }
            if body_phase {
                assert_eq!(
                    timeout(Duration::from_secs(10), chunks.recv())
                        .await
                        .unwrap(),
                    Some(1)
                );
            }
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(3)).await;
            assert!(matches!(task.await.unwrap(), Err(Error::Timeout)));
            tokio::time::resume();
            release.send(()).unwrap();
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn stream_limit_counts_delivered_chunked_bytes_both_phases() {
    for patch in [false, true] {
        for size in [65_536, 65_537] {
            let mut value = if patch {
                json!({"id":"", "lifecycle_policy":{}})
            } else {
                detail("linux", None)
            };
            value["padding"] = json!("");
            let base = value.to_string();
            let extra = "x".repeat(size - base.len());
            value["padding"] = json!(extra);
            let payload = value.to_string().into_bytes();
            assert_eq!(payload.len(), size);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/prefix", listener.local_addr().unwrap());
            let (release, released) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                if patch {
                    let (mut s, _) = listener.accept().await.unwrap();
                    assert!(read_request(&mut s).await.0.starts_with("GET "));
                    s.write_all(&ok(detail("linux", None))).await.unwrap();
                }
                let (mut s, _) = listener.accept().await.unwrap();
                assert!(read_request(&mut s).await.0.starts_with(if patch {
                    "PATCH "
                } else {
                    "GET "
                }));
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
                for part in payload.chunks(4096) {
                    let mut frame = format!("{:X}\r\n", part.len()).into_bytes();
                    frame.extend_from_slice(part);
                    frame.extend_from_slice(b"\r\n");
                    if let Err(e) = s.write_all(&frame).await {
                        assert!(matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                        ));
                        break;
                    }
                }
                let _ = s.write_all(b"0\r\n\r\n").await;
                drop(s);
                if !patch && size == 65_536 {
                    let (mut s, _) = listener.accept().await.unwrap();
                    assert!(read_request(&mut s).await.0.starts_with("PATCH "));
                    s.write_all(&echo()).await.unwrap();
                }
                released.await.unwrap();
                no_extra(&listener).await;
            });
            let result = client(&url, KEY)
                .update_sandbox_lifecycle_policy(ID, opts())
                .await;
            if size == 65_536 {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Error::ResponseTooLarge)));
            }
            release.send(()).unwrap();
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn inflated_content_length_does_not_replace_stream_accounting() {
    for patch in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/prefix", listener.local_addr().unwrap());
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            if patch {
                let (mut s, _) = listener.accept().await.unwrap();
                read_request(&mut s).await;
                s.write_all(&ok(detail("linux", None))).await.unwrap();
            }
            let (mut s, _) = listener.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n{}").await.unwrap();
            drop(s);
            released.await.unwrap();
            no_extra(&listener).await;
        });
        assert!(matches!(
            client(&url, KEY)
                .update_sandbox_lifecycle_policy(ID, opts())
                .await,
            Err(Error::Transport)
        ));
        release.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn independent_clients_keep_keys_and_endpoints_separate() {
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url_a = format!("http://{}/alpha", a.local_addr().unwrap());
    let url_b = format!("http://{}/beta", b.local_addr().unwrap());
    async fn serve(
        listener: TcpListener,
        prefix: &'static str,
        key: &'static str,
        other: &'static str,
        released: tokio::sync::oneshot::Receiver<()>,
    ) {
        for (method, reply) in [("GET", ok(detail("linux", None))), ("PATCH", echo())] {
            let (mut s, _) = timeout(Duration::from_secs(10), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let (head, _) = read_request(&mut s).await;
            assert!(head.starts_with(&format!("{method} /{prefix}/sandboxes/")));
            let head = head.to_ascii_lowercase();
            assert!(head.contains(&format!("\r\nauthorization: bearer {key}\r\n")));
            assert!(!head.contains(other));
            s.write_all(&reply).await.unwrap();
        }
        timeout(Duration::from_secs(10), released)
            .await
            .unwrap()
            .unwrap();
        no_extra(&listener).await;
    }
    let (release_a, released_a) = tokio::sync::oneshot::channel();
    let (release_b, released_b) = tokio::sync::oneshot::channel();
    let server_a = tokio::spawn(serve(a, "alpha", "key-alpha", "key-beta", released_a));
    let server_b = tokio::spawn(serve(b, "beta", "key-beta", "key-alpha", released_b));
    let ca = client(&url_a, "key-alpha");
    let cb = client(&url_b, "key-beta");
    let (ra, rb) = tokio::join!(
        ca.update_sandbox_lifecycle_policy(ID, opts()),
        cb.update_sandbox_lifecycle_policy(ID, opts())
    );
    assert!(ra.is_ok());
    assert!(rb.is_ok());
    release_a.send(()).unwrap();
    release_b.send(()).unwrap();
    server_a.await.unwrap();
    server_b.await.unwrap();
}

#[tokio::test]
async fn more_echo_boundaries_and_strict_transport() {
    let invalid = [
        br#"{"id":4,"lifecycle_policy":{}}"#.as_slice(),
        br#"{"id":"x"}"#,
        br#"{"id":"x","lifecycle_policy":[]}"#,
        br#"{"id":"x","lifecycle_policy":{"timeout_seconds":2147483648}}"#,
        br#"{"id":"x","lifecycle_policy":{"idle_expiry_seconds":-2147483649}}"#,
        br#"{"id":"x","lifecycle_policy":{"timeout_seconds":1e0}}"#,
        br#"{"id":"x","lifecycle_policy":{"timeout_at":"2024-01-01T00:00:00+24:00"}}"#,
        br#"{"id":"x","lifecycle_policy":{"on_timeout":false}}"#,
    ];
    for body in invalid {
        let (result, requests) = exchange(
            vec![ok(detail("linux", None)), response(200, JSON, body)],
            opts(),
        )
        .await;
        assert!(matches!(result, Err(Error::InvalidResponse)));
        assert_eq!(requests.len(), 2);
    }
    let nulls = json!({"id":"", "unknown":"ignored", "lifecycle_policy":{"timeout_seconds":null,"idle_expiry_seconds":null,"on_timeout":null,"on_idle_timeout":null,"last_activity_source":null,"timeout_at":null,"idle_timeout_at":null,"last_activity_at":null}});
    let (result, _) = exchange(vec![ok(detail("linux", None)), ok(nulls)], opts()).await;
    let value = result.unwrap();
    assert_eq!(
        (value.timeout_seconds(), value.idle_expiry_seconds()),
        (None, None)
    );
    assert_eq!(
        (
            value.on_timeout(),
            value.on_idle_timeout(),
            value.last_activity_source()
        ),
        (None, None, None)
    );
    assert_eq!(
        (
            value.timeout_at(),
            value.idle_timeout_at(),
            value.last_activity_at()
        ),
        (None, None, None)
    );
    for patch in [false, true] {
        for header in [
            "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n",
            "Content-Type: application/json; charset=\"unterminated\r\n",
        ] {
            let mut replies = vec![];
            if patch {
                replies.push(ok(detail("linux", None)));
            }
            replies.push(response(200, header, b"{}"));
            let (result, _) = exchange(replies, opts()).await;
            assert!(matches!(result, Err(Error::InvalidResponse)));
        }
        let mut replies = vec![];
        if patch {
            replies.push(ok(detail("linux", None)));
        }
        let body = if patch {
            json!({"id":"", "lifecycle_policy":{}})
        } else {
            detail("linux", None)
        };
        replies.push(response(
            200,
            "Content-Type: application/json; charset=utf-8\r\nContent-Encoding: identity\r\n",
            body.to_string().as_bytes(),
        ));
        if !patch {
            replies.push(echo());
        }
        let (result, _) = exchange(replies, opts()).await;
        assert!(result.is_ok());
    }
}

#[tokio::test]
async fn privacy_actual_failures_and_client_debug() {
    let secret_class = "synthetic-class-private";
    let secret_body = "synthetic-body-private";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/private-endpoint", listener.local_addr().unwrap());
    let c = client(&url, KEY);
    let mut errors = vec![
        c.update_sandbox_lifecycle_policy("..", opts())
            .await
            .unwrap_err(),
        c.update_sandbox_lifecycle_policy(ID, Default::default())
            .await
            .unwrap_err(),
    ];
    no_extra(&listener).await;
    for secret in [KEY, ID, url.as_str()] {
        assert!(!format!("{c:?}").contains(secret));
    }
    for replies in [
        vec![ok(detail(secret_class, None))],
        vec![response(403, JSON, secret_body.as_bytes())],
        vec![
            ok(detail("linux", None)),
            response(409, JSON, secret_body.as_bytes()),
        ],
        vec![
            ok(detail("linux", None)),
            response(200, JSON, secret_body.as_bytes()),
        ],
    ] {
        errors.push(exchange(replies, opts()).await.0.unwrap_err());
    }
    for error in errors {
        let text = format!("{error} {error:?}");
        for secret in [
            KEY,
            ID,
            url.as_str(),
            secret_class,
            secret_body,
            "127.0.0.1",
        ] {
            assert!(!text.contains(secret));
        }
    }
    let text = format!("{:?}", opts());
    for secret in [KEY, ID, url.as_str(), secret_class, secret_body] {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn redirects_and_truncated_bodies_never_retry_or_follow() {
    for patch in [false, true] {
        for redirect in [false, true] {
            let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/prefix", source.local_addr().unwrap());
            let destination = format!("http://{}/redirect", target.local_addr().unwrap());
            let (done, released) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                if patch {
                    let (mut s, _) = source.accept().await.unwrap();
                    assert!(read_request(&mut s).await.0.starts_with("GET "));
                    s.write_all(&ok(detail("linux", None))).await.unwrap();
                }
                let (mut s, _) = source.accept().await.unwrap();
                assert!(read_request(&mut s).await.0.starts_with(if patch {
                    "PATCH "
                } else {
                    "GET "
                }));
                if redirect {
                    s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {destination}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                } else {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{").await.unwrap();
                }
                drop(s);
                released.await.unwrap();
                no_extra(&source).await;
                no_extra(&target).await;
            });
            let result = client(&url, KEY)
                .update_sandbox_lifecycle_policy(ID, opts())
                .await;
            if redirect {
                assert!(matches!(result, Err(Error::HttpStatus { status: 302 })));
            } else {
                assert!(matches!(result, Err(Error::Transport)));
            }
            done.send(()).unwrap();
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn status_precedes_oversized_body_and_deep_json_fails() {
    for patch in [false, true] {
        for status in [400, 401, 403, 404, 409, 500] {
            let mut replies = vec![];
            if patch {
                replies.push(ok(detail("linux", None)));
            }
            replies.push(response(
                status,
                "Content-Encoding: gzip\r\n",
                &vec![b'x'; 65_537],
            ));
            let (result, requests) = exchange(replies, opts()).await;
            assert!(matches!(result, Err(Error::HttpStatus { status: s }) if s == status));
            assert_eq!(requests.len(), if patch { 2 } else { 1 });
        }
        let body = format!("{}0{}", "[".repeat(256), "]".repeat(256));
        let mut replies = vec![];
        if patch {
            replies.push(ok(detail("linux", None)));
        }
        replies.push(response(200, JSON, body.as_bytes()));
        let (result, requests) = exchange(replies, opts()).await;
        assert!(matches!(result, Err(Error::InvalidResponse)));
        assert_eq!(requests.len(), if patch { 2 } else { 1 });
    }
}
