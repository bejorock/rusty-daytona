use super::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-token-sentinel";
const ID: &str = "a/b 雪";
const TYPE: &str = "Content-Type: application/json\r\n";
fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).into(), (*v).into()))
        .collect()
}
fn detail(id: &str, labels: Option<Value>) -> Value {
    let mut v = json!({"id":id,"name":"metadata-not-label","status":"future-state","class":"standard","region_id":"region","cpu":1,"cores_max":2,"memory_mib":512,"disk_mib":1024,"port_map":[]});
    if let Some(labels) = labels {
        v["labels"] = labels;
    }
    v
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, url)
}
fn client(url: &str, key: &str, duration: Duration, cap: usize) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(url.into()),
        },
        duration,
        cap,
    )
    .unwrap()
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}
async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    let head_end = loop {
        let n = timeout(Duration::from_secs(10), stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(i) = bytes.windows(4).position(|x| x == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8(bytes[..head_end].to_vec()).unwrap();
    let len = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|n| n.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while bytes.len() - head_end < len {
        let n = timeout(Duration::from_secs(10), stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
    }
    (head, bytes[head_end..].to_vec())
}
fn assert_redacted(error: &Error, secrets: &[&str]) {
    for text in [format!("{error:?}"), format!("{error}")] {
        for secret in secrets {
            assert!(!text.contains(secret), "error leaked a sentinel");
        }
    }
}
fn headers(head: &str, key: &str) {
    let head = head.to_ascii_lowercase();
    for header in [
        format!("authorization: bearer {key}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(head.contains(&format!("\r\n{header}\r\n")), "{header}");
    }
}
async fn exchange(
    replies: Vec<Vec<u8>>,
    labels: BTreeMap<String, String>,
    cap: usize,
) -> (Result<SandboxLabels, Error>, Vec<(String, Vec<u8>)>) {
    let (listener, url) = listener().await;
    let (done, received) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut stream, _) = timeout(Duration::from_secs(10), listener.accept())
                .await
                .unwrap()
                .unwrap();
            requests.push(request(&mut stream).await);
            let _ = stream.write_all(&reply).await;
        }
        received.await.unwrap();
        no_extra(&listener).await;
        requests
    });
    let client = client(&url, KEY, Duration::from_secs(5), cap);
    let result = timeout(
        Duration::from_secs(15),
        client.set_sandbox_labels(ID, &labels),
    )
    .await
    .unwrap();
    done.send(()).unwrap();
    (result, server.await.unwrap())
}
fn ok(value: Value) -> Vec<u8> {
    response(200, TYPE, value.to_string().as_bytes())
}

#[tokio::test]
async fn explicit_name_wire_applied_and_privacy() {
    let labels = map(&[("name", ""), (" ", ""), ("escaped\"雪", "line\n")]);
    let original = labels.clone();
    for id in [Value::Null, json!(42), json!("other")] {
        let (result,req) = exchange(vec![ok(json!({"id":id,"labels":{"":"backend-value","actual":"different"},"ignored":"secret"}))],labels.clone(), 1_000_000).await;
        let result = result.unwrap();
        assert_eq!(
            result.expose_labels(),
            &map(&[("", "backend-value"), ("actual", "different")])
        );
        assert!(!format!("{result:?}").contains("backend"));
        assert_eq!(labels, original);
        assert_eq!(req.len(), 1);
        assert!(req[0]
            .0
            .starts_with("PUT /prefix/sandboxes/a%2Fb%20%E9%9B%AA/labels HTTP/1.1\r\n"));
        headers(&req[0].0, KEY);
        assert!(req[0]
            .0
            .to_ascii_lowercase()
            .contains("\r\ncontent-type: application/json\r\n"));
        assert_eq!(
            req[0].1,
            serde_json::to_vec(&json!({"labels":labels})).unwrap()
        );
    }
}

#[tokio::test]
async fn fresh_read_only_preserves_name_and_validates_all_labels() {
    for (old, expected) in [
        (None, None),
        (Some(json!(null)), None),
        (Some(json!({})), None),
        (Some(json!({"other":"drop"})), None),
        (
            Some(json!({"name":"old","other":"drop","":"allowed"})),
            Some("old"),
        ),
        (Some(json!({"name":"","other":"drop"})), Some("")),
    ] {
        for input in [map(&[]), map(&[("new", "value")])] {
            let (result, req) = exchange(
                vec![
                    ok(detail(ID, old.clone())),
                    ok(json!({"labels":{"applied":"server"}})),
                ],
                input.clone(),
                1_000_000,
            )
            .await;
            assert_eq!(
                result.unwrap().expose_labels(),
                &map(&[("applied", "server")])
            );
            assert_eq!(req.len(), 2);
            assert!(req[0]
                .0
                .starts_with("GET /prefix/sandboxes/a%2Fb%20%E9%9B%AA HTTP/1.1\r\n"));
            assert!(req[0].1.is_empty());
            assert!(req[1]
                .0
                .starts_with("PUT /prefix/sandboxes/a%2Fb%20%E9%9B%AA/labels HTTP/1.1\r\n"));
            headers(&req[0].0, KEY);
            headers(&req[1].0, KEY);
            let mut replacement = input.clone();
            if let Some(name) = expected {
                replacement.insert("name".into(), name.into());
            }
            assert_eq!(
                req[1].1,
                serde_json::to_vec(&json!({"labels":replacement})).unwrap()
            );
        }
    }
}

#[tokio::test]
async fn validation_order_and_exact_serialized_input_limits() {
    let (listener, url) = listener().await;
    let client = client(&url, KEY, Duration::from_secs(5), 1_000_000);
    assert_eq!(
        client
            .set_sandbox_labels(" ", &map(&[("", "secret")]))
            .await
            .unwrap_err(),
        Error::InvalidSandboxId
    );
    assert_eq!(
        client
            .set_sandbox_labels(ID, &map(&[("", "secret")]))
            .await
            .unwrap_err(),
        Error::InvalidLabelKey
    );
    for supplied in [false, true] {
        let mut labels = map(&[("x", "雪\n\"")]);
        if supplied {
            labels.insert("name".into(), "".into());
        }
        let initial = serde_json::to_vec(&json!({"labels":labels})).unwrap().len();
        labels
            .get_mut("x")
            .unwrap()
            .push_str(&"x".repeat(65_537 - initial));
        assert_eq!(
            client.set_sandbox_labels(ID, &labels).await.unwrap_err(),
            Error::ResponseTooLarge
        );
    }
    no_extra(&listener).await;
    for supplied in [false, true] {
        let mut labels = map(&[("x", "雪\n\"")]);
        if supplied {
            labels.insert("name".into(), "".into());
        }
        let initial = serde_json::to_vec(&json!({"labels":labels})).unwrap().len();
        labels
            .get_mut("x")
            .unwrap()
            .push_str(&"x".repeat(65_536 - initial));
        let mut replies = Vec::new();
        if !supplied {
            replies.push(ok(detail(ID, None)));
        }
        replies.push(ok(json!({"labels":{}})));
        let (result, req) = exchange(replies, labels, 1_000_000).await;
        result.unwrap();
        assert_eq!(req.last().unwrap().1.len(), 65_536);
    }
    for target in [65_536, 65_537] {
        let mut labels = map(&[("x", "")]);
        let size = serde_json::to_vec(&json!({"labels":{"name":"n","x":""}}))
            .unwrap()
            .len();
        labels.insert("x".into(), "x".repeat(target - size));
        let mut replies = vec![ok(detail(ID, Some(json!({"name":"n"}))))];
        if target == 65_536 {
            replies.push(ok(json!({"labels":{}})));
        }
        let (result, req) = exchange(replies, labels, 1_000_000).await;
        if target == 65_536 {
            result.unwrap();
            assert_eq!(req[1].1.len(), target);
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
            assert_eq!(req.len(), 1);
        }
    }
}

#[tokio::test]
async fn detail_gate_rejects_invalid_data_before_put() {
    let mut cases = vec![
        detail("wrong", Some(json!({"name":"ok"}))),
        detail(ID, Some(json!([]))),
        detail(ID, Some(json!("bad"))),
        detail(ID, Some(json!({"other":4}))),
        detail(ID, Some(json!({"name":"ok","unrelated":null}))),
    ];
    let mut invalid = detail(ID, None);
    invalid["cpu"] = json!("bad");
    cases.push(invalid);
    for value in cases {
        let (result, req) = exchange(vec![ok(value)], map(&[]), 1_000_000).await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
        assert_eq!(req.len(), 1);
    }
    let valid = serde_json::to_vec(&detail(ID, Some(json!({"name":"ok"})))).unwrap();
    let duplicate = format!(
        "{{\"id\":{},{}",
        serde_json::to_string(ID).unwrap(),
        &String::from_utf8(valid.clone()).unwrap()[1..]
    );
    for wire in [
        response(200, TYPE, b"{"),
        response(200, "", &valid),
        response(200, "Content-Type: text/plain\r\n", &valid),
        response(
            200,
            "Content-Type: application/json\r\nContent-Type: application/json\r\n",
            &valid,
        ),
        response(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &valid,
        ),
        response(200, TYPE, duplicate.as_bytes()),
    ] {
        let (result, req) = exchange(vec![wire], map(&[]), 1_000_000).await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
        assert_eq!(req.len(), 1);
    }
}

#[tokio::test]
async fn malformed_put_responses_both_branches() {
    let mut bad = vec![
        b"{}".to_vec(),
        b"{\"labels\":null}".to_vec(),
        b"{\"labels\":[]}".to_vec(),
        b"{\"labels\":3}".to_vec(),
        b"{\"labels\":{\"name\":\"ok\",\"other\":false}}".to_vec(),
        b"[]".to_vec(),
        b"{".to_vec(),
        b"{\"labels\":{},\"labels\":{}}".to_vec(),
    ];
    bad.push(
        format!(
            "{{\"labels\":{{}},\"extra\":{}{}}}",
            "[".repeat(200),
            "]".repeat(200)
        )
        .into_bytes(),
    );
    for fresh in [false, true] {
        for bytes in &bad {
            let mut replies = Vec::new();
            if fresh {
                replies.push(ok(detail(ID, None)));
            }
            replies.push(response(200, TYPE, bytes));
            let labels = if fresh {
                map(&[])
            } else {
                map(&[("name", "")])
            };
            let (result, req) = exchange(replies, labels, 1_000_000).await;
            assert_eq!(result.unwrap_err(), Error::InvalidResponse);
            assert_eq!(req.len(), if fresh { 2 } else { 1 });
        }
        for h in [
            "",
            "Content-Type: text/plain\r\n",
            "Content-Type: application/json\r\nContent-Type: application/json\r\n",
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        ] {
            let mut replies = Vec::new();
            if fresh {
                replies.push(ok(detail(ID, None)));
            }
            replies.push(response(200, h, b"{\"labels\":{}}"));
            let (result, _) = exchange(
                replies,
                if fresh {
                    map(&[])
                } else {
                    map(&[("name", "")])
                },
                1_000_000,
            )
            .await;
            assert_eq!(result.unwrap_err(), Error::InvalidResponse);
        }
    }
}

async fn peer_closed(stream: &mut TcpStream) {
    let mut byte = [0];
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
        other => panic!("expected peer close: {other:?}"),
    }
}
#[tokio::test]
async fn status_is_returned_before_stalled_body_in_either_phase() {
    for fresh in [false, true] {
        for status in [302, 400, 401, 403, 404, 409] {
            let (listener, url) = listener().await;
            let (done, observed) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                if fresh {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    request(&mut stream).await;
                    stream.write_all(&ok(detail(ID, None))).await.unwrap();
                }
                let (mut stream, _) = listener.accept().await.unwrap();
                request(&mut stream).await;
                stream.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: /redirect\r\nContent-Length: 9999\r\n\r\nsecret-body").as_bytes()).await.unwrap();
                observed.await.unwrap();
                peer_closed(&mut stream).await;
                no_extra(&listener).await;
            });
            let c = client(&url, KEY, Duration::from_secs(4), 1_000_000);
            let labels = if fresh {
                map(&[])
            } else {
                map(&[("name", "")])
            };
            let e = timeout(Duration::from_secs(2), c.set_sandbox_labels(ID, &labels))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(e, Error::HttpStatus { status });
            done.send(()).unwrap();
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn streamed_caps_in_each_phase() {
    for fresh in [false, true] {
        for cap in [512, 65_536] {
            for (size, misleading) in [(cap, false), (cap + 1, false), (cap, true), (cap + 1, true)]
            {
                let mut value = if fresh {
                    detail(ID, None)
                } else {
                    json!({"labels":{}})
                };
                value["padding"] = json!("");
                let initial = value.to_string().len();
                value["padding"] = json!("x".repeat(size - initial));
                let bytes = value.to_string().into_bytes();
                assert_eq!(bytes.len(), size);
                let (listener, url) = listener().await;
                let (done, observed) = tokio::sync::oneshot::channel();
                let (release, mut released) = tokio::sync::mpsc::channel::<()>(1);
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    request(&mut stream).await;
                    // Chunked framing takes precedence over an intentionally false length.
                    // Both variants stream otherwise valid JSON, not just a declared size.
                    let length = if misleading {
                        "Content-Length: 2\r\n"
                    } else {
                        ""
                    };
                    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    for part in bytes.chunks(cap / 4) {
                        timeout(Duration::from_secs(10), released.recv())
                            .await
                            .unwrap()
                            .unwrap();
                        let frame = format!("{:x}\r\n", part.len());
                        stream.write_all(frame.as_bytes()).await.unwrap();
                        stream.write_all(part).await.unwrap();
                        stream.write_all(b"\r\n").await.unwrap();
                    }
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                    if fresh && size == cap {
                        let (mut stream, _) = timeout(Duration::from_secs(10), listener.accept())
                            .await
                            .unwrap()
                            .unwrap();
                        request(&mut stream).await;
                        stream.write_all(&ok(json!({"labels":{}}))).await.unwrap();
                    }
                    observed.await.unwrap();
                    no_extra(&listener).await;
                });
                let mut c = client(&url, KEY, Duration::from_secs(15), cap);
                let (chunk_tx, mut chunks) = tokio::sync::mpsc::unbounded_channel();
                c.test_body_chunk_observer = Some(chunk_tx);
                let task = tokio::spawn(async move {
                    c.set_sandbox_labels(
                        ID,
                        &if fresh {
                            map(&[])
                        } else {
                            map(&[("name", "")])
                        },
                    )
                    .await
                });
                for length in (0..size)
                    .step_by(cap / 4)
                    .map(|offset| (size - offset).min(cap / 4))
                {
                    release.send(()).await.unwrap();
                    let mut consumed = 0;
                    while consumed < length {
                        let n = timeout(Duration::from_secs(10), chunks.recv())
                            .await
                            .unwrap()
                            .unwrap();
                        assert!(n < cap, "each observed chunk must be below the cap");
                        consumed += n;
                    }
                    assert_eq!(
                        consumed, length,
                        "release next frame only after prior frame is consumed"
                    );
                }
                let result = timeout(Duration::from_secs(10), task)
                    .await
                    .unwrap()
                    .unwrap();
                if size == cap {
                    result.unwrap();
                } else {
                    assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
                }
                done.send(()).unwrap();
                server.await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn timeout_and_cancel_in_flight_get_and_put() {
    for fresh in [false, true] {
        for body in [false, true] {
            for cancel in [false, true] {
                let (listener, url) = listener().await;
                let (seen, observed) = tokio::sync::oneshot::channel();
                let (finished, wait_finished) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let (head, _) = request(&mut stream).await;
                    assert!(head.starts_with(if fresh { "GET " } else { "PUT " }));
                    if body {
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
                    }
                    seen.send(()).unwrap();
                    wait_finished.await.unwrap();
                    peer_closed(&mut stream).await;
                    no_extra(&listener).await;
                });
                let c = client(
                    &url,
                    KEY,
                    if cancel {
                        Duration::from_secs(10)
                    } else {
                        Duration::from_millis(300)
                    },
                    1_000_000,
                );
                let labels = if fresh {
                    map(&[])
                } else {
                    map(&[("name", "")])
                };
                let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
                if body && cancel {
                    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| {
                        *slot.borrow_mut() = Some(chunk_tx);
                    });
                }
                let task = tokio::spawn(async move { c.set_sandbox_labels(ID, &labels).await });
                timeout(Duration::from_secs(10), observed)
                    .await
                    .unwrap()
                    .unwrap();
                if cancel {
                    if body {
                        timeout(Duration::from_secs(10), chunk_rx)
                            .await
                            .unwrap()
                            .unwrap();
                    }
                    task.abort();
                    assert!(task.await.unwrap_err().is_cancelled());
                } else {
                    let error = timeout(Duration::from_secs(10), task)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap_err();
                    assert_eq!(error, Error::Timeout);
                    assert_redacted(&error, &[ID, KEY, &url]);
                }
                finished.send(()).unwrap();
                server.await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn separate_clients_and_error_redaction() {
    let (first, url1) = listener().await;
    let (second, url2) = listener().await;
    let mut tasks = Vec::new();
    for (listener, key) in [(first, "key-one-sentinel"), (second, "key-two-sentinel")] {
        tasks.push(tokio::spawn(async move {
            for i in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (head, _) = request(&mut stream).await;
                headers(&head, key);
                assert!(head.starts_with(if i == 0 { "GET " } else { "PUT " }));
                let body = if i == 0 {
                    detail(ID, Some(json!({"name":"stored"})))
                } else {
                    json!({"labels":{}})
                };
                stream.write_all(&ok(body)).await.unwrap();
            }
            no_extra(&listener).await;
        }));
    }
    let c1 = client(&url1, "key-one-sentinel", Duration::from_secs(5), 1_000_000);
    let c2 = client(&url2, "key-two-sentinel", Duration::from_secs(5), 1_000_000);
    assert!(!format!("{c1:?}").contains("key-one-sentinel"));
    assert!(!format!("{c1:?}").contains(&url1));
    c1.set_sandbox_labels(ID, &map(&[])).await.unwrap();
    c2.set_sandbox_labels(ID, &map(&[])).await.unwrap();
    for task in tasks {
        task.await.unwrap();
    }
    // A closed loopback listener gives an actual transport failure, with no retry target.
    let (closed, url) = listener().await;
    drop(closed);
    let c = client(&url, KEY, Duration::from_secs(5), 1_000_000);
    let error = c
        .set_sandbox_labels(
            "secret-id-sentinel",
            &map(&[("name", "secret-value-sentinel")]),
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::Transport);
    let errors = [
        error,
        Error::InvalidSandboxId,
        Error::InvalidLabelKey,
        Error::InvalidResponse,
        Error::ResponseTooLarge,
        Error::Timeout,
        Error::HttpStatus { status: 409 },
    ];
    for error in errors {
        for text in [format!("{error:?}"), format!("{error}")] {
            for secret in ["secret-id-sentinel", "secret-value-sentinel", KEY, &url] {
                assert!(!text.contains(secret));
            }
        }
    }
}

#[tokio::test]
async fn get_status_does_not_read_body_or_follow_redirect() {
    for status in [302, 400, 401, 403, 404, 409] {
        let (listener, url) = listener().await;
        let (finished, observed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (head, _) = request(&mut stream).await;
            assert!(head.starts_with("GET "));
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: /redirect\r\nContent-Length: 9999\r\n\r\nbad").as_bytes()).await.unwrap();
            observed.await.unwrap();
            peer_closed(&mut stream).await;
            no_extra(&listener).await;
        });
        let c = client(&url, KEY, Duration::from_secs(4), 1_000_000);
        assert_eq!(
            timeout(Duration::from_secs(2), c.set_sandbox_labels(ID, &map(&[])))
                .await
                .unwrap()
                .unwrap_err(),
            Error::HttpStatus { status }
        );
        finished.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn read_and_put_have_independent_deadlines() {
    let (listener, url) = listener().await;
    let (get_seen, got_get) = tokio::sync::oneshot::channel();
    let (release_get, wait_get) = tokio::sync::oneshot::channel();
    let (put_seen, got_put) = tokio::sync::oneshot::channel();
    let (release_put, wait_put) = tokio::sync::oneshot::channel();
    let (finished, observed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut get, _) = timeout(Duration::from_secs(10), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(request(&mut get).await.0.starts_with("GET "));
        get_seen.send(()).unwrap();
        wait_get.await.unwrap();
        get.write_all(&ok(detail(ID, None))).await.unwrap();
        let (mut put, _) = timeout(Duration::from_secs(10), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(request(&mut put).await.0.starts_with("PUT "));
        put_seen.send(()).unwrap();
        wait_put.await.unwrap();
        put.write_all(&ok(json!({"labels":{}}))).await.unwrap();
        observed.await.unwrap();
        no_extra(&listener).await;
    });
    let c = client(&url, KEY, Duration::from_secs(4), 1_000_000);
    let task = tokio::spawn(async move { c.set_sandbox_labels(ID, &map(&[])).await });
    timeout(Duration::from_secs(10), got_get)
        .await
        .unwrap()
        .unwrap();
    // The first budget is already running when the GET is observed. The server
    // cannot release either response until the test has observed that phase.
    let observed_get_at = tokio::time::Instant::now();
    tokio::time::sleep_until(observed_get_at + Duration::from_millis(2500)).await;
    release_get.send(()).unwrap();
    timeout(Duration::from_secs(10), got_put)
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep_until(observed_get_at + Duration::from_millis(4300)).await;
    assert!(!task.is_finished(), "PUT must have its own deadline");
    release_put.send(()).unwrap();
    timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    finished.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn missing_response_id_and_sensitive_errors() {
    let (result, _) = exchange(
        vec![ok(json!({"labels":{"secret-key":"secret-value"}}))],
        map(&[("name", "")]),
        1_000_000,
    )
    .await;
    let applied = result.unwrap();
    assert_eq!(
        applied.expose_labels(),
        &map(&[("secret-key", "secret-value")])
    );
    assert!(!format!("{applied:?}").contains("secret"));
    let (result, _) = exchange(
        vec![ok(detail(
            ID,
            Some(json!({"name":"secret-value","secret-key":42})),
        ))],
        map(&[]),
        1_000_000,
    )
    .await;
    let err = result.unwrap_err();
    assert_eq!(err, Error::InvalidResponse);
    assert_redacted(&err, &[ID, KEY, "secret-key", "secret-value"]);

    let (listener, url) = listener().await;
    let c = client(&url, KEY, Duration::from_secs(5), 1_000_000);
    let labels = map(&[("", "secret-value"), ("secret-key", "name-value")]);
    let invalid_id = c.set_sandbox_labels("..", &labels).await.unwrap_err();
    assert_eq!(invalid_id, Error::InvalidSandboxId);
    let invalid_key = c.set_sandbox_labels(ID, &labels).await.unwrap_err();
    assert_eq!(invalid_key, Error::InvalidLabelKey);
    for error in [invalid_id, invalid_key] {
        assert_redacted(
            &error,
            &[ID, KEY, &url, "secret-key", "secret-value", "name-value"],
        );
    }
    no_extra(&listener).await;

    let labels = map(&[
        ("name", "secret-value"),
        ("secret-key", &"x".repeat(65_536)),
    ]);
    let error = c.set_sandbox_labels(ID, &labels).await.unwrap_err();
    assert_eq!(error, Error::ResponseTooLarge);
    assert_redacted(&error, &[ID, KEY, &url, "secret-key", "secret-value"]);
    no_extra(&listener).await;

    let (result, _) = exchange(
        vec![response(409, TYPE, b"secret-body")],
        map(&[("name", "secret-value"), ("secret-key", "value")]),
        1_000_000,
    )
    .await;
    let error = result.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 409 });
    assert_redacted(
        &error,
        &[ID, KEY, "secret-body", "secret-key", "secret-value"],
    );
}
