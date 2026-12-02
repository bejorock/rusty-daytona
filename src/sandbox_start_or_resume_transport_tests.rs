use crate::{DaytonaClient, DaytonaConfig, Error, SandboxState, WaitSandboxOptions};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);
const KEY: &str = "synthetic-platform-secret";
const ID: &str = " a/%?#雪😀\u{1}";
const PATH: &str = "/prefix/sandboxes/%20a%2F%25%3F%23%E9%9B%AA%F0%9F%98%80%01";

fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(format!("{url}/prefix/")),
    }
}
fn client(url: &str) -> DaytonaClient {
    DaytonaClient::new(config(url)).unwrap()
}
fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(3),
        poll_interval: Duration::from_millis(200),
    }
}
fn detail_value(status: &str) -> Value {
    json!({"id": ID, "name": "synthetic-name", "status": status, "class": "small",
        "region_id": "region", "cpu": 1, "cores_max": 2, "memory_mib": 3,
        "disk_mib": 4, "port_map": [], "extra": "detail-marker"})
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
fn detail(status: &str) -> Vec<u8> {
    response(
        200,
        "Content-Type: application/json\r\n",
        &serde_json::to_vec(&detail_value(status)).unwrap(),
    )
}
async fn bind() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}
async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    timeout(WATCHDOG, async {
        let mut request = Vec::new();
        let mut buffer = [0; 2048];
        loop {
            let n = stream.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0);
            request.extend_from_slice(&buffer[..n]);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                return request;
            }
            assert!(request.len() < 32768);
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
async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected extra request"
    );
}
async fn scripted(replies: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
    let (listener, url) = bind().await;
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let mut stream = accept(&listener).await;
            requests.push(read_request(&mut stream).await);
            stream.write_all(&reply).await.unwrap();
        }
        quiet(&listener).await;
        requests
    });
    (url, server)
}
async fn finish(server: tokio::task::JoinHandle<Vec<Vec<u8>>>) -> Vec<Vec<u8>> {
    timeout(WATCHDOG, server)
        .await
        .expect("server watchdog")
        .unwrap()
}
fn check_request(bytes: &[u8], method: &str, suffix: &str) {
    let text = std::str::from_utf8(bytes).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(body.is_empty());
    let mut lines = head.lines();
    assert_eq!(
        lines.next().unwrap(),
        format!("{method} {PATH}{suffix} HTTP/1.1")
    );
    let headers: Vec<_> = lines.map(str::to_ascii_lowercase).collect();
    for expected in [
        format!("authorization: bearer {KEY}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert_eq!(
            headers.iter().filter(|h| **h == expected).count(),
            1,
            "{expected}"
        );
    }
    assert!(!headers.iter().any(|h| h.starts_with("transfer-encoding:")
        || h.starts_with("content-type:")
        || h.starts_with("idempotency-key:")
        || (h.starts_with("content-length:") && h != "content-length: 0")));
}
fn assert_redacted(error: &Error, extra: &[&str]) {
    for text in [error.to_string(), format!("{error:?}")] {
        for secret in [KEY, ID, "body-secret", "location-secret"]
            .into_iter()
            .chain(extra.iter().copied())
        {
            assert!(!text.contains(secret), "error exposed a secret");
        }
    }
}

#[tokio::test]
async fn snapshot_full_original_id_trace_for_both_mutations() {
    for (initial, action) in [("paused", "/resume"), ("stopped", "/start")] {
        let (url, server) = scripted(vec![
            detail(initial),
            response(202, "Content-Type: application/json\r\n", b"{}"),
            detail("running"),
        ])
        .await;
        let result = timeout(WATCHDOG, client(&url).start_sandbox(ID, options()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.id, ID);
        assert_eq!(result.status, "running");
        assert_eq!(result.state, SandboxState::Started);
        assert_eq!(result.extra.get("extra"), Some(&json!("detail-marker")));
        let requests = finish(server).await;
        check_request(&requests[0], "GET", "");
        check_request(&requests[1], "POST", action);
        check_request(&requests[2], "GET", "");
    }
}

#[tokio::test]
async fn status_first_no_redirect_no_retry_or_post_fallback() {
    let (destination, target) = bind().await;
    for post in [false, true] {
        for status in [302, 307, 404, 409, 429, 500] {
            let headers = format!("Location: {target}/location-secret\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n");
            let bad = response(status, &headers, b"{body-secret");
            let replies = if post {
                vec![detail("paused"), bad]
            } else {
                vec![bad]
            };
            let (url, server) = scripted(replies).await;
            let error = timeout(WATCHDOG, client(&url).start_sandbox(ID, options()))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error, Error::HttpStatus { status });
            assert_redacted(&error, &[&url, &target]);
            let requests = finish(server).await;
            check_request(&requests[0], "GET", "");
            if post {
                check_request(&requests[1], "POST", "/resume");
            }
        }
    }
    quiet(&destination).await;
}

#[tokio::test]
async fn initial_get_invalid_media_json_and_fields_stop_without_mutation() {
    let valid = serde_json::to_vec(&detail_value("paused")).unwrap();
    let mut missing = detail_value("paused");
    missing.as_object_mut().unwrap().remove("name");
    let mut malformed = detail_value("paused");
    malformed["memory_mib"] = json!("body-secret");
    for (headers, body) in [
        ("", valid.clone()),
        ("Content-Type: text/plain\r\n", valid),
        (
            "Content-Type: application/json\r\n",
            b"{body-secret".to_vec(),
        ),
        (
            "Content-Type: application/json\r\n",
            serde_json::to_vec(&missing).unwrap(),
        ),
        (
            "Content-Type: application/json\r\n",
            serde_json::to_vec(&malformed).unwrap(),
        ),
        (
            "Content-Type: application/json\r\n",
            br#"{"id":"x","id":"x"}"#.to_vec(),
        ),
    ] {
        let (url, server) = scripted(vec![response(200, headers, &body)]).await;
        let error = timeout(WATCHDOG, client(&url).start_sandbox(ID, options()))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, Error::InvalidResponse);
        assert_redacted(&error, &[&url]);
        check_request(&finish(server).await[0], "GET", "");
    }
}

#[tokio::test]
async fn acknowledgement_media_encoding_and_failure_are_inherited() {
    for (headers, body, expected) in [
        ("Content-Type: application/json\r\n", b"{}".as_slice(), None),
        (
            "Content-Type: Application/Problem+JSON; charset=utf-8\r\n",
            b"null".as_slice(),
            None,
        ),
        (
            "Content-Type: text/plain\r\n",
            b"{body-secret".as_slice(),
            None,
        ),
        ("", b"body-secret".as_slice(), None),
        (
            "Content-Type: application/json\r\n",
            b"".as_slice(),
            Some(Error::InvalidResponse),
        ),
        (
            "Content-Type: application/problem+json\r\n",
            b"{body-secret".as_slice(),
            Some(Error::InvalidResponse),
        ),
        (
            "Content-Type: application/json\r\n",
            br#"{"x":1,"x":2}"#.as_slice(),
            Some(Error::InvalidResponse),
        ),
        (
            "Content-Encoding: gzip\r\n",
            b"body-secret".as_slice(),
            Some(Error::InvalidResponse),
        ),
        (
            "Content-Encoding: identity, gzip\r\n",
            b"body-secret".as_slice(),
            Some(Error::InvalidResponse),
        ),
        (
            "Content-Encoding: IdEnTiTy\r\n",
            b"body-secret".as_slice(),
            None,
        ),
    ] {
        for (initial, action) in [("paused", "/resume"), ("stopped", "/start")] {
            let mut replies = vec![detail(initial), response(200, headers, body)];
            if expected.is_none() {
                replies.push(detail("running"));
            }
            let (url, server) = scripted(replies).await;
            let result = timeout(WATCHDOG, client(&url).start_sandbox(ID, options()))
                .await
                .unwrap();
            match &expected {
                Some(error) => {
                    assert_eq!(result.unwrap_err(), *error);
                    assert_redacted(error, &[&url]);
                }
                None => assert_eq!(result.unwrap().state, SandboxState::Started),
            }
            let requests = finish(server).await;
            check_request(&requests[0], "GET", "");
            check_request(&requests[1], "POST", action);
            if expected.is_none() {
                check_request(&requests[2], "GET", "");
            }
        }
    }
}

// Limit is injected only into the real client transport; chunks cross the TCP
// boundary one at a time and each is acknowledged by the existing read observer.
#[tokio::test]
async fn actual_streamed_cap_and_misleading_length_on_get_and_post() {
    const CAP: usize = 512;
    for post in [false, true] {
        for delta in [-1isize, 0, 1] {
            for misleading in [false, true] {
                let mut value = detail_value(if post { "paused" } else { "running" });
                value["padding"] = json!("");
                let base = serde_json::to_vec(&value).unwrap().len();
                let size = CAP.checked_add_signed(delta).unwrap();
                value["padding"] = json!("x".repeat(size - base));
                let body = serde_json::to_vec(&value).unwrap();
                assert_eq!(body.len(), size);
                let first = detail("paused");
                let first_body_len = first.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                let first_body_len = first.len() - first_body_len - 4;
                let (listener, url) = bind().await;
                let (advance_tx, mut advance_rx) = tokio::sync::mpsc::channel::<()>(1);
                let server = tokio::spawn(async move {
                    if post {
                        let mut stream = accept(&listener).await;
                        check_request(&read_request(&mut stream).await, "GET", "");
                        stream.write_all(&first).await.unwrap();
                    }
                    let mut stream = accept(&listener).await;
                    check_request(
                        &read_request(&mut stream).await,
                        if post { "POST" } else { "GET" },
                        if post { "/resume" } else { "" },
                    );
                    let length = if misleading {
                        "Content-Length: 1\r\n"
                    } else {
                        ""
                    };
                    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    for chunk in body.chunks(200) {
                        stream
                            .write_all(format!("{:X}\r\n", chunk.len()).as_bytes())
                            .await
                            .unwrap();
                        stream.write_all(chunk).await.unwrap();
                        stream.write_all(b"\r\n").await.unwrap();
                        timeout(WATCHDOG, advance_rx.recv()).await.unwrap().unwrap();
                    }
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                    if post && delta <= 0 {
                        let mut stream = accept(&listener).await;
                        check_request(&read_request(&mut stream).await, "GET", "");
                        stream.write_all(&detail("running")).await.unwrap();
                    }
                    quiet(&listener).await;
                });
                let (observe_tx, mut observe_rx) = tokio::sync::mpsc::unbounded_channel();
                let mut client =
                    DaytonaClient::build(config(&url), Duration::from_secs(2), CAP).unwrap();
                client.test_body_chunk_observer = Some(observe_tx);
                let operation =
                    tokio::spawn(async move { client.start_sandbox(ID, options()).await });
                if post {
                    let mut seen = 0;
                    while seen < first_body_len {
                        seen += timeout(WATCHDOG, observe_rx.recv()).await.unwrap().unwrap();
                    }
                    assert_eq!(seen, first_body_len);
                }
                for expected in [200, 200, size - 400] {
                    let mut seen = 0;
                    while seen < expected {
                        seen += timeout(WATCHDOG, observe_rx.recv()).await.unwrap().unwrap();
                    }
                    assert_eq!(seen, expected);
                    advance_tx.send(()).await.unwrap();
                }
                let result = timeout(WATCHDOG, operation).await.unwrap().unwrap();
                if delta > 0 {
                    assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
                } else {
                    assert_eq!(result.unwrap().state, SandboxState::Started);
                }
                timeout(WATCHDOG, server).await.unwrap().unwrap();
            }
        }
    }
}

#[tokio::test]
async fn inherited_raw_and_get_behavior_remains_separate() {
    // Raw start/resume do not do a GET and get_sandbox does not enforce the
    // orchestration's exact identity rule.
    for action in ["start", "resume"] {
        let (url, server) = scripted(vec![response(204, "", b"")]).await;
        let c = client(&url);
        let result = if action == "start" {
            c.request_sandbox_start(ID).await
        } else {
            c.request_sandbox_resume(ID).await
        };
        assert_eq!(result, Ok(()));
        check_request(&finish(server).await[0], "POST", &format!("/{action}"));
    }
    let mut alias = detail_value("running");
    alias["id"] = json!("different-id");
    let body = serde_json::to_vec(&alias).unwrap();
    let (url, server) = scripted(vec![response(
        200,
        "Content-Type: application/json\r\n",
        &body,
    )])
    .await;
    assert_eq!(
        client(&url).get_sandbox(ID).await.unwrap().id,
        "different-id"
    );
    check_request(&finish(server).await[0], "GET", "");
    let (url, server) = scripted(vec![response(
        200,
        "Content-Type: application/json\r\n",
        &body,
    )])
    .await;
    let error = client(&url).start_sandbox(ID, options()).await.unwrap_err();
    assert_eq!(error, Error::InvalidResponse);
    assert_redacted(&error, &["different-id", &url]);
    check_request(&finish(server).await[0], "GET", "");
}

#[tokio::test]
async fn broken_connections_on_initial_get_and_post_are_not_replayed() {
    for post in [false, true] {
        for partial in [false, true] {
            let (listener, url) = bind().await;
            let server = tokio::spawn(async move {
                if post {
                    let mut stream = accept(&listener).await;
                    check_request(&read_request(&mut stream).await, "GET", "");
                    stream.write_all(&detail("stopped")).await.unwrap();
                }
                let mut stream = accept(&listener).await;
                check_request(
                    &read_request(&mut stream).await,
                    if post { "POST" } else { "GET" },
                    if post { "/start" } else { "" },
                );
                if partial {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\nConnection: close\r\n\r\nbody-secret").await.unwrap();
                }
                drop(stream);
                quiet(&listener).await;
            });
            let error = timeout(WATCHDOG, client(&url).start_sandbox(ID, options()))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error, Error::Transport);
            assert_redacted(&error, &[&url]);
            timeout(WATCHDOG, server).await.unwrap().unwrap();
        }
    }
}

#[tokio::test]
async fn get_inherits_json_suffix_and_does_not_add_post_encoding_rule() {
    let body = serde_json::to_vec(&detail_value("running")).unwrap();
    for headers in [
        "Content-Type: application/problem+json\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
    ] {
        let (url, server) = scripted(vec![response(200, headers, &body)]).await;
        let result = timeout(WATCHDOG, client(&url).start_sandbox(ID, options()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.id, ID);
        assert_eq!(result.state, SandboxState::Started);
        check_request(&finish(server).await[0], "GET", "");
    }
}
