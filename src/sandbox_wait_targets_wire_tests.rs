use super::*;
use crate::DaytonaConfig;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(350);
const KEY: &str = "synthetic-wire-key-secret";
const ID: &str = "a/b ?雪";

fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(url.into()),
    }
}

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(6),
        poll_interval: Duration::from_millis(200),
    }
}

fn detail(id: &str, status: &str) -> Value {
    json!({"id":id,"name":"wire-name","status":status,"class":"wire-class",
        "region_id":"wire-region","cpu":1.5,"cores_max":2.25,"memory_mib":1024,
        "disk_mib":42,"port_map":[{"host_port":1234,"vm_port":80,"proto":"tcp",
        "port-extra":"value"}],"extra-field":{"nested":true}})
}

fn response(status: u16, media: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} fixture\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn detail_response(id: &str, status: &str) -> Vec<u8> {
    response(
        200,
        "application/json",
        &serde_json::to_vec(&detail(id, status)).unwrap(),
    )
}

async fn bind() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WATCHDOG, listener.accept())
        .await
        .expect("accept watchdog")
        .unwrap()
        .0
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    timeout(WATCHDOG, async {
        let mut bytes = Vec::new();
        let mut buf = [0; 2048];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
            if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                return bytes;
            }
        }
    })
    .await
    .expect("request watchdog")
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected follow-up connection"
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

async fn join<T>(task: tokio::task::JoinHandle<T>) -> T {
    timeout(WATCHDOG, task)
        .await
        .expect("server watchdog")
        .unwrap()
}

fn assert_redacted(error: &Error, url: &str) {
    for rendered in [format!("{error:?}"), error.to_string()] {
        for secret in [KEY, ID, url, "wire-body-secret", "wire-status-secret"] {
            assert!(!rendered.contains(secret));
        }
    }
}

#[tokio::test]
async fn original_identity_prefix_headers_and_exact_fresh_result() {
    let (url, server) = scripted(vec![
        detail_response("intermediate-alias-secret", "queued"),
        detail_response("final-alias-secret", "running"),
    ])
    .await;
    let client = DaytonaClient::new(config(&format!("{url}/prefix"))).unwrap();
    let result = client
        .wait_sandbox_until(ID, &[SandboxWaitTarget::Started], options())
        .await
        .unwrap();
    assert_eq!(result.id, "final-alias-secret");
    assert_eq!(result.name, "wire-name");
    assert_eq!(result.status, "running");
    assert_eq!(result.state, SandboxState::Started);
    assert_eq!(result.class, "wire-class");
    assert_eq!(result.region_id, "wire-region");
    assert_eq!(result.cpu, 1.5);
    assert_eq!(result.cores_max, 2.25);
    assert_eq!(result.memory_mib, 1024);
    assert_eq!(result.disk_mib, 42);
    assert_eq!(result.port_map.len(), 1);
    assert_eq!(result.port_map[0].host_port, 1234);
    assert_eq!(result.port_map[0].vm_port, 80);
    assert_eq!(result.port_map[0].proto, "tcp");
    assert_eq!(result.port_map[0].extra["port-extra"], json!("value"));
    assert_eq!(result.extra["extra-field"], json!({"nested":true}));
    let requests = join(server).await;
    assert_eq!(requests.len(), 2);
    for request in requests {
        let request = String::from_utf8(request).unwrap();
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        assert!(body.is_empty());
        let mut lines = head.lines();
        assert_eq!(
            lines.next().unwrap(),
            "GET /prefix/sandboxes/a%2Fb%20%3F%E9%9B%AA HTTP/1.1"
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
                headers.iter().filter(|header| **header == expected).count(),
                1
            );
        }
        assert!(!headers
            .iter()
            .any(|header| header.starts_with("transfer-encoding:")));
        assert!(!headers
            .iter()
            .any(|header| header.starts_with("content-length:") && header != "content-length: 0"));
    }
}

#[tokio::test]
async fn status_and_invalid_responses_propagate_without_retry_or_secrets() {
    let mut cases = Vec::new();
    for status in [404, 400, 401, 403, 408, 409, 429, 500, 503] {
        cases.push((
            response(status, "text/plain", b"wire-body-secret"),
            Error::HttpStatus { status },
        ));
    }
    cases.push((
        response(
            200,
            "text/plain",
            &serde_json::to_vec(&detail("x", "running")).unwrap(),
        ),
        Error::InvalidResponse,
    ));
    cases.push((
        response(200, "application/json", b"wire-body-secret"),
        Error::InvalidResponse,
    ));
    cases.push((
        response(200, "application/json", br#"{}"#),
        Error::InvalidResponse,
    ));
    let mut bad_status = detail("id", "running");
    bad_status["status"] = json!(17);
    cases.push((
        response(
            200,
            "application/json",
            &serde_json::to_vec(&bad_status).unwrap(),
        ),
        Error::InvalidResponse,
    ));
    let mut bad_port = detail("id", "wire-status-secret");
    bad_port["port_map"][0]["host_port"] = json!(65536);
    cases.push((
        response(
            200,
            "application/json",
            &serde_json::to_vec(&bad_port).unwrap(),
        ),
        Error::InvalidResponse,
    ));
    cases.push((b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{".to_vec(), Error::Transport));
    for (reply, expected) in cases {
        let (url, server) = scripted(vec![reply]).await;
        let client = DaytonaClient::new(config(&url)).unwrap();
        let error = client
            .wait_sandbox_until(ID, &[SandboxWaitTarget::Destroyed], options())
            .await
            .unwrap_err();
        assert_eq!(error, expected);
        assert_redacted(&error, &url);
        assert_eq!(join(server).await.len(), 1);
    }
}

#[tokio::test]
async fn streamed_body_cap_is_inherited_and_status_precedes_body_validation() {
    let body = serde_json::to_vec(&detail("wire-body-secret", "running")).unwrap();
    let limit = body.len() - 1;
    let mut reply = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for chunk in body.chunks(19) {
        reply.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        reply.extend_from_slice(chunk);
        reply.extend_from_slice(b"\r\n");
    }
    reply.extend_from_slice(b"0\r\n\r\n");
    let (url, server) = scripted(vec![reply.clone()]).await;
    let client = DaytonaClient::build(config(&url), Duration::from_secs(5), body.len()).unwrap();
    let result = client
        .wait_sandbox_until(ID, &[SandboxWaitTarget::Started], options())
        .await
        .unwrap();
    assert_eq!(result.id, "wire-body-secret");
    assert_eq!(join(server).await.len(), 1);

    let (url, server) = scripted(vec![reply]).await;
    let client = DaytonaClient::build(config(&url), Duration::from_secs(5), limit).unwrap();
    let error = client
        .wait_sandbox_until(ID, &[SandboxWaitTarget::Started], options())
        .await
        .unwrap_err();
    assert_eq!(error, Error::ResponseTooLarge);
    assert_redacted(&error, &url);
    assert_eq!(join(server).await.len(), 1);

    let (url, server) = scripted(vec![response(404, "text/plain", &[b'x'; 512])]).await;
    let client = DaytonaClient::build(config(&url), Duration::from_secs(5), 1).unwrap();
    assert_eq!(
        client
            .wait_sandbox_until(ID, &[SandboxWaitTarget::Destroyed], options())
            .await
            .unwrap_err(),
        Error::HttpStatus { status: 404 }
    );
    assert_eq!(join(server).await.len(), 1);
}

#[tokio::test]
async fn redirect_does_not_forward_credentials_or_follow_location() {
    let (destination, destination_url) = bind().await;
    let reply = format!("HTTP/1.1 302 Found\r\nLocation: {destination_url}/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes();
    let (url, server) = scripted(vec![reply]).await;
    let client = DaytonaClient::new(config(&url)).unwrap();
    let error = client
        .wait_sandbox_until(ID, &[SandboxWaitTarget::Started], options())
        .await
        .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 302 });
    assert_redacted(&error, &url);
    quiet(&destination).await;
    assert_eq!(join(server).await.len(), 1);
}

#[tokio::test]
async fn network_failure_is_not_retried() {
    let (listener, url) = bind().await;
    let server = tokio::spawn(async move {
        let mut stream = accept(&listener).await;
        let request = read_request(&mut stream).await;
        drop(stream);
        quiet(&listener).await;
        request
    });
    let client = DaytonaClient::new(config(&url)).unwrap();
    let error = client
        .wait_sandbox_until(ID, &[SandboxWaitTarget::Started], options())
        .await
        .unwrap_err();
    assert_eq!(error, Error::Transport);
    assert_redacted(&error, &url);
    let request = join(server).await;
    assert!(request.starts_with(b"GET /sandboxes/"));
}

#[tokio::test]
async fn independent_request_timeout_is_not_converted_into_wait_timeout() {
    let (listener, url) = bind().await;
    let (seen_tx, seen_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let mut stream = accept(&listener).await;
        read_request(&mut stream).await;
        seen_tx.send(()).unwrap();
        let _ = release_rx.await;
        drop(stream);
        quiet(&listener).await;
    });
    let client =
        DaytonaClient::build(config(&url), Duration::from_secs(1), crate::MAX_BODY).unwrap();
    let waiter = async {
        client
            .wait_sandbox_until(ID, &[SandboxWaitTarget::Started], options())
            .await
    };
    let (result, seen) = tokio::join!(waiter, seen_rx);
    seen.unwrap();
    let error = result.unwrap_err();
    assert_eq!(error, Error::Timeout);
    assert_redacted(&error, &url);
    release_tx.send(()).unwrap();
    join(server).await;
}
