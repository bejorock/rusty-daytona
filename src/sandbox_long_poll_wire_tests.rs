use crate::{DaytonaClient, DaytonaConfig, Error, SandboxWaitTarget, WaitSandboxOptions};
use serde_json::json;
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(8);
const QUIET: Duration = Duration::from_millis(300);
const KEY: &str = "synthetic-long-poll-wire-secret";
const ID: &str = "a/b ?雪";
const PATH: &str = "/prefix/sandboxes/a%2Fb%20%3F%E9%9B%AA";

fn client(url: &str) -> DaytonaClient {
    DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(format!("{url}/prefix")),
    })
    .unwrap()
}

fn options() -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: Duration::from_secs(60),
        poll_interval: Duration::from_millis(200),
    }
}

fn detail_response(id: &str, status: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&json!({
        "id": id, "name": "wire-name", "status": status,
        "class": "wire-class", "region_id": "wire-region",
        "cpu": 1.5, "cores_max": 2.25, "memory_mib": 1024,
        "disk_mib": 42, "port_map": [], "extra": "wire-extra"
    }))
    .unwrap();
    let mut reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    reply.extend_from_slice(&body);
    reply
}

async fn bind() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    timeout(WATCHDOG, async {
        let mut request = Vec::new();
        let mut buf = [0; 2048];
        loop {
            let size = stream.read(&mut buf).await.unwrap();
            assert_ne!(size, 0, "request ended before headers");
            request.extend_from_slice(&buf[..size]);
            if request.windows(4).any(|part| part == b"\r\n\r\n") {
                return request;
            }
            assert!(request.len() < 32 * 1024, "request headers too large");
        }
    })
    .await
    .expect("request watchdog")
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected connection"
    );
}

async fn scripted(replies: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
    let (listener, url) = bind().await;
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut stream, _) = timeout(WATCHDOG, listener.accept())
                .await
                .expect("accept watchdog")
                .unwrap();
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

// Check raw request path, bodylessness, and header multiplicity separately from
// decoding the query. No query order is assumed, and duplicate keys are rejected.
fn check_request(request: &[u8], expected_query: Option<(&str, &str, u64)>) {
    let text = std::str::from_utf8(request).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(body.is_empty(), "unexpected request body");
    let mut lines = head.lines();
    let request_line = lines.next().unwrap();
    let mut parts = request_line.split(' ');
    assert_eq!(parts.next(), Some("GET"));
    let target = parts.next().unwrap();
    assert_eq!(parts.next(), Some("HTTP/1.1"));
    assert_eq!(parts.next(), None);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    assert_eq!(path, PATH);
    let headers: Vec<_> = lines.map(str::to_ascii_lowercase).collect();
    for expected in [
        format!("authorization: bearer {KEY}"),
        "accept: application/json".to_owned(),
        "accept-encoding: identity".to_owned(),
        "x-daytona-source: sdk-rust".to_owned(),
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
        .any(|header| { header.starts_with("content-length:") && header != "content-length: 0" }));
    if let Some((key, value, hold)) = expected_query {
        let mut pairs = BTreeMap::new();
        for (name, parameter) in reqwest::Url::parse(&format!("http://127.0.0.1/?{query}"))
            .unwrap()
            .query_pairs()
        {
            assert!(pairs
                .insert(name.into_owned(), parameter.into_owned())
                .is_none());
        }
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs.get(key).map(String::as_str), Some(value));
        let integer = pairs.get("timeout_ms").unwrap();
        assert!(!integer.is_empty() && integer.bytes().all(|byte| byte.is_ascii_digit()));
        assert_eq!(integer.parse::<u64>().unwrap(), hold);
    } else {
        assert!(!target.contains('?'), "legacy read gained a query");
    }
}

#[tokio::test]
async fn nine_target_mappings_have_exact_query_and_inherited_wire_headers() {
    for (target, key, wire) in [
        (SandboxWaitTarget::Queued, "wait", "queued"),
        (SandboxWaitTarget::Starting, "wait", "booting"),
        (SandboxWaitTarget::Started, "wait", "running"),
        (SandboxWaitTarget::Pausing, "wait", "pausing"),
        (SandboxWaitTarget::Paused, "wait", "paused"),
        (SandboxWaitTarget::Stopping, "wait", "stopping"),
        (SandboxWaitTarget::Stopped, "wait", "stopped"),
        (SandboxWaitTarget::Destroying, "wait", "deleting"),
        (SandboxWaitTarget::Destroyed, "wait_exact", "deleted"),
    ] {
        let (url, server) = scripted(vec![detail_response("wire-alias", wire)]).await;
        let result = timeout(
            WATCHDOG,
            client(&url).wait_sandbox_long_poll(ID, target, options()),
        )
        .await
        .expect("wait watchdog")
        .unwrap();
        assert_eq!(result.id, "wire-alias");
        assert_eq!(result.status, wire);
        let requests = finish(server).await;
        assert_eq!(requests.len(), 1);
        check_request(&requests[0], Some((key, wire, 30_000)));
    }
}

#[tokio::test]
async fn alias_response_does_not_change_the_original_id_on_the_next_read() {
    let (url, server) = scripted(vec![
        detail_response("intermediate-alias", "queued"),
        detail_response("final-alias", "running"),
    ])
    .await;
    let result = timeout(
        WATCHDOG,
        client(&url).wait_sandbox_long_poll(ID, SandboxWaitTarget::Started, options()),
    )
    .await
    .expect("wait watchdog")
    .unwrap();
    assert_eq!(result.id, "final-alias");
    let requests = finish(server).await;
    assert_eq!(requests.len(), 2);
    for request in &requests {
        check_request(request, Some(("wait", "running", 30_000)));
    }
}

#[tokio::test]
async fn cross_origin_redirect_is_not_followed_and_never_receives_the_bearer() {
    let (destination, destination_url) = bind().await;
    let redirect = format!(
        "HTTP/1.1 302 Found\r\nLocation: {destination_url}/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    let (url, server) = scripted(vec![redirect]).await;
    let error = timeout(
        WATCHDOG,
        client(&url).wait_sandbox_long_poll(ID, SandboxWaitTarget::Started, options()),
    )
    .await
    .expect("wait watchdog")
    .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 302 });
    for output in [format!("{error:?}"), error.to_string()] {
        assert!(!output.contains(KEY));
        assert!(!output.contains(&destination_url));
    }
    quiet(&destination).await;
    let requests = finish(server).await;
    assert_eq!(requests.len(), 1);
    check_request(&requests[0], Some(("wait", "running", 30_000)));
}

#[tokio::test]
async fn legacy_get_and_waiters_remain_queryless() {
    let (url, server) = scripted(vec![
        detail_response("legacy-get", "running"),
        detail_response("legacy-started", "running"),
        detail_response("legacy-stopped", "stopped"),
        detail_response("legacy-paused", "paused"),
        detail_response("legacy-until", "running"),
    ])
    .await;
    let client = client(&url);
    timeout(WATCHDOG, async {
        assert_eq!(client.get_sandbox(ID).await.unwrap().id, "legacy-get");
        assert_eq!(
            client.wait_sandbox_started(ID, options()).await.unwrap().id,
            "legacy-started"
        );
        assert_eq!(
            client.wait_sandbox_stopped(ID, options()).await.unwrap().id,
            "legacy-stopped"
        );
        assert_eq!(
            client.wait_sandbox_paused(ID, options()).await.unwrap().id,
            "legacy-paused"
        );
        assert_eq!(
            client
                .wait_sandbox_until(ID, &[SandboxWaitTarget::Started], options())
                .await
                .unwrap()
                .id,
            "legacy-until"
        );
    })
    .await
    .expect("legacy reads watchdog");
    let requests = finish(server).await;
    assert_eq!(requests.len(), 5);
    for request in &requests {
        check_request(request, None);
    }
}
