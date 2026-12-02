use crate::{DaytonaClient, DaytonaConfig, SandboxBoundToolbox, ShellSessionIdentity};
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);
const PLATFORM_KEY: &str = "synthetic-platform-key";
const ID: &str = " 雪😀/%2F% ?# ";

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let length = header(head, "content-length")
                .unwrap_or("0")
                .parse::<usize>()
                .unwrap();
            if bytes.len() >= end + 4 + length {
                return String::from_utf8(bytes).unwrap();
            }
        }
    }
}

async fn reply(stream: &mut TcpStream, status: &str, body: &str) {
    let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WATCH, stream.write_all(response.as_bytes()))
        .await
        .unwrap()
        .unwrap();
}

async fn prepare(bearer: &'static str) -> (SandboxBoundToolbox, TcpListener, TcpListener) {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", platform.local_addr().unwrap());
    let endpoint = format!("http://{}/wire-prefix", toolbox.local_addr().unwrap());
    let server = tokio::spawn(async move {
        for step in 0..2 {
            let (mut stream, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
            let req = request(&mut stream).await;
            let (head, body) = req.split_once("\r\n\r\n").unwrap();
            assert_eq!(
                header(head, "authorization"),
                Some("Bearer synthetic-platform-key")
            );
            let document = if step == 0 {
                assert_eq!(
                    head.lines().next(),
                    Some("GET /sandboxes/box%2Fone HTTP/1.1")
                );
                assert!(body.is_empty());
                json!({"id":"box/one", "name":"name", "status":"started", "class":"class", "region_id":"", "cpu":1, "cores_max":2, "memory_mib":3, "disk_mib":4, "port_map":[], "toolbox_proxy_url":endpoint})
            } else {
                assert_eq!(
                    head.lines().next(),
                    Some("POST /sandboxes/box%2Fone/access-token HTTP/1.1")
                );
                assert_eq!(body, r#"{"operations":["toolbox:exec"],"ports":[]}"#);
                json!({"access_token":bearer, "token_type":"Bearer", "expires_at":"2030-01-01T00:00:00Z", "operations":["toolbox:exec"], "ports":[]})
            };
            reply(&mut stream, "200 OK", &document.to_string()).await;
        }
        platform
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(PLATFORM_KEY.into()),
        api_url: Some(api_url),
    })
    .unwrap();
    let wrapper = timeout(WATCH, client.prepare_sandbox_bound_toolbox("box/one"))
        .await
        .unwrap()
        .unwrap();
    let platform = timeout(WATCH, server).await.unwrap().unwrap();
    (wrapper, platform, toolbox)
}

async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

async fn serve_delete(listener: &TcpListener) -> String {
    let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
    let req = request(&mut stream).await;
    reply(&mut stream, "204 No Content", "").await;
    req
}

fn check_delete(req: &str, expected_bearer: &str, other_bearer: &str) {
    let (head, body) = req.split_once("\r\n\r\n").unwrap();
    assert_eq!(head.lines().next(), Some("DELETE /wire-prefix/box%2Fone/processes/%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20 HTTP/1.1"));
    for (name, expected) in [
        ("authorization", expected_bearer),
        ("accept", "application/json"),
        ("accept-encoding", "identity"),
        ("x-daytona-source", "sdk-rust"),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(header(head, name), Some(expected));
    }
    assert!(header(head, "content-type").is_none());
    assert!(header(head, "transfer-encoding").is_none());
    assert_eq!(header(head, "content-length").unwrap_or("0"), "0");
    assert!(body.is_empty());
    assert!(!req.contains(PLATFORM_KEY));
    assert!(!req.contains(other_bearer));
}

#[tokio::test]
async fn serialized_reconnect_uses_destination_toolbox_without_implicit_traffic() {
    let (first, platform_a, toolbox_a) = prepare("synthetic-bearer-a").await;
    let (second, platform_b, toolbox_b) = prepare("synthetic-bearer-b").await;
    {
        let original = first.toolbox().connect_shell_session(ID).unwrap();
        let identity = first.shell_session_identity(&original).unwrap();
        let bytes = identity.to_json().unwrap();
        // The reconnected handles must not borrow the decoded identity.
        let (a, b) = {
            let decoded = ShellSessionIdentity::from_json(&bytes).unwrap();
            (
                first.reconnect_shell_session(&decoded).unwrap(),
                second.reconnect_shell_session(&decoded).unwrap(),
            )
        };
        assert_eq!(a.expose_id(), ID);
        assert_eq!(b.expose_id(), ID);
        tokio::join!(
            quiet(&platform_a),
            quiet(&platform_b),
            quiet(&toolbox_a),
            quiet(&toolbox_b)
        );

        let (result_a, result_b, req_a, req_b) = tokio::join!(
            a.request_delete(),
            b.request_delete(),
            serve_delete(&toolbox_a),
            serve_delete(&toolbox_b),
        );
        result_a.unwrap();
        result_b.unwrap();
        check_delete(&req_a, "Bearer synthetic-bearer-a", "synthetic-bearer-b");
        check_delete(&req_b, "Bearer synthetic-bearer-b", "synthetic-bearer-a");
    }
    // Both handles and the original have been dropped; no cleanup is sent.
    drop(first);
    drop(second);
    tokio::join!(
        quiet(&platform_a),
        quiet(&platform_b),
        quiet(&toolbox_a),
        quiet(&toolbox_b)
    );
}
