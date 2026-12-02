use super::*;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(60);
const ID: &str = "Id marker/雪 space";
const KEY: &str = "platform-key-marker";
const TOKEN: &str = "issued-token-marker";
const MARKER: &str = "response-marker";

fn config(base: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(base.into()),
    }
}

fn detail(id: &str, endpoint: &str) -> Value {
    json!({"id":id,"name":"name","status":"future-state","class":"class","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint,"extra":MARKER})
}

fn token() -> Value {
    json!({"access_token":TOKEN,"token_type":"Bearer","expires_at":"2030-02-28T12:34:56+01:00","operations":["toolbox:exec"],"ports":[],"extra":MARKER})
}

fn response(status: u16, body: &[u8]) -> Vec<u8> {
    let mut result = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    result.extend_from_slice(body);
    result
}

fn json_response(value: &Value) -> Vec<u8> {
    response(200, value.to_string().as_bytes())
}

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        request.extend_from_slice(&buf[..n]);
        if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&request[..end]).unwrap();
            let size = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find_map(|(name, value)| {
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if request.len() >= end + 4 + size {
                return request;
            }
        }
    }
}

async fn scripted(
    replies: Vec<Vec<u8>>,
) -> (String, tokio::task::JoinHandle<(TcpListener, Vec<Vec<u8>>)>) {
    let (listener, base) = listener().await;
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut stream, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
            requests.push(timeout(WATCHDOG, read_request(&mut stream)).await.unwrap());
            stream.write_all(&reply).await.unwrap();
        }
        (listener, requests)
    });
    (base, task)
}

async fn assert_quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

fn assert_redacted(text: &str, endpoint: &str) {
    for sensitive in [ID, KEY, TOKEN, MARKER, endpoint, "private-endpoint-marker"] {
        assert!(
            !text.contains(sensitive),
            "sensitive data in formatted output"
        );
    }
}

#[tokio::test]
async fn preparation_preserves_exact_id_and_material_and_only_mints_once() {
    let (toolbox_listener, toolbox_url) = listener().await;
    let endpoint = format!("{toolbox_url}/private-endpoint-marker/{{sandbox_id}}/toolbox");
    let (base, task) = scripted(vec![
        json_response(&detail(ID, &endpoint)),
        json_response(&token()),
    ])
    .await;
    let client = DaytonaClient::new(config(&format!("{base}/prefix/"))).unwrap();
    let bound = timeout(WATCHDOG, client.prepare_sandbox_bound_toolbox(ID))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bound.expose_sandbox_id(), ID);
    assert_eq!(
        bound.toolbox().endpoint(),
        format!("{toolbox_url}/private-endpoint-marker/Id%20marker%2F%E9%9B%AA%20space/toolbox")
    );
    assert_eq!(bound.toolbox().expose_access_token(), TOKEN);
    assert_eq!(bound.toolbox().expires_at(), "2030-02-28T12:34:56+01:00");
    assert_redacted(&format!("{bound:?}"), &toolbox_url);
    let (platform_listener, requests) = timeout(WATCHDOG, task).await.unwrap().unwrap();
    assert_eq!(requests.len(), 2);
    let get = std::str::from_utf8(&requests[0]).unwrap();
    let post = std::str::from_utf8(&requests[1]).unwrap();
    assert!(get.starts_with("GET /prefix/sandboxes/Id%20marker%2F%E9%9B%AA%20space HTTP/1.1\r\n"));
    assert!(post.starts_with(
        "POST /prefix/sandboxes/Id%20marker%2F%E9%9B%AA%20space/access-token HTTP/1.1\r\n"
    ));
    for request in [get, post] {
        let lower = request.to_ascii_lowercase();
        for line in [
            format!("authorization: bearer {KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.lines().any(|actual| actual == line));
        }
        assert!(!lower.contains("idempotency"));
    }
    assert!(post
        .to_ascii_lowercase()
        .lines()
        .any(|line| line == "content-type: application/json"));
    assert_eq!(
        serde_json::from_str::<Value>(post.split_once("\r\n\r\n").unwrap().1).unwrap(),
        json!({"operations":["toolbox:exec"],"ports":[]})
    );
    assert_quiet(&platform_listener).await;
    assert_quiet(&toolbox_listener).await;
}

#[tokio::test]
async fn invalid_ids_do_not_connect() {
    let (platform, base) = listener().await;
    let (toolbox, _) = listener().await;
    let client = DaytonaClient::new(config(&base)).unwrap();
    for id in ["", " \u{1c}", ".", ".."] {
        let error = timeout(WATCHDOG, client.prepare_sandbox_bound_toolbox(id))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, Error::InvalidSandboxId);
        assert_redacted(&format!("{error:?} {error}"), &base);
    }
    assert_quiet(&platform).await;
    assert_quiet(&toolbox).await;
}

#[tokio::test]
async fn mismatched_ids_and_invalid_endpoints_stop_before_mint() {
    let (toolbox, toolbox_url) = listener().await;
    for document in [
        detail("id marker/雪 space", &toolbox_url),
        detail("different-id", &toolbox_url),
        detail(ID, "http://invalid.example/?private-endpoint-marker"),
    ] {
        let (base, task) = scripted(vec![json_response(&document)]).await;
        let client = DaytonaClient::new(config(&base)).unwrap();
        let error = timeout(WATCHDOG, client.prepare_sandbox_bound_toolbox(ID))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, Error::InvalidResponse);
        assert_redacted(&format!("{error:?} {error}"), &toolbox_url);
        let (platform, requests) = timeout(WATCHDOG, task).await.unwrap().unwrap();
        assert_eq!(requests.len(), 1);
        assert_quiet(&platform).await;
    }
    assert_quiet(&toolbox).await;
}

#[tokio::test]
async fn inherited_status_and_strict_mint_errors_are_redacted() {
    let (toolbox, toolbox_url) = listener().await;
    let endpoint = format!("{toolbox_url}/private-endpoint-marker");
    let cases = [
        (
            vec![response(403, MARKER.as_bytes())],
            Error::HttpStatus { status: 403 },
        ),
        (
            vec![
                json_response(&detail(ID, &endpoint)),
                response(429, MARKER.as_bytes()),
            ],
            Error::HttpStatus { status: 429 },
        ),
        (
            vec![
                json_response(&detail(ID, &endpoint)),
                response(
                    200,
                    br#"{"access_token":"issued-token-marker","access_token":"response-marker"}"#,
                ),
            ],
            Error::InvalidResponse,
        ),
        (
            vec![
                json_response(&detail(ID, &endpoint)),
                response(200, &vec![b' '; 65_537]),
            ],
            Error::ResponseTooLarge,
        ),
    ];
    for (responses, expected) in cases {
        let (base, task) = scripted(responses).await;
        let client = DaytonaClient::new(config(&base)).unwrap();
        let error = timeout(WATCHDOG, client.prepare_sandbox_bound_toolbox(ID))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, expected);
        assert_redacted(&format!("{error:?} {error}"), &toolbox_url);
        let (platform, _) = timeout(WATCHDOG, task).await.unwrap().unwrap();
        assert_quiet(&platform).await;
    }
    assert_quiet(&toolbox).await;
}
