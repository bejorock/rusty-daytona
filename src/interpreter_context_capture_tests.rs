use crate::{DaytonaClient, DaytonaConfig, Error, InterpreterContextIdentity, PreparedToolbox};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(150);
const SANDBOX: &str = "sandbox-secret /雪";
const CONTEXT: &str = " context-secret \"\\雪 ";
const LANGUAGE: &str = "language-secret 雪";

async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let n = timeout(WATCHDOG, socket.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buffer[..n]);
        if let Some(end) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if bytes.len() >= end + 4 + length {
                return bytes;
            }
        }
    }
}

async fn serve_one(listener: &TcpListener, value: Value) -> Vec<u8> {
    let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
    let request = read_request(&mut socket).await;
    let body = value.to_string();
    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
    socket.write_all(response.as_bytes()).await.unwrap();
    request
}

fn detail(endpoint: &str) -> Value {
    json!({"id":SANDBOX,"name":"name","status":"future","class":"class","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
}

fn token(value: &str) -> Value {
    json!({"access_token":value,"token_type":"Bearer","expires_at":"2030-02-28T12:34:56+01:00","operations":["toolbox:exec"],"ports":[]})
}

fn headers(request: &str, bearer: &str) {
    let lower = request.to_ascii_lowercase();
    for line in [
        format!("authorization: bearer {bearer}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.lines().any(|actual| actual == line));
    }
}

fn redacted(text: &str, endpoints: &[String]) {
    for marker in [
        SANDBOX,
        CONTEXT,
        LANGUAGE,
        "platform-secret",
        "token-one-secret",
        "token-two-secret",
        "endpoint-one-secret",
        "endpoint-two-secret",
    ] {
        assert!(!text.contains(marker));
    }
    for endpoint in endpoints {
        assert!(!text.contains(endpoint));
    }
}

#[tokio::test]
async fn capture_requires_exact_owner_and_reconnect_is_local() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox_one = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox_two = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let standalone_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}/prefix", platform.local_addr().unwrap());
    let endpoint_one = format!(
        "http://{}/endpoint-one-secret",
        toolbox_one.local_addr().unwrap()
    );
    let endpoint_two = format!(
        "http://{}/endpoint-two-secret",
        toolbox_two.local_addr().unwrap()
    );
    let endpoints = [endpoint_one.clone(), endpoint_two.clone()];
    let one_for_server = endpoint_one.clone();
    let two_for_server = endpoint_two.clone();
    let platform_task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for response in [
            detail(&one_for_server),
            token("token-one-secret"),
            detail(&two_for_server),
            token("token-two-secret"),
        ] {
            requests.push(serve_one(&platform, response).await);
        }
        (platform, requests)
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let (platform, toolbox_one) = {
        let one = client.prepare_sandbox_bound_toolbox(SANDBOX).await.unwrap();
        let two = client.prepare_sandbox_bound_toolbox(SANDBOX).await.unwrap();
        let (platform, requests) = platform_task.await.unwrap();
        for (index, bytes) in requests.iter().enumerate() {
            let request = std::str::from_utf8(bytes).unwrap();
            let route = "/prefix/sandboxes/sandbox-secret%20%2F%E9%9B%AA";
            let expected = if index % 2 == 0 {
                format!("GET {route} HTTP/1.1\r\n")
            } else {
                format!("POST {route}/access-token HTTP/1.1\r\n")
            };
            assert!(request.starts_with(&expected));
            headers(request, "platform-secret");
            if index % 2 == 1 {
                assert!(request
                    .to_ascii_lowercase()
                    .contains("content-type: application/json"));
                assert_eq!(
                    serde_json::from_str::<Value>(request.split_once("\r\n\r\n").unwrap().1)
                        .unwrap(),
                    json!({"operations":["toolbox:exec"],"ports":[]})
                );
            }
        }
        assert_ne!(one.toolbox().endpoint(), two.toolbox().endpoint());
        assert_ne!(
            one.toolbox().expose_access_token(),
            two.toolbox().expose_access_token()
        );
        assert_eq!(one.expose_sandbox_id(), SANDBOX);

        let toolbox_task = tokio::spawn(async move {
            let request = serve_one(&toolbox_one, json!({"id":CONTEXT,"kernel":LANGUAGE})).await;
            (toolbox_one, request)
        });
        let context = one
            .toolbox()
            .request_interpreter_context_create(LANGUAGE, Default::default())
            .await
            .unwrap();
        let (toolbox_one, create_request) = toolbox_task.await.unwrap();
        let create_request = std::str::from_utf8(&create_request).unwrap();
        assert!(create_request.starts_with(
            "POST /endpoint-one-secret/sandbox-secret%20%2F%E9%9B%AA/sessions HTTP/1.1\r\n"
        ));
        headers(create_request, "token-one-secret");
        assert_eq!(
            serde_json::from_str::<Value>(create_request.split_once("\r\n\r\n").unwrap().1)
                .unwrap(),
            json!({"kernel":LANGUAGE})
        );
        let identity = one.interpreter_context_identity(&context).unwrap();
        assert_eq!(identity.expose_sandbox_id(), SANDBOX);
        assert_eq!(identity.expose_context_id(), CONTEXT);
        assert_eq!(identity.expose_language(), LANGUAGE);
        let bytes = identity.to_json().unwrap();
        let expected = format!(
            "{{\"sandboxId\":{},\"contextId\":{},\"language\":{}}}",
            serde_json::to_string(SANDBOX).unwrap(),
            serde_json::to_string(CONTEXT).unwrap(),
            serde_json::to_string(LANGUAGE).unwrap()
        );
        assert_eq!(bytes, expected.as_bytes());
        let fields: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(fields.as_object().unwrap().len(), 3);
        assert!(fields.get("endpoint").is_none());
        assert!(fields.get("access_token").is_none());
        let decoded = InterpreterContextIdentity::from_json(&bytes).unwrap();
        assert_eq!(decoded.to_json().unwrap(), bytes);
        let wrong_owner = two.interpreter_context_identity(&context).unwrap_err();
        assert!(matches!(wrong_owner, Error::InvalidConfig));
        let rebound = two.reconnect_interpreter_context(&decoded).unwrap();
        assert_eq!(rebound.expose_id(), CONTEXT);
        assert_eq!(rebound.expose_language(), LANGUAGE);
        assert!(std::ptr::eq(rebound.toolbox, two.toolbox()));
        assert!(two.interpreter_context_identity(&rebound).is_ok());
        assert!(matches!(
            one.interpreter_context_identity(&rebound),
            Err(Error::InvalidConfig)
        ));
        let standalone = PreparedToolbox {
            endpoint: format!("http://{}", standalone_listener.local_addr().unwrap()),
            token: "standalone-secret".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        };
        let unbound = standalone
            .connect_interpreter_context(CONTEXT, LANGUAGE)
            .unwrap();
        assert!(matches!(
            one.interpreter_context_identity(&unbound),
            Err(Error::InvalidConfig)
        ));
        for other in ["different", "Sandbox-secret /雪"] {
            let input =
                json!({"sandboxId":other,"contextId":CONTEXT,"language":LANGUAGE}).to_string();
            let foreign = InterpreterContextIdentity::from_json(input.as_bytes()).unwrap();
            let error = one.reconnect_interpreter_context(&foreign).unwrap_err();
            assert!(matches!(error, Error::InvalidConfig));
            redacted(&format!("{error:?} {error}"), &endpoints);
        }
        redacted(
            &format!("{one:?} {two:?} {identity:?} {wrong_owner:?} {wrong_owner}"),
            &endpoints,
        );
        (platform, toolbox_one)
    };
    for listener in [&platform, &toolbox_one, &toolbox_two, &standalone_listener] {
        assert!(timeout(QUIET, listener.accept()).await.is_err());
    }
}

#[tokio::test]
async fn captured_output_cap_counts_escaped_utf8_bytes() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/endpoint-one-secret",
        toolbox.local_addr().unwrap()
    );
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let task = tokio::spawn(async move {
        serve_one(&platform, detail(&endpoint)).await;
        serve_one(&platform, token("token-one-secret")).await;
        platform
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let wrapper = client.prepare_sandbox_bound_toolbox(SANDBOX).await.unwrap();
    let platform = task.await.unwrap();
    let base = format!(
        "{{\"sandboxId\":{},\"contextId\":\"\",\"language\":\"python\"}}",
        serde_json::to_string(SANDBOX).unwrap()
    )
    .len();
    for size in [65_536, 65_537] {
        // A quote expands to two bytes and 雪 to three, so this measures the wire, not characters.
        let id = format!("\"雪{}", "x".repeat(size - base - 5));
        let handle = wrapper
            .toolbox()
            .connect_interpreter_context(&id, "python")
            .unwrap();
        let identity = wrapper.interpreter_context_identity(&handle).unwrap();
        assert_eq!(identity.expose_context_id(), id);
        if size == 65_536 {
            assert_eq!(identity.to_json().unwrap().len(), size);
        } else {
            assert!(matches!(identity.to_json(), Err(Error::ResponseTooLarge)));
        }
    }
    assert!(timeout(QUIET, platform.accept()).await.is_err());
    assert!(timeout(QUIET, toolbox.accept()).await.is_err());
}
