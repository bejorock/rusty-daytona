use crate::{DaytonaClient, DaytonaConfig, Error, SandboxBoundToolbox, ShellSessionIdentity};
use serde_json::json;
use std::{ptr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(60);
const SANDBOX: &str = " Sandbox-secret-雪 ";
const SESSION: &str = " Session-secret/λ\n ";
const KEY: &str = "platform-key-secret-marker";
const TOKEN: &str = "toolbox-token-secret-marker";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn read_request(stream: &mut TcpStream) {
    let mut request = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        request.extend_from_slice(&buf[..n]);
        if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&request[..end]).unwrap();
            let body_len = headers
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find_map(|(name, value)| {
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if request.len() >= end + 4 + body_len {
                return;
            }
        }
    }
}

// Public preparation is the only intentional I/O in these tests. Keep both
// installation and toolbox listeners alive afterward to detect local side effects.
async fn prepare(count: usize) -> (Vec<SandboxBoundToolbox>, TcpListener, TcpListener, String) {
    let (toolbox, endpoint) = listener().await;
    let (platform, base) = listener().await;
    let detail = json!({"id":SANDBOX,"name":"name","status":"future-state","class":"class","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":format!("{endpoint}/endpoint-secret-marker")});
    let token = json!({"access_token":TOKEN,"token_type":"Bearer","expires_at":"2030-02-28T12:34:56+01:00","operations":["toolbox:exec"],"ports":[]});
    let task = tokio::spawn(async move {
        for _ in 0..count {
            for body in [&detail, &token] {
                let (mut stream, _) = timeout(WATCHDOG, platform.accept()).await.unwrap().unwrap();
                timeout(WATCHDOG, read_request(&mut stream)).await.unwrap();
                let body = body.to_string();
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        }
        platform
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(base),
    })
    .unwrap();
    let mut wrappers = Vec::new();
    for _ in 0..count {
        wrappers.push(
            timeout(WATCHDOG, client.prepare_sandbox_bound_toolbox(SANDBOX))
                .await
                .unwrap()
                .unwrap(),
        );
    }
    let platform = timeout(WATCHDOG, task).await.unwrap().unwrap();
    (wrappers, platform, toolbox, endpoint)
}

async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

fn redacted(output: &str, endpoint: &str) {
    for secret in [
        SANDBOX,
        SESSION,
        KEY,
        TOKEN,
        endpoint,
        "endpoint-secret-marker",
    ] {
        assert!(
            !output.contains(secret),
            "sensitive material in diagnostics"
        );
    }
}

#[tokio::test]
async fn capture_requires_exact_owner_even_for_identical_preparation() {
    let (wrappers, platform, toolbox, endpoint) = prepare(2).await;
    let owner = &wrappers[0];
    let other = &wrappers[1];
    assert_eq!(owner.expose_sandbox_id(), other.expose_sandbox_id());
    assert_eq!(owner.toolbox().endpoint(), other.toolbox().endpoint());
    assert_eq!(
        owner.toolbox().expose_access_token(),
        other.toolbox().expose_access_token()
    );
    assert!(!ptr::eq(owner.toolbox(), other.toolbox()));

    {
        // The legacy direct-ID binding remains available and owns the literal ID.
        let mut source = SESSION.to_owned();
        let session = owner.toolbox().connect_shell_session(&source).unwrap();
        source.clear();
        drop(source);
        assert_eq!(session.expose_id(), SESSION);
        assert!(ptr::eq(session.toolbox, owner.toolbox()));
        let identity = owner.shell_session_identity(&session).unwrap();
        assert_eq!(identity.expose_sandbox_id(), SANDBOX);
        assert_eq!(identity.expose_session_id(), SESSION);
        redacted(&format!("{identity:?}"), &endpoint);
        redacted(&format!("{session:?}"), &endpoint);

        let error = other.shell_session_identity(&session).unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        redacted(&format!("{error:?} {error}"), &endpoint);
        quiet(&platform).await;
        quiet(&toolbox).await;
    }
    drop(wrappers);
    quiet(&platform).await;
    quiet(&toolbox).await;
}

#[tokio::test]
async fn decoded_identity_rebinds_by_exact_text_across_installations_without_io() {
    let (first, platform_a, toolbox_a, endpoint_a) = prepare(1).await;
    let (second, platform_b, toolbox_b, endpoint_b) = prepare(1).await;
    let owner = &first[0];
    let destination = &second[0];
    assert_ne!(owner.toolbox().endpoint(), destination.toolbox().endpoint());
    assert!(!ptr::eq(owner.toolbox(), destination.toolbox()));

    {
        let session = owner.toolbox().connect_shell_session(SESSION).unwrap();
        let captured = owner.shell_session_identity(&session).unwrap();
        let bytes = captured.to_json().unwrap();
        let rebound = {
            let identity = ShellSessionIdentity::from_json(&bytes).unwrap();
            assert_eq!(identity.expose_sandbox_id(), SANDBOX);
            assert_eq!(identity.expose_session_id(), SESSION);
            redacted(&format!("{identity:?}"), &endpoint_b);
            destination.reconnect_shell_session(&identity).unwrap()
        };
        // Identity has been dropped; the handle borrows destination and owns its ID.
        assert_eq!(rebound.expose_id(), SESSION);
        assert!(ptr::eq(rebound.toolbox, destination.toolbox()));
        let recaptured = destination.shell_session_identity(&rebound).unwrap();
        assert_eq!(recaptured.expose_sandbox_id(), SANDBOX);
        assert_eq!(recaptured.expose_session_id(), SESSION);
        let error = owner.shell_session_identity(&rebound).unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        redacted(&format!("{error:?} {error}"), &endpoint_a);

        for sandbox in [
            " sandbox-secret-雪 ",
            "Sandbox-secret-雪",
            "  Sandbox-secret-雪 ",
        ] {
            let document = json!({"sandboxId": sandbox, "sessionId": SESSION}).to_string();
            let different = ShellSessionIdentity::from_json(document.as_bytes()).unwrap();
            let error = destination.reconnect_shell_session(&different).unwrap_err();
            assert_eq!(error, Error::InvalidConfig);
            redacted(&format!("{error:?} {error}"), &endpoint_b);
        }
        for listener in [&platform_a, &toolbox_a, &platform_b, &toolbox_b] {
            quiet(listener).await;
        }
    }
    drop(first);
    drop(second);
    for listener in [&platform_a, &toolbox_a, &platform_b, &toolbox_b] {
        quiet(listener).await;
    }
}
