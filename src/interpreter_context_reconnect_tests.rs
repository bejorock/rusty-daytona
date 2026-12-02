use crate::{DaytonaClient, DaytonaConfig, Error, InterpreterContextIdentity, SandboxBoundToolbox};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);

async fn request(socket: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = timeout(WATCH, socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let length = header(head, "content-length")
                .map(|v| v.parse::<usize>().unwrap())
                .unwrap_or(0);
            if bytes.len() >= end + 4 + length {
                return String::from_utf8(bytes).unwrap();
            }
        }
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}

async fn reply(socket: &mut TcpStream, body: &str) {
    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    socket.write_all(response.as_bytes()).await.unwrap();
}

async fn prepare(
    id: &'static str,
    bearer: &'static str,
) -> (SandboxBoundToolbox, TcpListener, TcpListener) {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let toolbox_url = format!("http://{}/prefix", toolbox.local_addr().unwrap());
    let platform_task = tokio::spawn(async move {
        for step in 0..2 {
            let (mut socket, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
            let req = request(&mut socket).await;
            let (head, body) = req.split_once("\r\n\r\n").unwrap();
            assert_eq!(
                header(head, "authorization"),
                Some("Bearer platform-secret")
            );
            let value = if step == 0 {
                assert!(head.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                assert!(body.is_empty());
                serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":toolbox_url})
            } else {
                assert!(
                    head.starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1\r\n"))
                );
                assert_eq!(body, r#"{"operations":["toolbox:exec"],"ports":[]}"#);
                serde_json::json!({"access_token":bearer,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
            };
            reply(&mut socket, &value.to_string()).await;
        }
        platform
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let wrapper = client.prepare_sandbox_bound_toolbox(id).await.unwrap();
    let platform = timeout(WATCH, platform_task).await.unwrap().unwrap();
    (wrapper, platform, toolbox)
}

async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

#[tokio::test]
async fn provenance_reconnect_and_explicit_delete_use_current_owner() {
    let (first, p1, t1) = prepare("Sandbox", "bearer-one").await;
    let (second, p2, t2) = prepare("Sandbox", "bearer-two").await;
    let (other, p3, t3) = prepare("Other", "bearer-three").await;
    let (case, p4, t4) = prepare("sandbox", "bearer-four").await;
    let t2 = {
        let original = first
            .toolbox()
            .connect_interpreter_context("ctx /雪?", " Python ")
            .unwrap();
        let identity = first.interpreter_context_identity(&original).unwrap();
        assert_eq!(identity.expose_sandbox_id(), "Sandbox");
        assert_eq!(identity.expose_context_id(), "ctx /雪?");
        assert_eq!(identity.expose_language(), " Python ");
        assert_eq!(
            second.interpreter_context_identity(&original).unwrap_err(),
            Error::InvalidConfig
        );
        let other_handle = other
            .toolbox()
            .connect_interpreter_context("ctx /雪?", " Python ")
            .unwrap();
        let other_identity = other.interpreter_context_identity(&other_handle).unwrap();
        assert_eq!(
            first
                .reconnect_interpreter_context(&other_identity)
                .unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(
            case.reconnect_interpreter_context(&identity).unwrap_err(),
            Error::InvalidConfig
        );
        let standalone = crate::PreparedToolbox {
            endpoint: second.toolbox.endpoint.clone(),
            token: "bearer-two".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        };
        let standalone_handle = standalone
            .connect_interpreter_context("ctx /雪?", " Python ")
            .unwrap();
        assert_eq!(
            second
                .interpreter_context_identity(&standalone_handle)
                .unwrap_err(),
            Error::InvalidConfig
        );
        let reconnected = {
            let decoded =
                InterpreterContextIdentity::from_json(&identity.to_json().unwrap()).unwrap();
            second.reconnect_interpreter_context(&decoded).unwrap()
        };
        assert_eq!(reconnected.expose_id(), "ctx /雪?");
        assert_eq!(reconnected.expose_language(), " Python ");
        assert!(std::ptr::eq(reconnected.toolbox, second.toolbox()));
        let recaptured = second.interpreter_context_identity(&reconnected).unwrap();
        assert_eq!(recaptured.expose_sandbox_id(), "Sandbox");
        for listener in [&p1, &p2, &p3, &p4, &t1, &t2, &t3, &t4] {
            quiet(listener).await;
        }
        let delete_server = tokio::spawn(async move {
            let (mut socket, _) = timeout(WATCH, t2.accept()).await.unwrap().unwrap();
            let req = request(&mut socket).await;
            let (head, body) = req.split_once("\r\n\r\n").unwrap();
            assert!(head
                .starts_with("DELETE /prefix/Sandbox/sessions/ctx%20%2F%E9%9B%AA%3F HTTP/1.1\r\n"));
            assert_eq!(header(head, "authorization"), Some("Bearer bearer-two"));
            assert!(!req.contains("platform-secret"));
            assert!(!req.contains("bearer-one"));
            assert!(body.is_empty());
            reply(&mut socket, "{}").await;
            t2
        });
        reconnected.request_delete().await.unwrap();
        timeout(WATCH, delete_server).await.unwrap().unwrap()
    };
    for listener in [&p1, &p2, &p3, &p4, &t1, &t2, &t3, &t4] {
        quiet(listener).await;
    }
}

#[tokio::test]
async fn capture_has_no_serialization_limit_and_reconnect_reuses_guards() {
    let (wrapper, platform, toolbox) = prepare("Sandbox", "bearer-one").await;
    let id = "x".repeat(65_536);
    let handle = wrapper
        .toolbox()
        .connect_interpreter_context(&id, "python")
        .unwrap();
    let identity = wrapper.interpreter_context_identity(&handle).unwrap();
    assert_eq!(identity.to_json().unwrap_err(), Error::ResponseTooLarge);
    let bad_id = InterpreterContextIdentity {
        sandbox_id: "Sandbox".into(),
        context_id: "..".into(),
        language: "python".into(),
    };
    assert_eq!(
        wrapper.reconnect_interpreter_context(&bad_id).unwrap_err(),
        Error::InvalidProcessId
    );
    let bad_language = InterpreterContextIdentity {
        sandbox_id: "Sandbox".into(),
        context_id: "ok".into(),
        language: "shell".into(),
    };
    assert_eq!(
        wrapper
            .reconnect_interpreter_context(&bad_language)
            .unwrap_err(),
        Error::InvalidConfig
    );
    quiet(&platform).await;
    quiet(&toolbox).await;
}
