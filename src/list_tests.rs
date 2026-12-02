use super::*;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};

fn detail(id: &str) -> Value {
    json!({"id":id,"name":"name","status":"future","class":"class","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[{"host_port":1,"vm_port":2,"proto":"tcp"}]})
}
fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some("secret-key".into()),
        api_url: Some(url.into()),
    }
}
fn response(status: u16, typ: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 {status} X\r\nContent-Type: {typ}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}
async fn server(reply: Vec<u8>) -> (String, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut req = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let _ = socket.write_all(&reply).await;
        req
    });
    (format!("http://{addr}"), task)
}
async fn list_body(body: &[u8], typ: &str) -> Result<SandboxPage, Error> {
    let (url, task) = server(response(200, typ, body)).await;
    let result = DaytonaClient::new(config(&url))
        .unwrap()
        .list_sandboxes(Default::default())
        .await;
    task.await.unwrap();
    result
}
#[tokio::test]
async fn request_targets_and_headers() {
    for (cursor, limit, query) in [
        (None, None, ""),
        (Some("abc"), Some(1), "?cursor=abc&limit=1"),
        (Some("abc"), Some(200), "?cursor=abc&limit=200"),
        (Some(""), None, "?cursor="),
        (None, Some(2), "?limit=2"),
        (
            Some("  +/%&=#?\n\u{1c}é😀~"),
            None,
            "?cursor=++%2B%2F%25%26%3D%23%3F%0A%1C%C3%A9%F0%9F%98%80~",
        ),
    ] {
        let (url, task) = server(response(201, "application/json", br#"{"sandboxes":[]}"#)).await;
        let c = DaytonaClient::new(config(&format!("{url}/prefix///"))).unwrap();
        assert!(c
            .list_sandboxes(ListSandboxesOptions {
                cursor: cursor.map(str::to_owned),
                limit
            })
            .await
            .unwrap()
            .items
            .is_empty());
        let req = String::from_utf8(task.await.unwrap()).unwrap();
        assert!(
            req.starts_with(&format!("GET /prefix/sandboxes/search{query} HTTP/1.1\r\n")),
            "{req}"
        );
        let lower = req.to_ascii_lowercase();
        for header in [
            "authorization: bearer secret-key",
            "accept: application/json",
            "accept-encoding: identity",
            "x-daytona-source: sdk-rust",
            &format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            &format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.contains(header));
        }
        assert!(req.ends_with("\r\n\r\n"));
        if let Some(original) = cursor {
            let parsed = reqwest::Url::parse(&format!("http://localhost/{query}")).unwrap();
            assert_eq!(
                parsed.query_pairs().find(|(k, _)| k == "cursor").unwrap().1,
                original
            );
        }
    }
}
#[tokio::test]
async fn invalid_limit_before_io() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = DaytonaClient::new(config(&format!(
        "http://{}",
        listener.local_addr().unwrap()
    )))
    .unwrap();
    for limit in [0, 201, u16::MAX] {
        assert_eq!(
            c.list_sandboxes(ListSandboxesOptions {
                cursor: Some("secret-cursor".into()),
                limit: Some(limit)
            })
            .await
            .unwrap_err(),
            Error::InvalidListLimit
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(40), listener.accept())
            .await
            .is_err()
    );
}
#[tokio::test]
async fn page_records_and_envelope() {
    let mut first = detail("box-eu");
    first["cursor"] = json!({"unvalidated":true});
    let mut second = detail("other-us");
    second["cursor"] = json!("token");
    let body = json!({"sandboxes":[first.clone(), second], "next_cursor":"", "nextCursor":"other", "total":{}, "total_relation":false});
    let page = list_body(&serde_json::to_vec(&body).unwrap(), "application/json")
        .await
        .unwrap();
    assert_eq!(page.next_cursor.as_deref(), Some(""));
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.items[0].id, "box-eu");
    assert_eq!(page.items[1].id, "other-us");
    assert_eq!(page.items[0].region_id, "eu");
    assert_eq!(page.items[0].status, "future");
    assert_eq!(page.items[0].state, SandboxState::Unknown);
    assert_eq!(page.items[0].extra["cursor"], first["cursor"]);
    for value in [
        json!(null),
        json!([]),
        json!({}),
        json!({"sandboxes":null}),
        json!({"sandboxes":{}}),
        json!({"sandboxes":[null]}),
        json!({"sandboxes":[detail("ok-eu"), {}]}),
    ] {
        assert_eq!(
            list_body(&serde_json::to_vec(&value).unwrap(), "application/json")
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    for (key, bad) in [
        ("id", json!("")),
        ("cpu", json!(false)),
        (
            "port_map",
            json!([{"host_port":0,"vm_port":1,"proto":"tcp"}]),
        ),
    ] {
        let mut item = detail("id-eu");
        item[key] = bad;
        assert_eq!(
            list_body(
                &serde_json::to_vec(&json!({"sandboxes":[item]})).unwrap(),
                "application/json"
            )
            .await
            .unwrap_err(),
            Error::InvalidResponse
        );
    }
}
#[tokio::test]
async fn cursor_matrix() {
    for snake in [
        None,
        Some(json!(null)),
        Some(json!("")),
        Some(json!("s")),
        Some(json!(123)),
    ] {
        for camel in [
            None,
            Some(json!(null)),
            Some(json!("")),
            Some(json!("c")),
            Some(json!({})),
        ] {
            let mut body = json!({"sandboxes":[]});
            if let Some(v) = &snake {
                body["next_cursor"] = v.clone();
            }
            if let Some(v) = &camel {
                body["nextCursor"] = v.clone();
            }
            let result = list_body(&serde_json::to_vec(&body).unwrap(), "application/json").await;
            if snake
                .as_ref()
                .is_some_and(|v| !v.is_null() && !v.is_string())
                || camel
                    .as_ref()
                    .is_some_and(|v| !v.is_null() && !v.is_string())
            {
                assert_eq!(result.unwrap_err(), Error::InvalidResponse);
            } else {
                assert_eq!(
                    result.unwrap().next_cursor.as_deref(),
                    snake
                        .as_ref()
                        .and_then(Value::as_str)
                        .or_else(|| camel.as_ref().and_then(Value::as_str))
                );
            }
        }
    }
}
#[tokio::test]
async fn statuses_redaction_and_no_redirect() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for status in [302, 400, 410, 501, 503] {
        let reply = format!("HTTP/1.1 {status} X\r\nLocation: http://{}/secret-url\r\nContent-Length: 15\r\n\r\nsecret-response", target.local_addr().unwrap()).into_bytes();
        let (url, task) = server(reply).await;
        let err = DaytonaClient::new(config(&format!("{url}/secret-url")))
            .unwrap()
            .list_sandboxes(ListSandboxesOptions {
                cursor: Some("secret-cursor".into()),
                limit: None,
            })
            .await
            .unwrap_err();
        task.await.unwrap();
        assert_eq!(err, Error::HttpStatus { status });
        assert!(!format!("{err:?} {err}").contains("secret"));
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(40), target.accept())
            .await
            .is_err()
    );
}
#[tokio::test]
async fn invalid_json_and_media() {
    for body in [
        b"".as_slice(),
        b"{".as_slice(),
        b"\xff".as_slice(),
        br#"{"sandboxes":[],"x":1,"x":2}"#.as_slice(),
        br#"{"sandboxes":[],"x":1e9999}"#.as_slice(),
    ] {
        assert_eq!(
            list_body(body, "application/json").await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    assert_eq!(
        list_body(br#"{"sandboxes":[]}"#, "text/plain")
            .await
            .unwrap_err(),
        Error::InvalidResponse
    );
    let deep = format!(
        "{{\"sandboxes\":[],\"x\":{}0{}}}",
        "[".repeat(128),
        "]".repeat(128)
    );
    assert_eq!(
        list_body(deep.as_bytes(), "application/json")
            .await
            .unwrap_err(),
        Error::InvalidResponse
    );
}
#[tokio::test]
async fn streaming_limits_and_network_errors() {
    let body = br#"{"sandboxes":[]}"#;
    for header in ["", "Content-Length: 1\r\n"] {
        let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{header}Connection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n", body.len(), std::str::from_utf8(body).unwrap()).into_bytes();
        let (url, task) = server(reply).await;
        let c = DaytonaClient::build(config(&url), TIMEOUT, body.len() - 1).unwrap();
        assert_eq!(
            c.list_sandboxes(Default::default()).await.unwrap_err(),
            Error::ResponseTooLarge
        );
        task.await.unwrap();
    }
    let (url, task) = server(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{".to_vec()).await;
    assert_eq!(
        DaytonaClient::new(config(&url))
            .unwrap()
            .list_sandboxes(Default::default())
            .await
            .unwrap_err(),
        Error::Transport
    );
    task.await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    });
    let c = DaytonaClient::build(config(&url), Duration::from_millis(30), MAX_BODY).unwrap();
    let err = c
        .list_sandboxes(ListSandboxesOptions {
            cursor: Some("secret-cursor".into()),
            limit: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err, Error::Timeout);
    assert!(!format!("{err:?} {err}").contains("secret"));
    task.await.unwrap();
}

#[tokio::test]
async fn body_timeout_and_connect_failure_are_redacted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/secret-url", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        let _ = socket.read(&mut request).await;
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    });
    let c = DaytonaClient::build(config(&url), Duration::from_millis(30), MAX_BODY).unwrap();
    let options = ListSandboxesOptions {
        cursor: Some("secret-cursor".into()),
        limit: None,
    };
    let err = c.list_sandboxes(options.clone()).await.unwrap_err();
    assert_eq!(err, Error::Timeout);
    assert!(!format!("{err:?} {err}").contains("secret"));
    task.await.unwrap();
    let err = c.list_sandboxes(options).await.unwrap_err();
    assert_eq!(err, Error::Transport);
    assert!(!format!("{err:?} {err}").contains("secret"));
}
