use super::*;
use crate::DaytonaConfig;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const ID: &str = "id/雪";
const PLATFORM_KEY: &str = "platform-key-marker";
const TOKEN: &str = "filesystem-token-marker";
const LIMIT: usize = 1_048_576;

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0, "request ended prematurely");
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..end]).unwrap();
            let len = headers
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find_map(|(key, value)| {
                    key.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= end + 4 + len {
                return (headers.to_owned(), data[end + 4..end + 4 + len].to_vec());
            }
        }
    }
}

fn header<'a>(headers: &'a str, name: &str) -> &'a str {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
        .unwrap()
}

fn response(status: u16, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

fn detail(endpoint: &str) -> Vec<u8> {
    json!({"id":ID,"name":"n","status":"running","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
        .to_string()
        .into_bytes()
}

fn grant() -> Vec<u8> {
    json!({"access_token":TOKEN,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:fs"],"ports":[]})
        .to_string()
        .into_bytes()
}

fn client(url: &str) -> DaytonaClient {
    DaytonaClient::new(DaytonaConfig {
        api_key: Some(PLATFORM_KEY.into()),
        api_url: Some(format!("{url}/prefix")),
    })
    .unwrap()
}

fn assert_platform(headers: &str, method: &str, suffix: &str) {
    assert!(headers.starts_with(&format!(
        "{method} /prefix/sandboxes/id%2F%E9%9B%AA{suffix} HTTP/1.1"
    )));
    assert_eq!(
        header(headers, "authorization"),
        format!("Bearer {PLATFORM_KEY}")
    );
}

async fn respond(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    stream
        .write_all(&response(status, content_type, body))
        .await
        .unwrap();
}

async fn no_more(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(60), listener.accept())
        .await
        .is_err());
}

fn assert_redacted(error: &Error, endpoint: &str) {
    let text = format!("{error:?} {error}");
    for secret in [
        PLATFORM_KEY,
        TOKEN,
        ID,
        endpoint,
        "sensitive-path",
        "sensitive-content",
        "body-secret",
    ] {
        assert!(!text.contains(secret), "error exposed a sensitive marker");
    }
}

fn multipart_content<'a>(headers: &str, body: &'a [u8]) -> &'a [u8] {
    let boundary = header(headers, "content-type")
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap();
    let body = body
        .strip_prefix(format!("--{boundary}\r\n").as_bytes())
        .unwrap();
    let end = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    body[end + 4..]
        .strip_suffix(format!("\r\n--{boundary}--\r\n").as_bytes())
        .unwrap()
}

#[tokio::test]
async fn preflight_rejects_before_fresh_discovery_or_mint() {
    let (platform, url) = listener().await;
    let endpoint = format!("{url}/tool");
    let server = tokio::spawn(async move {
        let (mut stream, _) = platform.accept().await.unwrap();
        let (headers, _) = request(&mut stream).await;
        assert_platform(&headers, "GET", "");
        respond(&mut stream, 200, "application/json", &detail(&endpoint)).await;
        no_more(&platform).await;
    });
    let sandbox = client(&url).open_sandbox(ID).await.unwrap();
    let oversized = format!("{}é", "x".repeat(LIMIT - 1));
    for path in ["", "relative-sensitive-path"] {
        let err = sandbox.read_text(path).await.unwrap_err();
        assert!(matches!(err, Error::InvalidConfig));
        assert_redacted(&err, &url);
        WRITE_PREFLIGHT_TRACE
            .scope(std::cell::RefCell::default(), async {
                let err = sandbox.write_text(path, &oversized).await.unwrap_err();
                assert!(matches!(err, Error::InvalidConfig));
                assert_redacted(&err, &url);
                WRITE_PREFLIGHT_TRACE.with(|order| assert_eq!(*order.borrow(), ["path"]));
            })
            .await;
    }
    WRITE_PREFLIGHT_TRACE
        .scope(std::cell::RefCell::default(), async {
            let err = sandbox
                .write_text("/sensitive-path", &oversized)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::InvalidConfig));
            assert_redacted(&err, &url);
            WRITE_PREFLIGHT_TRACE.with(|order| assert_eq!(*order.borrow(), ["path", "size"]));
        })
        .await;
    server.await.unwrap();
}

#[tokio::test]
async fn fresh_scoped_preparation_and_exact_text_transfers() {
    let (platform, url) = listener().await;
    let (toolbox, tool_url) = listener().await;
    let endpoint = format!("{tool_url}/tool");
    let server = tokio::spawn(async move {
        // Open plus one fresh detail and one scoped mint for each operation.
        for index in 0..7 {
            let (mut stream, _) = platform.accept().await.unwrap();
            let (headers, body) = request(&mut stream).await;
            if index == 0 || index % 2 == 1 {
                assert_platform(&headers, "GET", "");
                assert!(body.is_empty());
                respond(&mut stream, 200, "application/json", &detail(&endpoint)).await;
            } else {
                assert_platform(&headers, "POST", "/access-token");
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                    json!({"operations":["toolbox:fs"],"ports":[]})
                );
                respond(&mut stream, 200, "application/json", &grant()).await;
            }
        }
        no_more(&platform).await;
    });
    let toolbox_server = tokio::spawn(async move {
        for index in 0..3 {
            let (mut stream, _) = toolbox.accept().await.unwrap();
            let (headers, body) = request(&mut stream).await;
            assert_eq!(header(&headers, "authorization"), format!("Bearer {TOKEN}"));
            assert!(!headers.contains(PLATFORM_KEY));
            assert_eq!(header(&headers, "accept-encoding"), "identity");
            if index == 0 {
                assert!(headers.starts_with(
                    "GET /tool/id%2F%E9%9B%AA/files/download?path=%2Fa%20%E9%9B%AA%3F%23 HTTP/1.1"
                ));
                assert!(body.is_empty());
                respond(
                    &mut stream,
                    200,
                    "application/octet-stream",
                    "雪\0é".as_bytes(),
                )
                .await;
            } else {
                assert!(headers.starts_with(
                    "POST /tool/id%2F%E9%9B%AA/files/upload?path=%2Fwrite%20%E9%9B%AA HTTP/1.1"
                ));
                let expected = if index == 1 {
                    "".to_owned()
                } else {
                    format!("{}é", "x".repeat(LIMIT - 2))
                };
                assert_eq!(multipart_content(&headers, &body), expected.as_bytes());
                respond(&mut stream, 204, "text/plain", b"").await;
            }
        }
        no_more(&toolbox).await;
    });
    let sandbox = client(&url).open_sandbox(ID).await.unwrap();
    assert_eq!(
        sandbox.read_text("/a 雪?#").await.unwrap().expose_text(),
        "雪\0é"
    );
    sandbox.write_text("/write 雪", "").await.unwrap();
    sandbox
        .write_text("/write 雪", &format!("{}é", "x".repeat(LIMIT - 2)))
        .await
        .unwrap();
    server.await.unwrap();
    toolbox_server.await.unwrap();
}

#[tokio::test]
async fn bounded_reads_strict_utf8_and_status_errors() {
    for (status, bytes, expected) in [
        (200, vec![b'a'; LIMIT], "ok"),
        (200, vec![b'a'; LIMIT + 1], "large"),
        (200, b"body-secret\xff".to_vec(), "invalid"),
        (403, b"body-secret".to_vec(), "status"),
    ] {
        let (platform, url) = listener().await;
        let (toolbox, tool_url) = listener().await;
        let endpoint = format!("{tool_url}/tool");
        let server = tokio::spawn(async move {
            for index in 0..3 {
                let (mut stream, _) = platform.accept().await.unwrap();
                let (headers, body) = request(&mut stream).await;
                if index < 2 {
                    assert_platform(&headers, "GET", "");
                    respond(&mut stream, 200, "application/json", &detail(&endpoint)).await;
                } else {
                    assert_platform(&headers, "POST", "/access-token");
                    assert_eq!(
                        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                        json!({"operations":["toolbox:fs"],"ports":[]})
                    );
                    respond(&mut stream, 200, "application/json", &grant()).await;
                }
            }
            no_more(&platform).await;
        });
        let tool_server = tokio::spawn(async move {
            let (mut stream, _) = toolbox.accept().await.unwrap();
            let (headers, _) = request(&mut stream).await;
            assert!(headers.starts_with(
                "GET /tool/id%2F%E9%9B%AA/files/download?path=%2Fsensitive-path HTTP/1.1"
            ));
            assert_eq!(header(&headers, "authorization"), format!("Bearer {TOKEN}"));
            let _ = stream
                .write_all(&response(status, "application/octet-stream", &bytes))
                .await;
            no_more(&toolbox).await;
        });
        let sandbox = client(&url).open_sandbox(ID).await.unwrap();
        let result = sandbox.read_text("/sensitive-path").await;
        match expected {
            "ok" => assert_eq!(result.unwrap().expose_text().len(), LIMIT),
            _ => {
                let err = result.unwrap_err();
                match expected {
                    "large" => assert!(matches!(err, Error::ResponseTooLarge)),
                    "invalid" => assert!(matches!(err, Error::InvalidResponse)),
                    "status" => assert!(matches!(err, Error::HttpStatus { status: 403 })),
                    _ => unreachable!(),
                }
                assert_redacted(&err, &url);
            }
        }
        server.await.unwrap();
        tool_server.await.unwrap();
    }
}

#[tokio::test]
async fn mint_failure_and_write_failure_do_not_retry() {
    for mint_failure in [true, false] {
        let (platform, url) = listener().await;
        let (toolbox, tool_url) = listener().await;
        let endpoint = format!("{tool_url}/tool");
        let server = tokio::spawn(async move {
            for index in 0..3 {
                let (mut stream, _) = platform.accept().await.unwrap();
                let (headers, body) = request(&mut stream).await;
                if index < 2 {
                    assert_platform(&headers, "GET", "");
                    respond(&mut stream, 200, "application/json", &detail(&endpoint)).await;
                } else {
                    assert_platform(&headers, "POST", "/access-token");
                    assert_eq!(
                        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                        json!({"operations":["toolbox:fs"],"ports":[]})
                    );
                    if mint_failure {
                        respond(&mut stream, 403, "application/json", b"body-secret").await;
                    } else {
                        respond(&mut stream, 200, "application/json", &grant()).await;
                    }
                }
            }
            no_more(&platform).await;
        });
        let tool_server = tokio::spawn(async move {
            if !mint_failure {
                let (mut stream, _) = toolbox.accept().await.unwrap();
                let (headers, body) = request(&mut stream).await;
                assert!(headers.starts_with(
                    "POST /tool/id%2F%E9%9B%AA/files/upload?path=%2Fsensitive-path HTTP/1.1"
                ));
                assert_eq!(header(&headers, "authorization"), format!("Bearer {TOKEN}"));
                assert_eq!(multipart_content(&headers, &body), b"sensitive-content\0");
                respond(&mut stream, 200, "application/json", b"{body-secret").await;
            }
            no_more(&toolbox).await;
        });
        let sandbox = client(&url).open_sandbox(ID).await.unwrap();
        let err = sandbox
            .write_text("/sensitive-path", "sensitive-content\0")
            .await
            .unwrap_err();
        if mint_failure {
            assert!(matches!(err, Error::HttpStatus { status: 403 }));
        } else {
            assert!(matches!(err, Error::InvalidResponse));
        }
        assert_redacted(&err, &url);
        server.await.unwrap();
        tool_server.await.unwrap();
    }
}

#[tokio::test]
async fn cancellation_after_observed_mint_or_transfer_has_no_followup() {
    for phase in ["mint", "read", "write"] {
        let (platform, url) = listener().await;
        let (toolbox, tool_url) = listener().await;
        let endpoint = format!("{tool_url}/tool");
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let platform_server = tokio::spawn(async move {
            for index in 0..3 {
                let (mut stream, _) = platform.accept().await.unwrap();
                let (headers, body) = request(&mut stream).await;
                if index < 2 {
                    assert_platform(&headers, "GET", "");
                    respond(&mut stream, 200, "application/json", &detail(&endpoint)).await;
                } else {
                    assert_platform(&headers, "POST", "/access-token");
                    assert_eq!(
                        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                        json!({"operations":["toolbox:fs"],"ports":[]})
                    );
                    if phase == "mint" {
                        observed_tx.send(()).unwrap();
                        release_rx.await.unwrap();
                        no_more(&platform).await;
                        no_more(&toolbox).await;
                        return;
                    }
                    respond(&mut stream, 200, "application/json", &grant()).await;
                    // Transfer observer owns these channels in the other phases.
                    let (mut transfer, _) = toolbox.accept().await.unwrap();
                    let (headers, body) = request(&mut transfer).await;
                    assert_eq!(header(&headers, "authorization"), format!("Bearer {TOKEN}"));
                    if phase == "read" {
                        assert!(headers.starts_with("GET /tool/id%2F%E9%9B%AA/files/download?path=%2Fsensitive-path HTTP/1.1"));
                    } else {
                        assert!(headers.starts_with("POST /tool/id%2F%E9%9B%AA/files/upload?path=%2Fsensitive-path HTTP/1.1"));
                        assert_eq!(multipart_content(&headers, &body), b"sensitive-content");
                    }
                    observed_tx.send(()).unwrap();
                    release_rx.await.unwrap();
                    no_more(&toolbox).await;
                    no_more(&platform).await;
                    return;
                }
            }
        });
        let sandbox = client(&url).open_sandbox(ID).await.unwrap();
        let call = tokio::spawn(async move {
            if phase == "write" {
                sandbox
                    .write_text("/sensitive-path", "sensitive-content")
                    .await
            } else {
                sandbox.read_text("/sensitive-path").await.map(|_| ())
            }
        });
        timeout(Duration::from_secs(3), observed_rx)
            .await
            .unwrap()
            .unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        release_tx.send(()).unwrap();
        platform_server.await.unwrap();
    }
}

#[test]
fn write_preflight_evaluates_path_before_content_size() {
    use std::cell::RefCell;
    let order = RefCell::new(Vec::new());
    let result = validate_write_preflight(
        || {
            order.borrow_mut().push("path");
            false
        },
        || {
            order.borrow_mut().push("size");
            false
        },
    );
    assert_eq!(result, Err(Error::InvalidConfig));
    assert_eq!(*order.borrow(), ["path"]);
    order.borrow_mut().clear();
    let result = validate_write_preflight(
        || {
            order.borrow_mut().push("path");
            true
        },
        || {
            order.borrow_mut().push("size");
            false
        },
    );
    assert_eq!(result, Err(Error::InvalidConfig));
    assert_eq!(*order.borrow(), ["path", "size"]);
}
