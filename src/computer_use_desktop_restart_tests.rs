use super::*;
use crate::PreparedToolbox;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const TOKEN: &str = "desktop-token-secret";
const MESSAGE: &str = "message-secret";

fn prepared(url: &str, token: &str) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint: format!("{url}/prefix/escaped%20id"),
            token: token.into(),
            expires_at: "expiry-secret".into(),
        },
    }
}

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buffer[..n]);
        assert!(data.len() < 65_536);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..end]).unwrap();
            let len = header(headers, "content-length").map_or(0, |s| s.parse::<usize>().unwrap());
            if data.len() >= end + 4 + len {
                assert_eq!(data.len(), end + 4 + len);
                return data;
            }
        }
    }
}

async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status} Response\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

fn json_reply(body: &[u8]) -> Vec<u8> {
    reply(200, "Content-Type: application/json\r\n", body)
}

async fn exchange(response: Vec<u8>) -> (Result<DesktopRestartResult, Error>, Vec<u8>) {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = request(&mut stream).await;
        stream.write_all(&response).await.unwrap();
        quiet(&listener).await;
        request
    });
    let result = prepared(&url, TOKEN).restart_desktop(None).await;
    (result, timeout(WATCH, server).await.unwrap().unwrap())
}

fn assert_private(error: &Error, url: &str) {
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [TOKEN, MESSAGE, url, "body-secret", "future-secret"] {
            assert!(!text.contains(secret));
        }
    }
}

#[tokio::test]
async fn wire_none_and_all_resolutions() {
    for (resolution, body) in [
        (None, ""),
        (
            Some(DesktopResolution::R1024x768),
            r#"{"resolution":{"width":1024,"height":768}}"#,
        ),
        (
            Some(DesktopResolution::R1280x720),
            r#"{"resolution":{"width":1280,"height":720}}"#,
        ),
        (
            Some(DesktopResolution::R1920x1080),
            r#"{"resolution":{"width":1920,"height":1080}}"#,
        ),
    ] {
        let (listener, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let data = request(&mut stream).await;
            stream.write_all(&json_reply(br#"{"status":"active","desktop":"ready","message":"message-secret","extra":"extra-secret"}"#)).await.unwrap();
            quiet(&listener).await;
            data
        });
        let result = prepared(&url, TOKEN)
            .restart_desktop(resolution)
            .await
            .unwrap();
        assert_eq!(result.expose_message(), MESSAGE);
        assert!(!format!("{result:?}").contains(MESSAGE));
        assert!(!format!("{result:?}").contains("extra-secret"));
        let data = timeout(WATCH, server).await.unwrap().unwrap();
        let text = std::str::from_utf8(&data).unwrap();
        assert_eq!(
            text.lines().next(),
            Some("POST /prefix/escaped%20id/computeruse/restart HTTP/1.1")
        );
        assert_eq!(
            header(text, "authorization"),
            Some("Bearer desktop-token-secret")
        );
        assert_eq!(header(text, "accept"), Some("application/json"));
        assert_eq!(header(text, "accept-encoding"), Some("identity"));
        assert_eq!(header(text, "x-daytona-source"), Some("sdk-rust"));
        assert_eq!(
            header(text, "x-daytona-sdk-version"),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            header(text, "user-agent"),
            Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
        );
        assert_eq!(
            header(text, "content-type"),
            if body.is_empty() {
                None
            } else {
                Some("application/json")
            }
        );
        assert_eq!(text.split_once("\r\n\r\n").unwrap().1, body);
        assert!(!text.contains("platform-key-secret"));
    }
}

#[tokio::test]
async fn projection_strict_fields_and_json() {
    for field in ["message", "status", "desktop"] {
        for replacement in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!(1)),
            Some(serde_json::json!({})),
            Some(serde_json::json!(false)),
        ] {
            let mut value =
                serde_json::json!({"message":MESSAGE,"status":"active","desktop":"ready"});
            if let Some(replacement) = replacement {
                value[field] = replacement;
            } else {
                value.as_object_mut().unwrap().remove(field);
            }
            let (result, _) = exchange(json_reply(value.to_string().as_bytes())).await;
            assert_eq!(result.unwrap_err(), Error::InvalidResponse);
        }
    }
    for (status, desktop) in [
        ("Active", "ready"),
        ("active", "Ready"),
        ("inactive", "ready"),
        ("active", "starting"),
        ("future-secret", "ready"),
    ] {
        let value = serde_json::json!({"message":MESSAGE,"status":status,"desktop":desktop});
        let (result, _) = exchange(json_reply(value.to_string().as_bytes())).await;
        let error = result.unwrap_err();
        assert_eq!(error, Error::InvalidResponse);
        assert_private(&error, "endpoint-secret");
    }
    for body in [
        b"[]".as_slice(), b"null", b"", b"{} trailing", b"{\"message\":\"x\",\"message\":\"y\",\"status\":\"active\",\"desktop\":\"ready\"}",
        b"{\"message\":\"x\",\"status\":\"active\",\"desktop\":\"ready\",\"extra\":{\"x\":1,\"x\":2}}",
        b"{\"message\":\"\xff\",\"status\":\"active\",\"desktop\":\"ready\"}",
    ] {
        let (result, _) = exchange(json_reply(body)).await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
    }
    let (result, _) = exchange(json_reply(
        br#"{"message":"","status":"active","desktop":"ready","extra":{"nested":true}}"#,
    ))
    .await;
    assert_eq!(result.unwrap().expose_message(), "");
}

#[tokio::test]
async fn status_first_and_retained_redirect_target() {
    let (target, target_url) = listener().await;
    for status in [301, 401, 403, 409] {
        let headers = format!("Location: {target_url}/secret\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n");
        let (result, _) = exchange(reply(status, &headers, b"body-secret")).await;
        let error = result.unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        assert_private(&error, &target_url);
        quiet(&target).await;
    }
}

#[tokio::test]
async fn strict_headers_and_streamed_bound() {
    let body = br#"{"message":"x","status":"active","desktop":"ready"}"#;
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        let (result, _) = exchange(reply(200, headers, body)).await;
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
    }
    for length in [65_536, 65_537] {
        let prefix = br#"{"message":"x","status":"active","desktop":"ready","extra":""#;
        let mut payload = prefix.to_vec();
        payload.extend(vec![b'x'; length - prefix.len() - 2]);
        payload.extend_from_slice(b"\"}");
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        response.extend_from_slice(format!("{:x}\r\n", payload.len()).as_bytes());
        response.extend_from_slice(&payload);
        response.extend_from_slice(b"\r\n0\r\n\r\n");
        let (result, _) = exchange(response).await;
        if length == 65_536 {
            assert_eq!(result.unwrap().expose_message(), "x");
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
    let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{}".to_vec();
    let (result, _) = exchange(response).await;
    assert_eq!(result.unwrap_err(), Error::Transport);
}

#[tokio::test]
async fn observed_request_timeout_and_cancellation_do_not_replay() {
    for cancel in [false, true] {
        let (listener, url) = listener().await;
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"message\":").await.unwrap();
            seen_tx.send(()).unwrap();
            let mut byte = [0; 1];
            let read = timeout(WATCH, stream.read(&mut byte)).await.unwrap();
            assert!(matches!(read, Ok(0)) || read.is_err());
            quiet(&listener).await;
        });
        let p = prepared(&url, TOKEN);
        let mut call = Box::pin(p.restart_desktop_with_timeout(None, Duration::from_millis(500)));
        tokio::select! {
            _ = &mut call => panic!("request completed before receipt"),
            seen = timeout(WATCH, seen_rx) => seen.unwrap().unwrap(),
        }
        if cancel {
            drop(call);
        } else {
            let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
            assert_eq!(error, Error::Timeout);
            assert_private(&error, &url);
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn distinct_prepared_endpoints_and_tokens_stay_isolated() {
    let (first, first_url) = listener().await;
    let (second, second_url) = listener().await;
    let serve = |listener: TcpListener| {
        tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let data = request(&mut stream).await;
            stream
                .write_all(&json_reply(
                    br#"{"message":"ok","status":"active","desktop":"ready"}"#,
                ))
                .await
                .unwrap();
            quiet(&listener).await;
            data
        })
    };
    let first_server = serve(first);
    let second_server = serve(second);
    let first_client = prepared(&first_url, "first-token-secret");
    let second_client = prepared(&second_url, "second-token-secret");
    let (a, b) = tokio::join!(
        first_client.restart_desktop(None),
        second_client.restart_desktop(None)
    );
    assert_eq!(a.unwrap().expose_message(), "ok");
    assert_eq!(b.unwrap().expose_message(), "ok");
    let first_request = first_server.await.unwrap();
    let second_request = second_server.await.unwrap();
    let first_text = std::str::from_utf8(&first_request).unwrap();
    let second_text = std::str::from_utf8(&second_request).unwrap();
    assert_eq!(
        header(first_text, "authorization"),
        Some("Bearer first-token-secret")
    );
    assert_eq!(
        header(second_text, "authorization"),
        Some("Bearer second-token-secret")
    );
    assert!(!first_text.contains("second-token-secret"));
    assert!(!second_text.contains("first-token-secret"));
}
