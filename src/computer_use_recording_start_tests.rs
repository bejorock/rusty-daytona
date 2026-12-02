use super::*;
use crate::PreparedToolbox;
use std::{future::Future, task::Poll};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(100);
const TOKEN: &str = "synthetic-start-bearer-secret";
const ACK: &[u8] = br#"{"id":"server-secret-id","fileName":"server-secret-name","filePath":"/server/secret/path","startTime":"2024-02-29T12:34:56Z","status":"future-secret-state"}"#;

async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/opaque/%2F/雪", listener.local_addr().unwrap());
    (listener, endpoint)
}

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "synthetic-expiry-secret".into(),
        },
    }
}

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        assert!(bytes.len() <= 80_000);
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&bytes[..end]).unwrap();
            let len = header(headers, "content-length")
                .unwrap()
                .parse::<usize>()
                .unwrap();
            if bytes.len() >= end + 4 + len {
                assert_eq!(bytes.len(), end + 4 + len);
                return bytes;
            }
        }
    }
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected follow-up request"
    );
}

async fn check_start(label: Option<&str>, expected_body: &str) {
    let (listener, endpoint) = listen().await;
    let expected = expected_body.to_owned();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let bytes = read_request(&mut stream).await;
        let text = std::str::from_utf8(&bytes).unwrap();
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            headers.lines().next(),
            Some("POST /opaque/%2F/%E9%9B%AA/computeruse/recordings/start HTTP/1.1")
        );
        assert_eq!(
            header(headers, "authorization"),
            Some("Bearer synthetic-start-bearer-secret")
        );
        assert_eq!(header(headers, "accept"), Some("application/json"));
        assert_eq!(header(headers, "accept-encoding"), Some("identity"));
        assert_eq!(header(headers, "content-type"), Some("application/json"));
        assert_eq!(header(headers, "x-daytona-source"), Some("sdk-rust"));
        assert_eq!(
            header(headers, "x-daytona-sdk-version"),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            header(headers, "user-agent"),
            Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
        );
        assert_eq!(header(headers, "transfer-encoding"), None);
        assert_eq!(body, expected);
        let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", ACK.len());
        stream.write_all(reply.as_bytes()).await.unwrap();
        stream.write_all(ACK).await.unwrap();
        drop(stream);
        quiet(&listener).await;
    });
    let desktop = prepared(endpoint);
    let result = timeout(WATCH, desktop.start_recording(label))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.expose_id(), "server-secret-id");
    assert_eq!(result.expose_status(), "future-secret-state");
    let debug = format!("{result:?} {desktop:?}");
    for secret in [
        TOKEN,
        "server-secret-id",
        "server-secret-name",
        "/server/secret/path",
        "future-secret-state",
        "synthetic-expiry-secret",
    ] {
        assert!(!debug.contains(secret));
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn none_empty_unicode_controls_and_path_like_labels_are_exact() {
    check_start(None, "{}").await;
    check_start(Some(""), r#"{"label":""}"#).await;
    check_start(
        Some("雪/../\"\\\n\r\t\u{0}\u{1f}"),
        "{\"label\":\"雪/../\\\"\\\\\\n\\r\\t\\u0000\\u001f\"}",
    )
    .await;
    check_start(
        Some("../../absolute-looking/./%2F?x#y"),
        r#"{"label":"../../absolute-looking/./%2F?x#y"}"#,
    )
    .await;
}

#[tokio::test]
async fn actual_encoded_limit_is_inclusive_and_overflow_has_no_io() {
    // The compact envelope occupies 12 bytes; escape sequences count as bytes.
    let max = "a".repeat(65_536 - 12);
    check_start(Some(&max), &format!("{{\"label\":\"{max}\"}}")).await;
    let escaped = format!("{}\u{0}", "a".repeat(65_536 - 12 - 6));
    let expected = format!("{{\"label\":\"{}\\u0000\"}}", "a".repeat(65_536 - 12 - 6));
    assert_eq!(expected.len(), 65_536);
    check_start(Some(&escaped), &expected).await;

    let (listener, endpoint) = listen().await;
    let desktop = prepared(endpoint.clone());
    for label in [
        "a".repeat(65_537 - 12),
        format!("{}\u{0}", "a".repeat(65_537 - 12 - 6)),
    ] {
        let future = desktop.start_recording(Some(&label));
        tokio::pin!(future);
        let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        let error = match first {
            Poll::Ready(Err(error)) => error,
            _ => panic!("oversized encoded label must fail before I/O"),
        };
        assert_eq!(error, Error::ResponseTooLarge);
        for output in [format!("{error:?}"), error.to_string()] {
            assert!(!output.contains(TOKEN));
            assert!(!output.contains(&endpoint));
            assert!(!output.contains(&label));
        }
        quiet(&listener).await;
    }
}

#[tokio::test]
async fn start_error_does_not_expose_label_bearer_endpoint_or_response() {
    let (listener, endpoint) = listen().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let _ = read_request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 19\r\nConnection: close\r\n\r\nserver-body-secret!").await.unwrap();
        drop(stream);
        quiet(&listener).await;
    });
    let desktop = prepared(endpoint.clone());
    let error = timeout(WATCH, desktop.start_recording(Some("label-secret")))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 400 });
    for output in [
        format!("{error:?}"),
        error.to_string(),
        format!("{desktop:?}"),
    ] {
        for secret in [
            TOKEN,
            endpoint.as_str(),
            "label-secret",
            "server-body-secret",
            "synthetic-expiry-secret",
        ] {
            assert!(!output.contains(secret));
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}
