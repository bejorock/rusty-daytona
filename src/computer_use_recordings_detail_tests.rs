use super::*;
use crate::PreparedToolbox;
use std::{future::Future, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const TOKEN: &str = "synthetic-recording-detail-bearer";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/opaque/%2F/雪", listener.local_addr().unwrap());
    (listener, endpoint)
}

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "synthetic-expiry".into(),
        },
    }
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let count = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(count, 0);
        request.extend_from_slice(&chunk[..count]);
        if request.windows(4).any(|part| part == b"\r\n\r\n") {
            return request;
        }
        assert!(request.len() < 16_384);
    }
}

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn check_detail(id: &str, encoded: &str) {
    let (listener, endpoint) = listener().await;
    let expected = format!("GET /opaque/%2F/%E9%9B%AA/computeruse/recordings/{encoded} HTTP/1.1");
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        let end = request.windows(4).position(|p| p == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(request.len(), end, "detail GET must have no body");
        let text = std::str::from_utf8(&request).unwrap();
        assert_eq!(text.lines().next(), Some(expected.as_str()));
        assert_eq!(
            header(text, "authorization"),
            Some("Bearer synthetic-recording-detail-bearer")
        );
        assert_eq!(header(text, "accept"), Some("application/json"));
        assert_eq!(header(text, "accept-encoding"), Some("identity"));
        assert!(header(text, "content-type").is_none());
        assert!(header(text, "transfer-encoding").is_none());
        assert!(matches!(header(text, "content-length"), None | Some("0")));
        let mut extra = [0; 1];
        assert!(
            timeout(QUIET, stream.read(&mut extra)).await.is_err(),
            "detail GET must not send a delayed body"
        );
        let body = br#"{"id":"different-server-id","fileName":"inert-name","filePath":"/inert/path","startTime":"2024-02-29T12:34:56Z","status":"unknown-future-status"}"#;
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        drop(stream);
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "detail GET must not trigger another request"
        );
    });
    let client = prepared(endpoint);
    let recording = timeout(WATCH, client.get_recording(id))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(id, recording.expose_id());
    assert_eq!(recording.expose_id(), "different-server-id");
    assert_eq!(recording.expose_file_name(), "inert-name");
    assert_eq!(recording.expose_file_path(), "/inert/path");
    assert_eq!(recording.expose_status(), "unknown-future-status");
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn detail_uses_original_encoded_segment_and_accepts_different_response_id() {
    check_detail(" 雪/a%?#+&=~ ", "%20%E9%9B%AA%2Fa%25%3F%23%2B%26%3D~%20").await;
    check_detail(" . ", "%20.%20").await;
    check_detail(" .. ", "%20..%20").await;
    check_detail("\u{1c}a\u{2003}", "%1Ca%E2%80%83").await;
}

#[tokio::test]
async fn blank_python_whitespace_and_exact_dot_segments_fail_on_first_poll_without_io() {
    let (listener, endpoint) = listener().await;
    let client = prepared(endpoint);
    for id in [
        "",
        " ",
        "\t\n\r",
        "\u{a0}\u{2003}\u{3000}",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        ".",
        "..",
    ] {
        let future = client.get_recording(id);
        tokio::pin!(future);
        let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        assert!(matches!(first, Poll::Ready(Err(Error::InvalidConfig))));
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "invalid ID must not perform I/O"
        );
    }
}
