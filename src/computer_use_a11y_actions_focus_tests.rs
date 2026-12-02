use super::*;
use crate::PreparedToolbox;
use std::{cell::Cell, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(75);
const TOKEN: &str = "synthetic-focus-token";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/focus-prefix", listener.local_addr().unwrap());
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

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let count = timeout(WATCH, stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(count, 0);
        bytes.extend_from_slice(&buffer[..count]);
        assert!(bytes.len() <= 70_000);
        if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let length: usize = header(head, "content-length").unwrap().parse().unwrap();
            if bytes.len() >= end + 4 + length {
                assert_eq!(bytes.len(), end + 4 + length);
                return bytes;
            }
        }
    }
}

async fn exchange(id: &str, expected: String) {
    let (server_listener, endpoint) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, server_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let bytes = read_request(&mut stream).await;
        let request = std::str::from_utf8(&bytes).unwrap();
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            head.lines().next(),
            Some("POST /focus-prefix/computeruse/a11y/node/focus HTTP/1.1")
        );
        assert_eq!(body, expected);
        assert_eq!(
            header(head, "authorization"),
            Some("Bearer synthetic-focus-token")
        );
        assert_eq!(header(head, "content-type"), Some("application/json"));
        assert_eq!(header(head, "accept"), Some("application/json"));
        assert_eq!(header(head, "accept-encoding"), Some("identity"));
        assert_eq!(header(head, "x-daytona-source"), Some("sdk-rust"));
        assert_eq!(
            header(head, "x-daytona-sdk-version"),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            header(head, "user-agent"),
            Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
        );
        assert_eq!(
            header(head, "content-length"),
            Some(body.len().to_string().as_str())
        );
        assert_eq!(header(head, "transfer-encoding"), None);
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        assert!(timeout(QUIET, server_listener.accept()).await.is_err());
    });
    timeout(WATCH, prepared(endpoint).accessibility_focus(id))
        .await
        .unwrap()
        .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn focus_sends_exact_literal_id_on_fixed_route() {
    for (id, expected) in [
        ("", r#"{"id":""}"#),
        ("é雪", r#"{"id":"é雪"}"#),
        ("line\n\t\0\"\\", r#"{"id":"line\n\t\u0000\"\\"}"#),
        (
            "https://example.invalid/a?x=1#frag",
            r#"{"id":"https://example.invalid/a?x=1#frag"}"#,
        ),
    ] {
        exchange(id, expected.to_owned()).await;
    }
}

#[tokio::test]
async fn focus_serialized_limit_is_inclusive_and_counts_escapes() {
    // The object wrapper contributes 9 bytes; newline contributes two.
    let id = format!("{}\n", "x".repeat(65_525));
    let expected = format!("{{\"id\":\"{}\\n\"}}", "x".repeat(65_525));
    assert_eq!(expected.len(), 65_536);
    exchange(&id, expected).await;

    let (server_listener, endpoint) = listener().await;
    let over = format!("{}\n", "x".repeat(65_526));
    let over_body = format!("{{\"id\":\"{}\\n\"}}", "x".repeat(65_526));
    assert_eq!(over_body.len(), 65_537);
    assert_eq!(
        timeout(WATCH, prepared(endpoint).accessibility_focus(&over))
            .await
            .unwrap(),
        Err(Error::ResponseTooLarge)
    );
    assert!(timeout(QUIET, server_listener.accept()).await.is_err());
}

#[tokio::test]
async fn focus_huge_ids_use_bounded_writer_and_send_nothing() {
    let (server_listener, endpoint) = listener().await;
    let client = prepared(endpoint);
    for id in ["x".repeat(2_000_000), "\0".repeat(2_000_000)] {
        crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER
            .scope(Cell::new(0), async {
                assert_eq!(
                    timeout(WATCH, client.accessibility_focus(&id))
                        .await
                        .unwrap(),
                    Err(Error::ResponseTooLarge)
                );
                let observed =
                    crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER.with(Cell::get);
                assert!((1..=65_536).contains(&observed));
            })
            .await;
        assert!(timeout(QUIET, server_listener.accept()).await.is_err());
    }
}
