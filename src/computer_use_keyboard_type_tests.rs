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
const TOKEN: &str = "synthetic-type-token";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/type-prefix", listener.local_addr().unwrap());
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

async fn exchange(text: &str, delay: Option<Duration>, expected: String) {
    let (listener, endpoint) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let bytes = read_request(&mut stream).await;
        let request = std::str::from_utf8(&bytes).unwrap();
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            head.lines().next(),
            Some("POST /type-prefix/computeruse/keyboard/type HTTP/1.1")
        );
        assert_eq!(body, expected);
        assert_eq!(
            header(head, "authorization"),
            Some("Bearer synthetic-type-token")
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
        assert!(timeout(QUIET, listener.accept()).await.is_err());
    });
    timeout(WATCH, prepared(endpoint).type_text(text, delay))
        .await
        .unwrap()
        .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn literal_text_and_exact_delay_conversion_on_wire() {
    let max = Duration::from_millis(9_007_199_254_740_991);
    for (text, delay, expected) in [
        ("", None, r#"{"text":""}"#),
        (
            "hello",
            Some(Duration::ZERO),
            r#"{"text":"hello","delay":0}"#,
        ),
        (
            "é雪",
            Some(Duration::from_nanos(1)),
            r#"{"text":"é雪","delay":1}"#,
        ),
        (
            "line\n\t\0\"\\",
            Some(Duration::from_millis(50)),
            r#"{"text":"line\n\t\u0000\"\\","delay":50}"#,
        ),
        (
            "fraction",
            Some(Duration::from_nanos(1_000_001)),
            r#"{"text":"fraction","delay":2}"#,
        ),
        (
            "max",
            Some(max),
            r#"{"text":"max","delay":9007199254740991}"#,
        ),
    ] {
        exchange(text, delay, expected.to_owned()).await;
    }
}

#[tokio::test]
async fn serialized_body_inclusive_limit_counts_escaping() {
    // JSON wrapper is 11 bytes; newline contributes two serialized bytes.
    let text = format!("{}\n", "x".repeat(65_523));
    let expected = format!("{{\"text\":\"{}\\n\"}}", "x".repeat(65_523));
    assert_eq!(expected.len(), 65_536);
    exchange(&text, None, expected).await;

    let (listener, endpoint) = listener().await;
    let over = format!("{}\n", "x".repeat(65_524));
    assert_eq!(
        timeout(WATCH, prepared(endpoint).type_text(&over, None))
            .await
            .unwrap(),
        Err(Error::ResponseTooLarge)
    );
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

#[tokio::test]
async fn invalid_delay_precedes_oversized_text_and_neither_sends() {
    let (listener, endpoint) = listener().await;
    let client = prepared(endpoint);
    let huge = "x".repeat(2_000_000);
    let max_plus_one = Duration::from_millis(9_007_199_254_740_991) + Duration::from_nanos(1);
    crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER
        .scope(Cell::new(0), async {
            assert_eq!(
                timeout(WATCH, client.type_text(&huge, Some(max_plus_one)))
                    .await
                    .unwrap(),
                Err(Error::InvalidConfig)
            );
            assert_eq!(
                crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER.with(Cell::get),
                0,
                "delay must be validated before serialization"
            );
        })
        .await;
    assert!(timeout(QUIET, listener.accept()).await.is_err());
    for input in [huge, "\0".repeat(2_000_000)] {
        crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER
            .scope(Cell::new(0), async {
                assert_eq!(
                    timeout(WATCH, client.type_text(&input, None))
                        .await
                        .unwrap(),
                    Err(Error::ResponseTooLarge)
                );
                let observed =
                    crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER.with(Cell::get);
                assert!((1..=65_536).contains(&observed));
            })
            .await;
        assert!(timeout(QUIET, listener.accept()).await.is_err());
    }
}
