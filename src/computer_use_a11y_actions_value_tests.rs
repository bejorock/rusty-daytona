use crate::{Error, PreparedComputerUse, PreparedToolbox};
use std::{cell::Cell, future::Future, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(100);
const TOKEN: &str = "synthetic-value-token";
const LIMIT: usize = 65_536;

async fn bind() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/value-prefix/%2F/雪",
        listener.local_addr().unwrap()
    );
    (listener, endpoint)
}

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "synthetic-value-expiry".into(),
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
    let mut buffer = [0; 4096];
    loop {
        let count = timeout(WATCH, stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(count, 0);
        bytes.extend_from_slice(&buffer[..count]);
        assert!(bytes.len() <= 80_000);
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let length: usize = header(head, "content-length").unwrap().parse().unwrap();
            if bytes.len() >= end + 4 + length {
                assert_eq!(bytes.len(), end + 4 + length);
                return bytes;
            }
        }
    }
}

async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

async fn exchange(id: &str, value: &str, expected: String) {
    let (listener, endpoint) = bind().await;
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let bytes = read_request(&mut stream).await;
        let request = std::str::from_utf8(&bytes).unwrap();
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            head.lines().next(),
            Some("POST /value-prefix/%2F/%E9%9B%AA/computeruse/a11y/node/value HTTP/1.1")
        );
        assert_eq!(body, expected);
        assert_eq!(
            header(head, "authorization"),
            Some("Bearer synthetic-value-token")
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
        assert_eq!(header(head, "x-api-key"), None);
        assert_eq!(header(head, "transfer-encoding"), None);
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        drop(stream);
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&listener).await;
    });
    timeout(WATCH, prepared(endpoint).accessibility_set_value(id, value))
        .await
        .unwrap()
        .unwrap();
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn set_value_sends_literal_fields_in_one_compact_request() {
    for (id, value, expected) in [
        ("", "", r#"{"id":"","value":""}"#),
        (
            "雪😀",
            "é\u{0}\n\r\t\"\\",
            r#"{"id":"雪😀","value":"é\u0000\n\r\t\"\\"}"#,
        ),
        (
            " /../%2F?x=y#z\"\\\n",
            "https://example.invalid/a?b=c#d\u{1f}",
            r#"{"id":" /../%2F?x=y#z\"\\\n","value":"https://example.invalid/a?b=c#d\u001f"}"#,
        ),
    ] {
        exchange(id, value, expected.to_owned()).await;
    }
}

#[tokio::test]
async fn set_value_serialized_limit_is_inclusive_and_counts_escapes() {
    // The compact {"id":"","value":""} envelope is 20 bytes.
    let exact = "a".repeat(LIMIT - 20);
    let expected = format!("{{\"id\":\"{exact}\",\"value\":\"\"}}");
    assert_eq!(expected.len(), LIMIT);
    exchange(&exact, "", expected).await;
    let escaped = format!("{}\0", "a".repeat(LIMIT - 20 - 6));
    let expected = format!(
        "{{\"id\":\"\",\"value\":\"{}\\u0000\"}}",
        "a".repeat(LIMIT - 20 - 6)
    );
    assert_eq!(expected.len(), LIMIT);
    exchange("", &escaped, expected).await;

    let (listener, endpoint) = bind().await;
    let client = prepared(endpoint);
    let over_plain = "a".repeat(LIMIT + 1 - 20);
    let over_escaped = format!("{}\0", "a".repeat(LIMIT + 1 - 20 - 6));
    assert_eq!(
        format!("{{\"id\":\"{over_plain}\",\"value\":\"\"}}").len(),
        LIMIT + 1
    );
    assert_eq!(
        format!(
            "{{\"id\":\"\",\"value\":\"{}\\u0000\"}}",
            "a".repeat(LIMIT + 1 - 20 - 6)
        )
        .len(),
        LIMIT + 1
    );
    for (id, value) in [(over_plain.as_str(), ""), ("", over_escaped.as_str())] {
        let future = client.accessibility_set_value(id, value);
        tokio::pin!(future);
        let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        assert!(matches!(first, Poll::Ready(Err(Error::ResponseTooLarge))));
        quiet(&listener).await;
    }
}

#[tokio::test]
async fn independently_huge_id_and_value_use_bounded_writer_and_never_connect() {
    let (listener, endpoint) = bind().await;
    let client = prepared(endpoint);
    for input in ["x".repeat(2_000_000), "\0".repeat(2_000_000)] {
        for (id, value) in [(input.as_str(), ""), ("", input.as_str())] {
            crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER
                .scope(Cell::new(0), async {
                    let future = client.accessibility_set_value(id, value);
                    tokio::pin!(future);
                    let first =
                        std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
                    assert!(matches!(first, Poll::Ready(Err(Error::ResponseTooLarge))));
                    let peak =
                        crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER.with(Cell::get);
                    assert!((1..=LIMIT).contains(&peak));
                })
                .await;
            quiet(&listener).await;
        }
    }
}
