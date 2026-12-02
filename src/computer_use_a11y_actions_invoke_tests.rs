use crate::{Error, PreparedComputerUse, PreparedToolbox};
use std::{cell::Cell, future::Future, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const LIMIT: usize = 65_536;
const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(100);
const TOKEN: &str = "synthetic-invoke-bearer";

async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/invoke-prefix/%2F/雪",
        listener.local_addr().unwrap()
    );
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
    let mut buffer = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buffer[..n]);
        assert!(bytes.len() <= LIMIT + 4096);
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let length = header(head, "content-length")
                .unwrap()
                .parse::<usize>()
                .unwrap();
            if bytes.len() >= end + 4 + length {
                assert_eq!(bytes.len(), end + 4 + length);
                return bytes;
            }
        }
    }
}

async fn check_invoke(id: &str, action: Option<&str>, expected: &str) {
    let (listener, endpoint) = listen().await;
    let expected = expected.as_bytes().to_vec();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let bytes = read_request(&mut stream).await;
        let end = bytes
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap();
        let head = std::str::from_utf8(&bytes[..end]).unwrap();
        assert_eq!(
            head.lines().next(),
            Some("POST /invoke-prefix/%2F/%E9%9B%AA/computeruse/a11y/node/invoke HTTP/1.1")
        );
        assert_eq!(
            header(head, "authorization"),
            Some("Bearer synthetic-invoke-bearer")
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
        assert_eq!(header(head, "transfer-encoding"), None);
        assert_eq!(&bytes[end + 4..], expected);
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        drop(stream);
        timeout(WATCH, released).await.unwrap().unwrap();
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected follow-up"
        );
    });
    let desktop = prepared(endpoint);
    timeout(WATCH, desktop.accessibility_invoke(id, action))
        .await
        .unwrap()
        .unwrap();
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn invoke_sends_literal_id_and_optional_action() {
    check_invoke("", None, r#"{"id":""}"#).await;
    check_invoke("", Some(""), r#"{"id":"","action":""}"#).await;
    check_invoke(
        "雪\"\\\n\r\t\u{0}/../%2F?x#y",
        Some(" MiXeD 雪\"\\\n\t\u{1f} /?x#y "),
        "{\"id\":\"雪\\\"\\\\\\n\\r\\t\\u0000/../%2F?x#y\",\"action\":\" MiXeD 雪\\\"\\\\\\n\\t\\u001f /?x#y \"}",
    )
    .await;
}

#[tokio::test]
async fn invoke_serialized_boundary_counts_both_fields_and_escapes() {
    // The compact envelopes with no action and an empty action are 9 and 21 bytes.
    let id = "a".repeat(LIMIT - 9);
    let expected = format!("{{\"id\":\"{id}\"}}");
    assert_eq!(expected.len(), LIMIT);
    check_invoke(&id, None, &expected).await;

    let id = format!("\u{0}{}", "a".repeat(LIMIT - 21 - 6));
    let expected = format!(
        "{{\"id\":\"\\u0000{}\",\"action\":\"\"}}",
        "a".repeat(LIMIT - 21 - 6)
    );
    assert_eq!(expected.len(), LIMIT);
    check_invoke(&id, Some(""), &expected).await;

    let action = format!("\u{0}{}", "b".repeat(LIMIT - 21 - 6));
    let expected = format!(
        "{{\"id\":\"\",\"action\":\"\\u0000{}\"}}",
        "b".repeat(LIMIT - 21 - 6)
    );
    assert_eq!(expected.len(), LIMIT);
    check_invoke("", Some(&action), &expected).await;

    let (listener, endpoint) = listen().await;
    let desktop = prepared(endpoint);
    let id_plain = "a".repeat(LIMIT + 1 - 9);
    let id_escaped = format!("\u{0}{}", "a".repeat(LIMIT + 1 - 21 - 6));
    let action_escaped = format!("\u{0}{}", "b".repeat(LIMIT + 1 - 21 - 6));
    for (id, action) in [
        (id_plain.as_str(), None),
        (id_escaped.as_str(), Some("")),
        ("", Some(action_escaped.as_str())),
    ] {
        crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER
            .scope(Cell::new(0), async {
                let future = desktop.accessibility_invoke(id, action);
                tokio::pin!(future);
                let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
                assert!(matches!(first, Poll::Ready(Err(Error::ResponseTooLarge))));
                let peak =
                    crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER.with(Cell::get);
                assert!(peak > 0 && peak <= LIMIT);
            })
            .await;
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "overflow dispatched"
        );
    }
}

#[tokio::test]
async fn invoke_independently_huge_id_and_action_use_bounded_writer_before_io() {
    let (listener, endpoint) = listen().await;
    let desktop = prepared(endpoint.clone());
    let huge_id = "sensitive-id".repeat(200_000);
    let huge_action = "sensitive-action\u{0}".repeat(200_000);
    for (id, action) in [(huge_id.as_str(), None), ("", Some(huge_action.as_str()))] {
        crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER
            .scope(Cell::new(0), async {
                let future = desktop.accessibility_invoke(id, action);
                tokio::pin!(future);
                let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
                let error = match first {
                    Poll::Ready(Err(error)) => error,
                    _ => panic!("oversized invoke must fail before I/O"),
                };
                assert_eq!(error, Error::ResponseTooLarge);
                let peak =
                    crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER.with(Cell::get);
                assert!(peak > 0 && peak <= LIMIT);
                for output in [format!("{error:?}"), error.to_string()] {
                    assert!(!output.contains(TOKEN));
                    assert!(!output.contains(&endpoint));
                    assert!(!output.contains("sensitive-id"));
                    assert!(!output.contains("sensitive-action"));
                }
            })
            .await;
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "overflow dispatched"
        );
    }
}
