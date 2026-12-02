use crate::{Error, PreparedComputerUse, PreparedToolbox};
use std::{cell::Cell, future::Future, task::Poll, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(100);
const TOKEN: &str = "synthetic-hotkey-token";
const PREFIX: &str = "synthetic-hotkey-prefix";

async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/{PREFIX}/%2F/雪", listener.local_addr().unwrap());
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
        assert!(bytes.len() <= 80_000);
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

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected request"
    );
}

async fn check_hotkey(keys: &str, expected_body: &str) {
    let (listener, endpoint) = listen().await;
    let expected = expected_body.as_bytes().to_vec();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let server =
        tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let bytes = read_request(&mut stream).await;
            let end = bytes
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
                .unwrap();
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            assert_eq!(
            head.lines().next(),
            Some("POST /synthetic-hotkey-prefix/%2F/%E9%9B%AA/computeruse/keyboard/hotkey HTTP/1.1")
        );
            assert_eq!(
                header(head, "authorization"),
                Some("Bearer synthetic-hotkey-token")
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
            quiet(&listener).await;
        });
    let desktop = prepared(endpoint);
    timeout(WATCH, desktop.hotkey(keys)).await.unwrap().unwrap();
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn hotkey_is_one_literal_compact_request() {
    check_hotkey("", r#"{"keys":""}"#).await;
    check_hotkey("雪⌘+😀", r#"{"keys":"雪⌘+😀"}"#).await;
    check_hotkey(
        "quote\" backslash\\\n\r\t\u{0}\u{1f}",
        "{\"keys\":\"quote\\\" backslash\\\\\\n\\r\\t\\u0000\\u001f\"}",
    )
    .await;
    check_hotkey(
        "  Ctrl++unknown /../ %2F?x#y + + Shift  ",
        r#"{"keys":"  Ctrl++unknown /../ %2F?x#y + + Shift  "}"#,
    )
    .await;
}

#[tokio::test]
async fn hotkey_serialized_cap_is_inclusive_and_counts_escapes() {
    // The compact {"keys":""} envelope occupies 11 UTF-8 bytes.
    let exact = "a".repeat(65_536 - 11);
    let expected = format!("{{\"keys\":\"{exact}\"}}");
    assert_eq!(expected.len(), 65_536);
    check_hotkey(&exact, &expected).await;
    let escaped = format!("{}\u{0}", "a".repeat(65_536 - 11 - 6));
    let expected = format!("{{\"keys\":\"{}\\u0000\"}}", "a".repeat(65_536 - 11 - 6));
    assert_eq!(expected.len(), 65_536);
    check_hotkey(&escaped, &expected).await;

    let (listener, endpoint) = listen().await;
    let desktop = prepared(endpoint.clone());
    for keys in [
        "a".repeat(65_537 - 11),
        format!("{}\u{0}", "a".repeat(65_537 - 11 - 6)),
    ] {
        let future = desktop.hotkey(&keys);
        tokio::pin!(future);
        let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        let error = match first {
            Poll::Ready(Err(error)) => error,
            _ => panic!("oversized hotkey must fail before I/O"),
        };
        assert_eq!(error, Error::ResponseTooLarge);
        for output in [format!("{error:?}"), error.to_string()] {
            assert!(!output.contains(TOKEN));
            assert!(!output.contains(&endpoint));
            assert!(!output.contains(&keys));
        }
        quiet(&listener).await;
    }
}

#[tokio::test]
async fn huge_hotkeys_use_observed_bounded_writer_and_never_connect() {
    let (listener, endpoint) = listen().await;
    let desktop = prepared(endpoint);
    for keys in ["x".repeat(2_000_000), "\u{0}".repeat(2_000_000)] {
        crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER
            .scope(Cell::new(0), async {
                let future = desktop.hotkey(&keys);
                tokio::pin!(future);
                let first = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
                assert!(matches!(first, Poll::Ready(Err(Error::ResponseTooLarge))));
                let retained =
                    crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER.with(Cell::get);
                assert!(
                    retained > 0,
                    "the actual request must use the observed writer"
                );
                assert!(retained <= 65_536);
            })
            .await;
        quiet(&listener).await;
    }
}
