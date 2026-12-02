use super::*;
use crate::{Error, PreparedComputerUse, PreparedToolbox};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(100);
const TOKEN: &str = "synthetic-key-bearer-secret";
const LIMIT: usize = 65_536;

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "synthetic-key-expiry".into(),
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
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        assert!(bytes.len() <= LIMIT + 4096);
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

async fn check_key(key: &str, modifiers: Option<&[ComputerUseKeyboardModifier]>, expected: String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/opaque/%2F/雪", listener.local_addr().unwrap());
    let desktop = prepared(endpoint);
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let bytes = read_request(&mut stream).await;
        let end = bytes
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap();
        let headers = std::str::from_utf8(&bytes[..end]).unwrap();
        assert_eq!(
            headers.lines().next(),
            Some("POST /opaque/%2F/%E9%9B%AA/computeruse/keyboard/key HTTP/1.1")
        );
        assert_eq!(
            header(headers, "authorization"),
            Some("Bearer synthetic-key-bearer-secret")
        );
        assert_eq!(header(headers, "content-type"), Some("application/json"));
        assert_eq!(header(headers, "accept"), Some("application/json"));
        assert_eq!(header(headers, "accept-encoding"), Some("identity"));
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
        assert_eq!(&bytes[end + 4..], expected.as_bytes());
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        drop(stream);
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected follow-up"
        );
    });
    timeout(WATCH, desktop.press_key(key, modifiers))
        .await
        .unwrap()
        .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn key_wire_literal_input_and_modifier_optionals() {
    use ComputerUseKeyboardModifier::{Alt, Cmd, Ctrl, Shift};
    check_key("", None, r#"{"key":""}"#.into()).await;
    check_key("", Some(&[]), r#"{"key":"","modifiers":[]}"#.into()).await;
    check_key(
        "雪\n\t\u{0}\\\"",
        Some(&[Shift, Ctrl, Alt, Cmd, Ctrl, Shift]),
        "{\"key\":\"雪\\n\\t\\u0000\\\\\\\"\",\"modifiers\":[\"shift\",\"ctrl\",\"alt\",\"cmd\",\"ctrl\",\"shift\"]}".into(),
    )
    .await;
    // Typed input is a slice of the public enum, not arbitrary strings.
    fn require_traits<T: Clone + Copy + std::fmt::Debug + PartialEq + Eq>() {}
    require_traits::<ComputerUseKeyboardModifier>();
    let modifiers: &[crate::ComputerUseKeyboardModifier] = &[Cmd];
    check_key(
        "Enter",
        Some(modifiers),
        r#"{"key":"Enter","modifiers":["cmd"]}"#.into(),
    )
    .await;
}

#[tokio::test]
async fn key_serialized_bound_is_inclusive_and_counts_escapes() {
    let plain = "x".repeat(LIMIT - 10);
    let expected = format!("{{\"key\":\"{plain}\"}}");
    assert_eq!(expected.len(), LIMIT);
    check_key(&plain, None, expected).await;

    let escaped = format!("\u{0}{}", "x".repeat(LIMIT - 16));
    let expected = format!("{{\"key\":\"\\u0000{}\"}}", "x".repeat(LIMIT - 16));
    assert_eq!(expected.len(), LIMIT);
    check_key(&escaped, None, expected).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desktop = prepared(format!("http://{}", listener.local_addr().unwrap()));
    for key in [
        "x".repeat(LIMIT - 9),
        format!("\u{0}{}", "x".repeat(LIMIT - 15)),
    ] {
        assert_eq!(
            timeout(WATCH, desktop.press_key(&key, None)).await.unwrap(),
            Err(Error::ResponseTooLarge)
        );
    }
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "overflow must not dispatch"
    );
}

#[tokio::test]
async fn huge_key_and_modifier_slice_fail_before_io() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let desktop = prepared(format!("http://{}", listener.local_addr().unwrap()));
    let huge_key = "sensitive-key".repeat(200_000);
    let huge_modifiers = vec![ComputerUseKeyboardModifier::Ctrl; 200_000];
    use crate::sandbox_capture_support::CAPTURE_JSON_WRITE_OBSERVER;
    use std::cell::Cell;

    CAPTURE_JSON_WRITE_OBSERVER
        .scope(Cell::new(0), async {
            assert_eq!(
                timeout(WATCH, desktop.press_key(&huge_key, None))
                    .await
                    .unwrap(),
                Err(Error::ResponseTooLarge)
            );
            let peak = CAPTURE_JSON_WRITE_OBSERVER.with(Cell::get);
            assert!(peak > 0 && peak <= LIMIT);
        })
        .await;
    CAPTURE_JSON_WRITE_OBSERVER
        .scope(Cell::new(0), async {
            assert_eq!(
                timeout(WATCH, desktop.press_key("", Some(&huge_modifiers)))
                    .await
                    .unwrap(),
                Err(Error::ResponseTooLarge)
            );
            let peak = CAPTURE_JSON_WRITE_OBSERVER.with(Cell::get);
            assert!(peak > 0 && peak <= LIMIT);
        })
        .await;
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "overflow must not dispatch"
    );
}
