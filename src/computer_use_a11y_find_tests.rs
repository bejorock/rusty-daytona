use super::*;
use crate::PreparedToolbox;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const TOKEN: &str = "synthetic-find-bearer";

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

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    let end = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        assert!(bytes.len() < 16_384);
    };
    let headers = std::str::from_utf8(&bytes[..end]).unwrap().to_owned();
    let length: usize = header(&headers, "content-length").unwrap().parse().unwrap();
    assert!(length <= 65_536);
    while bytes.len() - end < length {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
    }
    assert_eq!(bytes.len() - end, length);
    (headers, bytes[end..].to_vec())
}

async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

const MATCHES: &str = r#"{"matches":[{"id":"first","role":"r","name":"one","bounds":{"x":0,"y":0,"width":0,"height":0},"states":[]},{"id":"second","role":"r","name":"two","bounds":{"x":0,"y":0,"width":0,"height":0},"states":[]},{"id":"first","role":"r","name":"one","bounds":{"x":0,"y":0,"width":0,"height":0},"states":[]}],"truncated":true}"#;
const EMPTY: &str = r#"{"matches":[],"truncated":false}"#;

async fn exchange(
    scope: ComputerUseA11yScope,
    options: ComputerUseA11yFindOptions<'_>,
    expected: String,
    response: &'static str,
) -> ComputerUseA11yFindResult {
    let (listener, endpoint) = listener().await;
    let task = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert_eq!(
            headers.lines().next(),
            Some("POST /opaque/%2F/%E9%9B%AA/computeruse/a11y/find HTTP/1.1")
        );
        assert_eq!(
            header(&headers, "authorization"),
            Some("Bearer synthetic-find-bearer")
        );
        assert_eq!(header(&headers, "content-type"), Some("application/json"));
        assert_eq!(header(&headers, "accept"), Some("application/json"));
        assert_eq!(header(&headers, "accept-encoding"), Some("identity"));
        assert_eq!(header(&headers, "x-daytona-source"), Some("sdk-rust"));
        assert_eq!(
            header(&headers, "x-daytona-sdk-version"),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            header(&headers, "user-agent"),
            Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
        );
        assert!(header(&headers, "transfer-encoding").is_none());
        assert_eq!(body, expected.as_bytes());
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len());
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(response.as_bytes()).await.unwrap();
        drop(stream);
        quiet(&listener).await;
    });
    let result = timeout(WATCH, prepared(endpoint).accessibility_find(scope, options))
        .await
        .unwrap()
        .unwrap();
    timeout(WATCH, task).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn exact_find_body_omission_empty_and_ordered_results() {
    let result = exchange(
        ComputerUseA11yScope::Focused,
        ComputerUseA11yFindOptions::default(),
        r#"{"scope":"focused"}"#.into(),
        MATCHES,
    )
    .await;
    assert!(result.truncated());
    let ids: Vec<_> = result
        .matches()
        .iter()
        .map(|node| node.expose_id())
        .collect();
    assert_eq!(ids, ["first", "second", "first"]);
    let result = exchange(
        ComputerUseA11yScope::Pid,
        ComputerUseA11yFindOptions {
            role: Some(""),
            name: Some(""),
            states: Some(&[]),
            name_match: Some(ComputerUseA11yNameMatch::Exact),
            ..Default::default()
        },
        r#"{"scope":"pid","role":"","name":"","nameMatch":"exact","states":[]}"#.into(),
        EMPTY,
    )
    .await;
    assert!(result.matches().is_empty());
    assert!(!result.truncated());
}

#[tokio::test]
async fn find_forwards_literal_regex_escaped_utf8_signed_numbers_and_duplicate_states() {
    let states = ["enabled", "雪\"\\\n", "enabled", ""];
    exchange(
        ComputerUseA11yScope::All,
        ComputerUseA11yFindOptions {
            pid: Some(i64::MIN),
            role: Some("r\"\\\n雪"),
            name: Some("[invalid(雪\\\"\n"),
            name_match: Some(ComputerUseA11yNameMatch::Regex),
            states: Some(&states),
            limit: Some(-42),
        },
        "{\"scope\":\"all\",\"pid\":-9223372036854775808,\"role\":\"r\\\"\\\\\\n雪\",\"name\":\"[invalid(雪\\\\\\\"\\n\",\"nameMatch\":\"regex\",\"limit\":-42,\"states\":[\"enabled\",\"雪\\\"\\\\\\n\",\"enabled\",\"\"]}".into(),
        EMPTY,
    )
    .await;
    exchange(
        ComputerUseA11yScope::Focused,
        ComputerUseA11yFindOptions {
            pid: Some(-1),
            limit: Some(i64::MAX),
            name_match: Some(ComputerUseA11yNameMatch::Substring),
            ..Default::default()
        },
        r#"{"scope":"focused","pid":-1,"nameMatch":"substring","limit":9223372036854775807}"#
            .into(),
        EMPTY,
    )
    .await;
}

#[tokio::test]
async fn find_actual_serialized_body_limit_is_inclusive_and_overflow_has_no_io() {
    let prefix = r#"{"scope":"all","name":""#;
    let suffix = "\"}";
    let name = "x".repeat(65_536 - prefix.len() - suffix.len());
    let expected = format!("{prefix}{name}{suffix}");
    assert_eq!(expected.len(), 65_536);
    exchange(
        ComputerUseA11yScope::All,
        ComputerUseA11yFindOptions {
            name: Some(&name),
            ..Default::default()
        },
        expected,
        EMPTY,
    )
    .await;

    let (listener, endpoint) = listener().await;
    let too_long = format!("{name}x");
    assert_eq!(prefix.len() + too_long.len() + suffix.len(), 65_537);
    let result = timeout(
        WATCH,
        prepared(endpoint).accessibility_find(
            ComputerUseA11yScope::All,
            ComputerUseA11yFindOptions {
                name: Some(&too_long),
                ..Default::default()
            },
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(Error::ResponseTooLarge)));
    quiet(&listener).await;
}
