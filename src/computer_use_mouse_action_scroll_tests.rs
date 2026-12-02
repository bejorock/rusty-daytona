use super::*;
use crate::PreparedToolbox;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(75);
const TOKEN: &str = "synthetic-scroll-bearer-secret";
const EXTRA: &str = "synthetic-scroll-response-secret";

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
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
        if let Some(end) = data.windows(4).position(|part| part == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..end]).unwrap();
            let length = header(headers, "content-length")
                .unwrap()
                .parse::<usize>()
                .unwrap();
            if data.len() >= end + 4 + length {
                assert_eq!(data.len(), end + 4 + length);
                return data;
            }
        }
    }
}

async fn exchange(
    x: i64,
    y: i64,
    direction: ComputerUseScrollDirection,
    amount: Option<i64>,
    expected: serde_json::Value,
    body: &str,
) -> (Result<ComputerUseScrollResult, Error>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/scroll-prefix/%2F/雪",
        listener.local_addr().unwrap()
    );
    let response_body = body.to_owned();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        let text = std::str::from_utf8(&request).unwrap();
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            headers.lines().next(),
            Some("POST /scroll-prefix/%2F/%E9%9B%AA/computeruse/mouse/scroll HTTP/1.1")
        );
        assert_eq!(
            header(headers, "authorization"),
            Some(format!("Bearer {TOKEN}").as_str())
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
        assert!(
            !body.chars().any(char::is_whitespace),
            "body must be compact"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body).unwrap(),
            expected
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            response_body.len(), response_body
        );
        timeout(WATCH, stream.write_all(response.as_bytes()))
            .await
            .unwrap()
            .unwrap();
        drop(stream);
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected follow-up request"
        );
    });
    let desktop = PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint: endpoint.clone(),
            token: TOKEN.into(),
            expires_at: "synthetic-scroll-expiry-secret".into(),
        },
    };
    let result = timeout(WATCH, desktop.scroll_mouse(x, y, direction, amount))
        .await
        .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    (result, endpoint)
}

fn assert_redacted(text: &str, endpoint: &str) {
    for secret in [
        TOKEN,
        EXTRA,
        endpoint,
        "scroll-prefix",
        "synthetic-scroll-expiry-secret",
    ] {
        assert!(!text.contains(secret), "diagnostic exposed sensitive data");
    }
}

#[tokio::test]
async fn scroll_wire_omits_absent_amount_and_preserves_explicit_scalars() {
    let cases = [
        (
            0,
            -7,
            ComputerUseScrollDirection::Up,
            None,
            serde_json::json!({"x":0,"y":-7,"direction":"up"}),
            true,
        ),
        (
            -1,
            0,
            ComputerUseScrollDirection::Down,
            Some(0),
            serde_json::json!({"x":-1,"y":0,"direction":"down","amount":0}),
            false,
        ),
        (
            i64::MIN,
            i64::MAX,
            ComputerUseScrollDirection::Up,
            Some(-9),
            serde_json::json!({"x":i64::MIN,"y":i64::MAX,"direction":"up","amount":-9}),
            true,
        ),
        (
            i64::MAX,
            i64::MIN,
            ComputerUseScrollDirection::Down,
            Some(i64::MIN),
            serde_json::json!({"x":i64::MAX,"y":i64::MIN,"direction":"down","amount":i64::MIN}),
            false,
        ),
        (
            0,
            0,
            ComputerUseScrollDirection::Up,
            Some(i64::MAX),
            serde_json::json!({"x":0,"y":0,"direction":"up","amount":i64::MAX}),
            true,
        ),
    ];
    let mut true_debug = None;
    let mut false_debug = None;
    for (x, y, direction, amount, expected, success) in cases {
        let response = format!(
            r#"{{"success":{success},"extra":"{EXTRA}","nested":{{"value":[1,false,null]}}}}"#
        );
        let (result, endpoint) = exchange(x, y, direction, amount, expected, &response).await;
        let result = result.unwrap();
        assert_eq!(result.success(), success);
        let debug = format!("{result:?}");
        assert_redacted(&debug, &endpoint);
        if success {
            true_debug = Some(debug);
        } else {
            false_debug = Some(debug);
        }
    }
    assert_eq!(
        true_debug.unwrap(),
        false_debug.unwrap(),
        "Debug must not disclose the boolean"
    );
}

#[tokio::test]
async fn scroll_rejects_missing_and_non_boolean_success_without_followup() {
    for body in [
        r#"{"extra":"synthetic-scroll-response-secret"}"#,
        r#"{"success":null,"extra":"synthetic-scroll-response-secret"}"#,
        r#"{"success":0,"extra":"synthetic-scroll-response-secret"}"#,
        r#"{"success":1,"extra":"synthetic-scroll-response-secret"}"#,
        r#"{"success":"true","extra":"synthetic-scroll-response-secret"}"#,
        r#"{"success":[],"extra":"synthetic-scroll-response-secret"}"#,
        r#"{"success":{},"extra":"synthetic-scroll-response-secret"}"#,
        r#"{"success":true,"success":false}"#,
        r#"{"success":true,"extra":{"duplicate":1,"duplicate":2}}"#,
        r#"{"success":true} trailing"#,
        "[]",
    ] {
        let (result, endpoint) = exchange(
            -147258369,
            0,
            ComputerUseScrollDirection::Down,
            None,
            serde_json::json!({"x":-147258369,"y":0,"direction":"down"}),
            body,
        )
        .await;
        let error = result.unwrap_err();
        assert!(matches!(error, Error::InvalidResponse));
        for text in [format!("{error:?}"), error.to_string()] {
            assert_redacted(&text, &endpoint);
            assert!(!text.contains("-147258369"));
            assert!(!text.contains(body));
        }
    }
}
