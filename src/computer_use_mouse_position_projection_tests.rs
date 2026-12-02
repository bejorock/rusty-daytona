use super::*;
use crate::{ComputerUseScreenshotOptions, PreparedToolbox};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const TOKEN: &str = "mouse-projection-bearer-secret";
const PREFIX: &str = "mouse-projection-endpoint-secret";

// Exercise the actual public method with an HTTP server, never the parser alone.
async fn exchange(
    body: &str,
    screenshot: bool,
) -> (PreparedComputerUse, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prepared = PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint: format!("http://{}/{PREFIX}", listener.local_addr().unwrap()),
            token: TOKEN.into(),
            expires_at: "expiry".into(),
        },
    };
    let body = body.as_bytes().to_vec();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let mut request = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            let n = timeout(WATCH, stream.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(n, 0);
            request.extend_from_slice(&chunk[..n]);
            assert!(request.len() < 16_384);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let route = if screenshot {
            "screenshot"
        } else {
            "mouse/position"
        };
        let request = std::str::from_utf8(&request).unwrap();
        assert!(request.starts_with(&format!("GET /{PREFIX}/computeruse/{route} HTTP/1.1\r\n")));
        assert!(request
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&format!("authorization: Bearer {TOKEN}"))));
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
    });
    (prepared, server)
}

async fn position(body: &str) -> Result<ComputerUseMousePosition, Error> {
    let (prepared, server) = exchange(body, false).await;
    let result = timeout(WATCH, prepared.get_mouse_position()).await.unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

async fn invalid(body: &str) {
    let error = position(body).await.unwrap_err();
    assert!(
        matches!(error, Error::InvalidResponse),
        "unexpected error: {error:?}"
    );
    for rendered in [format!("{error:?}"), format!("{error}")] {
        for secret in [
            TOKEN,
            PREFIX,
            "mouse-body-secret",
            "1876543210",
            "1765432109",
        ] {
            assert!(!rendered.contains(secret));
        }
    }
}

#[tokio::test]
async fn signed_bounds_negative_zero_and_valid_extras() {
    for (body, expected_x, expected_y) in [
        (r#"{"x":-2147483648,"y":2147483647}"#, i32::MIN, i32::MAX),
        (r#"{"x":2147483647,"y":-2147483648}"#, i32::MAX, i32::MIN),
        (r#"{"x":-0,"y":0}"#, 0, 0),
        (r#"{"x":0,"y":-0}"#, 0, 0),
        (
            r#"{"x":-123,"y":456,"X":true,"Y":null,"unknown":{"nested":[-0,{"x":"ignored"}]}}"#,
            -123,
            456,
        ),
    ] {
        let point = position(body).await.unwrap();
        assert_eq!((point.x(), point.y()), (expected_x, expected_y));
    }
}

#[tokio::test]
async fn each_coordinate_requires_a_lexical_i32() {
    for wire in [
        "2147483648",
        "-2147483649",
        "9223372036854775808",
        "-9223372036854775809",
        "18446744073709551616",
        "1.0",
        "-0.0",
        "0e0",
        "1E+0",
        "true",
        "false",
        "null",
        "\"1\"",
        "[]",
        "{}",
    ] {
        invalid(&format!(r#"{{"x":{wire},"y":0}}"#)).await;
        invalid(&format!(r#"{{"x":0,"y":{wire}}}"#)).await;
    }
}

#[tokio::test]
async fn bare_object_and_exact_required_keys() {
    for body in [
        "null",
        "[]",
        "true",
        "42",
        "\"point\"",
        "{}",
        r#"{"x":1}"#,
        r#"{"y":1}"#,
        r#"{"X":1,"y":2}"#,
        r#"{"x":1,"Y":2}"#,
        r#"{"point":{"x":1,"y":2}}"#,
    ] {
        invalid(body).await;
    }
}

#[tokio::test]
async fn complete_json_validation_precedes_ignoring_extras() {
    for body in [
        r#"{"x":1,"x":2,"y":3}"#,
        r#"{"x":1,"y":2,"y":3}"#,
        r#"{"x":1,"y":2,"extra":{"a":1,"a":2}}"#,
        r#"{"x":1,"y":2,"extra":[{"a":1,"a":2}]}"#,
        r#"{"x":1,"y":2,"extra":[1,]}"#,
        r#"{"x":1,"y":2,"extra":1e9999}"#,
        r#"{"x":1,"y":2} trailing"#,
        r#"{"x":1,"y":2} {}"#,
        r#"{"x":1,"y":2"#,
    ] {
        invalid(body).await;
    }
    let deep = format!(
        r#"{{"x":1,"y":2,"extra":{}{}}}"#,
        "[".repeat(150),
        "]".repeat(150)
    );
    invalid(&deep).await;
}

#[tokio::test]
async fn coordinates_and_errors_are_redacted() {
    let point = position(r#"{"x":1876543210,"y":1765432109,"extra":"mouse-body-secret"}"#)
        .await
        .unwrap();
    assert_eq!((point.x(), point.y()), (1876543210, 1765432109));
    let redacted = format!("{point:?}");
    for secret in [
        "1876543210",
        "1765432109",
        "mouse-body-secret",
        TOKEN,
        PREFIX,
    ] {
        assert!(!redacted.contains(secret));
    }
    invalid(r#"{"x":1876543210,"y":1765432109,"extra":"mouse-body-secret","broken":[}"#).await;
    invalid(r#"{"x":1876543210,"y":1765432109,"extra":"mouse-body-secret","x":0}"#).await;
}

#[tokio::test]
async fn screenshot_cursor_projection_remains_unchanged() {
    let (prepared, server) = exchange(
        r#"{"screenshot":"x","sizeBytes":1,"cursorPosition":{"x":-0,"y":-2147483648}}"#,
        true,
    )
    .await;
    let screenshot = timeout(
        WATCH,
        prepared.screenshot(ComputerUseScreenshotOptions::default()),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    let point = screenshot.cursor_position().unwrap();
    assert_eq!((point.x(), point.y()), (0, i32::MIN));
    let (prepared, server) = exchange(
        r#"{"screenshot":"x","sizeBytes":1,"cursorPosition":{"x":1.0,"y":0}}"#,
        true,
    )
    .await;
    let result = timeout(
        WATCH,
        prepared.screenshot(ComputerUseScreenshotOptions::default()),
    )
    .await
    .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    assert!(matches!(result, Err(Error::InvalidResponse)));
}
