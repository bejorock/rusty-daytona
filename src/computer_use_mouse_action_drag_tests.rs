use super::*;
use crate::PreparedToolbox;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(100);
const TOKEN: &str = "synthetic-drag-bearer-secret";
const PREFIX: &str = "drag-endpoint-secret";

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "drag-expiry-secret".into(),
        },
    }
}

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let end = loop {
        let mut chunk = [0; 4096];
        let n = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&chunk[..n]);
        assert!(bytes.len() < 16_384);
        if let Some(index) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
    let length: usize = header(&headers, "content-length").unwrap().parse().unwrap();
    while bytes.len() - end < length {
        let mut chunk = [0; 4096];
        let n = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&chunk[..n]);
        assert!(bytes.len() < 16_384);
    }
    assert_eq!(bytes.len() - end, length);
    (headers, bytes[end..].to_vec())
}

async fn drag_exchange(
    coordinates: [i64; 4],
    button: Option<ComputerUseMouseButton>,
    expected_body: serde_json::Value,
    response_body: &str,
) -> (Result<ComputerUseMousePosition, Error>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/{PREFIX}/opaque/%2F/雪",
        listener.local_addr().unwrap()
    );
    let response = response_body.to_owned();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let (headers, body) = read_request(&mut stream).await;
        assert_eq!(
            headers.lines().next(),
            Some("POST /drag-endpoint-secret/opaque/%2F/%E9%9B%AA/computeruse/mouse/drag HTTP/1.1")
        );
        assert_eq!(
            header(&headers, "authorization"),
            Some("Bearer synthetic-drag-bearer-secret")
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
        assert_eq!(header(&headers, "transfer-encoding"), None);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed, expected_body);
        // Equal compact lengths additionally exclude duplicate keys and whitespace,
        // without requiring an arbitrary JSON object key order.
        assert_eq!(
            body.len(),
            serde_json::to_vec(&expected_body).unwrap().len()
        );
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len());
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(response.as_bytes()).await.unwrap();
        drop(stream);
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected follow-up request"
        );
    });
    let desktop = prepared(endpoint.clone());
    let result = timeout(
        WATCH,
        desktop.drag_mouse(
            coordinates[0],
            coordinates[1],
            coordinates[2],
            coordinates[3],
            button,
        ),
    )
    .await
    .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    (result, endpoint)
}

#[tokio::test]
async fn drag_uses_exact_keys_omits_none_and_serializes_every_button() {
    for (coordinates, button, expected) in [
        (
            [i64::MIN, i64::MAX, 0, -1],
            None,
            serde_json::json!({"startX": i64::MIN, "startY": i64::MAX, "endX": 0, "endY": -1}),
        ),
        (
            [0, -9, i64::MAX, i64::MIN],
            Some(ComputerUseMouseButton::Left),
            serde_json::json!({"startX": 0, "startY": -9, "endX": i64::MAX, "endY": i64::MIN, "button": "left"}),
        ),
        (
            [-8, 0, -7, 6],
            Some(ComputerUseMouseButton::Right),
            serde_json::json!({"startX": -8, "startY": 0, "endX": -7, "endY": 6, "button": "right"}),
        ),
        (
            [10, -11, 12, -13],
            Some(ComputerUseMouseButton::Middle),
            serde_json::json!({"startX": 10, "startY": -11, "endX": 12, "endY": -13, "button": "middle"}),
        ),
    ] {
        let (result, _) = drag_exchange(
            coordinates,
            button,
            expected,
            r#"{"x":137,"y":-246,"extra":{"valid":true}}"#,
        )
        .await;
        let point = result.unwrap();
        assert_eq!((point.x(), point.y()), (137, -246));
        assert!(!coordinates.contains(&i64::from(point.x())));
        assert!(!coordinates.contains(&i64::from(point.y())));
    }
}

#[tokio::test]
async fn drag_projects_server_i32_bounds_and_negative_zero() {
    let coordinates = [17, -18, 19, -20];
    for (body, x, y) in [
        (r#"{"x":-2147483648,"y":2147483647}"#, i32::MIN, i32::MAX),
        (r#"{"x":2147483647,"y":-2147483648}"#, i32::MAX, i32::MIN),
        (r#"{"x":-0,"y":0}"#, 0, 0),
        (r#"{"x":0,"y":-0}"#, 0, 0),
    ] {
        let (result, _) = drag_exchange(
            coordinates,
            None,
            serde_json::json!({"startX": 17, "startY": -18, "endX": 19, "endY": -20}),
            body,
        )
        .await;
        let point = result.unwrap();
        assert_eq!((point.x(), point.y()), (x, y));
    }
}

#[tokio::test]
async fn drag_rejects_invalid_projection_without_leaking_sensitive_data() {
    let coordinates = [9876543210123, -8765432101234, 7654321012345, -6543210123456];
    for body in [
        r#"{"x":1,"drag-response-secret":true}"#,
        r#"{"y":1,"drag-response-secret":true}"#,
        r#"{"x":null,"y":1,"drag-response-secret":true}"#,
        r#"{"x":1,"y":"2","drag-response-secret":true}"#,
        r#"{"x":true,"y":1,"drag-response-secret":true}"#,
        r#"{"x":1,"y":1.0,"drag-response-secret":true}"#,
        r#"{"x":2147483648,"y":0,"drag-response-secret":true}"#,
        r#"{"x":0,"y":-2147483649,"drag-response-secret":true}"#,
        r#"{"x":1,"y":2,"drag-response-secret":[}"#,
    ] {
        let (result, endpoint) = drag_exchange(
            coordinates,
            Some(ComputerUseMouseButton::Right),
            serde_json::json!({"startX": coordinates[0], "startY": coordinates[1], "endX": coordinates[2], "endY": coordinates[3], "button": "right"}),
            body,
        )
        .await;
        let error = result.unwrap_err();
        assert!(matches!(error, Error::InvalidResponse));
        for rendered in [format!("{error:?}"), error.to_string()] {
            for secret in [
                TOKEN,
                PREFIX,
                endpoint.as_str(),
                "drag-response-secret",
                "9876543210123",
                "-8765432101234",
                "7654321012345",
                "-6543210123456",
            ] {
                assert!(!rendered.contains(secret));
            }
        }
    }
}

#[tokio::test]
async fn drag_result_debug_redacts_server_coordinates() {
    let (result, _) = drag_exchange(
        [1, 2, 3, 4],
        None,
        serde_json::json!({"startX": 1, "startY": 2, "endX": 3, "endY": 4}),
        r#"{"x":1876543210,"y":-1765432109,"extra":"drag-response-secret"}"#,
    )
    .await;
    let point = result.unwrap();
    assert_eq!((point.x(), point.y()), (1876543210, -1765432109));
    let debug = format!("{point:?}");
    for secret in [
        "1876543210",
        "-1765432109",
        "drag-response-secret",
        TOKEN,
        PREFIX,
    ] {
        assert!(!debug.contains(secret));
    }
}
