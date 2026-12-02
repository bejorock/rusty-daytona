use super::*;
use crate::{ComputerUseMousePosition, Error, PreparedComputerUse, PreparedToolbox};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(75);
const TOKEN: &str = "click-bearer-secret";
const PREFIX: &str = "click-endpoint-secret";
const BODY_SECRET: &str = "click-response-secret";

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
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
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&data[..end]).unwrap();
            let length = header(head, "content-length")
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

async fn click(
    x: i64,
    y: i64,
    button: Option<ComputerUseMouseButton>,
    double: Option<bool>,
    expected: serde_json::Value,
    response_body: &str,
) -> Result<ComputerUseMousePosition, Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/{PREFIX}", listener.local_addr().unwrap());
    let prepared = PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint: url.clone(),
            token: TOKEN.into(),
            expires_at: "expiry".into(),
        },
    };
    let body = response_body.as_bytes().to_vec();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        let end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&request[..end]).unwrap();
        assert_eq!(
            head.lines().next(),
            Some(format!("POST /{PREFIX}/computeruse/mouse/click HTTP/1.1").as_str())
        );
        assert_eq!(
            header(head, "authorization"),
            Some("Bearer click-bearer-secret")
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
        let request_body = &request[end + 4..];
        let parsed: serde_json::Value = serde_json::from_slice(request_body).unwrap();
        assert_eq!(parsed, expected);
        // The object contains only scalars and fixed strings, so equal compact
        // serialized length also rules out inserted insignificant whitespace.
        assert_eq!(
            request_body.len(),
            serde_json::to_vec(&parsed).unwrap().len()
        );
        let response_head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(response_head.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected follow-up"
        );
    });
    let result = timeout(WATCH, prepared.click_mouse(x, y, button, double))
        .await
        .unwrap();
    if let Err(error) = &result {
        for text in [format!("{error:?}"), format!("{error}")] {
            for secret in [TOKEN, PREFIX, BODY_SECRET, &url, "1876543210", "1765432109"] {
                assert!(!text.contains(secret), "sensitive data in error");
            }
        }
    }
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn click_wire_optionals_buttons_and_signed_coordinates() {
    let cases = [
        (0, -1, None, None, serde_json::json!({"x":0,"y":-1})),
        (
            i64::MIN,
            i64::MAX,
            Some(ComputerUseMouseButton::Left),
            Some(false),
            serde_json::json!({"x":i64::MIN,"y":i64::MAX,"button":"left","double":false}),
        ),
        (
            i64::MAX,
            i64::MIN,
            Some(ComputerUseMouseButton::Right),
            Some(true),
            serde_json::json!({"x":i64::MAX,"y":i64::MIN,"button":"right","double":true}),
        ),
        (
            -23,
            0,
            Some(ComputerUseMouseButton::Middle),
            None,
            serde_json::json!({"x":-23,"y":0,"button":"middle"}),
        ),
        (
            4,
            5,
            None,
            Some(false),
            serde_json::json!({"x":4,"y":5,"double":false}),
        ),
        (
            6,
            7,
            None,
            Some(true),
            serde_json::json!({"x":6,"y":7,"double":true}),
        ),
    ];
    for (x, y, button, double, expected) in cases {
        let point = click(
            x,
            y,
            button,
            double,
            expected,
            r#"{"x":1876543210,"y":1765432109,"extra":"click-response-secret"}"#,
        )
        .await
        .unwrap();
        assert_eq!((point.x(), point.y()), (1876543210, 1765432109));
        let debug = format!("{point:?}");
        for secret in [TOKEN, PREFIX, BODY_SECRET, "1876543210", "1765432109"] {
            assert!(!debug.contains(secret));
        }
    }
}

#[tokio::test]
async fn click_projects_bounds_negative_zero_and_valid_extras() {
    for (body, expected) in [
        (r#"{"x":-2147483648,"y":2147483647}"#, (i32::MIN, i32::MAX)),
        (r#"{"x":2147483647,"y":-2147483648}"#, (i32::MAX, i32::MIN)),
        (r#"{"x":-0,"y":0,"extra":{"value":[true,null]}}"#, (0, 0)),
        (r#"{"x":0,"y":-0}"#, (0, 0)),
    ] {
        let point = click(12, 34, None, None, serde_json::json!({"x":12,"y":34}), body)
            .await
            .unwrap();
        assert_eq!((point.x(), point.y()), expected);
    }
}

#[tokio::test]
async fn click_rejects_invalid_point_and_redacts_actual_errors() {
    for body in [
        r#"{"y":1,"extra":"click-response-secret"}"#,
        r#"{"x":1}"#,
        r#"{"x":null,"y":1}"#,
        r#"{"x":1,"y":true}"#,
        r#"{"x":"1","y":1}"#,
        r#"{"x":1,"y":1.0}"#,
        r#"{"x":2147483648,"y":1}"#,
        r#"{"x":1,"y":-2147483649}"#,
        r#"{"x":1876543210,"y":1765432109,"extra":"click-response-secret","broken":[}"#,
    ] {
        let error = click(
            1876543210,
            1765432109,
            None,
            Some(false),
            serde_json::json!({"x":1876543210,"y":1765432109,"double":false}),
            body,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, Error::InvalidResponse));
    }
}
