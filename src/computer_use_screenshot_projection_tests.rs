use super::*;
use crate::PreparedToolbox;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const TOKEN: &str = "projection-bearer-sentinel";
const SCREEN: &str = "projection-screenshot-sentinel";
const BODY: &str = "projection-body-sentinel";

// Every fixture crosses the real HTTP boundary and runs the public method.  The
// listener remains open briefly afterwards to detect an unintended follow-up.
async fn exchange(body: &str) -> Result<ComputerUseScreenshot, Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/projection-endpoint-sentinel",
        listener.local_addr().unwrap()
    );
    let prepared = PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint: endpoint.clone(),
            token: TOKEN.into(),
            expires_at: "expiry".into(),
        },
    };
    let body = body.as_bytes().to_vec();
    let (done, finished) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = timeout(WATCH, stream.read(&mut chunk))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(n, 0);
            request.extend_from_slice(&chunk[..n]);
            assert!(request.len() < 16384);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let headers = std::str::from_utf8(&request).unwrap();
        assert!(headers
            .starts_with("GET /projection-endpoint-sentinel/computeruse/screenshot HTTP/1.1\r\n"));
        assert!(headers
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&format!("authorization: Bearer {TOKEN}"))));
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        drop(stream);
        timeout(WATCH, finished).await.unwrap().unwrap();
        assert!(timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err());
    });
    let result = timeout(
        WATCH,
        prepared.screenshot(ComputerUseScreenshotOptions::default()),
    )
    .await
    .unwrap();
    if let Err(error) = &result {
        for rendered in [format!("{error:?}"), error.to_string()] {
            for sensitive in [
                TOKEN,
                SCREEN,
                BODY,
                endpoint.as_str(),
                "projection-endpoint-sentinel",
                "1876543210",
                "1765432109",
                "987654321012345",
            ] {
                assert!(!rendered.contains(sensitive));
            }
        }
    }
    done.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

async fn invalid(body: &str) {
    assert!(matches!(exchange(body).await, Err(Error::InvalidResponse)));
}

#[tokio::test]
async fn opaque_strings_sizes_and_optional_cursor() {
    for (body, screenshot, size) in [
        (r#"{"screenshot":"","sizeBytes":0}"#, "", 0),
        (
            r#"{"screenshot":"not base64! \u0000\u03bb\n\\\"","sizeBytes":-0,"cursorPosition":null}"#,
            "not base64! \0λ\n\\\"",
            0,
        ),
        (
            r#"{"screenshot":"x","sizeBytes":18446744073709551615,"cursor_position":{"x":1,"y":2}}"#,
            "x",
            u64::MAX,
        ),
        (
            r#"{"screenshot":"   ","sizeBytes":987654321012345,"ignored":{"ok":[true,null,4]}}"#,
            "   ",
            987654321012345,
        ),
    ] {
        let value = exchange(body).await.unwrap();
        assert_eq!(value.expose_screenshot(), screenshot);
        assert_eq!(value.size_bytes(), size);
        assert!(value.cursor_position().is_none());
    }
}

#[tokio::test]
async fn cursor_extremes_negative_zero_and_extras() {
    for (body, x, y) in [
        (
            r#"{"screenshot":"x","sizeBytes":1,"cursorPosition":{"x":-2147483648,"y":2147483647,"extra":{"a":true}}}"#,
            i32::MIN,
            i32::MAX,
        ),
        (
            r#"{"screenshot":"x","sizeBytes":1,"cursorPosition":{"x":-0,"y":0}}"#,
            0,
            0,
        ),
    ] {
        let value = exchange(body).await.unwrap();
        let point = value.cursor_position().unwrap();
        assert_eq!((point.x(), point.y()), (x, y));
    }
}

#[tokio::test]
async fn required_fields_and_lexical_unsigned_size() {
    for body in [
        "null",
        "[]",
        "true",
        "{}",
        r#"{"sizeBytes":0}"#,
        r#"{"screenshot":null,"sizeBytes":0}"#,
        r#"{"screenshot":false,"sizeBytes":0}"#,
        r#"{"screenshot":0,"sizeBytes":0}"#,
        r#"{"screenshot":"x"}"#,
        r#"{"screenshot":"x","size_bytes":0}"#,
        r#"{"screenshot":"x","sizeBytes":null}"#,
        r#"{"screenshot":"x","sizeBytes":true}"#,
        r#"{"screenshot":"x","sizeBytes":"0"}"#,
        r#"{"screenshot":"x","sizeBytes":-1}"#,
        r#"{"screenshot":"x","sizeBytes":18446744073709551616}"#,
        r#"{"screenshot":"x","sizeBytes":0.0}"#,
        r#"{"screenshot":"x","sizeBytes":-0.0}"#,
        r#"{"screenshot":"x","sizeBytes":1e0}"#,
        r#"{"screenshot":"x","sizeBytes":1E+0}"#,
    ] {
        invalid(body).await;
    }
}

#[tokio::test]
async fn cursor_shapes_aliases_and_lexical_signed_coordinates() {
    for cursor in [
        "true",
        "0",
        "[]",
        "\"x\"",
        "{}",
        r#"{"x":0}"#,
        r#"{"y":0}"#,
        r#"{"x":null,"y":0}"#,
        r#"{"x":0,"y":null}"#,
        r#"{"x":true,"y":0}"#,
        r#"{"x":0,"y":false}"#,
        r#"{"x":"0","y":0}"#,
        r#"{"x":0.0,"y":0}"#,
        r#"{"x":0,"y":-0.0}"#,
        r#"{"x":1e0,"y":0}"#,
        r#"{"x":0,"y":1E+0}"#,
        r#"{"x":2147483648,"y":0}"#,
        r#"{"x":-2147483649,"y":0}"#,
        r#"{"x":0,"y":2147483648}"#,
        r#"{"x":0,"y":-2147483649}"#,
        r#"{"X":0,"y":0}"#,
    ] {
        invalid(&format!(
            r#"{{"screenshot":"x","sizeBytes":0,"cursorPosition":{cursor}}}"#
        ))
        .await;
    }
}

#[tokio::test]
async fn entire_document_is_strict_even_for_ignored_fields() {
    for body in [
        r#"{"screenshot":"x","screenshot":"y","sizeBytes":0}"#,
        r#"{"screenshot":"x","sizeBytes":0,"sizeBytes":1}"#,
        r#"{"screenshot":"x","sizeBytes":0,"cursorPosition":{"x":0,"x":1,"y":0}}"#,
        r#"{"screenshot":"x","sizeBytes":0,"extra":{"a":1,"a":2}}"#,
        r#"{"screenshot":"x","sizeBytes":0,"extra":[{"a":1,"a":2}]}"#,
        r#"{"screenshot":"x","sizeBytes":0} trailing"#,
        r#"{"screenshot":"x","sizeBytes":0} {}"#,
        r#"{"screenshot":"x","sizeBytes":0,"extra":[1,]}"#,
        r#"{"screenshot":"x","sizeBytes":0,"extra":1e9999}"#,
        r#"{"screenshot":"x","sizeBytes":0"#,
    ] {
        invalid(body).await;
    }
    let deep = format!(
        r#"{{"screenshot":"x","sizeBytes":0,"extra":{}{}}}"#,
        "[".repeat(150),
        "]".repeat(150)
    );
    invalid(&deep).await;
}

#[tokio::test]
async fn debug_and_errors_redact_sensitive_values() {
    let value = exchange(r#"{"screenshot":"projection-screenshot-sentinel","sizeBytes":987654321012345,"cursorPosition":{"x":1876543210,"y":1765432109},"extra":"projection-body-sentinel"}"#).await.unwrap();
    let point = value.cursor_position().unwrap();
    for rendered in [format!("{value:?}"), format!("{point:?}")] {
        for sensitive in [
            SCREEN,
            BODY,
            TOKEN,
            "987654321012345",
            "1876543210",
            "1765432109",
        ] {
            assert!(!rendered.contains(sensitive));
        }
    }
    invalid(r#"{"screenshot":"projection-screenshot-sentinel","sizeBytes":987654321012345,"cursorPosition":{"x":1876543210,"y":1765432109},"extra":"projection-body-sentinel","broken":[}"#).await;
    invalid(r#"{"screenshot":"projection-screenshot-sentinel","sizeBytes":987654321012345,"cursorPosition":{"x":1876543210,"y":1765432109},"extra":"projection-body-sentinel","sizeBytes":0}"#).await;
}
