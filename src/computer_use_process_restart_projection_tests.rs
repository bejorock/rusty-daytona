use super::*;
use crate::PreparedToolbox;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(40);
const TOKEN: &str = "projection-bearer-secret";
const NAME: &str = "requested-name-secret";
const MESSAGE: &str = "response-message-secret";
const PROCESS: &str = "response-process-secret";
const EXTRA: &str = "discarded-extra-secret";

fn prepared(endpoint: &str) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint: format!("{endpoint}/prefix-secret"),
            token: TOKEN.into(),
            expires_at: "expiry-secret".into(),
        },
    }
}

// Keep the listener alive after the response to detect an unexpected follow-up.
async fn exchange(body: Vec<u8>) -> (Result<ComputerUseProcessRestartResult, Error>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            let count = timeout(WATCH, stream.read(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(count, 0);
            request.extend_from_slice(&buffer[..count]);
            assert!(request.len() < 65_536);
            if request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                break;
            }
        }
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        timeout(WATCH, stream.write_all(&response))
            .await
            .unwrap()
            .unwrap();
        assert!(timeout(QUIET, listener.accept()).await.is_err());
    });
    let result = timeout(WATCH, prepared(&endpoint).restart_addon_process(NAME))
        .await
        .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    (result, endpoint)
}

fn assert_redacted(text: &str, endpoint: &str) {
    for secret in [
        TOKEN,
        NAME,
        MESSAGE,
        PROCESS,
        EXTRA,
        "expiry-secret",
        "prefix-secret",
        endpoint,
    ] {
        assert!(!text.contains(secret), "diagnostic exposed a secret");
    }
}

#[tokio::test]
async fn projection_preserves_owned_strings_and_discards_extras() {
    let body = format!(
        r#"{{"message":"{MESSAGE}","processName":"{PROCESS}","extra":"{EXTRA}","nested":{{"status":"not-ready"}}}}"#
    );
    let (result, endpoint) = exchange(body.into_bytes()).await;
    let result = result.unwrap();
    assert_eq!(result.expose_message(), MESSAGE);
    // The response is not required to match the requested name.
    assert_eq!(result.expose_process_name(), PROCESS);
    let debug = format!("{result:?}");
    assert_redacted(&debug, &endpoint);

    let (empty, _) = exchange(br#"{"message":"","processName":""}"#.to_vec()).await;
    let empty = empty.unwrap();
    assert_eq!(empty.expose_message(), "");
    assert_eq!(empty.expose_process_name(), "");
    // Even the lengths of either sensitive value must not appear in Debug.
    assert_eq!(debug, format!("{empty:?}"));

    let (other, _) = exchange(br#"{"message":"x","processName":"different"}"#.to_vec()).await;
    let other = other.unwrap();
    assert_eq!(other.expose_message(), "x");
    assert_eq!(other.expose_process_name(), "different");
    assert_eq!(debug, format!("{other:?}"));
}

#[tokio::test]
async fn required_fields_reject_missing_null_and_every_non_string_kind() {
    for field in ["message", "processName"] {
        for replacement in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!(42)),
            Some(serde_json::json!(true)),
            Some(serde_json::json!([])),
            Some(serde_json::json!({})),
        ] {
            let mut body = serde_json::json!({
                "message": MESSAGE,
                "processName": PROCESS,
                "extra": EXTRA,
            });
            if let Some(replacement) = replacement {
                body[field] = replacement;
            } else {
                body.as_object_mut().unwrap().remove(field);
            }
            let (result, endpoint) = exchange(body.to_string().into_bytes()).await;
            let error = result.unwrap_err();
            assert!(matches!(error, Error::InvalidResponse));
            assert_redacted(&format!("{error:?}"), &endpoint);
            assert_redacted(&error.to_string(), &endpoint);
        }
    }
}

#[tokio::test]
async fn rejects_non_objects_bad_utf8_syntax_and_duplicate_keys_even_in_extras() {
    let cases: Vec<Vec<u8>> = vec![
        b"null".to_vec(),
        b"[]".to_vec(),
        b"true".to_vec(),
        b"\"string\"".to_vec(),
        b"123".to_vec(),
        br#"{"message":"response-message-secret","processName":"response-process-secret","extra":"discarded-extra-secret",}"#.to_vec(),
        br#"{"message":"response-message-secret","processName":"response-process-secret"} trailing"#.to_vec(),
        br#"{"message":"response-message-secret","message":"again","processName":"response-process-secret"}"#.to_vec(),
        br#"{"message":"response-message-secret","processName":"response-process-secret","processName":"again"}"#.to_vec(),
        br#"{"message":"response-message-secret","processName":"response-process-secret","extra":"discarded-extra-secret","extra":1}"#.to_vec(),
        br#"{"message":"response-message-secret","processName":"response-process-secret","extra":{"key":1,"key":2}}"#.to_vec(),
        br#"{"message":"response-message-secret","m\u0065ssage":"again","processName":"response-process-secret"}"#.to_vec(),
        b"{\"message\":\"response-message-secret\",\"processName\":\"\xff\",\"extra\":\"discarded-extra-secret\"}".to_vec(),
    ];
    for body in cases {
        let (result, endpoint) = exchange(body).await;
        let error = result.unwrap_err();
        assert!(matches!(error, Error::InvalidResponse));
        assert_redacted(&format!("{error:?}"), &endpoint);
        assert_redacted(&error.to_string(), &endpoint);
    }
}
