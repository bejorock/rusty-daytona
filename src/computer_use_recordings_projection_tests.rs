use super::*;
use crate::PreparedToolbox;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const TOKEN: &str = "projection-bearer-secret";
const BASE: &str = r#"{"id":"id-value","fileName":"name-value","filePath":"path-value","startTime":"2024-02-29T12:34:56Z","status":"unknown-state"}"#;

// Exercise the public methods, not the parser directly, on a loopback boundary.
async fn exchange(body: &str, list: bool) -> ResultValue {
    assert!(body.len() <= 65_536);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prepared = PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint: format!(
                "http://{}/projection-prefix-secret",
                listener.local_addr().unwrap()
            ),
            token: TOKEN.into(),
            expires_at: "expiry".into(),
        },
    };
    let bytes = body.as_bytes().to_vec();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = timeout(WATCH, stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(n, 0);
            request.extend_from_slice(&buf[..n]);
            assert!(request.len() < 16_384);
            if request.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = std::str::from_utf8(&request).unwrap();
        let path = if list {
            "GET /projection-prefix-secret/computeruse/recordings HTTP/1.1\r\n"
        } else {
            "GET /projection-prefix-secret/computeruse/recordings/requested-secret HTTP/1.1\r\n"
        };
        assert!(text.starts_with(path));
        assert!(text
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&format!("authorization: Bearer {TOKEN}"))));
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len());
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    });
    let value = if list {
        ResultValue::List(timeout(WATCH, prepared.list_recordings()).await.unwrap())
    } else {
        ResultValue::Detail(
            timeout(WATCH, prepared.get_recording("requested-secret"))
                .await
                .unwrap(),
        )
    };
    timeout(WATCH, server).await.unwrap().unwrap();
    value
}

enum ResultValue {
    Detail(Result<ComputerUseRecording, Error>),
    List(Result<ComputerUseRecordingList, Error>),
}
async fn detail(body: &str) -> Result<ComputerUseRecording, Error> {
    match exchange(body, false).await {
        ResultValue::Detail(value) => value,
        ResultValue::List(_) => unreachable!(),
    }
}
async fn list(body: &str) -> Result<ComputerUseRecordingList, Error> {
    match exchange(body, true).await {
        ResultValue::List(value) => value,
        ResultValue::Detail(_) => unreachable!(),
    }
}
fn with_extra(extra: &str) -> String {
    format!("{},{extra}}}", &BASE[..BASE.len() - 1])
}
async fn invalid(body: &str) {
    assert!(
        matches!(detail(body).await, Err(Error::InvalidResponse)),
        "unexpected result for {body}"
    );
}

#[tokio::test]
async fn exact_fields_optional_and_no_inference() {
    let result = detail(BASE).await.unwrap();
    assert_eq!(result.expose_id(), "id-value"); // No echoed-ID validation.
    assert_eq!(result.expose_file_name(), "name-value");
    assert_eq!(result.expose_file_path(), "path-value");
    assert_eq!(result.expose_start_time(), "2024-02-29T12:34:56Z");
    assert_eq!(result.expose_status(), "unknown-state");
    assert_eq!(result.expose_end_time(), None);
    assert_eq!(result.duration_seconds(), None);
    assert_eq!(result.size_bytes(), None);
    let null = detail(&with_extra(
        r#""endTime":null,"durationSeconds":null,"sizeBytes":null"#,
    ))
    .await
    .unwrap();
    assert_eq!(
        (
            null.expose_end_time(),
            null.duration_seconds(),
            null.size_bytes()
        ),
        (None, None, None)
    );
    let empty = r#"{"id":"","fileName":"","filePath":"","startTime":"2024-02-29T12:34:56Z","status":"","endTime":"2020-01-01T00:00:00Z","durationSeconds":-1.5,"sizeBytes":-9}"#;
    let value = detail(empty).await.unwrap();
    assert_eq!(
        (
            value.expose_id(),
            value.expose_file_name(),
            value.expose_file_path(),
            value.expose_status()
        ),
        ("", "", "", "")
    );
    assert_eq!(value.expose_end_time(), Some("2020-01-01T00:00:00Z"));
    assert_eq!(value.duration_seconds(), Some(-1.5));
    assert_eq!(value.size_bytes(), Some(-9));
    for extra in [
        r#""endTime":"""#,
        r#""durationSeconds":"""#,
        r#""sizeBytes":"""#,
    ] {
        invalid(&with_extra(extra)).await;
    }
    let alias = detail(&with_extra(
        r#""end_time":"bad","duration_seconds":true,"size_bytes":"bad","extra":{"x":-0}"#,
    ))
    .await
    .unwrap();
    assert_eq!(
        (
            alias.expose_end_time(),
            alias.duration_seconds(),
            alias.size_bytes()
        ),
        (None, None, None)
    );
}

#[tokio::test]
async fn required_fields_and_wire_aliases() {
    for (field, original, alias) in [
        ("id", r#""id":"id-value""#, "ID"),
        ("fileName", r#""fileName":"name-value""#, "file_name"),
        ("filePath", r#""filePath":"path-value""#, "file_path"),
        (
            "startTime",
            r#""startTime":"2024-02-29T12:34:56Z""#,
            "start_time",
        ),
        ("status", r#""status":"unknown-state""#, "Status"),
    ] {
        for replacement in [
            String::new(),
            format!("\"{field}\":null"),
            format!("\"{field}\":false"),
            format!("\"{field}\":42"),
            format!("\"{alias}\":\"alias-value\""),
        ] {
            let body = if replacement.is_empty() {
                BASE.replace(&format!("{original},"), "")
                    .replace(&format!(",{original}"), "")
            } else {
                BASE.replace(original, &replacement)
            };
            invalid(&body).await;
        }
    }
    for body in ["null", "[]", "{}", r#"{"recording":{}}"#] {
        invalid(body).await;
    }
}

#[tokio::test]
async fn timestamps_are_validated_and_retained_exactly() {
    for stamp in [
        "2024-02-29T23:59:59.123456789+05:30",
        "2000-02-29T00:00:00-23:59",
        "2023-01-01T00:00:00Z",
    ] {
        let body = BASE.replace("2024-02-29T12:34:56Z", stamp);
        let result = detail(&body).await.unwrap();
        assert_eq!(result.expose_start_time(), stamp);
        let result = detail(&with_extra(&format!("\"endTime\":\"{stamp}\"")))
            .await
            .unwrap();
        assert_eq!(result.expose_end_time(), Some(stamp));
    }
    for stamp in [
        "",
        "2023-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2024-04-31T00:00:00Z",
        "2024-13-01T00:00:00Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:00:00+24:00",
        "2024-01-01",
        "2024-01-01T00:00:00",
        "2024-01-01T00:00:00.Z",
    ] {
        invalid(&BASE.replace("2024-02-29T12:34:56Z", stamp)).await;
        invalid(&with_extra(&format!("\"endTime\":\"{stamp}\""))).await;
    }
    for value in ["false", "1", "[]", "{}"] {
        invalid(&with_extra(&format!("\"endTime\":{value}"))).await;
    }
}

#[tokio::test]
async fn signed_integer_lexemes_and_bounds() {
    for (wire, expected) in [
        ("-9223372036854775808", i64::MIN),
        ("9223372036854775807", i64::MAX),
        ("-0", 0),
        ("0", 0),
        ("-42", -42),
    ] {
        let value = detail(&with_extra(&format!("\"sizeBytes\":{wire}")))
            .await
            .unwrap();
        assert_eq!(value.size_bytes(), Some(expected));
    }
    for wire in [
        "9223372036854775808",
        "-9223372036854775809",
        "18446744073709551616",
        "1.0",
        "-0.0",
        "1e0",
        "1E+0",
        "true",
        "false",
        "\"1\"",
        "[]",
        "{}",
    ] {
        invalid(&with_extra(&format!("\"sizeBytes\":{wire}"))).await;
    }
}

#[tokio::test]
async fn duration_numbers_must_be_finite() {
    for (wire, expected) in [
        ("-5", -5.0),
        ("0", 0.0),
        ("-0.25", -0.25),
        ("1.25e2", 125.0),
        ("2E-2", 0.02),
    ] {
        let value = detail(&with_extra(&format!("\"durationSeconds\":{wire}")))
            .await
            .unwrap();
        assert_eq!(value.duration_seconds(), Some(expected));
    }
    for wire in [
        "true", "false", "\"1\"", "[]", "{}", "1e9999", "-1e9999", "NaN", "Infinity",
    ] {
        invalid(&with_extra(&format!("\"durationSeconds\":{wire}"))).await;
    }
}

#[tokio::test]
async fn complete_strict_json_including_discarded_extras() {
    for body in [
        BASE.replace(
            "\"id\":\"id-value\"",
            "\"id\":\"id-value\",\"id\":\"other\"",
        ),
        with_extra(r#""extra":{"nested":{"x":1,"x":2}}"#),
        with_extra(r#""extra":[1,]"#),
        format!("{BASE} trailing"),
        format!("{BASE} {{}}"),
        with_extra(&format!("\"extra\":{}{}", "[".repeat(150), "]".repeat(150))),
    ] {
        invalid(&body).await;
    }
    let value = detail(&with_extra(r#""extra":{"nested":[-0,"ignored"]}"#))
        .await
        .unwrap();
    assert_eq!(value.expose_id(), "id-value");
}

#[tokio::test]
async fn debug_and_actual_errors_redact_all_sensitive_fields() {
    let node = r#"{"id":"secret-id-unique","fileName":"secret-name-unique","filePath":"secret-path-unique","startTime":"2001-02-03T04:05:06.123Z","status":"secret-status-unique","endTime":"2002-03-04T05:06:07.456Z","durationSeconds":1234567.25,"sizeBytes":987654321}"#;
    let value = detail(node).await.unwrap();
    let list_value = list(&format!(r#"{{"recordings":[{node}]}}"#))
        .await
        .unwrap();
    let blank = detail(BASE).await.unwrap();
    let empty_list = list(r#"{"recordings":[]}"#).await.unwrap();
    assert_eq!(format!("{value:?}"), format!("{blank:?}"));
    assert_eq!(format!("{list_value:?}"), format!("{empty_list:?}"));
    let bad = node.replace(
        "\"sizeBytes\":987654321",
        "\"sizeBytes\":\"secret-error-body\"",
    );
    let error = detail(&bad).await.unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    for rendered in [
        format!("{value:?}"),
        format!("{list_value:?}"),
        format!("{error:?}"),
        format!("{error}"),
    ] {
        for secret in [
            "secret-",
            "2001-02-03",
            "2002-03-04",
            "1234567.25",
            "987654321",
            TOKEN,
            "requested-secret",
            "projection-prefix-secret",
            "recordings",
            "fileName",
            "endTime",
        ] {
            assert!(
                !rendered.contains(secret),
                "redaction failed for {secret}: {rendered}"
            );
        }
    }
}
