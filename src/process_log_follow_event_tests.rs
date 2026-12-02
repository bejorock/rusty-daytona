//! Pure projection tests; no network or credentials.
use crate::{
    process::{parse_follow_process_status, parse_log_frame},
    process_log_follow_events::{
        is_deliverable, project_process_log_event, validate_cursor, ProcessLogEvent,
    },
    sse_decoder::SseMessage,
    Error, JsonParser,
};

fn event(name: &str, data: &str, id: Option<&str>) -> Result<Option<ProcessLogEvent>, Error> {
    project_process_log_event(
        SseMessage {
            event: name.into(),
            data: data.into(),
            id: id.map(str::to_owned),
        },
        "sensitive-process-id",
    )
}
fn state(extra: &str) -> String {
    format!(
        r#"{{"id":"sensitive-process-id","kind":"pty","cwd":"/sensitive","stdin":"open","keepLogs":"always","state":"terminal","createdAt":"2024-01-01T00:00:00Z","truncatedHead":false{extra}}}"#
    )
}

#[test]
fn checkpoint_rules_precedence_and_bounds() {
    for valid in ["a", "a b", "!~", &"x".repeat(4096)] {
        assert!(validate_cursor(valid));
    }
    for invalid in ["", " a", "a ", "a\tb", "a\nb", "é", &"x".repeat(4097)] {
        assert!(!validate_cursor(invalid));
    }
    let fallback = event("eof", "{}", Some("id secret")).unwrap().unwrap();
    assert_eq!(fallback.expose_cursor(), "id secret");
    let payload = event("eof", r#"{"cursor":"payload-secret"}"#, Some("id-secret"))
        .unwrap()
        .unwrap();
    assert_eq!(payload.expose_cursor(), "payload-secret");
    assert!(payload.is_eof());
    for bad in [
        r#"{"cursor":null}"#,
        r#"{"cursor":""}"#,
        r#"{"cursor":1}"#,
        r#"{"cursor":" bad"}"#,
        r#"{"cursor":"bad "}"#,
        r#"{"cursor":"a\nb"}"#,
        r#"{"cursor":"é"}"#,
    ] {
        assert_eq!(
            event("eof", bad, Some("valid")).unwrap_err(),
            Error::InvalidResponse
        );
    }
    for id in [None, Some(""), Some(" x"), Some("x\r")] {
        assert_eq!(event("eof", "{}", id).unwrap_err(), Error::InvalidResponse);
    }
    let long = "x".repeat(4097);
    assert_eq!(
        event("eof", "{}", Some(&long)).unwrap_err(),
        Error::InvalidResponse
    );
}

#[test]
fn unknown_strict_objects_and_error_sanitization() {
    assert!(event("future", "not json", Some("id")).unwrap().is_none());
    assert!(!is_deliverable("future"));
    assert!(!is_deliverable("error"));
    for name in ["log", "state", "warning", "eof"] {
        assert!(is_deliverable(name));
    }
    assert_eq!(
        event("eof", "", Some("valid"))
            .unwrap()
            .unwrap()
            .expose_cursor(),
        "valid"
    );
    for data in ["[]", "null", "{", r#"{"cursor":"x","cursor":"y"}"#] {
        assert_eq!(
            event("eof", data, Some("valid")).unwrap_err(),
            Error::InvalidResponse
        );
    }
    let err = event("error", r#"{"message":"secret-message","cursor":null,"code":"secret-code","source":"secret-source"}"#, None).unwrap_err();
    assert_eq!(err, Error::Transport);
    let rendered = format!("{err:?} {err}");
    for secret in ["secret-message", "secret-code", "secret-source"] {
        assert!(!rendered.contains(secret));
    }
    for data in [
        "{}",
        r#"{"message":null,"cursor":"valid"}"#,
        r#"{"message":42}"#,
        "[]",
        "{",
    ] {
        assert_eq!(
            event("error", data, Some("valid")).unwrap_err(),
            Error::InvalidResponse
        );
    }
}

#[test]
fn warning_and_all_event_debug_redact_real_values() {
    let warning = event(
        "warning",
        r#"{"cursor":"secret-cursor","message":"secret-warning","firstAvailableCursor":""}"#,
        None,
    )
    .unwrap()
    .unwrap();
    match &warning {
        ProcessLogEvent::Warning {
            first_available_cursor,
            ..
        } => assert_eq!(first_available_cursor, ""),
        _ => panic!("warning"),
    }
    let metadata = event("warning", r#"{"cursor":"secret-cursor","message":"secret-warning","firstAvailableCursor":"secret-metadata\n"}"#, None).unwrap().unwrap();
    for bad in [
        r#"{"cursor":"x","message":1,"firstAvailableCursor":""}"#,
        r#"{"cursor":"x","message":"ok","firstAvailableCursor":null}"#,
        r#"{"cursor":"x","message":"ok"}"#,
    ] {
        assert_eq!(
            event("warning", bad, None).unwrap_err(),
            Error::InvalidResponse
        );
    }
    let log = event("log", r#"{"cursor":"secret-cursor","channel":"secret-channel","data":"c2VjcmV0LWRhdGE=","timestamp":12345678}"#, None).unwrap().unwrap();
    let status = event(
        "state",
        &state(r#", "cursor":"secret-cursor","exitCode":42,"reason":"failed""#),
        None,
    )
    .unwrap()
    .unwrap();
    let eof = event("eof", r#"{"cursor":"secret-cursor"}"#, None)
        .unwrap()
        .unwrap();
    for e in [warning, metadata, log, status, eof] {
        let debug = format!("{e:?}");
        for secret in [
            "secret-cursor",
            "secret-warning",
            "secret-metadata",
            "secret-channel",
            "secret-data",
            "12345678",
            "42",
            "failed",
            "sensitive-process-id",
        ] {
            assert!(!debug.contains(secret), "{debug}");
        }
    }
}

#[test]
fn log_binary_canonical_base64_and_integer_lexemes() {
    for (token, expected) in [
        ("-9223372036854775808", i64::MIN),
        ("9223372036854775807", i64::MAX),
        ("-0", 0),
    ] {
        let data = format!(r#"{{"channel":"stderr","data":"AP+A","timestamp":{token}}}"#);
        match event("log", &data, Some("frame-id")).unwrap().unwrap() {
            ProcessLogEvent::Log(frame) => {
                assert_eq!(frame.timestamp_ms(), expected);
                assert_eq!(frame.data(), &[0, 255, 128]);
                assert_eq!(frame.cursor(), "frame-id");
            }
            _ => panic!("log"),
        }
    }
    for token in [
        "9223372036854775808",
        "-9223372036854775809",
        "1.0",
        "1e0",
        "-0.0",
    ] {
        let data = format!(r#"{{"channel":"x","data":"AA==","timestamp":{token}}}"#);
        assert_eq!(
            event("log", &data, Some("id")).unwrap_err(),
            Error::InvalidResponse
        );
    }
    for base64 in ["A", "AB==", "AAA", "AA=A", "AA==\n", "__8="] {
        let data = serde_json::json!({"channel":"x","data":base64,"timestamp":0}).to_string();
        assert_eq!(
            event("log", &data, Some("id")).unwrap_err(),
            Error::InvalidResponse
        );
    }
    let legacy = JsonParser::parse_log_page(br#"{"frames":[{"cursor":"","channel":"x","timestamp":-0,"data":"AA=="}],"nextCursor":"","truncatedHead":false,"eof":false}"#).unwrap();
    let frame = legacy["frames"][0].clone();
    assert_eq!(parse_log_frame(frame).unwrap().timestamp_ms(), 0);
}

#[test]
fn state_narrow_projection_and_optional_fields() {
    for kind in ["exec", "pty", "code", "session", "future"] {
        let data = state(r#", "cursor":"checkpoint","startedAt":null,"exitedAt":"2024-01-02T00:00:00Z","exitCode":-0,"reason":"timed_out","signal":"TERM""#).replace("\"pty\"", &format!("\"{kind}\""));
        match event("state", &data, None).unwrap().unwrap() {
            ProcessLogEvent::State { status, cursor } => {
                assert_eq!(cursor, "checkpoint");
                assert_eq!(status.process_id(), "sensitive-process-id");
                assert_eq!(status.completion().unwrap().exit_code, Some(0));
            }
            _ => panic!("state"),
        }
    }
    let data = state("");
    let original: serde_json::Value = serde_json::from_str(&data).unwrap();
    for key in [
        "id",
        "kind",
        "cwd",
        "stdin",
        "keepLogs",
        "state",
        "createdAt",
        "truncatedHead",
    ] {
        let mut v = original.clone();
        v.as_object_mut().unwrap().remove(key);
        assert_eq!(
            event("state", &v.to_string(), Some("id")).unwrap_err(),
            Error::InvalidResponse,
            "{key}"
        );
    }
    for (key, value) in [
        ("startedAt", serde_json::json!("not-rfc3339")),
        ("exitedAt", serde_json::json!(false)),
        ("exitCode", serde_json::json!(1.5)),
        ("reason", serde_json::json!(2)),
        ("signal", serde_json::json!(true)),
        ("id", serde_json::json!("other")),
        ("kind", serde_json::json!(null)),
    ] {
        let mut v = original.clone();
        v[key] = value;
        assert_eq!(
            event("state", &v.to_string(), Some("id")).unwrap_err(),
            Error::InvalidResponse,
            "{key}"
        );
    }
    assert!(parse_follow_process_status(
        JsonParser::parse_process_status(data.as_bytes()).unwrap(),
        "different"
    )
    .is_err());
}

#[test]
fn state_mapping_reason_and_nullability() {
    use crate::process::{ProcessStartState, ProcessTerminalReason};
    for (wire, expected) in [
        ("starting", ProcessStartState::Starting),
        ("provisioning", ProcessStartState::Provisioning),
        ("running", ProcessStartState::Running),
        ("terminal", ProcessStartState::Terminal),
        ("future", ProcessStartState::Unknown),
    ] {
        let mut value: serde_json::Value = serde_json::from_str(&state("")).unwrap();
        value["state"] = wire.into();
        value["startedAt"] = serde_json::Value::Null;
        value["exitedAt"] = serde_json::Value::Null;
        match event("state", &value.to_string(), Some("id"))
            .unwrap()
            .unwrap()
        {
            ProcessLogEvent::State { status, .. } => {
                assert_eq!(status.state(), expected);
                assert_eq!(status.completion().is_some(), wire == "terminal");
            }
            _ => panic!("state"),
        }
    }
    for (wire, expected) in [
        ("exited", ProcessTerminalReason::Exited),
        ("signaled", ProcessTerminalReason::Signaled),
        ("timed_out", ProcessTerminalReason::TimedOut),
        ("lost", ProcessTerminalReason::Lost),
        ("failed", ProcessTerminalReason::Failed),
        ("future", ProcessTerminalReason::Unknown),
    ] {
        let mut value: serde_json::Value = serde_json::from_str(&state("")).unwrap();
        value["reason"] = wire.into();
        match event("state", &value.to_string(), Some("id"))
            .unwrap()
            .unwrap()
        {
            ProcessLogEvent::State { status, .. } => {
                assert_eq!(status.completion().unwrap().reason, Some(expected))
            }
            _ => panic!("state"),
        }
    }
}
