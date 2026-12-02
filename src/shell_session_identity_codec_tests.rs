use crate::{Error, ShellSessionIdentity};

fn invalid(bytes: &[u8]) {
    assert!(matches!(
        ShellSessionIdentity::from_json(bytes),
        Err(Error::InvalidResponse)
    ));
}

#[test]
fn compact_ordered_json_round_trips_escapes_unicode_and_spaces() {
    let input =
        "{\"sessionId\":\" C\\\\\\\"\\n\\u0001 \u{96ea}\",\"sandboxId\":\" \u{7bb1}/\\tS \"}";
    let identity = ShellSessionIdentity::from_json(input.as_bytes()).unwrap();
    assert_eq!(identity.expose_sandbox_id(), " 箱/\tS ");
    assert_eq!(identity.expose_session_id(), " C\\\"\n\u{1} 雪");
    let encoded = identity.to_json().unwrap();
    assert_eq!(
        encoded,
        "{\"sandboxId\":\" 箱/\\tS \",\"sessionId\":\" C\\\\\\\"\\n\\u0001 雪\"}".as_bytes()
    );
    let decoded = ShellSessionIdentity::from_json(&encoded).unwrap();
    assert_eq!(decoded.expose_sandbox_id(), identity.expose_sandbox_id());
    assert_eq!(decoded.expose_session_id(), identity.expose_session_id());
    // These are precisely the two schema keys, not endpoint or credential fields.
    let object: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    let fields = object.as_object().unwrap();
    assert_eq!(fields.len(), 2);
    assert!(fields.contains_key("sandboxId"));
    assert!(fields.contains_key("sessionId"));
}

#[test]
fn valid_extras_and_different_casing_are_ignored_not_aliases() {
    let input = br#"{"sandboxId":"s","sessionId":"c","SandboxId":null,"sessionID":false,"sandbox_id":"other","session_id":"other","extras":[null,true,4.5,"x",{"a":[1,2]}]}"#;
    let identity = ShellSessionIdentity::from_json(input).unwrap();
    assert_eq!(identity.expose_sandbox_id(), "s");
    assert_eq!(identity.expose_session_id(), "c");
    assert_eq!(
        identity.to_json().unwrap(),
        br#"{"sandboxId":"s","sessionId":"c"}"#
    );
    for input in [
        br#"{"SandboxId":"s","sessionId":"c"}"#.as_slice(),
        br#"{"sandbox_id":"s","sessionId":"c"}"#,
        br#"{"sandboxId":"s","SessionId":"c"}"#,
        br#"{"sandboxId":"s","session_id":"c"}"#,
        br#"{"sandboxId":null,"SandboxId":"s","sessionId":"c"}"#,
        br#"{"sandboxId":"s","sessionId":null,"SessionId":"c"}"#,
    ] {
        invalid(input);
    }
}

#[test]
fn required_ids_must_both_be_strings() {
    for input in [
        br#"{}"#.as_slice(),
        br#"{"sandboxId":"s"}"#,
        br#"{"sessionId":"c"}"#,
        br#"{"sandboxId":null,"sessionId":"c"}"#,
        br#"{"sandboxId":false,"sessionId":"c"}"#,
        br#"{"sandboxId":42,"sessionId":"c"}"#,
        br#"{"sandboxId":[],"sessionId":"c"}"#,
        br#"{"sandboxId":{},"sessionId":"c"}"#,
        br#"{"sandboxId":"s","sessionId":null}"#,
        br#"{"sandboxId":"s","sessionId":true}"#,
        br#"{"sandboxId":"s","sessionId":42}"#,
        br#"{"sandboxId":"s","sessionId":[]}"#,
        br#"{"sandboxId":"s","sessionId":{}}"#,
    ] {
        invalid(input);
    }
}

#[test]
fn both_ids_reject_python_strip_blank_and_exact_dot_segments_only() {
    for bad in [
        "",
        " ",
        "\t\n\r",
        "\u{1c}\u{1f}",
        "\u{85}\u{a0}\u{2003}\u{3000}",
        ".",
        "..",
    ] {
        let bad_json = serde_json::to_string(bad).unwrap();
        invalid(format!("{{\"sandboxId\":{bad_json},\"sessionId\":\"ok\"}}").as_bytes());
        invalid(format!("{{\"sandboxId\":\"ok\",\"sessionId\":{bad_json}}}").as_bytes());
    }
    for value in [
        " . ",
        " .. ",
        ".\n",
        "...",
        "a/b",
        "\0",
        "\u{1}",
        " 雪 ",
        "\u{2003}x\u{2003}",
    ] {
        let json = serde_json::to_string(value).unwrap();
        let input = format!("{{\"sandboxId\":{json},\"sessionId\":{json}}}");
        let identity = ShellSessionIdentity::from_json(input.as_bytes()).unwrap();
        assert_eq!(identity.expose_sandbox_id(), value);
        assert_eq!(identity.expose_session_id(), value);
        let decoded = ShellSessionIdentity::from_json(&identity.to_json().unwrap()).unwrap();
        assert_eq!(decoded.expose_sandbox_id(), value);
        assert_eq!(decoded.expose_session_id(), value);
    }
}

#[test]
fn strict_document_duplicate_keys_and_invalid_extras() {
    for input in [
        b"".as_slice(),
        b"null",
        b"[]",
        b"1",
        b"\"object\"",
        br#"{"sandboxId":"s","sessionId":"c"} false"#,
        br#"{"sandboxId":"s","sessionId":"c"} {}"#,
        br#"{"sandboxId":"s","sandboxId":"s","sessionId":"c"}"#,
        br#"{"sandboxId":"s","sessionId":"c","sessionId":"c"}"#,
        br#"{"sandboxId":"s","sandbox\u0049d":"s","sessionId":"c"}"#,
        br#"{"sandboxId":"s","sessionId":"c","extra":1,"extra":2}"#,
        br#"{"sandboxId":"s","sessionId":"c","extra":{"a":1,"a":2}}"#,
        br#"{"sandboxId":"s","sessionId":"c","extra":[{"x":0,"x":1}]}"#,
        br#"{"sandboxId":"s","sessionId":"c","extra":NaN}"#,
        br#"{"sandboxId":"s","sessionId":"c","extra":[1,]}"#,
        br#"{"sandboxId":"s","sessionId":"c","extra":"\uD800"}"#,
        br#"{"sandboxId":"s","sessionId":"c",}"#,
        b"{\"sandboxId\":\"s\",\"sessionId\":\"c\",\"extra\":\"\xff\"}",
        b"{\"sandboxId\":\"s\",\"sessionId\":\"\xff\"}",
    ] {
        invalid(input);
    }
    let deep = format!(
        "{{\"sandboxId\":\"s\",\"sessionId\":\"c\",\"extra\":{}0{}}}",
        "[".repeat(128),
        "]".repeat(128)
    );
    invalid(deep.as_bytes());
}

#[test]
fn debug_and_real_codec_errors_redact_caller_data() {
    let sandbox = "sandbox-secret-marker";
    let session = "session-secret-marker";
    let extra = "extra-secret-marker";
    let input = format!("{{\"sandboxId\":\"{sandbox}\",\"sessionId\":\"{session}\"}}");
    let identity = ShellSessionIdentity::from_json(input.as_bytes()).unwrap();
    let debug = format!("{identity:?}");
    for marker in [sandbox, session] {
        assert!(!debug.contains(marker));
    }
    let invalid_input = format!("{{\"sandboxId\":\"{sandbox}\",\"sessionId\":\"{session}\",\"extra\":\"{extra}\",\"broken\":}}");
    let error = ShellSessionIdentity::from_json(invalid_input.as_bytes()).unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    for output in [format!("{error:?}"), format!("{error}")] {
        for marker in [sandbox, session, extra] {
            assert!(!output.contains(marker));
        }
        assert!(!output.contains(&invalid_input));
    }
}
