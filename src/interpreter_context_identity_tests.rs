use crate::{interpreter_context_identity::InterpreterContextIdentity, Error};

fn identity(sandbox: &str, context: &str, language: &str) -> InterpreterContextIdentity {
    InterpreterContextIdentity {
        sandbox_id: sandbox.to_owned(),
        context_id: context.to_owned(),
        language: language.to_owned(),
    }
}

fn invalid(bytes: &[u8]) {
    assert!(matches!(
        InterpreterContextIdentity::from_json(bytes),
        Err(Error::InvalidResponse)
    ));
}

#[test]
fn exact_order_and_literal_round_trip() {
    let value = identity(" Sand/箱 ", " C\\\"\n\u{1} ", "PyThOn\t雪");
    let encoded = value.to_json().unwrap();
    assert_eq!(encoded, "{\"sandboxId\":\" Sand/箱 \",\"contextId\":\" C\\\\\\\"\\n\\u0001 \",\"language\":\"PyThOn\\t雪\"}".as_bytes());
    let decoded = InterpreterContextIdentity::from_json(&encoded).unwrap();
    assert_eq!(decoded.expose_sandbox_id(), " Sand/箱 ");
    assert_eq!(decoded.expose_context_id(), " C\\\"\n\u{1} ");
    assert_eq!(decoded.expose_language(), "PyThOn\t雪");
    let decoded = InterpreterContextIdentity::from_json(b" \n { \"extra\": {\"nested\":[true,null,{\"n\":3}]}, \"language\":\" \", \"contextId\":\"c\", \"sandboxId\":\"s\" } \t").unwrap();
    assert_eq!(decoded.expose_language(), " ");
    assert_eq!(
        decoded.to_json().unwrap(),
        br#"{"sandboxId":"s","contextId":"c","language":" "}"#
    );
    assert_eq!(
        InterpreterContextIdentity::from_json(
            br#"{"sandboxId":"s","contextId":"c","language":"SHELL"}"#
        )
        .unwrap()
        .expose_language(),
        "SHELL"
    );
}

#[test]
fn rejects_invalid_shapes_fields_and_literals() {
    let bad: &[&[u8]] = &[
        b"null",
        b"[]",
        b"1",
        b"\"object\"",
        b"{}",
        br#"{"sandbox_id":"s","contextId":"c","language":"python"}"#,
        br#"{"sandboxId":"s","context_id":"c","language":"python"}"#,
        br#"{"sandboxId":"s","contextId":"c","Language":"python"}"#,
        br#"{"sandboxId":null,"contextId":"c","language":"python"}"#,
        br#"{"sandboxId":"s","contextId":1,"language":"python"}"#,
        br#"{"sandboxId":"s","contextId":"c","language":false}"#,
        br#"{"sandboxId":"","contextId":"c","language":"python"}"#,
        br#"{"sandboxId":" ","contextId":"c","language":"python"}"#,
        br#"{"sandboxId":".","contextId":"c","language":"python"}"#,
        br#"{"sandboxId":"..","contextId":"c","language":"python"}"#,
        br#"{"sandboxId":"s","contextId":"\u2003","language":"python"}"#,
        br#"{"sandboxId":"s","contextId":".","language":"python"}"#,
        br#"{"sandboxId":"s","contextId":"..","language":"python"}"#,
        br#"{"sandboxId":"s","contextId":"c","language":""}"#,
        br#"{"sandboxId":"s","contextId":"c","language":"shell"}"#,
    ];
    for bytes in bad {
        invalid(bytes);
    }
    let value = InterpreterContextIdentity::from_json(
        br#"{"sandboxId":" . ","contextId":" .. ","language":" shell "}"#,
    )
    .unwrap();
    assert_eq!(value.expose_sandbox_id(), " . ");
    assert_eq!(value.expose_context_id(), " .. ");
    assert_eq!(value.expose_language(), " shell ");
}

#[test]
fn strict_whole_document_and_extras() {
    let bad: &[&[u8]] = &[
        br#"{"sandboxId":"s","contextId":"c","language":"x"} false"#,
        br#"{"sandboxId":"s","sandboxId":"s","contextId":"c","language":"x"}"#,
        br#"{"sandboxId":"s","contextId":"c","language":"x","extra":1,"extra":2}"#,
        br#"{"sandboxId":"s","contextId":"c","language":"x","extra":{"a":1,"a":2}}"#,
        br#"{"sandboxId":"s","contextId":"c","language":"x","extra":[{"x":0,"x":1}]}"#,
        br#"{"sandboxId":"s","contextId":"c","language":"x","extra":NaN}"#,
        br#"{"sandboxId":"s","contextId":"c","language":"x","extra":1e999}"#,
        br#"{"sandboxId":"s","contextId":"c","language":"x","extra":[1,]}"#,
        b"{\"sandboxId\":\"s\",\"contextId\":\"c\",\"language\":\"x\",\"extra\":\"\xff\"}",
    ];
    for bytes in bad {
        invalid(bytes);
    }
    let deep = format!(
        "{{\"sandboxId\":\"s\",\"contextId\":\"c\",\"language\":\"x\",\"extra\":{}0{}}}",
        "[".repeat(128),
        "]".repeat(128)
    );
    invalid(deep.as_bytes());
}

#[test]
fn decode_byte_limit_is_inclusive_and_checked_first() {
    let base = "{\"sandboxId\":\"s\",\"contextId\":\"c\",\"language\":\"雪\"}";
    let mut input = base.as_bytes().to_vec();
    input.resize(65_536, b' ');
    assert_eq!(
        InterpreterContextIdentity::from_json(&input)
            .unwrap()
            .expose_language(),
        "雪"
    );
    input.push(b' ');
    assert!(matches!(
        InterpreterContextIdentity::from_json(&input),
        Err(Error::ResponseTooLarge)
    ));
    assert!(matches!(
        InterpreterContextIdentity::from_json(&vec![b'!'; 65_537]),
        Err(Error::ResponseTooLarge)
    ));
}

#[test]
fn encode_byte_limit_counts_utf8_and_escaping() {
    // The base includes a three-byte scalar and a quote encoded as two bytes.
    let prefix = identity("雪\"", "c", "python");
    let baseline = prefix.to_json().unwrap().len();
    let language = format!("python{}", "x".repeat(65_536 - baseline));
    let boundary = identity("雪\"", "c", &language);
    let encoded = boundary.to_json().unwrap();
    assert_eq!(encoded.len(), 65_536);
    assert_eq!(
        InterpreterContextIdentity::from_json(&encoded)
            .unwrap()
            .expose_language(),
        language
    );
    let oversized = identity("雪\"", "c", &(language + "x"));
    assert!(matches!(oversized.to_json(), Err(Error::ResponseTooLarge)));
    let controls = identity("s", "c", "\u{1}");
    let control_base = controls.to_json().unwrap().len();
    let exact = identity(
        "s",
        "c",
        &format!("\u{1}{}", "a".repeat(65_536 - control_base)),
    );
    assert_eq!(exact.to_json().unwrap().len(), 65_536);
    let excess = identity(
        "s",
        "c",
        &format!("\u{1}{}", "a".repeat(65_537 - control_base)),
    );
    assert!(matches!(excess.to_json(), Err(Error::ResponseTooLarge)));
}

#[test]
fn debug_and_actual_errors_are_redacted() {
    let markers = [
        "sensitive-sandbox-marker",
        "sensitive-context-marker",
        "sensitive-language-marker",
    ];
    let value = identity(markers[0], markers[1], markers[2]);
    let debug = format!("{value:?}");
    for marker in markers {
        assert!(!debug.contains(marker));
    }
    let bad = format!(
        "{{\"sandboxId\":\"{}\",\"contextId\":\"{}\",\"language\":\"{}\",\"extra\":invalid}}",
        markers[0], markers[1], markers[2]
    );
    let error = InterpreterContextIdentity::from_json(bad.as_bytes()).unwrap_err();
    for output in [format!("{error:?}"), format!("{error}")] {
        assert!(!output.contains(&bad));
        for marker in markers {
            assert!(!output.contains(marker));
        }
    }
    let huge = identity(
        markers[0],
        markers[1],
        &format!("{}{}", markers[2], "x".repeat(65_536)),
    );
    let error = huge.to_json().unwrap_err();
    for output in [format!("{error:?}"), format!("{error}")] {
        for marker in markers {
            assert!(!output.contains(marker));
        }
    }
}
