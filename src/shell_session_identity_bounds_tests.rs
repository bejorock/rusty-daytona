use crate::{Error, PreparedToolbox, SandboxBoundToolbox, ShellSessionIdentity};

const LIMIT: usize = 65_536;

fn bound_toolbox() -> SandboxBoundToolbox {
    SandboxBoundToolbox {
        sandbox_id: "s".to_owned(),
        toolbox: PreparedToolbox {
            endpoint: "http://127.0.0.1:1".to_owned(),
            token: "token-marker".to_owned(),
            expires_at: "expiry-marker".to_owned(),
        },
    }
}

#[test]
fn decode_checks_inclusive_raw_byte_limit_before_parsing() {
    let mut input = "{\"sandboxId\":\"s\",\"sessionId\":\"雪\"}"
        .as_bytes()
        .to_vec();
    input.resize(LIMIT, b' ');
    let decoded = ShellSessionIdentity::from_json(&input).unwrap();
    assert!(decoded.expose_sandbox_id() == "s");
    assert!(decoded.expose_session_id() == "雪");

    input.push(b' ');
    assert!(matches!(
        ShellSessionIdentity::from_json(&input),
        Err(Error::ResponseTooLarge)
    ));
    let malformed = vec![b'!'; LIMIT + 1];
    assert!(matches!(
        ShellSessionIdentity::from_json(&malformed),
        Err(Error::ResponseTooLarge)
    ));
}

#[test]
fn captured_identity_encoding_has_inclusive_limit_and_no_partial_output() {
    let wrapper = bound_toolbox();
    let overhead = br#"{"sandboxId":"s","sessionId":""}"#.len();
    let exact_id = "x".repeat(LIMIT - overhead);
    let exact_session = wrapper.toolbox().connect_shell_session(&exact_id).unwrap();
    let exact_identity = wrapper.shell_session_identity(&exact_session).unwrap();
    let bytes = exact_identity.to_json().unwrap();
    assert_eq!(bytes.len(), LIMIT);
    let decoded = ShellSessionIdentity::from_json(&bytes).unwrap();
    assert!(decoded.expose_session_id() == exact_id);

    let oversized_id = "x".repeat(LIMIT + 1 - overhead);
    let oversized_session = wrapper
        .toolbox()
        .connect_shell_session(&oversized_id)
        .unwrap();
    let oversized_identity = wrapper.shell_session_identity(&oversized_session).unwrap();
    assert!(matches!(
        oversized_identity.to_json(),
        Err(Error::ResponseTooLarge)
    ));
}

#[test]
fn captured_identity_escape_expansion_is_bounded() {
    let wrapper = bound_toolbox();
    // A NUL is six JSON bytes, although it occupies only one byte in the ID.
    let id = format!("x{}", "\0".repeat(11_000));
    assert!(id.len() < LIMIT);
    let session = wrapper.toolbox().connect_shell_session(&id).unwrap();
    let identity = wrapper.shell_session_identity(&session).unwrap();
    assert!(matches!(identity.to_json(), Err(Error::ResponseTooLarge)));
}
