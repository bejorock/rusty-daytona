use crate::{interpreter_context::parse_interpreter_identity, Error, PreparedToolbox};
use serde_json::json;
use std::{io::ErrorKind, net::TcpListener, ptr, sync::mpsc, thread, time::Duration};

fn prepared(listener: &TcpListener) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!(
            "http://{}/endpoint-secret-marker",
            listener.local_addr().unwrap()
        ),
        token: "bearer-secret-marker".into(),
        expires_at: "expiry-secret-marker".into(),
    }
}

#[test]
fn connect_owns_literals_borrows_toolbox_and_never_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let toolbox = prepared(&listener);
    // Keep the listener alive through the complete local operation, including
    // handle destruction. The watchdog bounds waiting for completion.
    let (finished, completion) = mpsc::channel();
    let watchdog = thread::spawn(move || completion.recv_timeout(Duration::from_secs(5)));
    for (id, language) in [
        ("session", "python"),
        ("雪/λ", "未来"),
        ("interior space", " "),
        ("  surrounded  ", "Shell"),
        ("a/b", "future-language"),
        (" . ", " shell "),
    ] {
        let mut source_id = id.to_owned();
        let mut source_language = language.to_owned();
        let context = toolbox
            .connect_interpreter_context(&source_id, &source_language)
            .unwrap();
        source_id.clear();
        source_language.clear();
        drop((source_id, source_language));
        assert_eq!(context.expose_id(), id);
        assert_eq!(context.expose_language(), language);
        assert!(ptr::eq(context.toolbox, &toolbox));
        drop(context);
    }
    for id in [
        "",
        " ",
        "\t\n",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{2003}",
        ".",
        "..",
    ] {
        for language in ["", "shell", "future-language"] {
            assert_eq!(
                toolbox
                    .connect_interpreter_context(id, language)
                    .unwrap_err(),
                Error::InvalidProcessId
            );
        }
    }
    for language in ["", "shell"] {
        assert_eq!(
            toolbox
                .connect_interpreter_context("sensitive-id-marker", language)
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    match listener.accept() {
        Err(error) if error.kind() == ErrorKind::WouldBlock => (),
        Err(error) => panic!("listener failed: {error}"),
        Ok(_) => panic!("connection unexpectedly attempted"),
    }
    finished.send(()).unwrap();
    watchdog.join().unwrap().unwrap();
}

#[test]
fn identity_parser_rejects_bad_types_and_missing_fields() {
    for value in [
        json!(null),
        json!([]),
        json!("secret-marker"),
        json!({}),
        json!({"id": null, "kernel": "python"}),
        json!({"id": 1, "kernel": "python"}),
        json!({"id": "", "kernel": "python"}),
        json!({"id": "secret-marker"}),
        json!({"id": "secret-marker", "kernel": null}),
        json!({"id": "secret-marker", "kernel": false}),
    ] {
        assert_eq!(
            parse_interpreter_identity(value),
            Err(Error::InvalidResponse)
        );
    }
}

#[test]
fn identity_projection_is_separate_from_binding_and_shell_filter() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let toolbox = prepared(&listener);
    for (id, kernel) in [(" ", ""), (".", "shell"), ("a/b", "unknown"), ("雪", "λ")] {
        let (projected_id, projected_kernel) = parse_interpreter_identity(json!({
            "id": id, "kernel": kernel, "ignored": {"arbitrary": [1, null, true]}
        }))
        .unwrap();
        assert_eq!(
            (projected_id.as_str(), projected_kernel.as_str()),
            (id, kernel)
        );
    }
    let (id, kernel) = parse_interpreter_identity(json!({"id": ".", "kernel": ""})).unwrap();
    assert_eq!(
        toolbox
            .connect_interpreter_context(&id, &kernel)
            .unwrap_err(),
        Error::InvalidProcessId
    );
    let (id, kernel) = parse_interpreter_identity(json!({"id": "valid", "kernel": ""})).unwrap();
    assert_eq!(
        toolbox
            .connect_interpreter_context(&id, &kernel)
            .unwrap_err(),
        Error::InvalidConfig
    );
    let (id, kernel) = parse_interpreter_identity(json!({"id": ".", "kernel": "shell"})).unwrap();
    assert_eq!(kernel, "shell"); // A list filters before attempting this bind.
    assert_eq!(
        toolbox
            .connect_interpreter_context(&id, &kernel)
            .unwrap_err(),
        Error::InvalidProcessId
    );
    assert_eq!(
        parse_interpreter_identity(json!({"id": "", "kernel": "shell"})),
        Err(Error::InvalidResponse)
    );
}

#[test]
fn handle_and_errors_redact_sensitive_values() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let toolbox = prepared(&listener);
    let id = "identity-secret-marker";
    let language = "language-secret-marker";
    let context = toolbox.connect_interpreter_context(id, language).unwrap();
    let debug = format!("{context:?}");
    for secret in [
        id,
        language,
        toolbox.endpoint.as_str(),
        "endpoint-secret-marker",
        toolbox.token.as_str(),
        toolbox.expires_at.as_str(),
    ] {
        assert!(!debug.contains(secret));
    }
    assert_eq!(context.expose_id(), id);
    assert_eq!(context.expose_language(), language);
    let errors = [
        toolbox
            .connect_interpreter_context(".", language)
            .unwrap_err(),
        toolbox
            .connect_interpreter_context(id, "shell")
            .unwrap_err(),
        parse_interpreter_identity(json!({"id": id, "kernel": null, "secret": language}))
            .unwrap_err(),
    ];
    assert_eq!(
        errors,
        [
            Error::InvalidProcessId,
            Error::InvalidConfig,
            Error::InvalidResponse
        ]
    );
    for error in errors {
        for rendered in [format!("{error:?}"), format!("{error}")] {
            for secret in [
                id,
                language,
                toolbox.endpoint.as_str(),
                toolbox.token.as_str(),
            ] {
                assert!(!rendered.contains(secret));
            }
        }
    }
}
