use crate::{Error, PreparedToolbox};
use std::{io::ErrorKind, net::TcpListener, ptr};

fn prepared(listener: &TcpListener) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!(
            "http://{}/endpoint-secret-marker",
            listener.local_addr().unwrap()
        ),
        token: "token-secret-marker".into(),
        expires_at: "expiry-secret-marker".into(),
    }
}

fn assert_no_connection(listener: &TcpListener) {
    match listener.accept() {
        Err(error) if error.kind() == ErrorKind::WouldBlock => (),
        Err(error) => panic!("listener failed: {error}"),
        Ok(_) => panic!("connection unexpectedly attempted"),
    }
}

#[test]
fn connect_preserves_owned_literal_and_never_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let toolbox = prepared(&listener);
    for expected in [
        "session",
        "雪/λ",
        "interior space",
        "  surrounded  ",
        "a/b",
        " . ",
    ] {
        let mut source = expected.to_owned();
        {
            let session = toolbox.connect_shell_session(&source).unwrap();
            source.clear();
            drop(source);
            assert_eq!(session.expose_id(), expected);
            assert!(ptr::eq(session.toolbox, &toolbox));
            assert_no_connection(&listener);
        }
        assert_no_connection(&listener);
    }
}

#[test]
fn invalid_ids_fail_without_io_or_disclosing_input() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let toolbox = prepared(&listener);
    for id in [
        "",
        " ",
        "\t\n",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        "\u{2003}",
        ".",
        "..",
    ] {
        let error = toolbox.connect_shell_session(id).unwrap_err();
        assert_eq!(error, Error::InvalidProcessId);
        assert_eq!(format!("{error:?}"), "InvalidProcessId");
        assert_eq!(format!("{error}"), "invalid process ID");
        assert_no_connection(&listener);
    }
}

#[test]
fn connected_handle_debug_redacts_all_material() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let toolbox = prepared(&listener);
    let id = "identity-secret-marker";
    {
        let session = toolbox.connect_shell_session(id).unwrap();
        let rendered = format!("{session:?}");
        for secret in [
            id,
            toolbox.endpoint.as_str(),
            "endpoint-secret-marker",
            toolbox.token.as_str(),
            toolbox.expires_at.as_str(),
        ] {
            assert!(!rendered.contains(secret));
        }
        assert_eq!(session.expose_id(), id);
        assert_no_connection(&listener);
    }
    assert_no_connection(&listener);
}
