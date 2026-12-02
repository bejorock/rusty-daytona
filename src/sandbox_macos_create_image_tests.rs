use crate::{
    sandbox_macos_create_test_support::{assert_idle, capture, idle_client},
    Error, MacosSandboxCreateOptions, SandboxState,
};
use serde_json::json;
use std::{
    future::{poll_fn, Future},
    task::Poll,
};

// The pinned Python create_macos applies str.strip(), then chooses the macOS
// image route. Its contract's image descriptions are not extra local grammar.
#[tokio::test]
async fn images_are_stripped_and_sent_to_the_prefixed_macos_route() {
    for (input, expected) in [
        (
            "\u{1c}\u{1d}  macos-registered:latest \u{1e}\u{1f}",
            "macos-registered:latest",
        ),
        ("\u{2003}\u{1f}img_AbC123\u{1c}\n", "img_AbC123"),
        (
            " \u{1d} odd/雪\"\\\n\u{0000}\timage:!? \u{1e}",
            "odd/雪\"\\\n\u{0000}\timage:!?",
        ),
    ] {
        let (result, request) = capture(
            input,
            MacosSandboxCreateOptions::default(),
            "image-key",
            202,
        )
        .await;
        let accepted = result.unwrap();
        assert_eq!(accepted.id, "macos-mock-id");
        assert_eq!(accepted.status.as_deref(), Some("running"));
        assert_eq!(accepted.state, SandboxState::Started);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&request.body).unwrap(),
            json!({"image": expected, "wait_seconds": 0})
        );
        assert!(request
            .headers
            .starts_with("POST /macos-create/sandboxes/macos HTTP/1.1\r\n"));
        let headers = request.headers.to_ascii_lowercase();
        for line in [
            "authorization: bearer macos-mock-token".to_owned(),
            "accept: application/json".to_owned(),
            "accept-encoding: identity".to_owned(),
            "content-type: application/json".to_owned(),
            "idempotency-key: image-key".to_owned(),
            "x-daytona-source: sdk-rust".to_owned(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(
                headers.lines().any(|actual| actual == line),
                "missing {line}"
            );
        }
        assert!(!headers
            .lines()
            .any(|line| line.starts_with("x-daytona-region:")));
    }
}

#[tokio::test]
async fn blank_python_whitespace_image_fails_privately_before_any_socket() {
    let (client, listener) = idle_client().await;
    let options = MacosSandboxCreateOptions {
        reservation: Some("private-reservation"),
        persistent: Some(false),
        auto_renew: Some(false),
    };
    for image in ["", " \t\n\r", "\u{1c}\u{1d}\u{1e}\u{1f}\u{2003}\u{0085}"] {
        let mut future =
            Box::pin(client.request_macos_sandbox_create(image, options.clone(), "private-key\n"));
        let result = poll_fn(|cx| match future.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => panic!("invalid image did not fail before I/O"),
        })
        .await;
        let error = result.unwrap_err();
        assert_eq!(error, Error::InvalidCreateSource);
        let displayed = format!("{error:?} {error}");
        for secret in ["private-reservation", "private-key", "macos-mock-token"] {
            assert!(!displayed.contains(secret));
        }
        assert_idle(&listener).await;
    }
}
