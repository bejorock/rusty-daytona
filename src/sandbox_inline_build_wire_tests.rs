use crate::{
    sandbox_inline_build_test_support::{idle, read_request, reply, server},
    Error, ImageBuilder, InlineSandboxBuildOptions,
};
use std::time::Duration;
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "caller-idempotency-key";

async fn capture(
    builder: &ImageBuilder,
    options: InlineSandboxBuildOptions<'_>,
) -> (String, Vec<u8>) {
    let (client, listener) = server().await;
    timeout(WATCH, async {
        let request = client.request_inline_sandbox_build(builder, options, KEY);
        let peer = async {
            let (head, body, stream) = read_request(&listener).await;
            reply(
                stream,
                202,
                "Content-Type: application/json\r\n",
                br#"{"id":"img_wire"}"#,
            )
            .await;
            (head, body)
        };
        let (result, captured) = tokio::join!(request, peer);
        assert_eq!(result.unwrap().expose_image_id(), "img_wire");
        idle(&listener).await;
        captured
    })
    .await
    .expect("build exchange exceeded watchdog")
}

fn check_build_headers(head: &str) {
    let mut lines = head.lines();
    assert_eq!(lines.next(), Some("POST /inline-build/images HTTP/1.1"));
    let headers: Vec<_> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    for (name, expected) in [
        ("authorization", "Bearer sandbox-build-test-token"),
        ("accept", "application/json"),
        ("accept-encoding", "identity"),
        ("content-type", "application/json"),
        ("x-daytona-source", "sdk-rust"),
    ] {
        assert!(
            headers.iter().any(|(n, v)| n == name && v == expected),
            "missing {name}"
        );
    }
    for name in ["idempotency-key", "x-daytona-region"] {
        assert!(!headers.iter().any(|(n, _)| n == name), "unexpected {name}");
    }
    assert!(headers
        .iter()
        .any(|(n, v)| n == "x-daytona-sdk-version" && v == env!("CARGO_PKG_VERSION")));
    assert!(
        headers
            .iter()
            .any(|(n, v)| n == "user-agent"
                && v == &format!("sdk-rust/{}", env!("CARGO_PKG_VERSION")))
    );
}

#[tokio::test]
async fn inline_dockerfile_is_anonymous_exact_and_has_no_follow_up() {
    let builder = ImageBuilder::from_dockerfile("FROM base\nRUN echo \"雪\\path\"").unwrap();
    let (head, body) = capture(&builder, InlineSandboxBuildOptions::default()).await;
    check_build_headers(&head);
    assert_eq!(
        body,
        "{\"dockerfile\":\"FROM base\\nRUN echo \\\"雪\\\\path\\\"\\n\"}".as_bytes()
    );
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["dockerfile"], builder.to_dockerfile());
    assert!(builder.to_dockerfile().ends_with('\n'));
    let object = value.as_object().unwrap();
    assert_eq!(object.len(), 1);
    for name in [
        "name",
        "source",
        "context",
        "context_upload_id",
        "idempotency_key",
    ] {
        assert!(!object.contains_key(name));
    }
}

#[tokio::test]
async fn bare_registry_precedes_invalid_later_inputs_without_io() {
    let builder = ImageBuilder::from_registry("alpine:latest").unwrap();
    let (client, listener) = server().await;
    timeout(WATCH, async {
        let result = client
            .request_inline_sandbox_build(
                &builder,
                InlineSandboxBuildOptions {
                    region: Some(" invalid"),
                    idle_expiry_seconds: Some(0),
                    ..Default::default()
                },
                "",
            )
            .await;
        assert_eq!(result.unwrap_err(), Error::InvalidCreateSource);
        idle(&listener).await;
    })
    .await
    .expect("registry preflight exceeded watchdog");
}

#[tokio::test]
async fn modified_registry_renders_inline_not_registry_source() {
    let builder = ImageBuilder::from_registry("alpine:latest")
        .unwrap()
        .run_commands(&["echo ready"])
        .unwrap();
    let (head, body) = capture(
        &builder,
        InlineSandboxBuildOptions {
            region: Some("west-1"),
            ..Default::default()
        },
    )
    .await;
    check_build_headers(&head);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["dockerfile"], "FROM alpine:latest\nRUN echo ready\n");
    assert_eq!(value["dockerfile"], builder.to_dockerfile());
    assert_eq!(value["region_id"], "west-1");
    let object = value.as_object().unwrap();
    assert_eq!(object.len(), 2);
    for name in [
        "name",
        "source",
        "context",
        "context_upload_id",
        "idempotency_key",
    ] {
        assert!(!object.contains_key(name));
    }
    assert_eq!(body.len(), serde_json::to_vec(&value).unwrap().len());
}

#[tokio::test]
async fn escaped_compact_json_limit_is_inclusive_and_checked_before_io() {
    let prefix = "FROM base\nRUN echo \"雪\\path\" ";
    let base = ImageBuilder::from_dockerfile(&format!("{prefix}x")).unwrap();
    let baseline =
        serde_json::to_vec(&serde_json::json!({"dockerfile": base.to_dockerfile()})).unwrap();
    let padding = 65_536 - baseline.len();
    let accepted =
        ImageBuilder::from_dockerfile(&format!("{prefix}x{}", "x".repeat(padding))).unwrap();
    let oversized =
        ImageBuilder::from_dockerfile(&format!("{prefix}x{}x", "x".repeat(padding))).unwrap();
    let expected =
        serde_json::to_vec(&serde_json::json!({"dockerfile": accepted.to_dockerfile()})).unwrap();
    assert_eq!(expected.len(), 65_536);
    assert!(expected.windows(2).any(|w| w == br#"\""#));
    assert!(expected.windows(2).any(|w| w == br#"\\"#));
    assert!(expected.windows(2).any(|w| w == br#"\n"#));
    let (head, body) = capture(&accepted, InlineSandboxBuildOptions::default()).await;
    check_build_headers(&head);
    assert_eq!(body.len(), 65_536);
    assert_eq!(body, expected);
    assert_eq!(
        serde_json::to_vec(&serde_json::json!({"dockerfile": oversized.to_dockerfile()}))
            .unwrap()
            .len(),
        65_537
    );

    let (client, listener) = server().await;
    timeout(WATCH, async {
        let result = client
            .request_inline_sandbox_build(&oversized, Default::default(), KEY)
            .await;
        assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        idle(&listener).await;
    })
    .await
    .expect("oversized preflight exceeded watchdog");
}
