use crate::{
    sandbox_inline_build_test_support::{idle, read_request, reply, server},
    Error, ImageBuilder, InlineSandboxBuildAccepted, InlineSandboxBuildOptions,
    SandboxCreateCpuArchitecture,
};
use std::time::Duration;
use tokio::time::timeout;

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "caller synthetic key";

fn raw() -> ImageBuilder {
    ImageBuilder::from_dockerfile("FROM alpine\nRUN echo \"雪\\x\"").unwrap()
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

async fn exchange(
    builder: &ImageBuilder,
    options: InlineSandboxBuildOptions<'_>,
    key: &str,
) -> (InlineSandboxBuildAccepted, String, Vec<u8>) {
    let (client, listener) = server().await;
    let request = client.request_inline_sandbox_build(builder, options, key);
    let peer = async {
        let (head, body, stream) = read_request(&listener).await;
        reply(
            stream,
            202,
            "Content-Type: application/json\r\n",
            br#"{"id":"receipt-sensitive-id"}"#,
        )
        .await;
        (head, body)
    };
    let (result, (head, body)) = timeout(WATCH, async { tokio::join!(request, peer) })
        .await
        .unwrap();
    idle(&listener).await;
    (result.unwrap(), head, body)
}

fn check_headers(head: &str) {
    assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
    assert_eq!(
        header(head, "authorization"),
        Some("Bearer sandbox-build-test-token")
    );
    assert_eq!(header(head, "content-type"), Some("application/json"));
    assert_eq!(header(head, "accept"), Some("application/json"));
    assert_eq!(header(head, "accept-encoding"), Some("identity"));
    assert_eq!(header(head, "x-daytona-source"), Some("sdk-rust"));
    assert_eq!(
        header(head, "x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        header(head, "user-agent"),
        Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(header(head, "idempotency-key"), None);
    assert_eq!(header(head, "x-daytona-region"), None);
    assert!(!head.contains(KEY));
}

#[tokio::test]
async fn default_and_selected_build_wire_and_fixed_debug() {
    let builder = raw();
    let (receipt, head, body) = exchange(&builder, InlineSandboxBuildOptions::default(), KEY).await;
    check_headers(&head);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"dockerfile": builder.to_dockerfile()})
    );
    assert_eq!(builder.to_dockerfile(), "FROM alpine\nRUN echo \"雪\\x\"\n");
    assert_eq!(receipt.expose_image_id(), "receipt-sensitive-id");
    assert_eq!(
        format!("{receipt:?}"),
        "InlineSandboxBuildAccepted([REDACTED])"
    );
    for (arch, value) in [
        (SandboxCreateCpuArchitecture::Amd64, "amd64"),
        (SandboxCreateCpuArchitecture::Arm64, "arm64"),
    ] {
        let options = InlineSandboxBuildOptions {
            region: Some("west ! region"),
            cpu_arch: Some(arch),
            idle_expiry_seconds: Some(-1),
        };
        assert_eq!(
            format!("{options:?}"),
            "InlineSandboxBuildOptions([REDACTED])"
        );
        assert_eq!(
            format!("{:?}", options.clone()),
            "InlineSandboxBuildOptions([REDACTED])"
        );
        let (_, head, body) = exchange(&builder, options, KEY).await;
        check_headers(&head);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"dockerfile": builder.to_dockerfile(), "region_id":"west ! region", "cpu_arch":value, "idle_expiry_seconds":-1})
        );
    }
    assert_eq!(
        format!("{:?}", InlineSandboxBuildOptions::default()),
        "InlineSandboxBuildOptions([REDACTED])"
    );
    let layered = ImageBuilder::from_registry("alpine")
        .unwrap()
        .run_commands(&["echo hi"])
        .unwrap();
    let (_, _, body) = exchange(&layered, InlineSandboxBuildOptions::default(), KEY).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"dockerfile":"FROM alpine\nRUN echo hi\n"})
    );
}

#[tokio::test]
async fn region_sentinels_and_exact_long_selector_on_wire() {
    let builder = raw();
    for region in [
        None,
        Some(""),
        Some(" \t\n\u{2003}\u{1c}\u{1d}\u{1e}\u{1f}"),
        Some("\u{2003}\u{1c}LoCaL\u{1f}\t"),
    ] {
        let (_, head, body) = exchange(
            &builder,
            InlineSandboxBuildOptions {
                region,
                ..Default::default()
            },
            KEY,
        )
        .await;
        check_headers(&head);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(body.get("region_id").is_none());
    }
    let long = format!("{} ! {}", "a".repeat(160), "b".repeat(110));
    assert!(long.len() > 256);
    for region in ["west ! region", long.as_str()] {
        let (_, head, body) = exchange(
            &builder,
            InlineSandboxBuildOptions {
                region: Some(region),
                ..Default::default()
            },
            KEY,
        )
        .await;
        check_headers(&head);
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["region_id"], region);
    }
}

#[tokio::test]
async fn expiry_boundaries_and_invalid_inputs_before_io() {
    let builder = raw();
    for expiry in [None, Some(-1), Some(1), Some(9_007_199_254_740_991)] {
        let (_, _, body) = exchange(
            &builder,
            InlineSandboxBuildOptions {
                idle_expiry_seconds: expiry,
                ..Default::default()
            },
            KEY,
        )
        .await;
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        match expiry {
            Some(n) => assert_eq!(body["idle_expiry_seconds"], n),
            None => assert!(body.get("idle_expiry_seconds").is_none()),
        }
    }
    let (client, listener) = server().await;
    for expiry in [0, -2, 9_007_199_254_740_992] {
        let result = timeout(
            WATCH,
            client.request_inline_sandbox_build(
                &builder,
                InlineSandboxBuildOptions {
                    idle_expiry_seconds: Some(expiry),
                    ..Default::default()
                },
                KEY,
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err(), Error::InvalidConfig);
        idle(&listener).await;
    }
    for region in [
        " region",
        "region ",
        "reg\tion",
        "\u{1c}reg",
        "région",
        "\u{2003}region",
    ] {
        let result = timeout(
            WATCH,
            client.request_inline_sandbox_build(
                &builder,
                InlineSandboxBuildOptions {
                    region: Some(region),
                    ..Default::default()
                },
                KEY,
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err(), Error::InvalidRegion);
        idle(&listener).await;
    }
    for key in ["", " key", "key ", "key\nsecret", "key\u{7f}secret", "kéy"] {
        let result = timeout(
            WATCH,
            client.request_inline_sandbox_build(
                &builder,
                InlineSandboxBuildOptions::default(),
                key,
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err(), Error::InvalidIdempotencyKey);
        idle(&listener).await;
    }
}

#[tokio::test]
async fn ordered_failures_and_error_redaction() {
    let (client, listener) = server().await;
    let bare = ImageBuilder::from_registry("private-registry").unwrap();
    let large =
        ImageBuilder::from_dockerfile(&format!("FROM x\n# {}", "x".repeat(65_520))).unwrap();
    let invalid = InlineSandboxBuildOptions {
        region: Some(" private-region "),
        idle_expiry_seconds: Some(0),
        ..Default::default()
    };
    let bad_key = " private-key ";
    for (builder, options, key, expected) in [
        (&bare, invalid.clone(), bad_key, Error::InvalidCreateSource),
        (
            &large,
            invalid.clone(),
            bad_key,
            Error::InvalidIdempotencyKey,
        ),
        (&large, invalid.clone(), KEY, Error::InvalidRegion),
        (
            &large,
            InlineSandboxBuildOptions {
                region: Some("region"),
                ..invalid.clone()
            },
            KEY,
            Error::InvalidConfig,
        ),
        (
            &large,
            InlineSandboxBuildOptions::default(),
            KEY,
            Error::ResponseTooLarge,
        ),
    ] {
        let error = timeout(
            WATCH,
            client.request_inline_sandbox_build(builder, options, key),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, expected);
        for text in [format!("{error}"), format!("{error:?}")] {
            for secret in [
                "private-key",
                "private-region",
                "private-registry",
                KEY,
                "FROM x",
            ] {
                assert!(!text.contains(secret));
            }
        }
        idle(&listener).await;
    }
}
