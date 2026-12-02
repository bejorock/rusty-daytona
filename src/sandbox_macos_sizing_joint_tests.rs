use super::*;
use crate::{
    sandbox_macos_sizing_test_support::{assert_idle, capture, capture_status, idle_client},
    SandboxState,
};

#[tokio::test]
async fn composed_wire_and_legacy_equivalence() {
    let opts = MacosSandboxCreateOptions {
        reservation: Some("new"),
        persistent: Some(false),
        auto_renew: Some(false),
    };
    let sizing = MacosSandboxSizingOptions {
        cpu: Some(4),
        memory_gib: Some(4.0),
        disk_gib: Some(80.0),
        region: Some("us west!2"),
    };
    let (result, cap) = capture("\u{1c}mac 雪\u{1f}", opts.clone(), sizing, "mock key").await;
    let ack = result.unwrap();
    assert_eq!(ack.id, "macos-mock-id");
    assert_eq!(ack.state, SandboxState::Started);
    assert_eq!(
        std::str::from_utf8(&cap.body).unwrap(),
        r#"{"image":"mac 雪","wait_seconds":0,"reservation":"new","persistent":false,"auto_renew":false,"cores":4,"memory_mib":4096,"disk_mib":81920,"region_id":"us west!2"}"#
    );
    let h = cap.headers.to_ascii_lowercase();
    assert!(h.starts_with("post /macos-create/sandboxes/macos http/1.1\r\n"));
    for part in [
        "authorization: bearer macos-mock-token\r\n",
        "accept: application/json\r\n",
        "accept-encoding: identity\r\n",
        "content-type: application/json\r\n",
        "idempotency-key: mock key\r\n",
        "x-daytona-region: us west!2\r\n",
        "x-daytona-source: sdk-rust\r\n",
    ] {
        assert!(h.contains(part), "missing {part}");
    }
    assert!(h.contains(&format!(
        "x-daytona-sdk-version: {}\r\n",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(h.contains(&format!(
        "user-agent: sdk-rust/{}\r\n",
        env!("CARGO_PKG_VERSION")
    )));
    let (_, old) =
        crate::sandbox_macos_create_test_support::capture("image", opts.clone(), "key", 202).await;
    let (_, new) = capture("image", opts, Default::default(), "key").await;
    assert_eq!(old.body, new.body);
    let normalize = |h: String| {
        h.lines()
            .filter(|l| !l.to_ascii_lowercase().starts_with("host:"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(normalize(old.headers), normalize(new.headers));
    let (err, _) =
        capture_status("image", Default::default(), Default::default(), "key", 429).await;
    assert_eq!(err.unwrap_err(), Error::HttpStatus { status: 429 });
}

#[tokio::test]
async fn cap_counts_escaped_utf8_and_all_fields() {
    let sizing = MacosSandboxSizingOptions {
        cpu: Some(4),
        memory_gib: Some(4.0),
        disk_gib: Some(80.0),
        region: Some("region with space"),
    };
    let options = MacosSandboxCreateOptions {
        reservation: Some("new"),
        persistent: Some(false),
        auto_renew: Some(false),
    };
    let base = SizingBody {
        image: "雪\\\"",
        wait_seconds: 0,
        reservation: options.reservation,
        persistent: options.persistent,
        auto_renew: options.auto_renew,
        cores: Some(4),
        memory_mib: Some(4096),
        disk_mib: Some(81920),
        region_id: sizing.region,
    };
    let overhead = serde_json::to_vec(&base).unwrap().len();
    let image = format!("雪\\\"{}", "x".repeat(65_536 - overhead));
    let (result, cap) = capture(&image, options.clone(), sizing.clone(), "key").await;
    assert!(result.is_ok());
    assert_eq!(cap.body.len(), 65_536);
    let (client, listener) = idle_client().await;
    let error = client
        .request_macos_sandbox_create_with_sizing(&format!("{image}x"), options, sizing, "key")
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    assert_idle(&listener).await;
}

#[tokio::test]
async fn competing_preflight_stages_are_traced_and_idle() {
    let (client, listener) = idle_client().await;
    let stages = [
        "image",
        "renewal",
        "cpu",
        "memory",
        "disk",
        "region",
        "key",
        "serialization",
    ];
    for stop in 0..stages.len() {
        SIZING_TRACE.with(|t| t.borrow_mut().clear());
        let image = if stop == 0 {
            " ".to_owned()
        } else if stop == 7 {
            "x".repeat(65_537)
        } else {
            "image".into()
        };
        let opts = MacosSandboxCreateOptions {
            reservation: if stop <= 1 { None } else { Some("new") },
            persistent: None,
            auto_renew: Some(false),
        };
        let sizing = MacosSandboxSizingOptions {
            cpu: Some(if stop <= 2 { 3 } else { 4 }),
            memory_gib: Some(if stop <= 3 { 3.0 } else { 4.0 }),
            disk_gib: Some(if stop <= 4 { 79.0 } else { 80.0 }),
            region: Some(if stop <= 5 { " bad" } else { "valid" }),
        };
        let error = client
            .request_macos_sandbox_create_with_sizing(
                &image,
                opts,
                sizing,
                if stop <= 6 { " bad" } else { "key" },
            )
            .await
            .unwrap_err();
        let expected = match stop {
            0 => Error::InvalidCreateSource,
            5 => Error::InvalidRegion,
            6 => Error::InvalidIdempotencyKey,
            _ => Error::InvalidConfig,
        };
        assert_eq!(error, expected);
        SIZING_TRACE.with(|t| assert_eq!(&*t.borrow(), &stages[..=stop]));
        assert_idle(&listener).await;
    }
}

#[tokio::test]
async fn options_and_error_redaction() {
    let sizing = MacosSandboxSizingOptions {
        cpu: Some(4),
        memory_gib: Some(4.0),
        disk_gib: Some(80.0),
        region: Some("sensitive-region"),
    };
    for item in [Default::default(), sizing.clone(), sizing] {
        assert_eq!(format!("{item:?}"), "MacosSandboxSizingOptions([REDACTED])");
    }
    let (client, listener) = idle_client().await;
    for key in ["", " leading", "trailing ", "secret\nkey", "sécret"] {
        let e = client
            .request_macos_sandbox_create_with_sizing(
                "image",
                Default::default(),
                Default::default(),
                key,
            )
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidIdempotencyKey);
        assert!(!format!("{e:?} {e}").contains("secret"));
        assert_idle(&listener).await;
    }
}

#[tokio::test]
async fn renewal_true_guard_and_literal_new_on_sizing_entrypoint() {
    let (client, listener) = idle_client().await;
    for reservation in [None, Some("NEW"), Some(" new"), Some("")] {
        let error = client
            .request_macos_sandbox_create_with_sizing(
                "image",
                MacosSandboxCreateOptions {
                    reservation,
                    auto_renew: Some(true),
                    ..Default::default()
                },
                Default::default(),
                "key",
            )
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        assert_idle(&listener).await;
    }
    let (result, captured) = capture(
        "image",
        MacosSandboxCreateOptions {
            reservation: Some("new"),
            auto_renew: Some(true),
            ..Default::default()
        },
        Default::default(),
        "key",
    )
    .await;
    assert!(result.is_ok());
    let body: serde_json::Value = serde_json::from_slice(&captured.body).unwrap();
    assert_eq!(body["reservation"], "new");
    assert_eq!(body["auto_renew"], true);
}

#[tokio::test]
async fn header_construction_is_sensitive_and_deferred_until_body_is_bounded() {
    let (client, listener) = idle_client().await;
    let large_region = "r".repeat(1_000_000);
    let large_key = "k".repeat(1_000_000);
    let large_image = "i".repeat(65_537);
    for (image, region, key) in [
        ("image", Some(large_region.as_str()), "key"),
        (large_image.as_str(), Some("region"), large_key.as_str()),
    ] {
        SIZING_HEADERS.with(|t| t.borrow_mut().clear());
        let error = client
            .request_macos_sandbox_create_with_sizing(
                image,
                Default::default(),
                MacosSandboxSizingOptions {
                    region,
                    ..Default::default()
                },
                key,
            )
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidConfig);
        SIZING_HEADERS.with(|t| assert!(t.borrow().is_empty()));
        assert_idle(&listener).await;
    }
    SIZING_HEADERS.with(|t| t.borrow_mut().clear());
    let (result, _) = capture(
        "image",
        Default::default(),
        MacosSandboxSizingOptions {
            region: Some("region"),
            ..Default::default()
        },
        "key",
    )
    .await;
    assert!(result.is_ok());
    SIZING_HEADERS.with(|t| assert_eq!(&*t.borrow(), &[("region", true), ("key", false)]));
}
