//! Offline, request-only region evidence; these fixtures do not establish placement.

use crate::{
    sandbox_snapshot_create_test_support::{assert_idle, capture, idle_client},
    DaytonaClient, DaytonaConfig, Error, LinuxSnapshotCreateOptions, SandboxCreatePort,
    SandboxLifecyclePolicyOptions,
};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const KEY: &str = "snapshot-test-key";
const TOKEN: &str = "snapshot-mock-token";

fn options(region: Option<&str>) -> LinuxSnapshotCreateOptions<'_> {
    LinuxSnapshotCreateOptions {
        region,
        ..Default::default()
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn check_common(head: &str, body: &[u8]) -> serde_json::Value {
    assert!(head.starts_with("POST /snapshot-create/sandboxes/from-snapshot HTTP/1.1\r\n"));
    assert_eq!(
        header(head, "authorization"),
        Some("Bearer snapshot-mock-token")
    );
    assert_eq!(header(head, "idempotency-key"), Some(KEY));
    let body: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body["snapshot"], "snapshot-candidate");
    assert_eq!(body["wait_seconds"], 0);
    body
}

#[tokio::test]
async fn sentinels_are_omitted_and_selected_values_are_exact() {
    for region in [
        None,
        Some(""),
        Some(" \t\n\u{1c}\u{1d}\u{1e}\u{1f}\u{2003}"),
        Some("\u{2003}\u{1c}lOcAl\u{1f}\t"),
    ] {
        let (result, captured) = timeout(
            WATCH,
            capture(" snapshot-candidate ", options(region), KEY, 202),
        )
        .await
        .unwrap();
        assert!(result.is_ok());
        let body = check_common(&captured.headers, &captured.body);
        assert!(body.get("region_id").is_none());
        assert_eq!(header(&captured.headers, "x-daytona-region"), None);
    }

    // This is an actual accepted header, not merely a local validation test.
    let long_region = format!("{} internal {}", "a".repeat(160), "b".repeat(130));
    assert!(long_region.len() > 256);
    for region in ["region A", long_region.as_str()] {
        let (result, captured) = timeout(
            WATCH,
            capture("snapshot-candidate", options(Some(region)), KEY, 202),
        )
        .await
        .unwrap();
        assert!(result.is_ok());
        let body = check_common(&captured.headers, &captured.body);
        assert_eq!(body["region_id"], region);
        assert_eq!(header(&captured.headers, "x-daytona-region"), Some(region));
    }
}

#[tokio::test]
async fn status_failure_is_sanitized_after_sending_selected_region() {
    let region = "region A";
    let (result, captured) = timeout(
        WATCH,
        capture("snapshot-candidate", options(Some(region)), KEY, 403),
    )
    .await
    .unwrap();
    let error = result.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 403 });
    let rendered = format!("{error:?} {error}");
    for secret in [region, KEY, TOKEN] {
        assert!(!rendered.contains(secret));
    }
    let body = check_common(&captured.headers, &captured.body);
    assert_eq!(body["region_id"], region);
    assert_eq!(header(&captured.headers, "x-daytona-region"), Some(region));
}

#[tokio::test]
async fn invalid_regions_fail_locally_without_disclosure() {
    for region in [
        " secret-region",
        "secret-region ",
        "secret\tregion",
        "secret\nregion",
        "secret\u{1c}region",
        "secret-région",
        "\u{2003}secret-region",
    ] {
        let (client, listener) = idle_client().await;
        let error = timeout(
            WATCH,
            client.request_linux_sandbox_create_from_snapshot_with_options(
                "snapshot-candidate",
                options(Some(region)),
                KEY,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::InvalidRegion);
        let debug = format!("{error:?}");
        let display = format!("{error}");
        for secret in [region, KEY, TOKEN] {
            assert!(!debug.contains(secret));
            assert!(!display.contains(secret));
        }
        timeout(WATCH, assert_idle(&listener)).await.unwrap();
    }
}

#[tokio::test]
async fn region_competes_with_each_neighbor_without_traffic() {
    let (client, listener) = idle_client().await;
    let invalid_region = Some(" secret-region ");
    let invalid_key = " invalid-key ";
    let ports = [SandboxCreatePort::tcp(0)];
    let labels = BTreeMap::from([(String::new(), "value".to_owned())]);
    let large = BTreeMap::from([("padding".to_owned(), "x".repeat(65_536))]);
    let bad_lifecycle = SandboxLifecyclePolicyOptions {
        timeout_seconds: Some(0),
        ..Default::default()
    };
    macro_rules! rejected {
        ($snapshot:expr, $opts:expr, $key:expr, $expected:expr) => {{
            let err = timeout(
                WATCH,
                client.request_linux_sandbox_create_from_snapshot_with_options(
                    $snapshot, $opts, $key,
                ),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(err, $expected);
            timeout(WATCH, assert_idle(&listener)).await.unwrap();
        }};
    }
    rejected!(
        " \u{1c}",
        options(invalid_region),
        KEY,
        Error::InvalidCreateSource
    );
    rejected!(
        "snapshot",
        LinuxSnapshotCreateOptions {
            lifecycle_policy: Some(bad_lifecycle),
            region: invalid_region,
            ..Default::default()
        },
        KEY,
        Error::InvalidConfig
    );
    rejected!(
        "snapshot",
        LinuxSnapshotCreateOptions {
            name: Some(" \u{1c}"),
            region: invalid_region,
            ..Default::default()
        },
        KEY,
        Error::InvalidConfig
    );
    rejected!(
        "snapshot",
        LinuxSnapshotCreateOptions {
            ports: Some(&ports),
            region: invalid_region,
            ..Default::default()
        },
        KEY,
        Error::InvalidRegion
    );
    rejected!(
        "snapshot",
        LinuxSnapshotCreateOptions {
            labels: Some(&labels),
            region: invalid_region,
            ..Default::default()
        },
        KEY,
        Error::InvalidRegion
    );
    rejected!(
        "snapshot",
        options(invalid_region),
        invalid_key,
        Error::InvalidRegion
    );
    rejected!(
        "snapshot",
        LinuxSnapshotCreateOptions {
            labels: Some(&large),
            region: invalid_region,
            ..Default::default()
        },
        KEY,
        Error::InvalidRegion
    );
    rejected!(
        "snapshot",
        LinuxSnapshotCreateOptions {
            ports: Some(&ports),
            ..Default::default()
        },
        KEY,
        Error::InvalidConfig
    );
    rejected!(
        "snapshot",
        LinuxSnapshotCreateOptions {
            labels: Some(&labels),
            ..Default::default()
        },
        KEY,
        Error::InvalidConfig
    );
    rejected!(
        "snapshot",
        options(None),
        invalid_key,
        Error::InvalidIdempotencyKey
    );
    rejected!(
        "snapshot",
        LinuxSnapshotCreateOptions {
            labels: Some(&large),
            ..Default::default()
        },
        KEY,
        Error::InvalidConfig
    );
}

#[tokio::test]
async fn compact_body_cap_includes_region_and_is_inclusive() {
    let baseline = BTreeMap::from([("padding".to_owned(), String::new())]);
    let opts = LinuxSnapshotCreateOptions {
        labels: Some(&baseline),
        region: Some("region A"),
        ..Default::default()
    };
    let (result, captured) = timeout(WATCH, capture("snapshot-candidate", opts, KEY, 202))
        .await
        .unwrap();
    assert!(result.is_ok());
    let baseline_len = captured.body.len();
    assert!(baseline_len < 65_536);
    assert_eq!(
        check_common(&captured.headers, &captured.body)["region_id"],
        "region A"
    );
    let padding = "x".repeat(65_536 - baseline_len);
    let labels = BTreeMap::from([("padding".to_owned(), padding.clone())]);
    let opts = LinuxSnapshotCreateOptions {
        labels: Some(&labels),
        region: Some("region A"),
        ..Default::default()
    };
    let (result, captured) = timeout(WATCH, capture("snapshot-candidate", opts, KEY, 202))
        .await
        .unwrap();
    assert!(result.is_ok());
    assert_eq!(captured.body.len(), 65_536);
    assert_eq!(
        header(&captured.headers, "x-daytona-region"),
        Some("region A")
    );
    assert_eq!(
        check_common(&captured.headers, &captured.body)["region_id"],
        "region A"
    );

    let labels = BTreeMap::from([("padding".to_owned(), format!("{padding}x"))]);
    let (client, listener) = idle_client().await;
    let error = timeout(
        WATCH,
        client.request_linux_sandbox_create_from_snapshot_with_options(
            "snapshot-candidate",
            LinuxSnapshotCreateOptions {
                labels: Some(&labels),
                region: Some("region A"),
                ..Default::default()
            },
            KEY,
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    timeout(WATCH, assert_idle(&listener)).await.unwrap();
}

#[test]
fn options_debug_redacts_region_value_and_presence() {
    let absent = format!("{:?}", options(None));
    let present = format!("{:?}", options(Some("secret-region-value")));
    assert_eq!(absent, present);
    assert!(!present.contains("secret-region-value"));
}

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buffer = [0_u8; 4096];
    let split = loop {
        let n = timeout(WATCH, stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buffer[..n]);
        assert!(data.len() < 100_000);
        if let Some(pos) = data.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8(data[..split].to_vec()).unwrap();
    let length: usize = header(&head, "content-length").unwrap().parse().unwrap();
    while data.len() - split < length {
        let n = timeout(WATCH, stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buffer[..n]);
        assert!(data.len() < 100_000);
    }
    assert_eq!(data.len() - split, length);
    (head, data[split..].to_vec())
}

#[tokio::test]
async fn selected_region_does_not_leak_to_next_request_on_same_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(TOKEN.to_owned()),
            api_url: Some(format!(
                "http://{}/snapshot-create",
                listener.local_addr().unwrap()
            )),
        },
        WATCH,
        65_536,
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            requests.push(read_request(&mut stream).await);
            let body = b"{\"id\":\"snapshot-mock-id\",\"status\":\"running\"}";
            let head = format!("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            timeout(WATCH, stream.write_all(head.as_bytes()))
                .await
                .unwrap()
                .unwrap();
            timeout(WATCH, stream.write_all(body))
                .await
                .unwrap()
                .unwrap();
        }
        timeout(WATCH, assert_idle(&listener)).await.unwrap();
        requests
    });
    for region in [Some("region A"), None] {
        timeout(
            WATCH,
            client.request_linux_sandbox_create_from_snapshot_with_options(
                "snapshot-candidate",
                options(region),
                KEY,
            ),
        )
        .await
        .unwrap()
        .unwrap();
    }
    let requests = timeout(WATCH, server).await.unwrap().unwrap();
    let first = check_common(&requests[0].0, &requests[0].1);
    let second = check_common(&requests[1].0, &requests[1].1);
    assert_eq!(header(&requests[0].0, "x-daytona-region"), Some("region A"));
    assert_eq!(first["region_id"], "region A");
    assert_eq!(header(&requests[1].0, "x-daytona-region"), None);
    assert!(second.get("region_id").is_none());
}
