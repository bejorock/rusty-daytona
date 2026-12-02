use crate::{
    sandbox_placement_test_support::{capture, capture_equivalent_pair},
    Error, LinuxSandboxCreateOptions, LinuxSandboxPlacementOptions, LinuxSandboxResources,
    SandboxCreateCpuArchitecture, SandboxState,
};
use std::collections::BTreeMap;

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

#[tokio::test]
async fn all_placement_fields_share_one_authenticated_request() {
    let labels = BTreeMap::from([("team".to_owned(), "example".to_owned())]);
    let env = BTreeMap::from([("K".to_owned(), "value".to_owned())]);
    let (result, request) = capture(
        Some(" image "),
        LinuxSandboxCreateOptions {
            name: Some("my-name"),
            labels: Some(&labels),
            env: Some(&env),
            resources: LinuxSandboxResources {
                cpu: Some(2.0),
                ..Default::default()
            },
            ..Default::default()
        },
        LinuxSandboxPlacementOptions {
            spot: Some(false),
            user: Some("a user"),
            cpu_arch: Some(SandboxCreateCpuArchitecture::Arm64),
            cpu_type: Some("family-X"),
            region: Some("us test"),
        },
        202,
    )
    .await;
    let ack = result.unwrap();
    assert_eq!(
        (
            ack.id.as_str(),
            ack.name.as_deref(),
            ack.status.as_deref(),
            ack.state
        ),
        (
            "ack",
            Some("mock-name"),
            Some("queued"),
            SandboxState::Queued
        )
    );
    assert!(request
        .headers
        .starts_with("POST /placement/sandboxes HTTP/1.1\r\n"));
    assert_eq!(
        header(&request.headers, "authorization"),
        Some("Bearer placement-mock-token")
    );
    assert_eq!(
        header(&request.headers, "idempotency-key"),
        Some("placement mock key")
    );
    assert_eq!(
        request
            .headers
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("idempotency-key:"))
            .count(),
        1
    );
    assert_eq!(
        header(&request.headers, "x-daytona-region"),
        Some("us test")
    );
    assert_eq!(
        header(&request.headers, "content-type"),
        Some("application/json")
    );
    assert_eq!(header(&request.headers, "accept"), Some("application/json"));
    assert_eq!(
        header(&request.headers, "accept-encoding"),
        Some("identity")
    );
    assert_eq!(
        header(&request.headers, "x-daytona-source"),
        Some("sdk-rust")
    );
    assert_eq!(
        header(&request.headers, "x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        header(&request.headers, "user-agent"),
        Some(format!("sdk-rust/{}", env!("CARGO_PKG_VERSION")).as_str())
    );
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    for (key, value) in [
        ("wait_seconds", serde_json::json!(0)),
        ("image", serde_json::json!("image")),
        ("name", serde_json::json!("my-name")),
        ("cpu", serde_json::json!(2.0)),
        ("spot", serde_json::json!(false)),
        ("user", serde_json::json!("a user")),
        ("cpu_arch", serde_json::json!("arm64")),
        ("cpu_type", serde_json::json!("family-X")),
        ("region_id", serde_json::json!("us test")),
        ("env", serde_json::json!({"K":"value"})),
        (
            "labels",
            serde_json::json!({"name":"my-name", "team":"example"}),
        ),
    ] {
        assert_eq!(body[key], value);
    }
    let (error, _) = capture(
        None,
        Default::default(),
        LinuxSandboxPlacementOptions {
            region: Some("us test"),
            ..Default::default()
        },
        503,
    )
    .await;
    assert_eq!(error.unwrap_err(), Error::HttpStatus { status: 503 });
}

#[tokio::test]
async fn default_placement_preserves_legacy_exact_wire() {
    for image in [None, Some(" registered ")] {
        let options = LinuxSandboxCreateOptions {
            name: Some("old-name"),
            ..Default::default()
        };
        let (old_wire, new_wire) = capture_equivalent_pair(image, options).await;
        assert_eq!(old_wire.headers, new_wire.headers);
        assert_eq!(old_wire.body, new_wire.body);
        assert_eq!(header(&new_wire.headers, "x-daytona-region"), None);
        let body: serde_json::Value = serde_json::from_slice(&new_wire.body).unwrap();
        for key in ["spot", "user", "cpu_arch", "cpu_type", "region_id"] {
            assert!(body.get(key).is_none());
        }
    }
}

#[tokio::test]
async fn malformed_success_with_placement_is_invalid_without_followup() {
    use crate::sandbox_placement_test_support::{assert_idle, idle_client};
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };
    timeout(Duration::from_secs(10), async {
        let (client, listener) = idle_client().await;
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            let mut chunk = [0u8; 4096];
            let end = loop {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                data.extend_from_slice(&chunk[..n]);
                assert!(data.len() < 100_000);
                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; }
            };
            let head = std::str::from_utf8(&data[..end]).unwrap();
            let length: usize = header(head, "content-length").unwrap().parse().unwrap();
            while data.len() < end + length {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                data.extend_from_slice(&chunk[..n]);
                assert!(data.len() < 100_000);
            }
            stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{").await.unwrap();
        };
        let request = client.request_linux_sandbox_create_with_placement(None, Default::default(), LinuxSandboxPlacementOptions { region: Some("test region"), ..Default::default() }, "placement mock key");
        let (_, result) = tokio::join!(server, request);
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
        assert_idle(&listener).await;
    }).await.unwrap();
}
