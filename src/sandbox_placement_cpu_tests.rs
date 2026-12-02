use crate::{
    sandbox_placement_test_support::capture, Error, LinuxSandboxCreateOptions,
    LinuxSandboxPlacementOptions, LinuxSandboxResources, SandboxCreateCpuArchitecture,
};
use serde_json::{json, Value};

fn decoded(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap()
}

#[test]
fn architecture_serializes_known_values() {
    for (value, encoded) in [
        (SandboxCreateCpuArchitecture::Amd64, "\"amd64\""),
        (SandboxCreateCpuArchitecture::Arm64, "\"arm64\""),
    ] {
        assert_eq!(serde_json::to_string(&value).unwrap(), encoded);
    }
}

#[tokio::test]
async fn architecture_values_are_lowercase_and_independent_of_cpu_type() {
    for (architecture, expected) in [
        (SandboxCreateCpuArchitecture::Amd64, "amd64"),
        (SandboxCreateCpuArchitecture::Arm64, "arm64"),
    ] {
        let (result, captured) = capture(
            None,
            LinuxSandboxCreateOptions::default(),
            LinuxSandboxPlacementOptions {
                cpu_arch: Some(architecture),
                ..Default::default()
            },
            202,
        )
        .await;
        assert!(result.is_ok());
        assert!(captured
            .headers
            .starts_with("POST /placement/sandboxes HTTP/1.1\r\n"));
        let body = decoded(&captured.body);
        assert_eq!(body["cpu_arch"], expected);
        assert!(body.get("cpu_type").is_none());
        assert!(std::str::from_utf8(&captured.body)
            .unwrap()
            .contains(&format!("\"cpu_arch\":\"{expected}\"")));
    }
}

#[tokio::test]
async fn cpu_type_omission_empty_and_exact_escaped_string_are_distinct() {
    for value in [None, Some(""), Some("XeOn-\"quoted\"-\\-雪")] {
        let (result, captured) = capture(
            None,
            LinuxSandboxCreateOptions::default(),
            LinuxSandboxPlacementOptions {
                cpu_type: value,
                ..Default::default()
            },
            202,
        )
        .await;
        assert!(result.is_ok());
        let body = decoded(&captured.body);
        assert!(body.get("cpu_arch").is_none());
        match value {
            None => assert!(body.get("cpu_type").is_none()),
            Some(value) => assert_eq!(body["cpu_type"], value),
        }
        let wire = std::str::from_utf8(&captured.body).unwrap();
        if value == Some("") {
            assert!(wire.contains("\"cpu_type\":\"\""));
        }
        if value == Some("XeOn-\"quoted\"-\\-雪") {
            assert!(wire.contains(r#""cpu_type":"XeOn-\"quoted\"-\\-雪""#));
        }
    }
}

#[tokio::test]
async fn cpu_axes_are_orthogonal_to_numeric_resources_and_each_other() {
    for (arch, cpu_type) in [
        (Some(SandboxCreateCpuArchitecture::Arm64), None),
        (None, Some("Uncatalogued-Family")),
        (Some(SandboxCreateCpuArchitecture::Amd64), Some("Arm-ish")),
    ] {
        let (result, captured) = capture(
            Some("image-cpu-test"),
            LinuxSandboxCreateOptions {
                resources: LinuxSandboxResources {
                    cpu: Some(1.25),
                    cpu_max: Some(3.5),
                    memory: Some(1.5),
                    ..Default::default()
                },
                ..Default::default()
            },
            LinuxSandboxPlacementOptions {
                cpu_arch: arch,
                cpu_type,
                ..Default::default()
            },
            202,
        )
        .await;
        assert!(result.is_ok());
        let body = decoded(&captured.body);
        assert_eq!(body["cpu"], json!(1.25));
        assert_eq!(body["cores_max"], json!(3.5));
        assert_eq!(body["memory_mib"], json!(1536));
        assert_eq!(body["image"], "image-cpu-test");
        assert_eq!(
            body.get("cpu_arch"),
            arch.map(|a| match a {
                SandboxCreateCpuArchitecture::Amd64 => json!("amd64"),
                SandboxCreateCpuArchitecture::Arm64 => json!("arm64"),
            })
            .as_ref()
        );
        assert_eq!(body.get("cpu_type"), cpu_type.map(|s| json!(s)).as_ref());
    }
}

#[tokio::test]
async fn cpu_selection_preserves_status_only_server_errors() {
    let (result, captured) = capture(
        None,
        LinuxSandboxCreateOptions::default(),
        LinuxSandboxPlacementOptions {
            cpu_arch: Some(SandboxCreateCpuArchitecture::Arm64),
            cpu_type: Some("sensitive-cpu-family"),
            ..Default::default()
        },
        403,
    )
    .await;
    assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 403 });
    let body = decoded(&captured.body);
    assert_eq!(body["cpu_arch"], "arm64");
    assert_eq!(body["cpu_type"], "sensitive-cpu-family");
    assert!(captured
        .headers
        .starts_with("POST /placement/sandboxes HTTP/1.1\r\n"));
}
