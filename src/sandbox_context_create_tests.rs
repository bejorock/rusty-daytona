//! End-to-end synthetic context/create wire observations; no remote service is used.
use crate::{
    sandbox_inline_build_test_support::{idle, image_json, read_request, reply, server},
    ContextSandboxBuildOptions, ContextSandboxCreateFailure, ContextSandboxCreatePhase, Error,
    ImageBuilder, SandboxCreateCpuArchitecture, WaitImageOptions,
};
use std::{fs, time::Duration};
use tokio::{net::TcpListener, time::timeout};

const JSON: &str = "Content-Type: application/json\r\n";
const KEY: &str = "explicit create key";
const REGION: &str = "requested region";
const UPLOAD: &str = "upload/雪";
const IMAGE: &str = "image /one?%雪";
const PAYLOAD: &[u8] = b"\0\xffsynthetic payload\n";

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn platform(head: &str, method: &str, path: &str, create: bool) {
    assert!(
        head.starts_with(&format!("{method} {path} HTTP/1.1\r\n")),
        "{head}"
    );
    assert_eq!(
        header(head, "authorization"),
        Some("Bearer sandbox-build-test-token")
    );
    assert_eq!(header(head, "accept"), Some("application/json"));
    assert_eq!(header(head, "accept-encoding"), Some("identity"));
    assert_eq!(header(head, "idempotency-key"), create.then_some(KEY));
    assert_eq!(header(head, "x-daytona-region"), create.then_some(REGION));
    if method == "POST" {
        assert_eq!(header(head, "content-type"), Some("application/json"));
    }
}

fn builder() -> (tempfile::TempDir, ImageBuilder) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.bin");
    fs::write(&path, PAYLOAD).unwrap();
    let builder = ImageBuilder::from_registry("alpine")
        .unwrap()
        .add_local_file(&path, "/app/")
        .unwrap();
    (dir, builder)
}

fn digest(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[tokio::test]
async fn split_context_to_create_and_refusal_preserve_stages() {
    for refusal in [false, true] {
        timeout(Duration::from_secs(25), async {
            let (_dir, builder) = builder();
            let packed = builder.pack_local_context().unwrap();
            assert!(packed.windows(PAYLOAD.len()).any(|w| w == PAYLOAD));
            assert!(packed.windows(b".daytona-context/1/input.bin".len()).any(|w| w == b".daytona-context/1/input.bin"));
            let sha = digest(&packed);
            let cut = packed.len() / 2 + 13;
            let (client, listener) = server().await;
            let storage = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", storage.local_addr().unwrap());
            let drive = async {
                let (head, body, stream) = read_request(&listener).await;
                platform(&head, "POST", "/inline-build/build-contexts", false);
                let expected = format!("{{\"dockerfile\":\"Dockerfile\",\"bytes\":{},\"sha256\":\"{}\",\"region_id\":\"requested region\"}}", packed.len(), sha);
                assert_eq!(body, expected.as_bytes());
                let plan = serde_json::json!({"id":UPLOAD,"region_id":"server-region","state":"uploading","parts":[
                    {"part_number":1,"bytes":cut,"url":format!("{origin}/first%2Fpart?token=synthetic-secret")},
                    {"part_number":2,"bytes":packed.len()-cut,"url":format!("{origin}/second?token=synthetic-secret")}
                ]});
                reply(stream, 200, JSON, plan.to_string().as_bytes()).await;
                let mut combined = Vec::new();
                for (path, expected) in [("/first%2Fpart?token=synthetic-secret", &packed[..cut]), ("/second?token=synthetic-secret", &packed[cut..])] {
                    let (head, body, stream) = read_request(&storage).await;
                    assert!(head.starts_with(&format!("PUT {path} HTTP/1.1\r\n")));
                    assert_eq!(body, expected);
                    assert_eq!(header(&head, "content-length"), Some(expected.len().to_string().as_str()));
                    for absent in ["authorization", "proxy-authorization", "cookie", "x-daytona-source", "x-daytona-sdk-version", "x-daytona-region", "idempotency-key", "user-agent", "transfer-encoding"] {
                        assert_eq!(header(&head, absent), None, "storage header {absent}");
                    }
                    assert!(!head.contains("sandbox-build-test-token"));
                    combined.extend_from_slice(&body);
                    reply(stream, 200, "", b"").await;
                }
                assert_eq!(combined, packed.as_ref());
                assert_eq!(digest(&combined), sha);
                let (head, body, stream) = read_request(&listener).await;
                platform(&head, "POST", "/inline-build/build-contexts/upload%2F%E9%9B%AA/complete", false);
                assert_eq!(body, br#"{"region_id":"server-region"}"#);
                reply(stream, 200, JSON, r#"{"id":"upload/雪","region_id":"server-region","state":"ready","parts":[]}"#.as_bytes()).await;
                let (head, body, stream) = read_request(&listener).await;
                platform(&head, "POST", "/inline-build/images", false);
                assert_eq!(body, "{\"context_upload_id\":\"upload/雪\",\"region_id\":\"server-region\",\"idle_expiry_seconds\":42,\"cpu_arch\":\"arm64\"}".as_bytes());
                reply(stream, 202, JSON, serde_json::json!({"id":IMAGE}).to_string().as_bytes()).await;
                let (head, body, stream) = read_request(&listener).await;
                platform(&head, "GET", "/inline-build/images/image%20%2Fone%3F%25%E9%9B%AA", false);
                assert!(body.is_empty());
                reply(stream, 200, JSON, &image_json(IMAGE, "ready")).await;
                let (head, body, stream) = read_request(&listener).await;
                platform(&head, "POST", "/inline-build/sandboxes", true);
                let expected = format!("{{\"image\":{},\"wait_seconds\":0,\"region_id\":\"requested region\",\"cpu_arch\":\"arm64\"}}", serde_json::to_string(IMAGE).unwrap());
                assert_eq!(body, expected.as_bytes());
                if refusal {
                    reply(stream, 403, JSON, b"sensitive server refusal").await;
                } else {
                    reply(stream, 202, JSON, br#"{"id":"created","status":"creating"}"#).await;
                }
                // Hold both listeners alive until the client has consumed the response.
            };
            let call = client.create_sandbox_from_builder_context(&builder, &origin, ContextSandboxBuildOptions {
                region: Some(REGION), cpu_arch: Some(SandboxCreateCpuArchitecture::Arm64), idle_expiry_seconds: Some(42),
            }, KEY, WaitImageOptions::default());
            let (result, ()) = tokio::join!(call, drive);
            if refusal {
                let error = result.unwrap_err();
                assert_eq!(error.phase(), ContextSandboxCreatePhase::SandboxSubmission);
                assert!(matches!(error.failure(), ContextSandboxCreateFailure::Request(Error::HttpStatus { status: 403 })));
                assert_eq!(error.expose_image_id(), Some(IMAGE));
                for rendered in [format!("{error:?}"), error.to_string()] {
                    for secret in [IMAGE, KEY, "sensitive server refusal", "sandbox-build-test-token", "/sandboxes"] {
                        assert!(!rendered.contains(secret));
                    }
                }
            } else {
                assert_eq!(result.unwrap().id, "created");
            }
            let ((), ()) = tokio::join!(idle(&listener), idle(&storage));
        }).await.unwrap();
    }
}

#[tokio::test]
async fn late_create_body_overflow_after_real_exact_ready() {
    timeout(Duration::from_secs(25), async {
        let (_dir, builder) = builder();
        let (client, listener) = server().await;
        let storage = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", storage.local_addr().unwrap());
        // This declaration is under 65,536 bytes, the image acknowledgement and
        // ready projection are also under the cap, but the combined create is not.
        let region = "r".repeat(32_000);
        let id = "i".repeat(33_500);
        let create = serde_json::json!({"image":id,"wait_seconds":0,"region_id":region});
        assert!(serde_json::to_vec(&create).unwrap().len() > 65_536);
        assert!(image_json(&id, "ready").len() < 65_536);
        let drive = async {
            let (_, body, stream) = read_request(&listener).await;
            assert!(body.len() < 65_536);
            let declaration: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(declaration["region_id"], region);
            reply(
                stream,
                200,
                JSON,
                br#"{"id":"upload","region_id":"server-region","state":"ready","parts":[]}"#,
            )
            .await;
            let (_, body, stream) = read_request(&listener).await;
            assert_eq!(
                body,
                br#"{"context_upload_id":"upload","region_id":"server-region"}"#
            );
            reply(
                stream,
                202,
                JSON,
                serde_json::json!({"id":id}).to_string().as_bytes(),
            )
            .await;
            let (head, body, stream) = read_request(&listener).await;
            assert_eq!(
                head.lines().next().unwrap(),
                format!("GET /inline-build/images/{id} HTTP/1.1")
            );
            assert!(body.is_empty());
            reply(stream, 200, JSON, &image_json(&id, "ready")).await;
        };
        let call = client.create_sandbox_from_builder_context(
            &builder,
            &origin,
            ContextSandboxBuildOptions {
                region: Some(&region),
                ..Default::default()
            },
            KEY,
            WaitImageOptions::default(),
        );
        let (result, ()) = tokio::join!(call, drive);
        let error = result.unwrap_err();
        assert_eq!(error.phase(), ContextSandboxCreatePhase::SandboxSubmission);
        assert!(matches!(
            error.failure(),
            ContextSandboxCreateFailure::Request(Error::InvalidConfig)
        ));
        assert_eq!(error.expose_image_id(), Some(id.as_str()));
        let ((), ()) = tokio::join!(idle(&listener), idle(&storage));
    })
    .await
    .unwrap();
}

#[test]
fn create_encoder_enforces_inclusive_cap() {
    use crate::sandbox_inline_build::encode_create_body;
    let region = "r".repeat(32_000);
    let overhead = encode_create_body("", Some(&region), None).unwrap().len();
    let id = "i".repeat(65_536 - overhead);
    assert_eq!(
        encode_create_body(&id, Some(&region), None).unwrap().len(),
        65_536
    );
    assert_eq!(
        encode_create_body(&(id + "i"), Some(&region), None).unwrap_err(),
        Error::InvalidConfig
    );
}
