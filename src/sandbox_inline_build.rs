//! Explicit staged inline build and sandbox submission; neither establishes readiness.

use crate::{
    network_error, python_strip, sandbox_capture_support::encode_capture_json,
    sandbox_placement_region::create_region, DaytonaClient, Error, ImageBuilder, ImageSummary,
    SandboxCreateAccepted, SandboxCreateCpuArchitecture,
};
use reqwest::header::{HeaderValue, CONTENT_TYPE};
use serde::Serialize;
use std::fmt;

/// Optional requests for the inline image build and subsequent sandbox create.
/// Values describe requests, not verified placement, hardware or retention.
#[derive(Clone, Default)]
pub struct InlineSandboxBuildOptions<'a> {
    pub region: Option<&'a str>,
    pub cpu_arch: Option<SandboxCreateCpuArchitecture>,
    pub idle_expiry_seconds: Option<i64>,
}

impl fmt::Debug for InlineSandboxBuildOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InlineSandboxBuildOptions([REDACTED])")
    }
}

/// A build acknowledgement with the original client and create parameters.
/// This is not a ready image or evidence of remote effects.
pub struct InlineSandboxBuildAccepted {
    image_id: String,
    key: String,
    region: Option<String>,
    region_header: Option<HeaderValue>,
    cpu_arch: Option<SandboxCreateCpuArchitecture>,
    client: DaytonaClient,
}

impl fmt::Debug for InlineSandboxBuildAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InlineSandboxBuildAccepted([REDACTED])")
    }
}

#[derive(Serialize)]
struct BuildBody<'a> {
    dockerfile: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    region_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_arch: Option<SandboxCreateCpuArchitecture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_expiry_seconds: Option<i64>,
}

#[derive(Serialize)]
struct CreateBody<'a> {
    image: &'a str,
    wait_seconds: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    region_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_arch: Option<SandboxCreateCpuArchitecture>,
}

pub(crate) fn encode_create_body(
    image: &str,
    region_id: Option<&str>,
    cpu_arch: Option<SandboxCreateCpuArchitecture>,
) -> Result<Vec<u8>, Error> {
    encode_capture_json(&CreateBody {
        image,
        wait_seconds: 0,
        region_id,
        cpu_arch,
    })
    .map_err(|error| match error {
        Error::ResponseTooLarge => Error::InvalidConfig,
        other => other,
    })
}

impl DaytonaClient {
    /// Submit one inline Dockerfile build, without waiting or fetching its image.
    ///
    /// This staged subset excludes bare registry imports, local context, target
    /// fallback and richer create options. The explicit key is retained for the
    /// second request, not sent with the build. Both JSON bodies are separately
    /// capped at 65,536 bytes; the create body cannot be sized until the server
    /// supplies an ID and can fail locally after a potentially billable build.
    /// Additional ID restrictions reject `search` and Python-strip edge changes.
    /// Unlike Python, settlement and creation are separate caller actions.
    ///
    /// Either transmission may incur costs despite error, timeout or cancellation.
    /// There is no automatic retry, replay, wait, rollback or cleanup; a retained
    /// key does not establish replay safety or a billing, safety or readiness guarantee.
    pub async fn request_inline_sandbox_build(
        &self,
        builder: &ImageBuilder,
        options: InlineSandboxBuildOptions<'_>,
        idempotency_key: &str,
    ) -> Result<InlineSandboxBuildAccepted, Error> {
        if builder.has_local_sources() {
            return Err(Error::InvalidCreateSource);
        }
        if builder.bare_registry_ref().is_some() {
            return Err(Error::InvalidCreateSource);
        }
        let key = idempotency_key.as_bytes();
        if key.is_empty()
            || key.first() == Some(&b' ')
            || key.last() == Some(&b' ')
            || !key.iter().all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(Error::InvalidIdempotencyKey);
        }
        let mut key_header =
            HeaderValue::from_bytes(key).map_err(|_| Error::InvalidIdempotencyKey)?;
        key_header.set_sensitive(true);
        let region = create_region(options.region)?;
        let region_header = region
            .map(|value| {
                let mut header = HeaderValue::from_str(value).map_err(|_| Error::InvalidRegion)?;
                header.set_sensitive(true);
                Ok(header)
            })
            .transpose()?;
        if options
            .idle_expiry_seconds
            .is_some_and(|value| value != -1 && !(1..=9_007_199_254_740_991).contains(&value))
        {
            return Err(Error::InvalidConfig);
        }
        let dockerfile = builder.to_dockerfile();
        let body = encode_capture_json(&BuildBody {
            dockerfile: &dockerfile,
            region_id: region,
            cpu_arch: options.cpu_arch,
            idle_expiry_seconds: options.idle_expiry_seconds,
        })?;
        let response = self
            .platform_json_request(reqwest::Method::POST, format!("{}/images", self.base))
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        let image_id = self.decode_capture_id(response).await?;
        if image_id == "search" || python_strip(&image_id) != image_id {
            return Err(Error::InvalidResponse);
        }
        Ok(InlineSandboxBuildAccepted {
            image_id,
            key: idempotency_key.to_owned(),
            region: region.map(str::to_owned),
            region_header,
            cpu_arch: options.cpu_arch,
            client: self.clone(),
        })
    }
}

impl InlineSandboxBuildAccepted {
    /// Deliberately expose the exact, potentially sensitive image ID.
    pub fn expose_image_id(&self) -> &str {
        &self.image_id
    }

    /// Submit one sandbox create only if the supplied observation has this exact
    /// ID and exact `ready` status. Call `get_image` or `wait_image_settled`
    /// explicitly to obtain an observation. It is not proof of provenance,
    /// freshness, scope, current readiness or a lock. The original client is used.
    ///
    /// The inherited acknowledgement, including Debug and public fields, may
    /// contain sensitive data and is not a handle or proof of provisioning.
    /// Billable work may continue despite error, timeout or cancellation; no
    /// automatic retry, replay, wait, lookup, rollback or cleanup is performed.
    pub async fn request_sandbox_create(
        &self,
        ready_image: &ImageSummary,
    ) -> Result<SandboxCreateAccepted, Error> {
        if ready_image.expose_id() != self.image_id || ready_image.expose_status() != "ready" {
            return Err(Error::InvalidConfig);
        }
        let body = encode_create_body(&self.image_id, self.region.as_deref(), self.cpu_arch)?;
        self.client
            .submit_sandbox_create_with_region(
                "/sandboxes",
                &self.key,
                body,
                self.region_header.clone(),
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn staged_wire_and_observation_guard() {
        use crate::sandbox_inline_build_test_support::{
            idle, image_json, read_request, reply, server,
        };
        let (client, listener) = server().await;
        let builder = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
        let options = InlineSandboxBuildOptions {
            region: Some("east 1"),
            cpu_arch: Some(SandboxCreateCpuArchitecture::Arm64),
            idle_expiry_seconds: Some(-1),
        };
        let peer = async {
            let (headers, body, stream) = read_request(&listener).await;
            assert!(headers.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
            let lower = headers.to_ascii_lowercase();
            assert!(lower.contains("authorization: bearer sandbox-build-test-token\r\n"));
            assert!(!lower.contains("idempotency-key:"));
            assert!(!lower.contains("x-daytona-region:"));
            assert_eq!(body, br#"{"dockerfile":"FROM alpine\n","region_id":"east 1","cpu_arch":"arm64","idle_expiry_seconds":-1}"#);
            reply(
                stream,
                202,
                "Content-Type: application/json\r\n",
                br#"{"id":"img-test"}"#,
            )
            .await;
        };
        let ((), receipt) = tokio::join!(
            peer,
            client.request_inline_sandbox_build(&builder, options, "test key")
        );
        let receipt = receipt.unwrap();
        assert_eq!(
            format!("{receipt:?}"),
            "InlineSandboxBuildAccepted([REDACTED])"
        );
        idle(&listener).await;
        let peer = async {
            let (headers, _, stream) = read_request(&listener).await;
            assert!(headers.starts_with("GET /inline-build/images/img-test HTTP/1.1\r\n"));
            reply(
                stream,
                200,
                "Content-Type: application/json\r\n",
                &image_json("img-test", "ready"),
            )
            .await;
        };
        let ((), image) = tokio::join!(peer, client.get_image(receipt.expose_image_id()));
        let image = image.unwrap();
        idle(&listener).await;
        let peer = async {
            let (headers, body, stream) = read_request(&listener).await;
            assert!(headers.starts_with("POST /inline-build/sandboxes HTTP/1.1\r\n"));
            let lower = headers.to_ascii_lowercase();
            assert!(lower.contains("idempotency-key: test key\r\n"));
            assert!(lower.contains("x-daytona-region: east 1\r\n"));
            assert_eq!(
                body,
                br#"{"image":"img-test","wait_seconds":0,"region_id":"east 1","cpu_arch":"arm64"}"#
            );
            reply(
                stream,
                202,
                "Content-Type: application/json\r\n",
                br#"{"id":"sbx-test","status":"running"}"#,
            )
            .await;
        };
        let ((), created) = tokio::join!(peer, receipt.request_sandbox_create(&image));
        assert!(created.is_ok());
        idle(&listener).await;
    }

    #[tokio::test]
    async fn ordered_preflight_never_transmits() {
        use crate::sandbox_inline_build_test_support::{idle, server};
        let (client, listener) = server().await;
        let registry = ImageBuilder::from_registry("alpine").unwrap();
        let invalid = InlineSandboxBuildOptions {
            region: Some(" bad "),
            idle_expiry_seconds: Some(0),
            ..Default::default()
        };
        assert!(matches!(
            client
                .request_inline_sandbox_build(&registry, invalid.clone(), "")
                .await,
            Err(Error::InvalidCreateSource)
        ));
        let dockerfile = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
        assert!(matches!(
            client
                .request_inline_sandbox_build(&dockerfile, invalid.clone(), "")
                .await,
            Err(Error::InvalidIdempotencyKey)
        ));
        assert!(matches!(
            client
                .request_inline_sandbox_build(&dockerfile, invalid, "key")
                .await,
            Err(Error::InvalidRegion)
        ));
        let invalid = InlineSandboxBuildOptions {
            idle_expiry_seconds: Some(0),
            ..Default::default()
        };
        assert!(matches!(
            client
                .request_inline_sandbox_build(&dockerfile, invalid, "key")
                .await,
            Err(Error::InvalidConfig)
        ));
        idle(&listener).await;
    }

    #[tokio::test]
    async fn stalled_successful_build_body_times_out_without_followup() {
        use crate::sandbox_inline_build_test_support::{idle, read_request, server};
        use crate::DaytonaConfig;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::time::timeout;

        let (_, listener) = server().await;
        let client = DaytonaClient::build(
            DaytonaConfig {
                api_key: Some("sandbox-build-test-token".into()),
                api_url: Some(format!(
                    "http://{}/inline-build",
                    listener.local_addr().unwrap()
                )),
            },
            Duration::from_millis(250),
            65_536,
        )
        .unwrap();
        let builder = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
        let operation = client.request_inline_sandbox_build(
            &builder,
            InlineSandboxBuildOptions::default(),
            "caller-key",
        );
        let peer = async {
            let (head, body, mut stream) = read_request(&listener).await;
            assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
            assert!(!body.is_empty());
            stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"id\":").await.unwrap();
            let mut byte = [0; 1];
            let closed = timeout(Duration::from_secs(5), stream.read(&mut byte))
                .await
                .expect("timed-out client did not close connection");
            assert!(matches!(closed, Ok(0) | Err(_)));
        };
        let (result, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(operation, peer)
        })
        .await
        .expect("build timeout watchdog elapsed");
        assert_eq!(result.unwrap_err(), Error::Timeout);
        idle(&listener).await;
    }

    #[tokio::test]
    async fn lost_build_acknowledgement_does_not_trigger_followup() {
        use crate::sandbox_inline_build_test_support::{idle, read_request, server};
        use std::time::Duration;
        use tokio::time::timeout;

        let (client, listener) = server().await;
        let builder = ImageBuilder::from_dockerfile("FROM alpine").unwrap();
        let operation = client.request_inline_sandbox_build(
            &builder,
            InlineSandboxBuildOptions::default(),
            "caller-key",
        );
        let peer = async {
            let (head, body, stream) = read_request(&listener).await;
            assert!(head.starts_with("POST /inline-build/images HTTP/1.1\r\n"));
            assert!(!body.is_empty());
            drop(stream);
        };
        let (result, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(operation, peer)
        })
        .await
        .expect("lost acknowledgement watchdog elapsed");
        assert_eq!(result.unwrap_err(), Error::Transport);
        idle(&listener).await;
    }

    #[test]
    fn create_body_limit_is_independent_and_inclusive() {
        let overhead = encode_create_body("", None, None).unwrap().len();
        assert_eq!(
            encode_create_body(&"x".repeat(65_536 - overhead), None, None)
                .unwrap()
                .len(),
            65_536
        );
        assert_eq!(
            encode_create_body(&"x".repeat(65_537 - overhead), None, None),
            Err(Error::InvalidConfig)
        );
    }
}
