//! Request-only Linux image creation with a partial set of first-boot options.

use std::{collections::BTreeMap, fmt};

use serde::Serialize;

use crate::{
    python_strip,
    sandbox_create_environment::create_env,
    sandbox_create_lifecycle::create_lifecycle,
    sandbox_create_ports::create_ports,
    sandbox_create_resources::LinuxSandboxResourceWire,
    sandbox_create_secrets::create_secrets,
    sandbox_create_volume_mounts::{create_volume_mounts, SandboxCreateVolumeMountWire},
    sandbox_network_policy_update::validate_policy_input,
    sandbox_placement_region::create_region,
    DaytonaClient, Error, LinuxSandboxResources, SandboxCreateAccepted,
    SandboxCreateCpuArchitecture, SandboxCreatePort, SandboxCreateVolumeMount,
    SandboxLifecyclePolicyOptions, SandboxNetworkPolicyInput,
};

/// Borrowed first-boot inputs. Debug redacts all contents and their presence.
#[derive(Clone, Default)]
pub struct LinuxSandboxCreateOptions<'a> {
    pub name: Option<&'a str>,
    pub labels: Option<&'a BTreeMap<String, String>>,
    pub env: Option<&'a BTreeMap<String, String>>,
    pub resources: LinuxSandboxResources,
    pub ports: Option<&'a [SandboxCreatePort]>,
    pub volumes: Option<&'a [SandboxCreateVolumeMount<'a>]>,
}

impl fmt::Debug for LinuxSandboxCreateOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxSandboxCreateOptions([REDACTED])")
    }
}

/// Explicit requested placement, not evidence of live allocation or identity.
/// Debug redacts all field values and their presence.
#[derive(Clone, Default)]
pub struct LinuxSandboxPlacementOptions<'a> {
    pub spot: Option<bool>,
    pub user: Option<&'a str>,
    pub cpu_arch: Option<SandboxCreateCpuArchitecture>,
    pub cpu_type: Option<&'a str>,
    pub region: Option<&'a str>,
}

impl fmt::Debug for LinuxSandboxPlacementOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxSandboxPlacementOptions([REDACTED])")
    }
}

/// Requested create policies; Debug hides both values and presence.
#[derive(Clone, Default)]
pub struct LinuxSandboxCreatePolicies<'a> {
    pub secrets: Option<&'a [&'a str]>,
    pub lifecycle_policy: Option<SandboxLifecyclePolicyOptions>,
    pub network_policy: Option<Option<&'a SandboxNetworkPolicyInput>>,
}

impl fmt::Debug for LinuxSandboxCreatePolicies<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxSandboxCreatePolicies([REDACTED])")
    }
}

#[derive(Serialize)]
struct Body<'a> {
    wait_seconds: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    labels: Option<BTreeMap<&'a str, &'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<&'a BTreeMap<String, String>>,
    #[serde(flatten)]
    resources: LinuxSandboxResourceWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    ports: Option<&'a [SandboxCreatePort]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    volumes: Option<Vec<SandboxCreateVolumeMountWire<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spot: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_arch: Option<SandboxCreateCpuArchitecture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secrets: Option<&'a [&'a str]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lifecycle_policy: Option<&'a SandboxLifecyclePolicyOptions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_policy: Option<Option<&'a SandboxNetworkPolicyInput>>,
}

#[cfg(test)]
tokio::task_local! {
    static PREFLIGHT_TRACE: std::cell::RefCell<Vec<&'static str>>;
}

#[cfg(test)]
fn trace_preflight(stage: &'static str) {
    let _ = PREFLIGHT_TRACE.try_with(|trace| trace.borrow_mut().push(stage));
}

impl DaytonaClient {
    /// Submit one zero-wait image create; the result is an acknowledgement, not readiness.
    ///
    /// This is partial Python parity: no snapshot, builders, implicit key, retries,
    /// wait, lookup, rollback or cleanup. Errors or cancellation may follow billable
    /// work. Requested ports and volumes do not prove remote effects. Options Debug
    /// is redacted; acknowledgement fields and Debug may expose server data.
    /// Compact requests are capped at 65,536 bytes, but serialization and volume
    /// conversion can allocate proportionally to caller inputs before the cap check.
    /// The inherited response cap is up to 1,073,741,824 bytes. No live behavior,
    /// server acceptance, readiness or replay safety is guaranteed.
    pub async fn request_linux_sandbox_create_with_options(
        &self,
        image: Option<&str>,
        options: LinuxSandboxCreateOptions<'_>,
        idempotency_key: &str,
    ) -> Result<SandboxCreateAccepted, Error> {
        self.request_linux_sandbox_create_with_placement(
            image,
            options,
            LinuxSandboxPlacementOptions::default(),
            idempotency_key,
        )
        .await
    }

    /// Submit one zero-wait Linux create with explicit placement requests.
    ///
    /// This is partial Python parity, not dynamic input equivalence. Region is
    /// explicit only; no target is inherited. CPU architecture is a closed Rust
    /// enum. Requested placement does not establish routing, identity, capacity,
    /// readiness, or other live effects. No wait, retry, rollback or cleanup is
    /// performed; errors or cancellation may follow billable remote work. Compact
    /// bodies are capped at 65,536 bytes after potentially allocating inputs.
    pub async fn request_linux_sandbox_create_with_placement(
        &self,
        image: Option<&str>,
        options: LinuxSandboxCreateOptions<'_>,
        placement: LinuxSandboxPlacementOptions<'_>,
        idempotency_key: &str,
    ) -> Result<SandboxCreateAccepted, Error> {
        self.request_linux_sandbox_create_with_policies(
            image,
            options,
            placement,
            LinuxSandboxCreatePolicies::default(),
            idempotency_key,
        )
        .await
    }

    /// Submit a single create request with optional first-boot policies.
    /// This acknowledgement does not establish policy application or enforcement.
    /// There is no lookup, retry, wait, rollback, or cleanup. The compact body is
    /// limited to 65,536 bytes after potentially proportional serialization allocation.
    pub async fn request_linux_sandbox_create_with_policies(
        &self,
        image: Option<&str>,
        options: LinuxSandboxCreateOptions<'_>,
        placement: LinuxSandboxPlacementOptions<'_>,
        policies: LinuxSandboxCreatePolicies<'_>,
        idempotency_key: &str,
    ) -> Result<SandboxCreateAccepted, Error> {
        let (body, region_header) =
            build_linux_create_body(image, options, placement, policies, idempotency_key, false)?;
        self.submit_sandbox_create_with_region("/sandboxes", idempotency_key, body, region_header)
            .await
    }
}

/// Shared synchronous Linux create validation and encoding. The bounded mode
/// is used by build-first operations; legacy mode preserves post-encoding cap.
pub(crate) fn build_linux_create_body(
    image: Option<&str>,
    options: LinuxSandboxCreateOptions<'_>,
    placement: LinuxSandboxPlacementOptions<'_>,
    policies: LinuxSandboxCreatePolicies<'_>,
    idempotency_key: &str,
    bounded: bool,
) -> Result<(Vec<u8>, Option<reqwest::header::HeaderValue>), Error> {
    #[cfg(test)]
    trace_preflight("source");
    let image = image.map(python_strip);
    if image.is_some_and(str::is_empty) {
        return Err(Error::InvalidCreateSource);
    }
    #[cfg(test)]
    if policies.lifecycle_policy.is_some() {
        trace_preflight("lifecycle");
    }
    let lifecycle_policy = create_lifecycle(policies.lifecycle_policy.as_ref())?;
    #[cfg(test)]
    trace_preflight("name");
    if options
        .name
        .is_some_and(|name| python_strip(name).is_empty())
    {
        return Err(Error::InvalidConfig);
    }
    #[cfg(test)]
    trace_preflight("region");
    let region = create_region(placement.region)?;
    let region_header = region
        .map(|value| {
            let mut header = reqwest::header::HeaderValue::from_bytes(value.as_bytes())
                .map_err(|_| Error::InvalidRegion)?;
            header.set_sensitive(true);
            Ok(header)
        })
        .transpose()?;
    #[cfg(test)]
    trace_preflight("resources");
    let resources = options.resources.wire()?;
    #[cfg(test)]
    trace_preflight("ports");
    let ports = create_ports(options.ports)?;
    #[cfg(test)]
    trace_preflight("volumes");
    let volumes = create_volume_mounts(options.volumes)?;
    #[cfg(test)]
    if policies.secrets.is_some() {
        trace_preflight("secrets");
    }
    let secrets = create_secrets(policies.secrets)?;
    #[cfg(test)]
    trace_preflight("labels");
    if let Some(labels) = options.labels {
        if labels.contains_key("")
            || options
                .name
                .is_some_and(|name| labels.get("name").is_some_and(|v| v != name))
        {
            return Err(Error::InvalidConfig);
        }
    }
    if let Some(Some(policy)) = policies.network_policy {
        #[cfg(test)]
        trace_preflight("network_policy");
        validate_policy_input(policy)?;
    }
    #[cfg(test)]
    trace_preflight("key");
    let key = idempotency_key.as_bytes();
    if key.is_empty()
        || key.first() == Some(&b' ')
        || key.last() == Some(&b' ')
        || !key.iter().all(|b| (0x20..=0x7e).contains(b))
    {
        return Err(Error::InvalidIdempotencyKey);
    }
    if bounded {
        let mut header = reqwest::header::HeaderValue::from_bytes(key)
            .map_err(|_| Error::InvalidIdempotencyKey)?;
        header.set_sensitive(true);
    }
    #[cfg(test)]
    trace_preflight("cap");
    let mut labels = BTreeMap::new();
    if let Some(input) = options.labels {
        labels.extend(input.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    }
    if let Some(name) = options.name {
        labels.insert("name", name);
    }
    let body = Body {
        wait_seconds: 0,
        image,
        name: options.name,
        labels: (!labels.is_empty()).then_some(labels),
        env: create_env(options.env),
        resources,
        ports,
        volumes,
        spot: placement.spot,
        user: placement.user,
        cpu_arch: placement.cpu_arch,
        cpu_type: placement.cpu_type,
        region_id: region,
        secrets,
        lifecycle_policy,
        network_policy: policies.network_policy,
    };
    let body = if bounded {
        crate::sandbox_capture_support::encode_capture_json(&body).map_err(|error| match error {
            Error::ResponseTooLarge => Error::InvalidConfig,
            other => other,
        })?
    } else {
        let bytes = serde_json::to_vec(&body).map_err(|_| Error::InvalidConfig)?;
        if bytes.len() > 65_536 {
            return Err(Error::InvalidConfig);
        }
        bytes
    };
    Ok((body, region_header))
}

#[cfg(test)]
#[path = "sandbox_first_boot_tests.rs"]
mod tests;
