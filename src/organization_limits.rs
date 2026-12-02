//! Explicit-organization limits report. Pinned Python v2 `daytona.py:965-979`,
//! `_api_core.py:123-161`, and `types.py:794-850` at commit
//! 7559e8fccd41458acce94f3f6c04b318a8c12511. This is a bounded, strict,
//! signed-i64 projection, not full SDK parity or proof of current enforcement.
use crate::{encode_sandbox_id, python_strip, DaytonaClient, Error};
use serde_json::{Map, Value};
use std::fmt;

/// Reported usage and optional limit; an absent limit means unlimited.
pub struct UsageLimit {
    limit: Option<i64>,
    usage: i64,
}
/// Reported sandbox counts.
pub struct SandboxLimits {
    concurrent: UsageLimit,
    total: UsageLimit,
}
/// Reported image build counts.
pub struct ImageBuildLimits {
    concurrent: UsageLimit,
}
/// Reported storage counts.
pub struct StorageLimits {
    volumes: UsageLimit,
    images: UsageLimit,
    snapshots: UsageLimit,
}
/// Reported maximum sandbox resources.
pub struct SandboxResourceLimits {
    max_cores: f64,
    max_memory_mib: i64,
}
/// Reported membership counts.
pub struct MemberLimits {
    limit: Option<i64>,
    usage: i64,
    pending_invitations: i64,
}
/// Owned advisory limits report. Accessors disclose potentially sensitive values.
pub struct OrganizationLimits {
    sandboxes: SandboxLimits,
    image_builds: ImageBuildLimits,
    storage: StorageLimits,
    secrets_per_project: UsageLimit,
    api_keys_per_project: UsageLimit,
    api_keys_per_organization: UsageLimit,
    mac_reservations: Option<UsageLimit>,
    sandbox_resources: Option<SandboxResourceLimits>,
    members: Option<MemberLimits>,
}
macro_rules! redacted { ($($t:ident),+ $(,)?) => { $(impl fmt::Debug for $t { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(concat!(stringify!($t), "([REDACTED])")) } })+ }; }
redacted!(
    UsageLimit,
    SandboxLimits,
    ImageBuildLimits,
    StorageLimits,
    SandboxResourceLimits,
    MemberLimits,
    OrganizationLimits
);
macro_rules! accessors { ($t:ident { $($name:ident : $typ:ty),* $(,)? }) => { impl $t { $(#[doc = "Returns the reported value."] pub fn $name(&self) -> $typ { self.$name })* } }; }
macro_rules! refs { ($t:ident { $($name:ident : $typ:ty),* $(,)? }) => { impl $t { $(#[doc = "Returns the reported value."] pub fn $name(&self) -> &$typ { &self.$name })* } }; }
accessors!(UsageLimit {limit: Option<i64>, usage: i64});
refs!(SandboxLimits {
    concurrent: UsageLimit,
    total: UsageLimit
});
refs!(ImageBuildLimits {
    concurrent: UsageLimit
});
refs!(StorageLimits {
    volumes: UsageLimit,
    images: UsageLimit,
    snapshots: UsageLimit
});
accessors!(SandboxResourceLimits {
    max_cores: f64,
    max_memory_mib: i64
});
accessors!(MemberLimits {limit: Option<i64>, usage: i64, pending_invitations: i64});
refs!(OrganizationLimits {
    sandboxes: SandboxLimits,
    image_builds: ImageBuildLimits,
    storage: StorageLimits,
    secrets_per_project: UsageLimit,
    api_keys_per_project: UsageLimit,
    api_keys_per_organization: UsageLimit
});
impl OrganizationLimits {
    /// Optional reported Mac reservation usage.
    pub fn mac_reservations(&self) -> Option<&UsageLimit> {
        self.mac_reservations.as_ref()
    }
    /// Optional reported per-sandbox resource limits.
    pub fn sandbox_resources(&self) -> Option<&SandboxResourceLimits> {
        self.sandbox_resources.as_ref()
    }
    /// Optional reported membership usage.
    pub fn members(&self) -> Option<&MemberLimits> {
        self.members.as_ref()
    }
}
impl DaytonaClient {
    /// Read one explicitly named organization's advisory limits. One request;
    /// no implicit organization lookup, retries, or follow-up. Cancellation only
    /// drops local work and does not establish remote cancellation or authorization.
    pub async fn get_organization_limits(
        &self,
        organization_id: &str,
    ) -> Result<OrganizationLimits, Error> {
        let route = limits_route(organization_id)?;
        let url = format!("{}{route}", self.base);
        parse_organization_limits(self.read_organization_limits_json(url).await?)
    }
}
pub(crate) fn limits_route(organization_id: &str) -> Result<String, Error> {
    if python_strip(organization_id).is_empty() || matches!(organization_id, "." | "..") {
        return Err(Error::InvalidConfig);
    }
    Ok(format!(
        "/orgs/{}/limits",
        encode_sandbox_id(organization_id)
    ))
}

type Object = Map<String, Value>;
fn object(value: Value) -> Result<Object, Error> {
    match value {
        Value::Object(m) => Ok(m),
        _ => Err(Error::InvalidResponse),
    }
}
fn required(m: &mut Object, key: &str) -> Result<Value, Error> {
    m.remove(key).ok_or(Error::InvalidResponse)
}
fn integer(v: Value) -> Result<i64, Error> {
    match v {
        Value::Number(n) => n.as_i64().ok_or(Error::InvalidResponse),
        _ => Err(Error::InvalidResponse),
    }
}
fn nullable_integer(v: Value) -> Result<Option<i64>, Error> {
    if v.is_null() {
        Ok(None)
    } else {
        integer(v).map(Some)
    }
}
fn usage(v: Value) -> Result<UsageLimit, Error> {
    let mut m = object(v)?;
    Ok(UsageLimit {
        limit: nullable_integer(required(&mut m, "limit")?)?,
        usage: integer(required(&mut m, "usage")?)?,
    })
}
fn optional<T>(
    m: &mut Object,
    key: &str,
    f: impl FnOnce(Value) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    match m.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => f(v).map(Some),
    }
}
fn resources(v: Value) -> Result<SandboxResourceLimits, Error> {
    let mut m = object(v)?;
    let max_cores = match required(&mut m, "max_cores")? {
        Value::Number(n) => n
            .as_f64()
            .filter(|n| n.is_finite())
            .ok_or(Error::InvalidResponse)?,
        _ => return Err(Error::InvalidResponse),
    };
    Ok(SandboxResourceLimits {
        max_cores,
        max_memory_mib: integer(required(&mut m, "max_memory_mib")?)?,
    })
}
fn members(v: Value) -> Result<MemberLimits, Error> {
    let mut m = object(v)?;
    Ok(MemberLimits {
        limit: nullable_integer(required(&mut m, "limit")?)?,
        usage: integer(required(&mut m, "usage")?)?,
        pending_invitations: integer(required(&mut m, "pending_invitations")?)?,
    })
}
pub(crate) fn parse_organization_limits(v: Value) -> Result<OrganizationLimits, Error> {
    let mut m = object(v)?;
    let mut sandboxes = object(required(&mut m, "sandboxes")?)?;
    let mut image_builds = object(required(&mut m, "image_builds")?)?;
    let mut storage = object(required(&mut m, "storage")?)?;
    let mut timeout = object(required(&mut m, "sandbox_timeout")?)?;
    integer(required(&mut timeout, "ceiling_seconds")?)?;
    integer(required(&mut timeout, "max_seconds")?)?;
    Ok(OrganizationLimits {
        sandboxes: SandboxLimits {
            concurrent: usage(required(&mut sandboxes, "concurrent")?)?,
            total: usage(required(&mut sandboxes, "total")?)?,
        },
        image_builds: ImageBuildLimits {
            concurrent: usage(required(&mut image_builds, "concurrent")?)?,
        },
        storage: StorageLimits {
            volumes: usage(required(&mut storage, "volumes")?)?,
            images: usage(required(&mut storage, "images")?)?,
            snapshots: usage(required(&mut storage, "snapshots")?)?,
        },
        secrets_per_project: usage(required(&mut m, "secrets_per_project")?)?,
        api_keys_per_project: usage(required(&mut m, "api_keys_per_project")?)?,
        api_keys_per_organization: usage(required(&mut m, "api_keys_per_organization")?)?,
        mac_reservations: optional(&mut m, "mac_reservations", usage)?,
        sandbox_resources: optional(&mut m, "sandbox_resources", resources)?,
        members: optional(&mut m, "members", members)?,
    })
}
