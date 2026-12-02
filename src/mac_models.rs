//! Bounded Mac model registry projection, not a booking or availability API.
//!
//! The pinned Python v2 list returns a tuple of frozen dataclasses; Rust returns
//! an owned vector and restricts integers to i64, responses to 200 entries and
//! 65,536 bytes, and applies strict JSON/transport validation. See
//! `sdk-python/src/daytona/v2/services.py:1108-1122` and `_api_core.py:174-195`
//! at commit `7559e8fccd41458acce94f3f6c04b318a8c12511`.
use crate::{take_int, take_string, DaytonaClient, Error};
use serde_json::{Map, Value};
use std::fmt;

/// A partial Mac registry record. Accessors expose server-provided data.
pub struct MacModel {
    id: String,
    name: String,
    cores: i64,
    memory_mib: i64,
    disk_mib: i64,
    max_sandboxes: i64,
    sandbox_disk_mib: i64,
    default_size: Option<MacResources>,
}

impl fmt::Debug for MacModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacModel([REDACTED])")
    }
}

impl MacModel {
    /// Returns the exact model identifier.
    pub fn expose_id(&self) -> &str {
        &self.id
    }
    /// Returns the exact model name.
    pub fn expose_name(&self) -> &str {
        &self.name
    }
    /// Returns the reported core count.
    pub fn cores(&self) -> i64 {
        self.cores
    }
    /// Returns the reported physical memory in MiB.
    pub fn memory_mib(&self) -> i64 {
        self.memory_mib
    }
    /// Returns the reported physical disk in MiB.
    pub fn disk_mib(&self) -> i64 {
        self.disk_mib
    }
    /// Returns the reported maximum sandbox count.
    pub fn max_sandboxes(&self) -> i64 {
        self.max_sandboxes
    }
    /// Returns the reported sandbox disk capacity in MiB.
    pub fn sandbox_disk_mib(&self) -> i64 {
        self.sandbox_disk_mib
    }
    /// Returns the optional default sandbox resources.
    pub fn default_size(&self) -> Option<&MacResources> {
        self.default_size.as_ref()
    }
}

/// Default sandbox resources reported by the registry.
pub struct MacResources {
    cores: i64,
    memory_mib: i64,
    disk_mib: i64,
}
impl fmt::Debug for MacResources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacResources([REDACTED])")
    }
}
impl MacResources {
    /// Returns the reported core count.
    pub fn cores(&self) -> i64 {
        self.cores
    }
    /// Returns the reported memory in MiB.
    pub fn memory_mib(&self) -> i64 {
        self.memory_mib
    }
    /// Returns the reported disk in MiB.
    pub fn disk_mib(&self) -> i64 {
        self.disk_mib
    }
}

impl DaytonaClient {
    /// Lists one bounded registry response, preserving server order and duplicates.
    /// This is not evidence of availability, authorization or capacity.
    pub async fn list_mac_models(&self) -> Result<Vec<MacModel>, Error> {
        let value = self
            .read_mac_resource_json(format!("{}/mac-models", self.base), true)
            .await?;
        project_list(value)
    }
}

fn object(value: Value) -> Result<Map<String, Value>, Error> {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(Error::InvalidResponse),
    }
}
fn resources(value: Value) -> Result<MacResources, Error> {
    let mut map = object(value)?;
    Ok(MacResources {
        cores: take_int(&mut map, "cores")?,
        memory_mib: take_int(&mut map, "memory_mib")?,
        disk_mib: take_int(&mut map, "disk_mib")?,
    })
}
pub(crate) fn model(value: Value) -> Result<MacModel, Error> {
    let mut map = object(value)?;
    let id = take_string(&mut map, "id")?;
    let name = take_string(&mut map, "name")?;
    let cores = take_int(&mut map, "cores")?;
    let memory_mib = take_int(&mut map, "memory_mib")?;
    let disk_mib = take_int(&mut map, "disk_mib")?;
    let max_sandboxes = take_int(&mut map, "max_sandboxes")?;
    let sandbox_disk_mib = take_int(&mut map, "sandbox_disk_mib")?;
    let default_size = match map.remove("default_size") {
        Some(Value::Null) => None,
        Some(v) => Some(resources(v)?),
        None => return Err(Error::InvalidResponse),
    };
    Ok(MacModel {
        id,
        name,
        cores,
        memory_mib,
        disk_mib,
        max_sandboxes,
        sandbox_disk_mib,
        default_size,
    })
}
pub(crate) fn project_list(value: Value) -> Result<Vec<MacModel>, Error> {
    let mut envelope = object(value)?;
    let items = match envelope.remove("mac_models") {
        Some(Value::Array(items)) => items,
        _ => return Err(Error::InvalidResponse),
    };
    if items.len() > 200 {
        return Err(Error::ResponseTooLarge);
    }
    items.into_iter().map(model).collect()
}
