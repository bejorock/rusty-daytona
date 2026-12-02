//! Resource conversion for request-only Linux image creation.
//!
//! Values are a deliberately partial, typed subset of Python's create options.
//! They do not establish server acceptance, readiness, or billing behavior.

use std::fmt;

use serde::Serialize;

use crate::Error;

/// Optional Linux resource requests and maxima. CPU is in cores, sizes in GiB.
///
/// `Debug` redacts all values and their presence. Inputs are serialized into a
/// request and may be sensitive; no request/maximum ordering or platform minimum
/// is enforced locally. The service may reject or alter a requested shape.
#[derive(Clone, Default)]
pub struct LinuxSandboxResources {
    pub cpu: Option<f64>,
    pub cpu_max: Option<f64>,
    pub memory: Option<f64>,
    pub memory_max: Option<f64>,
    pub disk: Option<f64>,
    pub disk_max: Option<f64>,
}

impl fmt::Debug for LinuxSandboxResources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxSandboxResources([REDACTED])")
    }
}

/// The validated, flattened representation of resource options.
#[derive(Serialize)]
pub(crate) struct LinuxSandboxResourceWire {
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cores_max: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_mib: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_max_mib: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_mib: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_max_mib: Option<i32>,
}

fn cpu(value: Option<f64>, half_steps: bool) -> Result<Option<f64>, Error> {
    if let Some(v) = value {
        if !v.is_finite() || v <= 0.0 {
            return Err(Error::InvalidConfig);
        }
        if half_steps {
            let doubled = v * 2.0;
            if !doubled.is_finite() || doubled.fract() != 0.0 {
                return Err(Error::InvalidConfig);
            }
        }
    }
    Ok(value)
}

fn mib(value: Option<f64>) -> Result<Option<i32>, Error> {
    value
        .map(|v| {
            let size = v * 1024.0;
            if !size.is_finite() || size <= 0.0 || size.fract() != 0.0 || size > f64::from(i32::MAX)
            {
                return Err(Error::InvalidConfig);
            }
            // The exact integer and range checks above make this cast non-saturating.
            Ok(size as i32)
        })
        .transpose()
}

impl LinuxSandboxResources {
    pub(crate) fn wire(&self) -> Result<LinuxSandboxResourceWire, Error> {
        Ok(LinuxSandboxResourceWire {
            cpu: cpu(self.cpu, false)?,
            cores_max: cpu(self.cpu_max, true)?,
            memory_mib: mib(self.memory)?,
            memory_max_mib: mib(self.memory_max)?,
            disk_mib: mib(self.disk)?,
            disk_max_mib: mib(self.disk_max)?,
        })
    }
}

#[cfg(test)]
#[path = "sandbox_create_resources_tests.rs"]
mod tests;
