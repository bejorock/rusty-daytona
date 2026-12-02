//! Volume-mount inputs for request-only Linux sandbox creation.
//!
//! The wrapper checks only Python-nonblank IDs and mount paths. It forwards raw
//! strings, without normalizing paths, checking local files, or reproducing server
//! mount policies. A create acknowledgement is not proof of a mounted volume.

use std::fmt;

use serde::Serialize;

use crate::{python_strip, Error};

/// A requested volume mount. Values and optional-field presence are redacted
/// from Debug; this type does not establish path safety or server acceptance.
#[derive(Clone)]
pub struct SandboxCreateVolumeMount<'a> {
    pub volume_id: &'a str,
    pub mount_path: &'a str,
    pub subpath: Option<&'a str>,
    pub read_only: Option<bool>,
}

impl fmt::Debug for SandboxCreateVolumeMount<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxCreateVolumeMount([REDACTED])")
    }
}

#[derive(Serialize)]
pub(crate) struct SandboxCreateVolumeMountWire<'a> {
    volume: &'a str,
    mount_path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    subpath: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_only: Option<bool>,
}

pub(crate) fn create_volume_mounts<'a>(
    mounts: Option<&[SandboxCreateVolumeMount<'a>]>,
) -> Result<Option<Vec<SandboxCreateVolumeMountWire<'a>>>, Error> {
    mounts
        .map(|mounts| {
            mounts
                .iter()
                .map(|mount| {
                    if python_strip(mount.volume_id).is_empty()
                        || python_strip(mount.mount_path).is_empty()
                    {
                        return Err(Error::InvalidConfig);
                    }
                    Ok(SandboxCreateVolumeMountWire {
                        volume: mount.volume_id,
                        mount_path: mount.mount_path,
                        subpath: mount.subpath.filter(|value| !value.is_empty()),
                        read_only: mount.read_only.filter(|value| *value),
                    })
                })
                .collect()
        })
        .transpose()
}

#[cfg(test)]
#[path = "sandbox_create_volume_mounts_tests.rs"]
mod tests;
