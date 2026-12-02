//! Typed port requests for request-only Linux sandbox creation.
//!
//! This representation builds requests only: it does not bind or expose ports,
//! establish connectivity, or create previews. It is a partial, typed subset of
//! the pinned Python `PortMapping`; arbitrary protocol strings are unsupported.

use serde::Serialize;

use crate::Error;

/// A requested sandbox port and protocol. Debug exposes the port and protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SandboxCreatePort {
    pub port: u16,
    pub proto: SandboxCreatePortProtocol,
}

/// The closed set of protocols accepted by the pinned Python wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxCreatePortProtocol {
    Tcp,
    Udp,
}

impl SandboxCreatePort {
    /// Construct a TCP port request, matching Python's protocol default.
    pub const fn tcp(port: u16) -> Self {
        Self {
            port,
            proto: SandboxCreatePortProtocol::Tcp,
        }
    }
}

/// Validate without changing omission, ordering, duplicates or the borrowed input.
pub(crate) fn create_ports(
    ports: Option<&[SandboxCreatePort]>,
) -> Result<Option<&[SandboxCreatePort]>, Error> {
    if ports.is_some_and(|ports| ports.iter().any(|port| port.port == 0)) {
        return Err(Error::InvalidConfig);
    }
    Ok(ports)
}

#[cfg(test)]
#[path = "sandbox_create_ports_tests.rs"]
mod tests;
