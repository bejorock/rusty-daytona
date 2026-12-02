//! First-boot environment projection for image-based creation.
//!
//! This deliberately partial Python v2 mapping does not inspect or merge the
//! host environment. Empty maps are omitted, not interpreted as an instruction
//! to remove image variables. Values are never logged by this helper. A create
//! acknowledgement cannot establish what environment a process will observe.

use std::collections::BTreeMap;

/// Borrow the caller's nonempty map unchanged; omit absent and empty maps.
pub(crate) fn create_env(
    env: Option<&BTreeMap<String, String>>,
) -> Option<&BTreeMap<String, String>> {
    env.filter(|map| !map.is_empty())
}

#[cfg(test)]
#[path = "sandbox_create_environment_tests.rs"]
mod tests;
