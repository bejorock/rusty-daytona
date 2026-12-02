//! First-boot inputs for explicit build-then-create operations.

#[cfg(all(test, unix))]
#[path = "sandbox_build_first_boot_context_tests.rs"]
mod context_tests;
#[cfg(test)]
#[path = "sandbox_build_first_boot_inline_tests.rs"]
mod inline_tests;
#[cfg(test)]
#[path = "sandbox_build_first_boot_outcome_tests.rs"]
mod outcome_tests;
#[cfg(test)]
#[path = "sandbox_build_first_boot_preflight_tests.rs"]
mod preflight_tests;

use std::fmt;

use crate::{LinuxSandboxCreateOptions, LinuxSandboxCreatePolicies, LinuxSandboxPlacementOptions};

/// Linux create and placement requests plus anonymous image retention.
/// Debug hides all values and their presence.
#[derive(Clone, Default)]
pub struct BuildSandboxCreateOptions<'a> {
    pub create: LinuxSandboxCreateOptions<'a>,
    pub placement: LinuxSandboxPlacementOptions<'a>,
    pub policies: LinuxSandboxCreatePolicies<'a>,
    pub idle_expiry_seconds: Option<i64>,
}

impl fmt::Debug for BuildSandboxCreateOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BuildSandboxCreateOptions([REDACTED])")
    }
}

pub(crate) fn validate_idle_expiry(value: Option<i64>) -> Result<(), crate::Error> {
    if value.is_some_and(|v| v != -1 && !(1..=9_007_199_254_740_991).contains(&v)) {
        return Err(crate::Error::InvalidConfig);
    }
    Ok(())
}
