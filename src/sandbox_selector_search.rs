//! Typed selectors for one search page. No iteration or server-side guarantees are implied.
use crate::{DaytonaClient, Error, SandboxSearchPage, SandboxState, SearchSandboxesOptions};
use std::fmt;

/// Optional selectors. Present lists must be nonempty; regions cannot contain commas.
#[derive(Clone, Default)]
pub struct SandboxSearchSelectors<'a> {
    pub states: Option<&'a [SandboxState]>,
    pub sandbox_classes: Option<&'a [SandboxSearchClass]>,
    pub regions: Option<&'a [&'a str]>,
    pub sort: Option<SandboxSearchSort>,
    pub order: Option<SandboxSearchOrder>,
}
impl fmt::Debug for SandboxSearchSelectors<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxSearchSelectors([REDACTED])")
    }
}
/// Supported search classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxSearchClass {
    Linux,
    Macos,
}
/// Supported search sort keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxSearchSort {
    CreatedAt,
    UpdatedAt,
    LastActivityAt,
    Name,
    Cores,
    MemoryMib,
    DiskMib,
}
/// Search sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxSearchOrder {
    Asc,
    Desc,
}

impl SandboxSearchSelectors<'_> {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if let Some(states) = self.states {
            if states.is_empty() || states.contains(&SandboxState::Unknown) {
                return Err(Error::InvalidConfig);
            }
        }
        if self.sandbox_classes.is_some_and(|v| v.is_empty()) {
            return Err(Error::InvalidConfig);
        }
        if let Some(regions) = self.regions {
            if regions.is_empty() || regions.iter().any(|v| v.is_empty() || v.contains(',')) {
                return Err(Error::InvalidConfig);
            }
        }
        Ok(())
    }
    pub(crate) fn status_value(&self) -> Option<String> {
        self.states.map(|states| {
            let mut tokens = Vec::new();
            for state in states {
                let mapped: &[&str] = match state {
                    SandboxState::Queued => &["queued"],
                    SandboxState::Creating => &["pending", "assigned"],
                    SandboxState::Starting => &["booting"],
                    SandboxState::Started => &["running"],
                    SandboxState::Pausing => &["pausing"],
                    SandboxState::Paused => &["paused"],
                    SandboxState::Stopping => &["stopping"],
                    SandboxState::Stopped => &["stopped"],
                    SandboxState::Destroying => &["deleting"],
                    SandboxState::Destroyed => &["deleted"],
                    SandboxState::Error => &["failed", "lost"],
                    SandboxState::Unknown => &[], // rejected by preflight
                };
                for token in mapped {
                    if !tokens.contains(token) {
                        tokens.push(*token);
                    }
                }
            }
            tokens.join(",")
        })
    }
    pub(crate) fn class_value(&self) -> Option<String> {
        self.sandbox_classes.map(|classes| {
            classes
                .iter()
                .map(|v| match v {
                    SandboxSearchClass::Linux => "linux",
                    SandboxSearchClass::Macos => "macos",
                })
                .collect::<Vec<_>>()
                .join(",")
        })
    }
    pub(crate) fn region_value(&self) -> Option<String> {
        self.regions.map(|v| v.join(","))
    }
    pub(crate) fn sort_value(&self) -> Option<&'static str> {
        self.sort.map(|v| match v {
            SandboxSearchSort::CreatedAt => "created_at",
            SandboxSearchSort::UpdatedAt => "updated_at",
            SandboxSearchSort::LastActivityAt => "last_activity_at",
            SandboxSearchSort::Name => "name",
            SandboxSearchSort::Cores => "cores",
            SandboxSearchSort::MemoryMib => "memory_mib",
            SandboxSearchSort::DiskMib => "disk_mib",
        })
    }
    pub(crate) fn order_value(&self) -> Option<&'static str> {
        self.order.map(|v| match v {
            SandboxSearchOrder::Asc => "asc",
            SandboxSearchOrder::Desc => "desc",
        })
    }
}
impl DaytonaClient {
    /// Send one search page with typed selectors; no fallback, iteration or follow-up.
    pub async fn search_sandboxes_with_selectors(
        &self,
        options: SearchSandboxesOptions<'_>,
        selectors: SandboxSearchSelectors<'_>,
    ) -> Result<SandboxSearchPage, Error> {
        self.search_sandboxes_inner(options, selectors).await
    }
}

#[cfg(test)]
#[path = "sandbox_selector_search_tests.rs"]
mod tests;
