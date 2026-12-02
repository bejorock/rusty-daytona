//! Resource filters for a single sandbox search page.
//!
//! Float text is compact and round-trips, but may differ from Python's spelling;
//! opaque cursors or browser URL normalization may depend on the exact query.
//! No total URL cap is imposed: caller-sized text and labels can allocate accordingly.

use crate::Error;
use std::fmt;

/// Independent, inclusive resource bounds. Memory and disk values are in MiB.
///
/// Finite signed core values and safe signed integer values are accepted, even
/// when lower and upper bounds are inverted. No server behavior is implied.
#[derive(Clone, Default)]
pub struct SandboxSearchResourceBounds {
    pub min_cores: Option<f64>,
    pub max_cores: Option<f64>,
    pub min_memory_mib: Option<i64>,
    pub max_memory_mib: Option<i64>,
    pub min_disk_mib: Option<i64>,
    pub max_disk_mib: Option<i64>,
}

impl fmt::Debug for SandboxSearchResourceBounds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxSearchResourceBounds([REDACTED])")
    }
}

impl SandboxSearchResourceBounds {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        const SAFE: i64 = 9_007_199_254_740_991;
        for value in [self.min_cores, self.max_cores].into_iter().flatten() {
            if !value.is_finite() {
                return Err(Error::InvalidConfig);
            }
        }
        for value in [
            self.min_memory_mib,
            self.max_memory_mib,
            self.min_disk_mib,
            self.max_disk_mib,
        ]
        .into_iter()
        .flatten()
        {
            if !(-SAFE..=SAFE).contains(&value) {
                return Err(Error::InvalidConfig);
            }
        }
        Ok(())
    }

    pub(crate) fn for_each_query(&self, mut add: impl FnMut(&str, &str)) {
        for (key, value) in [("min_cores", self.min_cores), ("max_cores", self.max_cores)] {
            if let Some(value) = value {
                add(key, &format!("{value:e}"));
            }
        }
        for (key, value) in [
            ("min_memory_mib", self.min_memory_mib),
            ("max_memory_mib", self.max_memory_mib),
            ("min_disk_mib", self.min_disk_mib),
            ("max_disk_mib", self.max_disk_mib),
        ] {
            if let Some(value) = value {
                add(key, &value.to_string());
            }
        }
    }
}

#[cfg(test)]
#[path = "sandbox_search_resource_bounds_tests.rs"]
mod tests;
