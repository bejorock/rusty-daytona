//! Borrowed RFC 3339 string bounds for a single sandbox search page.
//!
//! These are forwarded verbatim; no interval comparison or local filtering is
//! performed. The API describes starts as inclusive and ends as exclusive, but
//! server behavior is not verified here. Python datetime conversion is not
//! supported. Input and URL rendering allocations scale with caller input;
//! no local URL-size cap is imposed.

use crate::{filesystem::valid_file_timestamp, Error};
use std::fmt;

/// Optional search timestamp bounds, each a caller-supplied RFC 3339 string.
#[derive(Clone, Default)]
pub struct SandboxSearchTimestampBounds<'a> {
    pub created_start_at: Option<&'a str>,
    pub created_end_at: Option<&'a str>,
    pub updated_start_at: Option<&'a str>,
    pub updated_end_at: Option<&'a str>,
    pub last_activity_start_at: Option<&'a str>,
    pub last_activity_end_at: Option<&'a str>,
}

impl fmt::Debug for SandboxSearchTimestampBounds<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxSearchTimestampBounds([REDACTED])")
    }
}

impl SandboxSearchTimestampBounds<'_> {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        self.validate_with(valid_file_timestamp)
    }

    // The injected predicate also permits deterministic observation of the
    // otherwise indistinguishable InvalidConfig short-circuit order in tests.
    fn validate_with(&self, mut valid: impl FnMut(&str) -> bool) -> Result<(), Error> {
        for value in [
            self.created_start_at,
            self.created_end_at,
            self.updated_start_at,
            self.updated_end_at,
            self.last_activity_start_at,
            self.last_activity_end_at,
        ]
        .into_iter()
        .flatten()
        {
            if !valid(value) {
                return Err(Error::InvalidConfig);
            }
        }
        Ok(())
    }

    pub(crate) fn for_each_query(&self, mut add: impl FnMut(&str, &str)) {
        for (name, value) in [
            ("created_start_at", self.created_start_at),
            ("created_end_at", self.created_end_at),
            ("updated_start_at", self.updated_start_at),
            ("updated_end_at", self.updated_end_at),
            ("last_activity_start_at", self.last_activity_start_at),
            ("last_activity_end_at", self.last_activity_end_at),
        ] {
            if let Some(value) = value {
                add(name, value);
            }
        }
    }
}

#[cfg(test)]
#[path = "sandbox_search_timestamp_bounds_tests.rs"]
mod tests;
