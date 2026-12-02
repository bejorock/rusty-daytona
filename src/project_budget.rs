//! One bounded project budget report (pinned Python v2 commit
//! 7559e8fccd41458acce94f3f6c04b318a8c12511, `daytona.py:954-963`,
//! `_api_core.py:107-120`, `types.py:773-791`). Like the public Python
//! wrapper, required nullable fields must be present. Rust keeps validated raw
//! date text and limits integers to i64; strict bounded transport also differs.
//! This is not full SDK parity, an invoice, or proof of current enforcement.
use crate::{filesystem, DaytonaClient, Error};
use serde_json::{Map, Value};
use std::fmt;

/// Sensitive advisory budget report. Accessors deliberately disclose values.
/// Debug conceals values and option presence. No billing inference is made.
pub struct ProjectBudget {
    period_start_date: Option<String>,
    monthly_limit_cents: Option<i64>,
    spent_cents: Option<i64>,
    created_at: Option<String>,
    updated_at: Option<String>,
    evaluated_at: Option<String>,
    exceeded_at: Option<String>,
    stop_at: Option<String>,
}

impl fmt::Debug for ProjectBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProjectBudget([REDACTED])")
    }
}

impl ProjectBudget {
    /// Exposes the exact validated reported period date.
    pub fn expose_period_start_date(&self) -> Option<&str> {
        self.period_start_date.as_deref()
    }
    /// Returns the reported monthly limit in cents, if present.
    pub fn monthly_limit_cents(&self) -> Option<i64> {
        self.monthly_limit_cents
    }
    /// Returns the reported spend in cents, if present.
    pub fn spent_cents(&self) -> Option<i64> {
        self.spent_cents
    }
    /// Exposes the exact reported creation timestamp.
    pub fn expose_created_at(&self) -> Option<&str> {
        self.created_at.as_deref()
    }
    /// Exposes the exact reported update timestamp.
    pub fn expose_updated_at(&self) -> Option<&str> {
        self.updated_at.as_deref()
    }
    /// Exposes the exact reported evaluation timestamp.
    pub fn expose_evaluated_at(&self) -> Option<&str> {
        self.evaluated_at.as_deref()
    }
    /// Exposes the exact reported exceeded timestamp.
    pub fn expose_exceeded_at(&self) -> Option<&str> {
        self.exceeded_at.as_deref()
    }
    /// Exposes the exact reported stop timestamp.
    pub fn expose_stop_at(&self) -> Option<&str> {
        self.stop_at.as_deref()
    }
}

impl DaytonaClient {
    /// Read one advisory budget report for the key's project, without retries or
    /// follow-up. Reported values can be delayed and establish neither permission
    /// nor current spending or enforcement. Dropping the future cancels local
    /// work only and does not prove remote cancellation.
    pub async fn get_project_budget(&self) -> Result<ProjectBudget, Error> {
        let url = format!("{}/usage/budget", self.base);
        parse_project_budget(self.read_project_budget_json(url).await?)
    }
}

fn optional_integer(map: &mut Map<String, Value>, key: &str) -> Result<Option<i64>, Error> {
    match map.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number.as_i64().map(Some).ok_or(Error::InvalidResponse),
        _ => Err(Error::InvalidResponse),
    }
}

fn optional_string(
    map: &mut Map<String, Value>,
    key: &str,
    valid: fn(&str) -> bool,
) -> Result<Option<String>, Error> {
    match map.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if valid(&s) => Ok(Some(s)),
        _ => Err(Error::InvalidResponse),
    }
}

fn valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || ![0, 1, 2, 3, 5, 6, 8, 9]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
    {
        return false;
    }
    let two = |i: usize| u32::from(b[i] - b'0') * 10 + u32::from(b[i + 1] - b'0');
    let year = two(0) * 100 + two(2);
    year != 0 && chrono::NaiveDate::from_ymd_opt(year as i32, two(5), two(8)).is_some()
}

pub(crate) fn parse_project_budget(value: Value) -> Result<ProjectBudget, Error> {
    let mut map = match value {
        Value::Object(map) => map,
        _ => return Err(Error::InvalidResponse),
    };
    if [
        "created_at",
        "updated_at",
        "monthly_limit_cents",
        "period_start_date",
    ]
    .iter()
    .any(|key| !map.contains_key(*key))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(ProjectBudget {
        period_start_date: optional_string(&mut map, "period_start_date", valid_date)?,
        monthly_limit_cents: optional_integer(&mut map, "monthly_limit_cents")?,
        spent_cents: optional_integer(&mut map, "spent_cents")?,
        created_at: optional_string(&mut map, "created_at", filesystem::valid_file_timestamp)?,
        updated_at: optional_string(&mut map, "updated_at", filesystem::valid_file_timestamp)?,
        evaluated_at: optional_string(&mut map, "evaluated_at", filesystem::valid_file_timestamp)?,
        exceeded_at: optional_string(&mut map, "exceeded_at", filesystem::valid_file_timestamp)?,
        stop_at: optional_string(&mut map, "stop_at", filesystem::valid_file_timestamp)?,
    })
}
