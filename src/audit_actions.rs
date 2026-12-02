//! A bounded audit action catalog, not a log of events or a privilege check.
//!
//! Pinned Python v2 sends one GET (`sdk-python/src/daytona/v2/daytona.py:941-943`)
//! and projects ordered tuples (`sdk-python/src/daytona/v2/_api_core.py:66-75`).
//! Rust deliberately adds strict transport/JSON validation, count and byte limits,
//! sanitized errors and private, redacted owned results. It does not implement
//! Python's sync facade, generated-model extras or other authentication schemes.
use crate::{DaytonaClient, Error};
use serde_json::Value;
use std::fmt;

/// An ordered catalog of server-provided audit action groups.
pub struct AuditActionList {
    targets: Vec<AuditActionGroup>,
}

/// A server-provided target type and its ordered audit actions.
pub struct AuditActionGroup {
    target_type: String,
    actions: Vec<String>,
}

impl fmt::Debug for AuditActionList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditActionList([REDACTED])")
    }
}

impl fmt::Debug for AuditActionGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditActionGroup([REDACTED])")
    }
}

impl AuditActionList {
    /// Intentionally exposes the exact ordered server-provided groups.
    pub fn expose_targets(&self) -> &[AuditActionGroup] {
        &self.targets
    }
}

impl AuditActionGroup {
    /// Intentionally exposes the exact server-provided target type.
    pub fn expose_target_type(&self) -> &str {
        &self.target_type
    }

    /// Intentionally exposes the exact ordered server-provided actions.
    pub fn expose_actions(&self) -> &[String] {
        &self.actions
    }
}

impl DaytonaClient {
    /// Fetches one bounded action catalog, without paging or follow-up requests.
    /// A catalog is not proof of privileges, enabled capture, or recorded events.
    pub async fn list_audit_actions(&self) -> Result<AuditActionList, Error> {
        let value = self
            .read_resource_json(format!("{}/audit/actions", self.base))
            .await?;
        project(value)
    }
}

pub(crate) fn project(value: Value) -> Result<AuditActionList, Error> {
    let mut root = match value {
        Value::Object(root) => root,
        _ => return Err(Error::InvalidResponse),
    };
    let groups = match root.remove("targets") {
        Some(Value::Array(groups)) => groups,
        _ => return Err(Error::InvalidResponse),
    };
    if groups.len() > 200 {
        return Err(Error::ResponseTooLarge);
    }

    // First check every container: a later malformed container wins over an
    // earlier action overflow. Only after this pass is the count decisive.
    let mut count = 0usize;
    for group in &groups {
        let actions = group
            .as_object()
            .and_then(|group| group.get("actions"))
            .and_then(Value::as_array)
            .ok_or(Error::InvalidResponse)?;
        count = count.saturating_add(actions.len());
    }
    if count > 1024 {
        return Err(Error::ResponseTooLarge);
    }

    let mut targets = Vec::with_capacity(groups.len());
    for group in groups {
        let mut group = match group {
            Value::Object(group) => group,
            _ => return Err(Error::InvalidResponse),
        };
        let target_type = match group.remove("target_type") {
            Some(Value::String(value)) => value,
            _ => return Err(Error::InvalidResponse),
        };
        let actions = match group.remove("actions") {
            Some(Value::Array(actions)) => actions
                .into_iter()
                .map(|action| match action {
                    Value::String(value) => Ok(value),
                    _ => Err(Error::InvalidResponse),
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(Error::InvalidResponse),
        };
        targets.push(AuditActionGroup {
            target_type,
            actions,
        });
    }
    Ok(AuditActionList { targets })
}
