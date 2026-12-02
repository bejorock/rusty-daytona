//! Bounded current-key metadata read, not key management or an authorization check.
//! Based on pinned Python v2 `sdk-python/src/daytona/v2/daytona.py:945-952`
//! and `sdk-python/src/daytona/v2/_api_core.py:78-104` at commit
//! 7559e8fccd41458acce94f3f6c04b318a8c12511. Rust retains validated raw
//! timestamp strings and applies stricter bounds, transport and privacy rules.
use crate::{filesystem, DaytonaClient, Error};
use serde_json::{Map, Value};
use std::fmt;

/// Selected sensitive API-key metadata. Debug hides values and presence.
/// Explicit accessors disclose sensitive metadata; redaction is not zeroization.
/// This report is not proof of identity, authorization or current privileges.
pub struct ProjectApiKey {
    id: String,
    name: String,
    project_id: String,
    project_permissions: Vec<String>,
    created_at: String,
    context: ProjectApiKeyContext,
    created_by: Option<String>,
    expires_at: Option<String>,
    last_used_at: Option<String>,
    revoked_at: Option<String>,
    key_prefix: Option<String>,
    key_suffix: Option<String>,
    service_account_id: Option<String>,
    service_account_name: Option<String>,
}

/// Selected sensitive context. Debug hides values and presence.
pub struct ProjectApiKeyContext {
    org_id: String,
    org_name: String,
    project_name: String,
}

impl fmt::Debug for ProjectApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProjectApiKey([REDACTED])")
    }
}
impl fmt::Debug for ProjectApiKeyContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProjectApiKeyContext([REDACTED])")
    }
}

impl ProjectApiKey {
    /// Exposes the exact key ID.
    pub fn expose_id(&self) -> &str {
        &self.id
    }
    /// Exposes the exact name.
    pub fn expose_name(&self) -> &str {
        &self.name
    }
    /// Exposes the exact project ID.
    pub fn expose_project_id(&self) -> &str {
        &self.project_id
    }
    /// Exposes ordered permissions, including duplicates and unknown values.
    pub fn expose_project_permissions(&self) -> &[String] {
        &self.project_permissions
    }
    /// Exposes the original validated creation timestamp text.
    pub fn expose_created_at(&self) -> &str {
        &self.created_at
    }
    /// Returns the redacted context; its accessors explicitly disclose values.
    pub fn context(&self) -> &ProjectApiKeyContext {
        &self.context
    }
    /// Exposes the creator, if supplied.
    pub fn expose_created_by(&self) -> Option<&str> {
        self.created_by.as_deref()
    }
    /// Exposes the original validated expiry timestamp, if supplied.
    pub fn expose_expires_at(&self) -> Option<&str> {
        self.expires_at.as_deref()
    }
    /// Exposes the original validated last-use timestamp, if supplied.
    pub fn expose_last_used_at(&self) -> Option<&str> {
        self.last_used_at.as_deref()
    }
    /// Exposes the original validated revocation timestamp, if supplied.
    pub fn expose_revoked_at(&self) -> Option<&str> {
        self.revoked_at.as_deref()
    }
    /// Exposes the sensitive masked key prefix, if supplied.
    pub fn expose_key_prefix(&self) -> Option<&str> {
        self.key_prefix.as_deref()
    }
    /// Exposes the sensitive masked key suffix, if supplied.
    pub fn expose_key_suffix(&self) -> Option<&str> {
        self.key_suffix.as_deref()
    }
    /// Exposes the service-account ID, if supplied.
    pub fn expose_service_account_id(&self) -> Option<&str> {
        self.service_account_id.as_deref()
    }
    /// Exposes the service-account name, if supplied.
    pub fn expose_service_account_name(&self) -> Option<&str> {
        self.service_account_name.as_deref()
    }
}
impl ProjectApiKeyContext {
    /// Exposes the exact organization ID, without path validation.
    pub fn expose_org_id(&self) -> &str {
        &self.org_id
    }
    /// Exposes the exact organization name.
    pub fn expose_org_name(&self) -> &str {
        &self.org_name
    }
    /// Exposes the exact project name.
    pub fn expose_project_name(&self) -> &str {
        &self.project_name
    }
}

impl DaytonaClient {
    /// Performs one fresh bounded platform GET, without retries or caching.
    /// Cancellation stops local work only. The result does not establish
    /// current authorization. Other API-key operations and sync are unsupported.
    pub async fn current_api_key(&self) -> Result<ProjectApiKey, Error> {
        let url = format!("{}/api-keys/current", self.base);
        parse_current_api_key(self.read_resource_json(url).await?)
    }
}

fn required_string(map: &mut Map<String, Value>, key: &str) -> Result<String, Error> {
    match map.remove(key) {
        Some(Value::String(value)) => Ok(value),
        _ => Err(Error::InvalidResponse),
    }
}
fn optional_string(map: &mut Map<String, Value>, key: &str) -> Result<Option<String>, Error> {
    match map.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(Error::InvalidResponse),
    }
}
fn timestamp(value: String) -> Result<String, Error> {
    if filesystem::valid_file_timestamp(&value) {
        Ok(value)
    } else {
        Err(Error::InvalidResponse)
    }
}
fn optional_timestamp(map: &mut Map<String, Value>, key: &str) -> Result<Option<String>, Error> {
    optional_string(map, key)?.map(timestamp).transpose()
}
fn parse_current_api_key(value: Value) -> Result<ProjectApiKey, Error> {
    let Value::Object(mut map) = value else {
        return Err(Error::InvalidResponse);
    };
    let permissions = match map.remove("project_permissions") {
        Some(Value::Array(items)) => items,
        _ => return Err(Error::InvalidResponse),
    };
    if permissions.len() > 1024 {
        return Err(Error::ResponseTooLarge);
    }
    let project_permissions = permissions
        .into_iter()
        .map(|item| match item {
            Value::String(s) => Ok(s),
            _ => Err(Error::InvalidResponse),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let context = match map.remove("context") {
        Some(Value::Object(mut context)) => ProjectApiKeyContext {
            org_id: required_string(&mut context, "org_id")?,
            org_name: required_string(&mut context, "org_name")?,
            project_name: required_string(&mut context, "project_name")?,
        },
        _ => return Err(Error::InvalidResponse),
    };
    if !matches!(map.remove("sync_to_v0"), Some(Value::Bool(_))) {
        return Err(Error::InvalidResponse);
    }
    let _ = optional_string(&mut map, "imported_from")?;
    Ok(ProjectApiKey {
        id: required_string(&mut map, "id")?,
        name: required_string(&mut map, "name")?,
        project_id: required_string(&mut map, "project_id")?,
        project_permissions,
        created_at: timestamp(required_string(&mut map, "created_at")?)?,
        context,
        created_by: optional_string(&mut map, "created_by")?,
        expires_at: optional_timestamp(&mut map, "expires_at")?,
        last_used_at: optional_timestamp(&mut map, "last_used_at")?,
        revoked_at: optional_timestamp(&mut map, "revoked_at")?,
        key_prefix: optional_string(&mut map, "key_prefix")?,
        key_suffix: optional_string(&mut map, "key_suffix")?,
        service_account_id: optional_string(&mut map, "service_account_id")?,
        service_account_name: optional_string(&mut map, "service_account_name")?,
    })
}
