use std::{fmt, time::Duration};

use serde_json::Value;

use super::PreparedGit;
use crate::{Error, JsonParser, TIMEOUT};

/// Git configuration scope sent explicitly with each read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GitConfigScope {
    /// Read global configuration.
    #[default]
    Global,
    /// Read local configuration. A missing path is sent to the server unchanged.
    Local,
}

/// Options for one Git configuration read. Path and scope are redacted in Debug.
#[derive(Clone, Copy, Default)]
pub struct GitConfigOptions<'a> {
    /// Optional opaque repository path; `Some("")` is sent explicitly.
    pub path: Option<&'a str>,
    /// Configuration scope, defaulting to global.
    pub scope: GitConfigScope,
}

impl fmt::Debug for GitConfigOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitConfigOptions([REDACTED])")
    }
}

/// A potentially sensitive configuration value, retained exactly as returned.
pub struct GitConfigValue {
    value: String,
}

impl fmt::Debug for GitConfigValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitConfigValue([REDACTED])")
    }
}

impl GitConfigValue {
    /// Intentionally expose the exact potentially sensitive value.
    pub fn expose_value(&self) -> &str {
        &self.value
    }
}

impl PreparedGit {
    /// Read one Git configuration value using the prepared Git bearer.
    ///
    /// Key and optional path are opaque, including empty strings. Local scope
    /// without a path is sent and any 400 or 404 is a status error, not an
    /// absent value. Missing or null values return `None`; an empty string is
    /// a present value. The response is strictly parsed and bounded to 65,536
    /// bytes. There is no refresh, retry, redirect, local Git operation, or
    /// follow-up request. Trust the prepared endpoint; this is not SSRF or
    /// repository containment protection.
    ///
    /// The pinned Python v2 wrapper (`sdk-python/src/daytona/v2/git.py:292-311,
    /// 360-366`) documents Git-grant sufficiency for reads, but live grant and
    /// server behavior have not been verified. Rust deliberately uses typed
    /// scope and redacted values, strict JSON, fixed transport limits and no
    /// credential refresh. The synchronous bridge is deferred. Configuration writes
    /// require the separately prepared Git-plus-exec `PreparedGitConfig` wrapper.
    pub async fn get_config(
        &self,
        key: &str,
        options: GitConfigOptions<'_>,
    ) -> Result<Option<GitConfigValue>, Error> {
        self.get_config_inner(key, options, TIMEOUT).await
    }

    pub(crate) async fn get_config_inner(
        &self,
        key: &str,
        options: GitConfigOptions<'_>,
        timeout: Duration,
    ) -> Result<Option<GitConfigValue>, Error> {
        let scope = match options.scope {
            GitConfigScope::Global => "global",
            GitConfigScope::Local => "local",
        };
        // Query keys are fixed private literals, never caller-controlled.
        let mut params = vec![("key", key), ("scope", scope)];
        if let Some(path) = options.path {
            params.push(("path", path));
        }
        let body = self
            .read_git_json_with_query("/git/config", &params, timeout)
            .await?;
        parse_config(&body)
    }
}

fn parse_config(body: &[u8]) -> Result<Option<GitConfigValue>, Error> {
    let Value::Object(mut object) = JsonParser::parse(body)? else {
        return Err(Error::InvalidResponse);
    };
    match object.remove("value") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(GitConfigValue { value })),
        _ => Err(Error::InvalidResponse),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_projection_and_redaction() {
        assert!(parse_config(br#"{}"#).unwrap().is_none());
        assert!(parse_config(br#"{"value":null}"#).unwrap().is_none());
        let empty = parse_config(br#"{"value":""}"#).unwrap().unwrap();
        assert_eq!(empty.expose_value(), "");
        let value = parse_config(br#"{"value":"secret-value","extra":{"ok":true}}"#)
            .unwrap()
            .unwrap();
        assert_eq!(value.expose_value(), "secret-value");
        assert!(!format!("{value:?}").contains("secret-value"));
        let options = GitConfigOptions {
            path: Some("secret-path"),
            scope: GitConfigScope::Local,
        };
        assert_eq!(format!("{options:?}"), "GitConfigOptions([REDACTED])");
        assert_eq!(GitConfigOptions::default().scope, GitConfigScope::Global);
        assert!(GitConfigOptions::default().path.is_none());
    }

    #[test]
    fn config_projection_rejects_invalid_values_and_strictly_checks_extras() {
        for body in [
            &b"null"[..],
            &b"[]"[..],
            &b"{\"value\":false}"[..],
            &b"{\"value\":1}"[..],
            &b"{\"value\":[]}"[..],
            &b"{\"value\":{}}"[..],
            &b"{\"value\":null,\"value\":null}"[..],
            &b"{\"extra\":{\"x\":1,\"x\":2}}"[..],
            &b"{\"extra\":invalid}"[..],
            &b"{} trailing"[..],
            &b"{\"extra\":\"\xff\"}"[..],
        ] {
            assert!(matches!(parse_config(body), Err(Error::InvalidResponse)));
        }
    }
}
