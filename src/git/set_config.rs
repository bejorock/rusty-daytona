use std::{fmt, time::Duration};

use serde::Serialize;

use super::{GitConfigOptions, GitConfigScope, PreparedGit};
use crate::{Error, PreparedToolbox, TIMEOUT};

/// Prepared material for writing Git configuration, not a sandbox handle.
///
/// The underlying bearer has both `toolbox:git` and `toolbox:exec` authority:
/// this operation-specific API does not contain or restrict that authority. Trust
/// the platform and endpoint and protect the token. Endpoint validation is not
/// SSRF protection; HTTP is suitable only on trusted local/private networks.
/// The grant's live sufficiency and complete authority have not been verified.
pub struct PreparedGitConfig {
    git: PreparedGit,
}

impl fmt::Debug for PreparedGitConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedGitConfig([REDACTED])")
    }
}

#[derive(Serialize)]
struct SetConfigRequest<'a> {
    key: &'a str,
    value: &'a str,
    scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
}

impl PreparedGitConfig {
    pub(crate) fn new(prepared: PreparedToolbox) -> Self {
        Self {
            git: PreparedGit {
                endpoint: prepared.endpoint,
                token: prepared.token,
                expires_at: prepared.expires_at,
            },
        }
    }

    /// Request one Git configuration write using the prepared Git-plus-exec bearer.
    ///
    /// The key, value and optional path are opaque and sent unchanged, including
    /// empty strings. Global scope is explicit by default; local scope without a
    /// path is sent unchanged for the server to decide. Configuration may affect
    /// later Git operations. A successful acknowledgement does not prove effective
    /// configuration or durability, and the server may have applied the change
    /// even if an error, lost acknowledgement, timeout or cancellation occurs.
    /// There is no automatic check, rollback, retry, refresh, redirect or fallback;
    /// blind replay is not guaranteed safe.
    ///
    /// Python's pinned v2 wrapper documents that writes need both Git and exec
    /// authority, unlike reads; this has not been verified live. Unlike Python,
    /// this API uses typed scope and UTF-8 strings, caps encoded requests and
    /// streamed acknowledgements at 65,536 bytes each, enforces identity encoding,
    /// handles status first, strictly validates nonempty selected JSON and accepts
    /// empty selected JSON. The 60-second local request/body timeout is not a
    /// remote deadline or a hard real-time serialization bound. Sync, dynamic
    /// inputs, surrogate strings and generated-model parity are deferred.
    pub async fn set_config(
        &self,
        key: &str,
        value: &str,
        options: GitConfigOptions<'_>,
    ) -> Result<(), Error> {
        self.set_config_inner(key, value, options, TIMEOUT).await
    }

    pub(crate) async fn set_config_inner(
        &self,
        key: &str,
        value: &str,
        options: GitConfigOptions<'_>,
        timeout: Duration,
    ) -> Result<(), Error> {
        let scope = match options.scope {
            GitConfigScope::Global => "global",
            GitConfigScope::Local => "local",
        };
        let request = SetConfigRequest {
            key,
            value,
            scope,
            path: options.path,
        };
        self.git
            .send_git_json_mutation("/git/config", &request, timeout)
            .await
    }
}
