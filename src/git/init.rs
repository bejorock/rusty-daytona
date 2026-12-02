use std::{fmt, time::Duration};

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

/// Options for a single prepared Git initialization request.
///
/// The path and branch are passed to the server unchanged. No local validation
/// is performed, including when `bare` and `initial_branch` are both set.
/// `Debug` redacts all values and whether a branch was supplied.
#[derive(Default)]
pub struct GitInitOptions {
    pub bare: bool,
    pub initial_branch: Option<String>,
}

impl fmt::Debug for GitInitOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitInitOptions([REDACTED])")
    }
}

#[derive(Serialize)]
struct InitRequest<'a> {
    path: &'a str,
    bare: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    initial_branch: Option<&'a str>,
}

impl PreparedGit {
    /// Request one Git initialization using the prepared Git bearer.
    ///
    /// The endpoint must be trusted; this operation does not provide SSRF
    /// protection or containment. A successful acknowledgement is not proof of
    /// repository state, contents, permissions, idempotence or durability.
    /// Errors, timeout or cancellation may follow partial or complete remote
    /// effects; no rollback or automatic replay is attempted.
    ///
    /// Pinned Python v2 `git.py:83-94` sends `path`, `bare`, and optionally
    /// `initial_branch` to the same route, without local validation. It uses
    /// the ordinary transport timeout (60 seconds by default, configurable),
    /// with possible credential refresh and retry. Rust instead uses a fixed
    /// 60-second request/body deadline, bounded JSON and acknowledgement, and
    /// no refresh or retry. The generated `InitRequest` model has distinct
    /// explicit-null handling and is not constructed by Python's method; the
    /// OpenAPI schema describes the fields and documents a 201 response. Rust
    /// accepts any 2xx with a valid acknowledgement. Live server behavior and
    /// the generated model's full behavior are not established by this method.
    pub async fn init(&self, path: &str, options: GitInitOptions) -> Result<(), Error> {
        self.init_inner(path, options, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn init_inner(
        &self,
        path: &str,
        options: GitInitOptions,
        timeout: Duration,
    ) -> Result<(), Error> {
        let request = InitRequest {
            path,
            bare: options.bare,
            initial_branch: options.initial_branch.as_deref(),
        };
        self.send_git_json_mutation("/git/init", &request, timeout)
            .await
    }
}
