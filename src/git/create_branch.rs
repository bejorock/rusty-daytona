use std::time::Duration;

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

#[derive(Serialize)]
struct CreateBranchRequest<'a> {
    path: &'a str,
    name: &'a str,
}

impl PreparedGit {
    /// Request branch creation using the prepared Git bearer.
    ///
    /// Both strings are sent unchanged, including empty, relative or invalid
    /// values. No local Git validation or repository containment check is
    /// performed. The prepared endpoint must be trusted; this method provides
    /// no SSRF protection.
    ///
    /// Success is only an acknowledgement, not proof of branch existence,
    /// checkout, start ref, atomicity, authorization, consistency or durability.
    /// Timeout, cancellation, malformed acknowledgement or another error may
    /// follow remote creation. No rollback or blind replay is safe to assume;
    /// there is no checkout, start-ref selection, listing, retry or reconciliation.
    /// The fixed 60-second request/body deadline is local, not a remote deadline.
    ///
    /// The pinned Python v2 handwritten method (`sdk-python/src/daytona/v2/git.py:139-143`)
    /// sends exactly `path` and `name` to `POST /git/branches`. The separate
    /// generated `BranchRequest` (`sdk-python/src/daytona/v2/_gen/toolbox/models/branch_request.py:33-47`)
    /// has an optional `force` field, which the handwritten method does not send.
    /// Its sync bridge (`sdk-python/src/daytona/v2/_sync/git.py:87-89`) is deferred.
    /// The pinned `contract/toolbox-openapi.json:7255-7336` documents 201; this method accepts any
    /// 2xx after acknowledgement validation. Unlike Python's configurable
    /// transport, Rust bounds the encoded request and streamed response to
    /// 65,536 bytes each, accepts only identity content encoding, strictly
    /// validates nonempty selected JSON (including `application/*+json`),
    /// returns sanitized status-first errors and does not refresh or retry.
    /// Empty selected JSON and opaque response bytes are accepted. Dynamic
    /// Python values, surrogate strings and generated-model parity are deferred.
    pub async fn create_branch(&self, path: &str, name: &str) -> Result<(), Error> {
        self.create_branch_inner(path, name, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn create_branch_inner(
        &self,
        path: &str,
        name: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        let request = CreateBranchRequest { path, name };
        self.send_git_json_mutation("/git/branches", &request, timeout)
            .await
    }
}
