use std::time::Duration;

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

#[derive(Serialize)]
struct CheckoutBranchRequest<'a> {
    path: &'a str,
    branch: &'a str,
}

impl PreparedGit {
    /// Request a branch checkout using the prepared Git bearer.
    ///
    /// Both strings are sent unchanged, including empty, relative or invalid
    /// values. No local path or ref validation or repository containment check
    /// is performed. The prepared endpoint must be trusted; this method provides
    /// no SSRF protection.
    ///
    /// Success is only an acknowledgement, not proof of the active branch,
    /// local changes, authorization, consistency or durability. An error,
    /// timeout or cancellation may follow a switch. No rollback or safe blind
    /// replay is implied. There is no auto-create, force, staged-change handling,
    /// follow-up, refresh, retry, cleanup or reconciliation. The fixed 60-second
    /// request/body deadline is local, not a remote deadline.
    ///
    /// The pinned Python v2 handwritten async method
    /// (`sdk-python/src/daytona/v2/git.py:167-171`) sends a dictionary with
    /// exactly `path` and `branch` to `POST /git/checkout`; it does not use the
    /// separate generated `CheckoutRequest`
    /// (`sdk-python/src/daytona/v2/_gen/toolbox/models/checkout_request.py:33-46,65-110`).
    /// Generated-model parity and the sync bridge
    /// (`sdk-python/src/daytona/v2/_sync/git.py:46-48`) are deferred. The pinned
    /// `contract/toolbox-openapi.json:7339-7422` describes `git switch` and 200
    /// success, not verified runtime behavior; this method accepts any 2xx after
    /// acknowledgement validation. No Python typed-error equivalence is claimed.
    /// Unlike Python's configurable transport, Rust bounds the encoded request
    /// and streamed response to 65,536 bytes each, accepts only identity content
    /// encoding, strictly validates nonempty selected JSON (including
    /// `application/*+json`), returns sanitized status-first errors and does not
    /// refresh or retry. Empty selected JSON and opaque response bytes are
    /// accepted. Dynamic Python values and surrogate strings are deferred.
    pub async fn checkout_branch(&self, path: &str, branch: &str) -> Result<(), Error> {
        self.checkout_branch_inner(path, branch, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn checkout_branch_inner(
        &self,
        path: &str,
        branch: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        let request = CheckoutBranchRequest { path, branch };
        self.send_git_json_mutation("/git/checkout", &request, timeout)
            .await
    }
}
