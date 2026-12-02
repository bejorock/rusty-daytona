use std::time::Duration;

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

#[derive(Serialize)]
struct DeleteBranchRequest<'a> {
    path: &'a str,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    force: Option<bool>,
}

impl PreparedGit {
    /// Request non-force branch deletion using the prepared Git bearer.
    ///
    /// `path` and `name` are sent unchanged, including empty, relative,
    /// whitespace, control, Unicode and invalid values. No local path or ref
    /// validation or repository containment check is performed. The prepared
    /// endpoint must be trusted; this method provides no SSRF protection.
    ///
    /// Success is only an acknowledgement, not proof of deletion, branch state,
    /// authorization, atomicity, consistency or durability. Error, timeout or
    /// cancellation may follow deletion; no rollback or safe blind replay is
    /// implied. There is no automatic force escalation, retry, refresh, redirect,
    /// cleanup or follow-up. The fixed 60-second HTTP request/body deadline is
    /// local, not a remote deadline.
    ///
    /// The pinned Python v2 handwritten method
    /// (`sdk-python/src/daytona/v2/git.py:150-165`) sends DELETE `/git/branches`
    /// with `path` and `name`, omitting `force` when false. Its sync bridge and
    /// the separate generated `BranchRequest` model are not implemented here.
    /// The pinned `contract/toolbox-openapi.json:7100-7186` describes non-force
    /// deletion as refusing unmerged branches; forced deletion permits unmerged
    /// branches but not the checked-out branch. These are server contract
    /// descriptions, not SDK-enforced or live-verified behavior.
    ///
    /// Unlike Python's configurable transport, Rust bounds the encoded request
    /// and streamed response to 65,536 bytes each, accepts only identity content
    /// encoding, strictly validates nonempty selected JSON, returns sanitized
    /// status-first errors and does not refresh or retry. Any 2xx acknowledgement
    /// may succeed; 404, 408 and 409 remain errors. Dynamic Python values,
    /// surrogate strings, Python typed errors and generated-model parity are
    /// deferred.
    pub async fn delete_branch(&self, path: &str, name: &str) -> Result<(), Error> {
        self.delete_branch_with_force(path, name, false).await
    }

    /// Request branch deletion, explicitly allowing force when `force` is true.
    ///
    /// False omits `force` just like [`Self::delete_branch`]; true sends the
    /// JSON boolean `true`. All acknowledgement, deadline, safety and remote
    /// effect caveats of [`Self::delete_branch`] also apply.
    pub async fn delete_branch_with_force(
        &self,
        path: &str,
        name: &str,
        force: bool,
    ) -> Result<(), Error> {
        self.delete_branch_inner(path, name, force, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn delete_branch_inner(
        &self,
        path: &str,
        name: &str,
        force: bool,
        timeout: Duration,
    ) -> Result<(), Error> {
        let request = DeleteBranchRequest {
            path,
            name,
            force: force.then_some(true),
        };
        self.send_git_json_delete("/git/branches", &request, timeout)
            .await
    }
}
