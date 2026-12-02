use std::time::Duration;

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

#[derive(Serialize)]
struct AddRequest<'a> {
    path: &'a str,
    files: &'a [String],
}

impl PreparedGit {
    /// Request staging of the supplied pathspecs using the prepared Git bearer.
    ///
    /// The path and ordered entries are sent unchanged, including an empty
    /// slice, duplicates and wildcard-like pathspecs. No local validation,
    /// expansion or containment check is performed. The caller chooses the
    /// pathspecs; the server may stage more than the literal names supplied.
    /// The endpoint must be trusted; this method provides no SSRF protection.
    ///
    /// Success is only an acknowledgement, not proof of staged contents,
    /// completeness, idempotence, authorization, containment or durability.
    /// Errors, timeout or cancellation may follow partial or complete index
    /// effects; no rollback, reconciliation or automatic replay is attempted.
    /// The fixed 60-second request/body deadline is local and does not guarantee
    /// a remote deadline.
    ///
    /// Pinned Python v2's handwritten `add` sends the same fields, including an
    /// empty list, without interpreting pathspecs. It snapshots a dynamic
    /// sequence, uses a configurable transport timeout and can refresh and
    /// retry credentials. Rust borrows typed UTF-8 inputs, limits the slice to
    /// 256 entries and encoded request and acknowledgement to 65,536 bytes,
    /// and uses strict selected-JSON acknowledgement handling without refresh
    /// or retry. The generated `AddRequest` is distinct and does not define
    /// validation for Python's handwritten helper. Sync and dynamic inputs are
    /// not supported by this method.
    pub async fn add(&self, path: &str, files: &[String]) -> Result<(), Error> {
        self.add_inner(path, files, Duration::from_secs(60)).await
    }

    pub(crate) async fn add_inner(
        &self,
        path: &str,
        files: &[String],
        timeout: Duration,
    ) -> Result<(), Error> {
        if files.len() > 256 {
            return Err(Error::InvalidConfig);
        }
        let request = AddRequest { path, files };
        self.send_git_json_mutation("/git/add", &request, timeout)
            .await
    }
}
