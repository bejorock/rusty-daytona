use std::{fmt, time::Duration};

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

/// Optional opaque restore inputs. Absent fields are omitted, not defaulted.
#[derive(Default)]
pub struct GitRestoreOptions<'a> {
    /// Whether to restore the index, forwarded without interpretation.
    pub staged: Option<bool>,
    /// Whether to restore the worktree, forwarded without interpretation.
    pub worktree: Option<bool>,
    /// Source revision, forwarded without interpretation.
    pub source: Option<&'a str>,
}

impl fmt::Debug for GitRestoreOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitRestoreOptions")
            .field("options", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
fn observe_path<S: serde::Serializer>(path: &str, serializer: S) -> Result<S::Ok, S::Error> {
    crate::git_restore_tests::record_path_serialization();
    serializer.serialize_str(path)
}

#[derive(Serialize)]
struct RestoreRequest<'a> {
    #[cfg_attr(test, serde(serialize_with = "observe_path"))]
    path: &'a str,
    files: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    staged: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worktree: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'a str>,
}

impl PreparedGit {
    /// Request a Git restore with the prepared Git bearer.
    ///
    /// **Destructive operation:** the remote index and/or worktree may be
    /// changed and uncommitted changes lost, even if acknowledgement fails or
    /// the request is cancelled. An acknowledgement does not prove state,
    /// safety, atomicity or durability; no rollback or safe replay is promised.
    ///
    /// Path, ordered files and present options are forwarded unchanged, without
    /// interpreting pathspecs, source, flags or their combinations. An empty
    /// file list is forwarded. The endpoint must be trusted; this method offers
    /// no SSRF protection or path containment guarantee.
    ///
    /// Unlike the pinned Python wrapper, this method borrows typed UTF-8,
    /// limits files to 256 and encoded request and streamed acknowledgement to
    /// 65,536 bytes, checks status first, accepts empty selected JSON, strictly
    /// validates nonempty selected JSON, and does not refresh or retry. The
    /// 60-second request/body deadline is local, not a remote execution deadline.
    /// Sync, dynamic values and the separately generated model are not supported.
    pub async fn restore(
        &self,
        path: &str,
        files: &[String],
        options: GitRestoreOptions<'_>,
    ) -> Result<(), Error> {
        self.restore_inner(path, files, options, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn restore_inner(
        &self,
        path: &str,
        files: &[String],
        options: GitRestoreOptions<'_>,
        timeout: Duration,
    ) -> Result<(), Error> {
        if files.len() > 256 {
            return Err(Error::InvalidConfig);
        }
        let request = RestoreRequest {
            path,
            files,
            staged: options.staged,
            worktree: options.worktree,
            source: options.source,
        };
        self.send_git_json_mutation("/git/restore", &request, timeout)
            .await
    }
}
