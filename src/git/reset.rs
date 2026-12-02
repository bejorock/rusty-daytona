use std::{fmt, time::Duration};

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

/// Optional opaque reset inputs. Absent fields are omitted, not defaulted.
#[derive(Default)]
pub struct GitResetOptions<'a> {
    /// Reset mode, forwarded without validation.
    pub mode: Option<&'a str>,
    /// Target revision, forwarded without validation.
    pub target: Option<&'a str>,
    /// Ordered pathspecs, forwarded without interpretation.
    pub files: Option<&'a [String]>,
}

impl fmt::Debug for GitResetOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitResetOptions")
            .field("options", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
struct ResetRequest<'a> {
    #[cfg_attr(
        test,
        serde(serialize_with = "crate::git_reset_tests::observe_reset_path")
    )]
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    files: Option<&'a [String]>,
}

impl PreparedGit {
    /// Request a Git reset with the prepared Git bearer.
    ///
    /// **Destructive operation:** omitting `files` may reset repository state;
    /// a `hard` reset can discard changes. Remote effects may precede an error,
    /// timeout or cancellation. There is no rollback or containment guarantee.
    /// Success is only an acknowledgement, not proof of state or safety.
    ///
    /// Path, mode, target and ordered pathspecs are forwarded unchanged, with
    /// no validation of their meaning or combinations. The pinned contract
    /// documents `mixed`, `soft`, `hard`, `merge` and `keep`, with `mixed` as
    /// the default when mode is omitted; omission is not replaced on the wire.
    /// The endpoint must be trusted; this method provides no SSRF protection.
    ///
    /// Unlike the pinned Python handwritten wrapper, this method borrows typed
    /// UTF-8 inputs, limits files to 256 and encoded request and streamed
    /// acknowledgement to 65,536 bytes, checks status first, accepts empty
    /// selected JSON, strictly validates nonempty selected JSON, and does not
    /// refresh credentials or retry. The 60-second request/body deadline is
    /// local, not a remote execution deadline. No escalation, follow-up or
    /// reconciliation is attempted. Sync, dynamic values and the separately
    /// generated model are not supported by this method.
    pub async fn reset(&self, path: &str, options: GitResetOptions<'_>) -> Result<(), Error> {
        self.reset_inner(path, options, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn reset_inner(
        &self,
        path: &str,
        options: GitResetOptions<'_>,
        timeout: Duration,
    ) -> Result<(), Error> {
        if options.files.is_some_and(|files| files.len() > 256) {
            return Err(Error::InvalidConfig);
        }
        let request = ResetRequest {
            path,
            mode: options.mode,
            target: options.target,
            files: options.files,
        };
        self.send_git_json_mutation("/git/reset", &request, timeout)
            .await
    }
}
