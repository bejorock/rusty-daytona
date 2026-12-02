use std::time::Duration;

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

#[derive(Serialize)]
struct AddRemoteRequest<'a> {
    path: &'a str,
    name: &'a str,
    url: &'a str,
}

impl PreparedGit {
    /// Request the addition of a Git remote using the prepared Git bearer.
    ///
    /// All three sensitive strings are sent unchanged, including empty,
    /// relative, invalid or credential-bearing values. They are not parsed or
    /// validated, and the URL is neither contacted nor used for authentication
    /// by this SDK. Trust the prepared endpoint; no SSRF or repository
    /// containment guarantee is provided.
    ///
    /// Success is only an acknowledgement, not proof of remote state,
    /// authorization or persistence. An error or cancellation after dispatch
    /// may follow remote changes; rollback and safe blind replay cannot be
    /// assumed. There is no overwrite fallback, removal, lookup, follow-up,
    /// retry, refresh or reconciliation. The fixed 60-second request/body
    /// deadline is local, not a remote deadline.
    ///
    /// The pinned Python v2 method (`sdk-python/src/daytona/v2/git.py:145-148`)
    /// sends these three fields to `POST /git/remotes` and discards the decoded
    /// response. Its sync bridge is deferred. Unlike Python's configurable
    /// transport, Rust caps encoded requests and streamed acknowledgements at
    /// 65,536 bytes each, accepts only identity encoding, returns status-first
    /// errors and does not refresh or retry. Nonempty selected JSON, including
    /// `application/*+json`, is strictly validated; empty selected JSON and
    /// opaque response bytes are accepted. Python instead rejects empty selected
    /// JSON. Dynamic Python inputs, surrogate strings and generated-model parity
    /// are deferred.
    pub async fn add_remote(&self, path: &str, name: &str, url: &str) -> Result<(), Error> {
        self.add_remote_inner(path, name, url, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn add_remote_inner(
        &self,
        path: &str,
        name: &str,
        url: &str,
        timeout: Duration,
    ) -> Result<(), Error> {
        let request = AddRemoteRequest { path, name, url };
        self.send_git_json_mutation("/git/remotes", &request, timeout)
            .await
    }
}
