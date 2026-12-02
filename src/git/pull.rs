use std::{fmt, time::Duration};

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

/// Optional credentials and remote selection for one Git pull.
///
/// Present strings, including empty strings, are forwarded unchanged and
/// independently. All values and their presence are redacted from `Debug`.
#[derive(Default)]
pub struct GitPullOptions<'a> {
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
    pub branch: Option<&'a str>,
    pub remote: Option<&'a str>,
}

impl fmt::Debug for GitPullOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitPullOptions([REDACTED])")
    }
}

#[derive(Serialize)]
struct PullRequest<'a> {
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<&'a str>,
}

impl PreparedGit {
    /// Request one Git pull using the prepared Git bearer.
    ///
    /// Trust the toolbox with any supplied credentials: it may contact a remote
    /// and change repository state even if the request is cancelled or its
    /// acknowledgement fails. Success acknowledges only the response, not
    /// repository state, credential safety, atomicity or durability. There is
    /// no rollback, safe replay, SSRF protection or containment guarantee.
    ///
    /// Inputs are forwarded unchanged without discovery or local validation.
    /// There is no refresh, retry, conflict resolution or follow-up. Unlike the
    /// pinned Python wrapper, request and response bodies are bounded to 65,536
    /// bytes, status errors are handled first, empty selected JSON is accepted,
    /// and nonempty selected JSON is strictly validated. The fixed 30-minute
    /// request/body deadline is local, not a server execution deadline. Sync,
    /// dynamic inputs and configurable or unlimited deadlines are not supported.
    pub async fn pull(&self, path: &str, options: GitPullOptions<'_>) -> Result<(), Error> {
        self.pull_inner(path, options, Duration::from_secs(1800))
            .await
    }

    pub(crate) async fn pull_inner(
        &self,
        path: &str,
        options: GitPullOptions<'_>,
        timeout: Duration,
    ) -> Result<(), Error> {
        let request = PullRequest {
            path,
            username: options.username,
            password: options.password,
            branch: options.branch,
            remote: options.remote,
        };
        self.send_git_json_mutation("/git/pull", &request, timeout)
            .await
    }
}
