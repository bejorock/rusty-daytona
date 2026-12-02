use std::{fmt, time::Duration};

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

/// Optional credentials, remote selection and upstream setting for one Git push.
///
/// Present strings, including empty strings, are forwarded unchanged and
/// independently. All values and their presence are redacted from `Debug`.
#[derive(Default)]
pub struct GitPushOptions<'a> {
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
    pub branch: Option<&'a str>,
    pub remote: Option<&'a str>,
    pub set_upstream: bool,
}

impl fmt::Debug for GitPushOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitPushOptions([REDACTED])")
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Serialize)]
struct PushRequest<'a> {
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<&'a str>,
    #[serde(rename = "setUpstream", skip_serializing_if = "is_false")]
    set_upstream: bool,
}

impl PreparedGit {
    /// Request one Git push using the prepared Git bearer.
    ///
    /// Trust the toolbox with any supplied credentials: it may contact a remote
    /// and update remote refs or upstream configuration even if the request is
    /// cancelled, times out or its acknowledgement fails. Success acknowledges
    /// only the response, not the resulting state, safety, atomicity or
    /// durability. There is no rollback, safe replay, SSRF protection or
    /// containment guarantee.
    ///
    /// Inputs are opaque and forwarded unchanged without discovery or local
    /// validation; absence of an SDK force flag does not prevent server-side
    /// behavior. There is no refresh, retry, conflict resolution or follow-up.
    /// Unlike the pinned Python wrapper, request and response bodies are bounded
    /// to 65,536 bytes, status errors are handled first, empty selected JSON is
    /// accepted, and nonempty selected JSON is strictly validated. The fixed
    /// 30-minute request/body deadline is local, not a server execution deadline
    /// or hard real-time bound on serialization. Sync, dynamic inputs and
    /// configurable or unlimited deadlines are not supported.
    pub async fn push(&self, path: &str, options: GitPushOptions<'_>) -> Result<(), Error> {
        self.push_inner(path, options, Duration::from_secs(1800))
            .await
    }

    pub(crate) async fn push_inner(
        &self,
        path: &str,
        options: GitPushOptions<'_>,
        timeout: Duration,
    ) -> Result<(), Error> {
        let request = PushRequest {
            path,
            username: options.username,
            password: options.password,
            branch: options.branch,
            remote: options.remote,
            set_upstream: options.set_upstream,
        };
        self.send_git_json_mutation("/git/push", &request, timeout)
            .await
    }
}
