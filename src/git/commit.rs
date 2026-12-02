use std::{fmt, time::Duration};

use serde::Serialize;
use serde_json::Value;

use super::PreparedGit;
use crate::{python_strip, take_string, Error, JsonParser};

/// Explicit identity and empty-commit policy for one commit request.
///
/// Both identity fields are required after Python-compatible whitespace
/// stripping. No email syntax check or ambient identity fallback is performed.
/// `Debug` redacts all fields, including the boolean.
pub struct GitCommitOptions {
    pub author: String,
    pub email: String,
    pub allow_empty: bool,
}

impl fmt::Debug for GitCommitOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitCommitOptions([REDACTED])")
    }
}

/// The exact server-reported commit hash string, not proof of repository state.
pub struct GitCommitResponse {
    hash: String,
}

impl fmt::Debug for GitCommitResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitCommitResponse([REDACTED])")
    }
}

impl GitCommitResponse {
    /// Intentionally expose the exact sensitive server-reported hash string.
    pub fn expose_hash(&self) -> &str {
        &self.hash
    }
}

#[derive(Serialize)]
struct CommitRequest<'a> {
    path: &'a str,
    message: &'a str,
    author: &'a str,
    email: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_empty: Option<bool>,
}

impl PreparedGit {
    /// Request one commit using the prepared Git bearer and explicit identity.
    ///
    /// Path and message are sent unchanged; author and email are stripped as in
    /// pinned Python v2. No staging, HEAD read, discovery, refresh or retry is
    /// performed. Trust the endpoint: this provides no SSRF protection.
    ///
    /// The service contract describes a full SHA captured from this operation,
    /// with identity used for this invocation and not written to repository
    /// config. These are unverified server claims: the client accepts any
    /// string, not proof of its format, repository state, durability or rollback.
    /// Failure, timeout or cancellation may follow partial or complete effects;
    /// no reconciliation or automatic replay is attempted.
    ///
    /// Unlike Python's configurable transport and potential refresh/retry,
    /// Rust uses one request, a fixed 60-second local request/body deadline,
    /// bounded request and response bodies and strict JSON response handling.
    /// Dynamic inputs, the sync API and generated-model equivalence are not
    /// provided.
    pub async fn commit(
        &self,
        path: &str,
        message: &str,
        options: GitCommitOptions,
    ) -> Result<GitCommitResponse, Error> {
        self.commit_inner(path, message, options, Duration::from_secs(60))
            .await
    }

    pub(crate) async fn commit_inner(
        &self,
        path: &str,
        message: &str,
        options: GitCommitOptions,
        timeout: Duration,
    ) -> Result<GitCommitResponse, Error> {
        let author = python_strip(&options.author);
        let email = python_strip(&options.email);
        if author.is_empty() || email.is_empty() {
            return Err(Error::InvalidConfig);
        }
        let request = CommitRequest {
            path,
            message,
            author,
            email,
            allow_empty: options.allow_empty.then_some(true),
        };
        let body = self
            .send_git_json_result("/git/commit", &request, timeout)
            .await?;
        let Value::Object(mut object) = JsonParser::parse(&body)? else {
            return Err(Error::InvalidResponse);
        };
        Ok(GitCommitResponse {
            hash: take_string(&mut object, "hash")?,
        })
    }
}
