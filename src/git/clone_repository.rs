use std::{fmt, time::Duration};

use serde::Serialize;

use super::PreparedGit;
use crate::Error;

/// Options for a single prepared Git clone request.
///
/// All fields are sensitive and are redacted as a whole in `Debug`. Optional
/// strings are passed unchanged and independently. When both branch and commit
/// are supplied, their interpretation is left to the server.
#[derive(Default)]
pub struct GitCloneOptions {
    pub branch: Option<String>,
    pub commit_id: Option<String>,
    pub depth: Option<u32>,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl fmt::Debug for GitCloneOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitCloneOptions([REDACTED])")
    }
}

#[derive(Serialize)]
struct CloneRequest<'a> {
    url: &'a str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    commit_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    depth: Option<u32>,
}

impl PreparedGit {
    /// Request one clone using explicit inputs and the prepared Git bearer.
    ///
    /// Trust the repository/source and the toolbox endpoint, including its
    /// handling of supplied remote credentials. This does not fetch or validate
    /// the source locally, provide SSRF protection, or establish containment.
    /// A successful acknowledgement is not proof of contents, state or durability.
    /// Cancellation, timeout or an invalid acknowledgement may follow partial
    /// or complete remote changes; there is no rollback or automatic replay.
    ///
    /// Unlike Python this uses a fixed deadline, bounded input and response,
    /// int32 depth limit, secure-only TLS setting, and no refresh or retry.
    pub async fn clone_repository(
        &self,
        url: &str,
        path: &str,
        options: GitCloneOptions,
    ) -> Result<(), Error> {
        self.clone_repository_inner(url, path, options, Duration::from_secs(1800))
            .await
    }

    pub(crate) async fn clone_repository_inner(
        &self,
        url: &str,
        path: &str,
        options: GitCloneOptions,
        timeout: Duration,
    ) -> Result<(), Error> {
        if options.depth.is_some_and(|d| d == 0 || d > i32::MAX as u32) {
            return Err(Error::InvalidConfig);
        }
        let request = CloneRequest {
            url,
            path,
            branch: options.branch.as_deref(),
            commit_id: options.commit_id.as_deref(),
            username: options.username.as_deref(),
            password: options.password.as_deref(),
            depth: options.depth,
        };
        self.send_git_json_mutation("/git/clone", &request, timeout)
            .await
    }
}
