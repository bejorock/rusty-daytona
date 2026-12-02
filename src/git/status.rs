use std::{fmt, time::Duration};

use serde_json::Value;

use super::PreparedGit;
use crate::{take_int, take_string, Error, JsonParser, TIMEOUT};

/// A bounded, immutable projection of server-reported Git status.
///
/// Accessors intentionally expose sensitive repository data. This is not a
/// guarantee of repository completeness, authorization, or synchronization.
pub struct GitStatus {
    current_branch: String,
    ahead: i64,
    behind: i64,
    branch_published: bool,
    file_status: Vec<GitFileStatus>,
}

/// A server-reported file status; all values are sensitive.
pub struct GitFileStatus {
    name: String,
    staging: String,
    worktree: String,
    extra: String,
}

impl fmt::Debug for GitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitStatus([REDACTED])")
    }
}

impl fmt::Debug for GitFileStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitFileStatus([REDACTED])")
    }
}

impl GitStatus {
    /// Intentionally expose the exact sensitive branch name.
    pub fn expose_current_branch(&self) -> &str {
        &self.current_branch
    }
    /// Return the server-reported ahead counter.
    pub fn ahead(&self) -> i64 {
        self.ahead
    }
    /// Return the server-reported behind counter.
    pub fn behind(&self) -> i64 {
        self.behind
    }
    /// Return the server-reported published flag.
    pub fn branch_published(&self) -> bool {
        self.branch_published
    }
    /// Intentionally expose the ordered, sensitive file records.
    pub fn expose_file_status(&self) -> &[GitFileStatus] {
        &self.file_status
    }
}

impl GitFileStatus {
    /// Intentionally expose the sensitive name.
    pub fn expose_name(&self) -> &str {
        &self.name
    }
    /// Intentionally expose the staging column.
    pub fn expose_staging(&self) -> &str {
        &self.staging
    }
    /// Intentionally expose the worktree column.
    pub fn expose_worktree(&self) -> &str {
        &self.worktree
    }
    /// Intentionally expose the sensitive extra field.
    pub fn expose_extra(&self) -> &str {
        &self.extra
    }
}

impl PreparedGit {
    /// Request status once using the prepared Git bearer and the unchanged path.
    ///
    /// Strict parsing, i64 counters and byte/item limits deliberately narrow the
    /// Python behavior. No refresh, retry, local Git operation or follow-up occurs.
    /// The request and response body have a 60-second deadline.
    pub async fn status(&self, path: &str) -> Result<GitStatus, Error> {
        self.status_inner(path, TIMEOUT).await
    }

    pub(crate) async fn status_inner(
        &self,
        path: &str,
        timeout: Duration,
    ) -> Result<GitStatus, Error> {
        let body = self
            .read_git_json_body("/git/status", path, timeout)
            .await?;
        parse_status(&body)
    }
}

fn parse_status(body: &[u8]) -> Result<GitStatus, Error> {
    let Value::Object(mut object) = JsonParser::parse_git_status(body)? else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(files)) = object.remove("fileStatus") else {
        return Err(Error::InvalidResponse);
    };
    if files.len() > 256 {
        return Err(Error::ResponseTooLarge);
    }
    let ahead = take_int(&mut object, "ahead")?;
    let behind = take_int(&mut object, "behind")?;
    let current_branch = take_string(&mut object, "currentBranch")?;
    let Some(Value::Bool(branch_published)) = object.remove("branchPublished") else {
        return Err(Error::InvalidResponse);
    };
    let file_status = files
        .into_iter()
        .map(|file| {
            let Value::Object(mut file) = file else {
                return Err(Error::InvalidResponse);
            };
            Ok(GitFileStatus {
                name: take_string(&mut file, "name")?,
                staging: take_string(&mut file, "staging")?,
                worktree: take_string(&mut file, "worktree")?,
                extra: take_string(&mut file, "extra")?,
            })
        })
        .collect::<Result<_, Error>>()?;
    Ok(GitStatus {
        current_branch,
        ahead,
        behind,
        branch_published,
        file_status,
    })
}
