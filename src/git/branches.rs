use std::{fmt, time::Duration};

use serde_json::Value;

use super::PreparedGit;
use crate::{Error, JsonParser, TIMEOUT};

/// An ordered, bounded list of branch names returned by the server.
///
/// Names are sensitive and are disclosed only through [`Self::expose_items`].
/// This is not a guarantee of repository completeness or consistency.
pub struct GitBranchList {
    items: Vec<String>,
}

impl fmt::Debug for GitBranchList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitBranchList([REDACTED])")
    }
}

impl GitBranchList {
    /// Intentionally expose the exact ordered, potentially sensitive branch names.
    pub fn expose_items(&self) -> &[String] {
        &self.items
    }
}

impl PreparedGit {
    /// List branch names with one Git-bearer request, without validating `path`.
    ///
    /// Responses are limited to 65,536 bytes and 256 entries, with strict JSON,
    /// media and identity-encoding validation. Unlike Python, there is no refresh
    /// or retry, and the total request and body deadline is 60 seconds. The path
    /// and results are sensitive; no live authorization or completeness is implied.
    pub async fn list_branches(&self, path: &str) -> Result<GitBranchList, Error> {
        self.list_branches_inner(path, TIMEOUT).await
    }

    pub(crate) async fn list_branches_inner(
        &self,
        path: &str,
        timeout: Duration,
    ) -> Result<GitBranchList, Error> {
        let body = self
            .read_git_json_body("/git/branches", path, timeout)
            .await?;
        parse_branches(&body)
    }
}

fn parse_branches(body: &[u8]) -> Result<GitBranchList, Error> {
    let Value::Object(mut object) = JsonParser::parse(body)? else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(branches)) = object.remove("branches") else {
        return Err(Error::InvalidResponse);
    };
    if branches.len() > 256 {
        return Err(Error::ResponseTooLarge);
    }
    let items = branches
        .into_iter()
        .map(|value| match value {
            Value::String(item) => Ok(item),
            _ => Err(Error::InvalidResponse),
        })
        .collect::<Result<_, _>>()?;
    Ok(GitBranchList { items })
}
