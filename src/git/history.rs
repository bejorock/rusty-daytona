use std::{fmt, time::Duration};

use serde_json::Value;

use super::PreparedGit;
use crate::{filesystem::valid_file_timestamp, take_string, Error, JsonParser, TIMEOUT};

/// One bounded page of sensitive, server-reported Git history.
///
/// The order and duplicates are preserved; neither completeness nor ordering
/// semantics are verified. The returned cursor is not followed automatically.
pub struct GitHistory {
    items: Vec<GitCommit>,
    next_cursor: Option<String>,
}

/// A sensitive commit projection retaining the exact timestamp text.
pub struct GitCommit {
    hash: String,
    message: String,
    author: String,
    email: String,
    timestamp: String,
}

impl fmt::Debug for GitHistory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitHistory([REDACTED])")
    }
}

impl fmt::Debug for GitCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitCommit([REDACTED])")
    }
}

impl GitHistory {
    /// Intentionally expose the ordered sensitive commit records.
    pub fn expose_items(&self) -> &[GitCommit] {
        &self.items
    }

    /// Intentionally expose the sensitive server cursor, if present.
    pub fn expose_next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
}

impl GitCommit {
    /// Intentionally expose the sensitive hash.
    pub fn expose_hash(&self) -> &str {
        &self.hash
    }

    /// Intentionally expose the sensitive message.
    pub fn expose_message(&self) -> &str {
        &self.message
    }

    /// Intentionally expose the sensitive author.
    pub fn expose_author(&self) -> &str {
        &self.author
    }

    /// Intentionally expose the sensitive email.
    pub fn expose_email(&self) -> &str {
        &self.email
    }

    /// Intentionally expose the exact sensitive RFC3339 timestamp text.
    pub fn expose_timestamp(&self) -> &str {
        &self.timestamp
    }
}

impl PreparedGit {
    /// Request one page of history with the prepared Git bearer and exact path.
    ///
    /// OpenAPI specifies a bare array; the handwritten Python SDK also accepts
    /// an items envelope. This bounded projection supports both, but retains
    /// timestamp text rather than Python's datetime with truncated fractions.
    /// No pagination, refresh, retry, or local Git operation is performed.
    /// Live authorization, ordering, and completeness are not established.
    pub async fn history(&self, path: &str) -> Result<GitHistory, Error> {
        self.history_inner(path, TIMEOUT).await
    }

    pub(crate) async fn history_inner(
        &self,
        path: &str,
        timeout: Duration,
    ) -> Result<GitHistory, Error> {
        let body = self
            .read_git_json_body("/git/history", path, timeout)
            .await?;
        parse_history(&body)
    }
}

fn parse_history(body: &[u8]) -> Result<GitHistory, Error> {
    let (items, cursor) = match JsonParser::parse(body)? {
        Value::Array(items) => (items, None),
        Value::Object(mut object) => {
            let Some(Value::Array(items)) = object.remove("items") else {
                return Err(Error::InvalidResponse);
            };
            (items, object.remove("nextCursor"))
        }
        _ => return Err(Error::InvalidResponse),
    };
    if items.len() > 256 {
        return Err(Error::ResponseTooLarge);
    }
    if items.iter().any(|item| !item.is_object()) {
        return Err(Error::InvalidResponse);
    }
    let next_cursor = match cursor {
        None | Some(Value::Null) => None,
        Some(Value::String(cursor)) if cursor.is_empty() => None,
        Some(Value::String(cursor)) => Some(cursor),
        _ => return Err(Error::InvalidResponse),
    };
    let items = items
        .into_iter()
        .map(|item| {
            let Value::Object(mut item) = item else {
                return Err(Error::InvalidResponse);
            };
            let hash = take_string(&mut item, "hash")?;
            let message = take_string(&mut item, "message")?;
            let author = take_string(&mut item, "author")?;
            let email = take_string(&mut item, "email")?;
            let timestamp = take_string(&mut item, "timestamp")?;
            if !valid_file_timestamp(&timestamp) {
                return Err(Error::InvalidResponse);
            }
            Ok(GitCommit {
                hash,
                message,
                author,
                email,
                timestamp,
            })
        })
        .collect::<Result<_, Error>>()?;
    Ok(GitHistory { items, next_cursor })
}
