use std::{fmt, time::Duration};

use serde_json::Value;

use super::PreparedGit;
use crate::{take_string, Error, JsonParser, TIMEOUT};

/// A bounded, ordered list of sensitive server-reported Git remotes.
///
/// Neither completeness nor consistency is guaranteed. Debug output redacts
/// the contents and count; [`Self::expose_items`] intentionally exposes records.
pub struct GitRemoteList {
    items: Vec<GitRemote>,
}

/// A sensitive remote name and URL, retained exactly as reported by the server.
pub struct GitRemote {
    name: String,
    url: String,
}

impl fmt::Debug for GitRemoteList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitRemoteList([REDACTED])")
    }
}

impl fmt::Debug for GitRemote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitRemote([REDACTED])")
    }
}

impl GitRemoteList {
    /// Intentionally expose the ordered sensitive remote records.
    pub fn expose_items(&self) -> &[GitRemote] {
        &self.items
    }
}

impl GitRemote {
    /// Intentionally expose the exact sensitive name.
    pub fn expose_name(&self) -> &str {
        &self.name
    }

    /// Intentionally expose the exact potentially sensitive URL.
    ///
    /// Do not rely on the server's claimed userinfo redaction: it has not been
    /// verified, and the SDK does not inspect or sanitize the returned string.
    pub fn expose_url(&self) -> &str {
        &self.url
    }
}

impl PreparedGit {
    /// List remotes with one prepared Git-bearer GET and the exact opaque path.
    ///
    /// The response is strictly parsed and bounded to 65,536 bytes and 256
    /// records. No refresh, retry, redirect, pagination, URL contact or local
    /// Git operation is performed. Names and URLs are potentially sensitive.
    /// Live authorization and server sanitization are not verified.
    ///
    /// The pinned Python v2 implementation (`sdk-python/src/daytona/v2/git.py:
    /// 110-127,413-421`) projects the same fields into a `ListResult` with a
    /// default None cursor (`sdk-python/src/daytona/v2/types.py:312-325,1334-1337`);
    /// its sync bridge is at `sdk-python/src/daytona/v2/_sync/git.py:119-121`.
    /// The pinned OpenAPI envelope and route are in `contract/toolbox-openapi.json:
    /// 1967-1983,2181-2195,8096-8166`. Unlike Python, this async-only API uses
    /// private redacted fields, no cursor API, a fixed deadline, strict parsing
    /// and bounds, status-only errors, and no credential refresh or retry.
    pub async fn list_remotes(&self, path: &str) -> Result<GitRemoteList, Error> {
        self.list_remotes_inner(path, TIMEOUT).await
    }

    pub(crate) async fn list_remotes_inner(
        &self,
        path: &str,
        timeout: Duration,
    ) -> Result<GitRemoteList, Error> {
        let body = self
            .read_git_json_body("/git/remotes", path, timeout)
            .await?;
        parse_remotes(&body)
    }
}

fn parse_remotes(body: &[u8]) -> Result<GitRemoteList, Error> {
    let Value::Object(mut object) = JsonParser::parse(body)? else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(remotes)) = object.remove("remotes") else {
        return Err(Error::InvalidResponse);
    };
    if remotes.len() > 256 {
        return Err(Error::ResponseTooLarge);
    }
    let items = remotes
        .into_iter()
        .map(|remote| {
            let Value::Object(mut remote) = remote else {
                return Err(Error::InvalidResponse);
            };
            Ok(GitRemote {
                name: take_string(&mut remote, "name")?,
                url: take_string(&mut remote, "url")?,
            })
        })
        .collect::<Result<_, Error>>()?;
    Ok(GitRemoteList { items })
}
