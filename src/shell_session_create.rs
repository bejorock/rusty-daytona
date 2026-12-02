use crate::{
    process::validate_process_id, shell_session::ShellSession, Error, PreparedToolbox, TIMEOUT,
};
use std::{collections::BTreeMap, fmt, time::Duration};

/// Optional session settings. Present values are sent literally, including empty values.
/// No local environment is imported. All fields can contain sensitive data.
#[derive(Default)]
pub struct ShellSessionCreateOptions<'a> {
    pub cwd: Option<&'a str>,
    pub env: Option<&'a BTreeMap<String, String>>,
    pub shell: Option<&'a str>,
    pub login: Option<bool>,
    pub name: Option<&'a str>,
    pub tag: Option<&'a str>,
}

impl fmt::Debug for ShellSessionCreateOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShellSessionCreateOptions([REDACTED])")
    }
}

#[derive(serde::Serialize)]
struct CreateBody<'a> {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<&'a BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shell: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tag: Option<&'a str>,
}

impl PreparedToolbox {
    /// Submit one session creation request using this prepared toolbox's bearer.
    ///
    /// This is an acknowledgement, not a readiness, persistence or shell behavior
    /// guarantee; even a terminal acknowledgement returns a handle. The handle borrows
    /// this toolbox and its ID is sensitive. No existence check, wait, retry, automatic
    /// deletion or cleanup occurs. Live authorization and server behavior are unverified.
    /// An error, timeout or cancellation may occur after remote work begins and costs
    /// may continue; do not blindly replay. The 60-second HTTP deadline includes the
    /// body, not remote work. Inputs are serialized before the 65,536-byte cap is
    /// checked, so serialization itself can allocate proportionally to input size.
    pub async fn request_shell_session_create(
        &self,
        options: ShellSessionCreateOptions<'_>,
    ) -> Result<ShellSession<'_>, Error> {
        self.request_shell_session_create_inner(options, TIMEOUT)
            .await
    }

    pub(crate) async fn request_shell_session_create_inner(
        &self,
        options: ShellSessionCreateOptions<'_>,
        timeout: Duration,
    ) -> Result<ShellSession<'_>, Error> {
        if let Some(tag) = options.tag {
            if tag.is_empty()
                || tag.len() > 128
                || matches!(tag, "." | "..")
                || !tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(Error::InvalidConfig);
            }
        }
        let body = CreateBody {
            kind: "session",
            cwd: options.cwd,
            env: options.env,
            shell: options.shell,
            login: options.login,
            name: options.name,
            tag: options.tag,
        };
        let body = serde_json::to_vec(&body).map_err(|_| Error::InvalidConfig)?;
        if body.len() > 65_536 {
            return Err(Error::InvalidConfig);
        }
        let accepted = self.submit_process_launch(body, "session", timeout).await?;
        let id = accepted.process_id();
        validate_process_id(id).map_err(|_| Error::InvalidResponse)?;
        Ok(ShellSession {
            toolbox: self,
            id: id.to_owned(),
        })
    }
}
