use crate::{
    interpreter_context::{parse_interpreter_identity, InterpreterContext},
    interpreter_context_wire::decode_interpreter_json,
    network_error,
    process::validate_process_id,
    Error, PreparedToolbox, TIMEOUT,
};
use std::{collections::BTreeMap, fmt, time::Duration};

/// Optional literal context settings. No local environment is imported.
/// All fields may contain sensitive data.
#[derive(Default)]
pub struct InterpreterContextCreateOptions<'a> {
    pub context_id: Option<&'a str>,
    pub cwd: Option<&'a str>,
    pub env: Option<&'a BTreeMap<String, String>>,
}

impl fmt::Debug for InterpreterContextCreateOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InterpreterContextCreateOptions([REDACTED])")
    }
}

#[derive(serde::Serialize)]
struct CreateBody<'a> {
    kernel: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<&'a BTreeMap<String, String>>,
}

impl PreparedToolbox {
    /// Submit one interpreter context creation request using the prepared bearer.
    ///
    /// The returned handle borrows this toolbox and contains sensitive identity. A
    /// successful acknowledgement does not establish readiness or health. Rust
    /// rejects unusable IDs and empty or `shell` languages locally, bounds the
    /// serialized body, and requires the returned kernel to match exactly; these
    /// are deliberate restrictions relative to Python. Unknown languages are sent
    /// to the server. Serialization can allocate before the 65,536-byte cap check.
    /// No wait, retry, readback, rollback or automatic cleanup is performed. An
    /// error, timeout or cancellation can follow remote effects; do not blindly
    /// replay. Authorization and kernel behavior have not been verified live.
    pub async fn request_interpreter_context_create(
        &self,
        language: &str,
        options: InterpreterContextCreateOptions<'_>,
    ) -> Result<InterpreterContext<'_>, Error> {
        self.request_interpreter_context_create_inner(language, options, TIMEOUT)
            .await
    }

    pub(crate) async fn request_interpreter_context_create_inner(
        &self,
        language: &str,
        options: InterpreterContextCreateOptions<'_>,
        timeout: Duration,
    ) -> Result<InterpreterContext<'_>, Error> {
        if let Some(id) = options.context_id {
            validate_process_id(id)?;
        }
        if language.is_empty() || language == "shell" {
            return Err(Error::InvalidConfig);
        }
        let body = serde_json::to_vec(&CreateBody {
            kernel: language,
            id: options.context_id,
            cwd: options.cwd,
            env: options.env,
        })
        .map_err(|_| Error::InvalidConfig)?;
        if body.len() > 65_536 {
            return Err(Error::InvalidConfig);
        }
        let response = self
            .interpreter_request(reqwest::Method::POST, "/sessions", timeout)?
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        let (id, kernel) = parse_interpreter_identity(decode_interpreter_json(response).await?)?;
        if kernel != language {
            return Err(Error::InvalidResponse);
        }
        self.connect_interpreter_context(&id, language)
            .map_err(|_| Error::InvalidResponse)
    }
}
