//! Conditional replacement of sandbox secret attachments, not secret values.
use crate::{
    encode_sandbox_id, network_error, sandbox_network_policy_update::if_match_header,
    validate_sandbox_id, DaytonaClient, Error, SandboxSecretsInfo,
};
use serde::Serialize;
use std::io::{self, Write};

const REQUEST_LIMIT: usize = 65_536;

#[derive(Serialize)]
struct SecretAttachments<'a> {
    secrets: &'a [String],
}

struct CappedWriter {
    bytes: Vec<u8>,
    exceeded: bool,
}

impl Write for CappedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > REQUEST_LIMIT.saturating_sub(self.bytes.len()) {
            self.exceeded = true;
            return Err(io::Error::other("request body limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn request_body(secrets: &[String]) -> Result<Vec<u8>, Error> {
    let mut writer = CappedWriter {
        bytes: Vec::new(),
        exceeded: false,
    };
    if serde_json::to_writer(&mut writer, &SecretAttachments { secrets }).is_err() {
        return Err(if writer.exceeded {
            Error::ResponseTooLarge
        } else {
            Error::InvalidConfig
        });
    }
    Ok(writer.bytes)
}

impl DaytonaClient {
    /// Conditionally replace all attached secret names with one platform PUT.
    /// An empty list requests detachment of all names. This does not read or
    /// change secret values, wait for application, or establish convergence.
    /// Error, timeout, or cancellation after transmission can follow a remote
    /// change; no rollback or safe blind replay is implied. No retry or readback
    /// is performed. The compact encoded request is limited to 65,536 bytes.
    pub async fn replace_sandbox_secrets(
        &self,
        sandbox_id: &str,
        secrets: &[String],
        if_match: &str,
    ) -> Result<SandboxSecretsInfo, Error> {
        validate_sandbox_id(sandbox_id)?;
        let if_match = if_match_header(if_match)?;
        let body = request_body(secrets)?;
        let url = format!(
            "{}/sandboxes/{}/secrets",
            self.base,
            encode_sandbox_id(sandbox_id)
        );
        let response = self
            .platform_json_request(reqwest::Method::PUT, url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::IF_MATCH, if_match)
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        self.decode_sandbox_secrets(response).await
    }
}

#[cfg(test)]
#[path = "sandbox_secret_attachments_replace_tests.rs"]
mod tests;
