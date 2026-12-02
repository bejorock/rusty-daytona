//! Conditional full network-policy replacement; no reset, retry or readback.
use crate::{
    encode_sandbox_id, network_error, validate_sandbox_id, DaytonaClient, Error,
    SandboxNetworkPolicyInfo,
};
use serde::Serialize;
use std::{
    fmt,
    io::{self, Write},
};

const POLICY_BODY_LIMIT: usize = 65_536;

/// Full replacement input. An empty object is allowed and may produce an open
/// policy; it is not a no-op. Whole-body null/reset is not supported.
/// The encoded body is limited to 65,536 bytes, a stricter limit than Python.
#[derive(Clone, Default, PartialEq, Eq, Serialize)]
pub struct SandboxNetworkPolicyInput {
    /// Omit when None.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_all: Option<bool>,
    /// Omit when None; an empty list is sent unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_cidrs: Option<Vec<String>>,
    /// None omits; Some(None) sends null; Some(Some(list)) sends the list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_domains: Option<Option<Vec<String>>>,
}
impl fmt::Debug for SandboxNetworkPolicyInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxNetworkPolicyInput([REDACTED])")
    }
}

pub(crate) fn if_match_header(value: &str) -> Result<reqwest::header::HeaderValue, Error> {
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.first() == Some(&b' ')
        || bytes.last() == Some(&b' ')
        || !bytes.iter().all(|b| (0x20..=0x7e).contains(b))
    {
        return Err(Error::InvalidConfig);
    }
    let mut header =
        reqwest::header::HeaderValue::from_bytes(bytes).map_err(|_| Error::InvalidConfig)?;
    header.set_sensitive(true);
    Ok(header)
}

struct CappedWriter {
    bytes: Vec<u8>,
    exceeded: bool,
}
impl Write for CappedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > POLICY_BODY_LIMIT.saturating_sub(self.bytes.len()) {
            self.exceeded = true;
            return Err(io::Error::other("policy body limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub(crate) fn validate_policy_input(input: &SandboxNetworkPolicyInput) -> Result<(), Error> {
    let domains = matches!(input.allow_domains, Some(Some(_)));
    if domains && input.block_all == Some(false) {
        return Err(Error::InvalidConfig);
    }
    if input.allow_cidrs.as_ref().is_some_and(|c| !c.is_empty())
        && input.block_all != Some(true)
        && !domains
    {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}

fn policy_body(input: &SandboxNetworkPolicyInput) -> Result<Vec<u8>, Error> {
    validate_policy_input(input)?;
    let mut writer = CappedWriter {
        bytes: Vec::new(),
        exceeded: false,
    };
    if serde_json::to_writer(&mut writer, input).is_err() {
        return Err(if writer.exceeded {
            Error::ResponseTooLarge
        } else {
            Error::InvalidConfig
        });
    }
    Ok(writer.bytes)
}
impl DaytonaClient {
    /// Conditionally replace the entire policy with one platform PUT. The
    /// response separates desired and applied state and is not proof of
    /// enforcement or convergence. After send, cancellation, timeout, or any
    /// error can follow a remote change; no rollback or blind replay is safe to
    /// infer. This method does not retry, refetch, reset or read back.
    pub async fn update_sandbox_network_policy(
        &self,
        sandbox_id: &str,
        network_policy: SandboxNetworkPolicyInput,
        if_match: &str,
    ) -> Result<SandboxNetworkPolicyInfo, Error> {
        validate_sandbox_id(sandbox_id)?;
        let if_match = if_match_header(if_match)?;
        let body = policy_body(&network_policy)?;
        let url = format!(
            "{}/sandboxes/{}/network-policy",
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
        self.decode_sandbox_network_policy(response).await
    }
}

#[cfg(test)]
#[path = "sandbox_network_policy_update_tests.rs"]
mod tests;
