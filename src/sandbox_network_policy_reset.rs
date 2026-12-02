//! Conditional reset to the server default, which may open network access.
use crate::{
    encode_sandbox_id, network_error, sandbox_network_policy_update::if_match_header,
    validate_sandbox_id, DaytonaClient, Error, SandboxNetworkPolicyInfo,
};

impl DaytonaClient {
    /// Request a conditional reset to the server's default network policy.
    ///
    /// The default may allow open network access. The returned desired and
    /// applied values do not establish enforcement or convergence. Errors,
    /// timeouts or cancellation after send may follow a remote change. This
    /// operation does not retry, resolve conflicts, refresh or read back.
    pub async fn reset_sandbox_network_policy(
        &self,
        sandbox_id: &str,
        if_match: &str,
    ) -> Result<SandboxNetworkPolicyInfo, Error> {
        validate_sandbox_id(sandbox_id)?;
        let if_match = if_match_header(if_match)?;
        let url = format!(
            "{}/sandboxes/{}/network-policy",
            self.base,
            encode_sandbox_id(sandbox_id)
        );
        let response = self
            .platform_json_request(reqwest::Method::PUT, url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::IF_MATCH, if_match)
            .body("null")
            .send()
            .await
            .map_err(network_error)?;
        self.decode_sandbox_network_policy(response).await
    }
}

#[cfg(test)]
#[path = "sandbox_network_policy_reset_tests.rs"]
mod tests;
