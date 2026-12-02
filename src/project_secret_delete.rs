//! Request-only project secret deletion; acknowledgement is not erasure.
use crate::{encode_sandbox_id, filesystem, network_error, python_strip, DaytonaClient, Error};

impl DaytonaClient {
    /// Requests deletion of a project secret by its exact name.
    ///
    /// This sends one bodyless DELETE without an attachment check, precondition,
    /// force flag, retry, refresh, or follow-up. Acknowledgement does not prove
    /// absence, erasure, authorization, or durability. Failure, timeout, or drop
    /// can follow a remote effect; local cancellation is not remote cancellation.
    /// No automatic replay, reconciliation, rollback, or attachment edit occurs.
    ///
    /// Unlike pinned Python v2, errors are sanitized, status precedes body
    /// processing, acknowledgements are bounded and strictly validate selected
    /// nonempty JSON, and no retry or credential refresh is attempted. Rust
    /// strings exclude nonstrings and lone surrogates.
    pub async fn request_secret_delete(&self, name: &str) -> Result<(), Error> {
        if python_strip(name).is_empty() || name == "." || name == ".." {
            return Err(Error::InvalidConfig);
        }
        let url = format!("{}/secrets/{}", self.base, encode_sandbox_id(name));
        let response = self
            .platform_json_request(reqwest::Method::DELETE, url)
            .send()
            .await
            .map_err(network_error)?;
        #[cfg(test)]
        {
            filesystem::consume_write_ack_observed(response, self.test_body_chunk_observer.as_ref())
                .await
        }
        #[cfg(not(test))]
        {
            filesystem::consume_write_ack(response).await
        }
    }
}

#[cfg(test)]
#[path = "project_secret_delete_tests.rs"]
mod tests;
