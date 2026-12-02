//! Bounded project-secret set, with optional non-atomic description preservation.
use crate::{
    encode_sandbox_id, network_error, python_strip, sandbox_capture_support::encode_capture_json,
    secret_metadata::parse_secret_metadata, DaytonaClient, Error, SecretMetadata,
};
use serde::Serialize;
use std::fmt;

/// Options for setting a secret. All inputs are borrowed and Debug is redacted.
pub struct SetSecretOptions<'a> {
    pub allowed_domains: &'a [String],
    pub description: Option<&'a str>,
    pub if_not_exists: bool,
}

impl fmt::Debug for SetSecretOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SetSecretOptions([REDACTED])")
    }
}

#[derive(Serialize)]
struct SetBody<'a> {
    value: &'a str,
    allowed_domains: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
}

impl DaytonaClient {
    /// Sets a project secret and returns only bounded, strictly validated metadata.
    ///
    /// Domains determine where the secret may be delivered; `*` permits any
    /// verified HTTPS host, potentially one controlled by a compromised sandbox.
    /// Domain validation and normalization are server responsibilities, not
    /// verified here. No value or domains are sent to a toolbox.
    ///
    /// When description is absent and this is not create-only, a preliminary
    /// GET preserves the stored description. This read and PUT are non-atomic;
    /// a concurrent writer can be overwritten. Rust continues on HTTP 404 only;
    /// Python catches a NotFoundError class that can depend on error code/source
    /// rather than status. Each request has its own 60-second request/body timeout.
    ///
    /// The entire compact encoded request is limited to 65,536 bytes, unlike
    /// the contract's separate 64 KiB value limit; even a 64 KiB value exceeds
    /// this Rust bound. Success, failure, timeout or drop does not prove remote
    /// outcome or erasure. No rollback, retry, replay, reconciliation, attachment
    /// changes, follow-up read, or live verification is performed.
    pub async fn set_secret(
        &self,
        name: &str,
        value: &str,
        options: SetSecretOptions<'_>,
    ) -> Result<SecretMetadata, Error> {
        if python_strip(name).is_empty() || name == "." || name == ".." {
            return Err(Error::InvalidConfig);
        }
        if value.is_empty() {
            return Err(Error::InvalidConfig);
        }
        if options.allowed_domains.is_empty() {
            return Err(Error::InvalidConfig);
        }
        let mut body = encode_capture_json(&SetBody {
            value,
            allowed_domains: options.allowed_domains,
            description: options.description,
        })?;
        if options.description.is_none() && !options.if_not_exists {
            match self.get_secret(name).await {
                Ok(metadata) => {
                    if let Some(description) = metadata.expose_description() {
                        body = encode_capture_json(&SetBody {
                            value,
                            allowed_domains: options.allowed_domains,
                            description: Some(description),
                        })?;
                    }
                }
                Err(Error::HttpStatus { status: 404 }) => {}
                Err(error) => return Err(error),
            }
        }
        let url = format!("{}/secrets/{}", self.base, encode_sandbox_id(name));
        let mut request = self
            .platform_json_request(reqwest::Method::PUT, url)
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        if options.if_not_exists {
            request = request.header(reqwest::header::IF_NONE_MATCH, "*");
        }
        let response = request.body(body).send().await.map_err(network_error)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        parse_secret_metadata(self.decode_resource_json(response).await?)
    }
}

#[cfg(test)]
#[path = "project_secret_set_tests.rs"]
mod tests;
