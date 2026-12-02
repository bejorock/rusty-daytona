//! One explicit signed-preview issuance. Returned credentials are never used by the client.

use crate::{filesystem, network_error, preview_management, DaytonaClient, Error};
use serde::Serialize;
use serde_json::Value;
use std::fmt;

/// Opaque server-provided credentials and their original validated expiry text.
/// This is not proof of reachability, authenticity, access or lifetime.
pub struct SignedPreviewLink {
    url: String,
    token: String,
    expires_at: String,
}

impl fmt::Debug for SignedPreviewLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignedPreviewLink([REDACTED])")
    }
}

impl SignedPreviewLink {
    /// Deliberately reveal the sensitive, unvalidated URL; do not log it.
    pub fn expose_url(&self) -> &str {
        &self.url
    }

    /// Deliberately reveal the sensitive token; do not log it.
    pub fn expose_token(&self) -> &str {
        &self.token
    }

    /// Reveal the exact server-supplied expiry, not a lifetime guarantee.
    pub fn expose_expires_at(&self) -> &str {
        &self.expires_at
    }
}

#[derive(Serialize)]
struct SignedRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in_seconds: Option<i64>,
}

impl DaytonaClient {
    /// Issue one signed link, without exposure, retries, redirects or follow-up requests.
    ///
    /// `None` leaves the lifetime to the server; positive values have no client ceiling.
    /// Unlike Python's datetime coercion, expiry must have a valid explicit offset.
    /// The mutation may already have taken effect on error, timeout or cancellation;
    /// no rollback, authorization, revocation, or remote effect is guaranteed.
    pub async fn create_signed_preview_link(
        &self,
        sandbox_id: &str,
        port: u16,
        expires_in_seconds: Option<i64>,
    ) -> Result<SignedPreviewLink, Error> {
        let path = preview_management::preview_port_path(self, sandbox_id, port, false)?;
        if expires_in_seconds.is_some_and(|seconds| seconds <= 0) {
            return Err(Error::InvalidConfig);
        }
        let body = serde_json::to_vec(&SignedRequest { expires_in_seconds })
            .map_err(|_| Error::InvalidConfig)?;
        let response = self
            .platform_json_request(reqwest::Method::POST, format!("{path}/signed-preview-urls"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        let Value::Object(mut object) = preview_management::preview_json(self, response).await?
        else {
            return Err(Error::InvalidResponse);
        };
        let Some(Value::String(url)) = object.remove("url") else {
            return Err(Error::InvalidResponse);
        };
        let Some(Value::String(token)) = object.remove("token") else {
            return Err(Error::InvalidResponse);
        };
        let Some(Value::String(expires_at)) = object.remove("expires_at") else {
            return Err(Error::InvalidResponse);
        };
        if !filesystem::valid_file_timestamp(&expires_at) {
            return Err(Error::InvalidResponse);
        }
        Ok(SignedPreviewLink {
            url,
            token,
            expires_at,
        })
    }
}
