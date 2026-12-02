//! One charge-capable reservation creation with an explicit caller-owned key.

use crate::{
    mac_reservations::parse_summary, network_error, sandbox_capture_support::encode_capture_json,
    DaytonaClient, Error, MacReservationSummary,
};
use reqwest::header::{HeaderValue, CONTENT_TYPE};
use serde::Serialize;
use std::fmt;

/// Inputs for a single reservation creation. Retain the key and body for the
/// intended operation; this client cannot guarantee safe replay or deduplication.
pub struct CreateMacReservationOptions<'a> {
    pub region: &'a str,
    pub model: Option<&'a str>,
    pub auto_renew: Option<bool>,
    pub idempotency_key: &'a str,
}

impl fmt::Debug for CreateMacReservationOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CreateMacReservationOptions([REDACTED])")
    }
}

#[derive(Serialize)]
struct CreateBody<'a> {
    region_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_renew: Option<bool>,
}

impl DaytonaClient {
    /// Submit one charge-capable creation and return its partial same-response projection.
    ///
    /// Unlike Python, an explicit retained idempotency key is mandatory; no UUID
    /// is generated. Region and model are sent exactly, even when blank. Errors,
    /// timeouts, or cancellation can follow acceptance and incur charges; no retry,
    /// follow-up, wait, reconciliation, rollback, or refund is performed. Success
    /// does not validate billing, availability, authorization, or remote state.
    /// Accessors on the partial summary disclose potentially sensitive data.
    pub async fn create_mac_reservation(
        &self,
        options: CreateMacReservationOptions<'_>,
    ) -> Result<MacReservationSummary, Error> {
        let key = options.idempotency_key.as_bytes();
        if key.is_empty()
            || key.first() == Some(&b' ')
            || key.last() == Some(&b' ')
            || !key.iter().all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(Error::InvalidIdempotencyKey);
        }
        let mut key = HeaderValue::from_bytes(key).map_err(|_| Error::InvalidIdempotencyKey)?;
        key.set_sensitive(true);
        let body = encode_capture_json(&CreateBody {
            region_id: options.region,
            model: options.model,
            auto_renew: options.auto_renew,
        })?;
        let response = self
            .platform_json_request(reqwest::Method::POST, format!("{}/reservations", self.base))
            .header(CONTENT_TYPE, "application/json")
            .header("Idempotency-Key", key)
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        parse_summary(self.decode_mac_reservation_json(response).await?)
    }
}

#[cfg(test)]
#[path = "mac_reservation_create_tests.rs"]
mod tests;
