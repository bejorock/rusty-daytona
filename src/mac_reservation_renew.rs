//! Explicit, charge-capable renewal with a caller-owned idempotency key.
//! The returned reservation is a partial projection, not Python's full model.

use crate::{
    encode_sandbox_id, mac_reservations::parse_summary, network_error, validate_sandbox_id,
    DaytonaClient, Error, MacReservationSummary,
};
use reqwest::header::HeaderValue;

impl DaytonaClient {
    /// Submit one reservation renewal and return its partial summary.
    ///
    /// Renewal can charge. Retain and reuse the same key for the same intended
    /// renewal; this client cannot guarantee deduplication or safe replay,
    /// including after transport failures or key expiry. Errors, cancellation,
    /// timeouts and lost responses can follow server acceptance. There is no
    /// retry, follow-up GET, wait, rollback or reconciliation. Success does not
    /// establish the charge, availability, renewal date or restoration.
    ///
    /// Unlike Python's optional key, a caller-supplied key is mandatory and no
    /// UUID is generated. The summary exposes selected raw fields only; it is not
    /// the complete Python model. Accessors disclose potentially sensitive data.
    pub async fn renew_mac_reservation(
        &self,
        reservation_id: &str,
        idempotency_key: &str,
    ) -> Result<MacReservationSummary, Error> {
        validate_sandbox_id(reservation_id)?;
        let key = idempotency_key.as_bytes();
        if key.is_empty()
            || key.first() == Some(&b' ')
            || key.last() == Some(&b' ')
            || !key.iter().all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(Error::InvalidIdempotencyKey);
        }
        let mut key = HeaderValue::from_bytes(key).map_err(|_| Error::InvalidIdempotencyKey)?;
        key.set_sensitive(true);
        let url = format!(
            "{}/reservations/{}/renew",
            self.base,
            encode_sandbox_id(reservation_id)
        );
        let response = self
            .platform_json_request(reqwest::Method::POST, url)
            .header("Idempotency-Key", key)
            .send()
            .await
            .map_err(network_error)?;
        parse_summary(self.decode_mac_reservation_json(response).await?)
    }
}

#[cfg(test)]
#[path = "mac_reservation_renew_tests.rs"]
mod tests;
