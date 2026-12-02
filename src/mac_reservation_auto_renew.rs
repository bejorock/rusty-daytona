//! One bounded Mac reservation auto-renew update, a partial Python v2 projection.
use crate::{
    encode_sandbox_id, mac_reservations::parse_summary, network_error, validate_sandbox_id,
    DaytonaClient, Error, MacReservationSummary,
};

impl DaytonaClient {
    /// Update auto-renew with one PATCH and return the same response's partial summary.
    ///
    /// Disabling does not cancel the current period; enabling may affect subsequent
    /// charges. Neither success nor a reported value establishes billing, availability,
    /// renewal, restoration, durability, or deployed permissions. Unlike Python's full
    /// reservation model this returns selected fields, with raw status and dates and
    /// strict bounded response validation. Accessors disclose sensitive information.
    ///
    /// Errors, timeouts and cancellation may follow server acceptance. There is no
    /// follow-up read, retry, wait, rollback, or replay; do not blindly replay.
    /// The boolean is statically typed, unlike Python's dynamic inputs:
    ///
    /// ```compile_fail
    /// # use rusty_daytona::DaytonaClient;
    /// # async fn example(client: &DaytonaClient) {
    /// client.update_mac_reservation_auto_renew("id", "true").await;
    /// # }
    /// ```
    pub async fn update_mac_reservation_auto_renew(
        &self,
        reservation_id: &str,
        auto_renew: bool,
    ) -> Result<MacReservationSummary, Error> {
        validate_sandbox_id(reservation_id)?;
        let url = format!(
            "{}/reservations/{}",
            self.base,
            encode_sandbox_id(reservation_id)
        );
        let body = if auto_renew {
            "{\"auto_renew\":true}"
        } else {
            "{\"auto_renew\":false}"
        };
        let response = self
            .platform_json_request(reqwest::Method::PATCH, url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        parse_summary(self.decode_mac_reservation_json(response).await?)
    }
}

#[cfg(test)]
#[path = "mac_reservation_auto_renew_tests.rs"]
mod tests;
