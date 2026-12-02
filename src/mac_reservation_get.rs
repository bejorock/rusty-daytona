//! Bounded reservation lookup. Pinned Python v2 `services.py:938-943` at
//! 7559e8fccd41458acce94f3f6c04b318a8c12511 sends the same single GET.
//! This is only a partial projection: unlike Python it retains raw state and
//! date text, ignores nested resources, limits integers to i64, and applies
//! strict bounded response handling. It is not full SDK parity.

use crate::{
    encode_sandbox_id, mac_reservations::parse_summary, python_strip, DaytonaClient, Error,
    MacReservationSummary,
};

impl DaytonaClient {
    /// Read one reservation without booking, renewal, retries, or follow-up.
    ///
    /// Accessors on the returned partial summary disclose sensitive data. A
    /// successful read does not establish availability or operational state.
    /// Cancellation drops local work and does not prove remote processing stopped.
    pub async fn get_mac_reservation(
        &self,
        reservation_id: &str,
    ) -> Result<MacReservationSummary, Error> {
        let url = format!("{}{}", self.base, get_route(reservation_id)?);
        parse_summary(self.read_mac_reservation_json(url).await?)
    }
}

pub(crate) fn get_route(reservation_id: &str) -> Result<String, Error> {
    if python_strip(reservation_id).is_empty() || matches!(reservation_id, "." | "..") {
        return Err(Error::InvalidConfig);
    }
    Ok(format!(
        "/reservations/{}",
        encode_sandbox_id(reservation_id)
    ))
}
