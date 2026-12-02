//! Charge-capable bulk Mac reservation submission, returning a partial projection.

use crate::{
    mac_reservations::parse_summary, network_error, sandbox_capture_support::encode_capture_json,
    DaytonaClient, Error, MacReservationSummary,
};
use reqwest::header::{HeaderValue, CONTENT_TYPE};
use serde::Serialize;
use serde_json::{Map, Value};
use std::fmt;

/// Explicit bulk parameters. The caller must retain the idempotency key.
pub struct CreateMacReservationsBulkOptions<'a> {
    pub region: &'a str,
    pub count: u16,
    pub min_count: Option<u16>,
    pub model: Option<&'a str>,
    pub auto_renew: Option<bool>,
    pub idempotency_key: &'a str,
}
impl fmt::Debug for CreateMacReservationsBulkOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CreateMacReservationsBulkOptions([REDACTED])")
    }
}

/// Selected response fields only; accessors reveal potentially sensitive data.
pub struct MacReservationBatch {
    requested: i32,
    reserved: i32,
    reservations: Vec<MacReservationSummary>,
}
impl fmt::Debug for MacReservationBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacReservationBatch([REDACTED])")
    }
}
impl MacReservationBatch {
    pub fn requested(&self) -> i32 {
        self.requested
    }
    pub fn reserved(&self) -> i32 {
        self.reserved
    }
    pub fn expose_reservations(&self) -> &[MacReservationSummary] {
        &self.reservations
    }
}

#[derive(Serialize)]
struct Body<'a> {
    region_id: &'a str,
    count: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_count: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_renew: Option<bool>,
}

fn count(object: &mut Map<String, Value>, name: &str) -> Result<i32, Error> {
    object
        .remove(name)
        .and_then(|v| v.as_i64())
        .and_then(|n| i32::try_from(n).ok())
        .ok_or(Error::InvalidResponse)
}
fn parse_batch(value: Value) -> Result<MacReservationBatch, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let requested = count(&mut object, "requested")?;
    let reserved = count(&mut object, "reserved")?;
    let Some(Value::Array(items)) = object.remove("reservations") else {
        return Err(Error::InvalidResponse);
    };
    if items.len() > 100 {
        return Err(Error::ResponseTooLarge);
    }
    let reservations = items
        .into_iter()
        .map(parse_summary)
        .collect::<Result<_, _>>()?;
    Ok(MacReservationBatch {
        requested,
        reserved,
        reservations,
    })
}

impl DaytonaClient {
    /// Submit one charge-capable bulk reservation request, without follow-up.
    ///
    /// Retain the key for the intended operation. Unlike Python, this method
    /// never generates one. Server acceptance, charges or other effects may
    /// precede timeout, cancellation or an invalid response. No retry, wait,
    /// reconciliation, refund or rollback is performed. Reported reserved can
    /// include failed charges; this partial projection is not billing validation.
    /// No live deduplication, authorization or availability is guaranteed.
    pub async fn create_mac_reservations_bulk(
        &self,
        options: CreateMacReservationsBulkOptions<'_>,
    ) -> Result<MacReservationBatch, Error> {
        if !(1..=100).contains(&options.count) {
            return Err(Error::InvalidConfig);
        }
        if options
            .min_count
            .is_some_and(|n| n == 0 || n > options.count)
        {
            return Err(Error::InvalidConfig);
        }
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
        let body = encode_capture_json(&Body {
            region_id: options.region,
            count: options.count,
            min_count: options.min_count,
            model: options.model,
            auto_renew: options.auto_renew,
        })?;
        let response = self
            .platform_json_request(
                reqwest::Method::POST,
                format!("{}/reservations/bulk", self.base),
            )
            .header(CONTENT_TYPE, "application/json")
            .header("Idempotency-Key", key)
            .body(body)
            .send()
            .await
            .map_err(network_error)?;
        parse_batch(self.decode_mac_reservation_batch_json(response).await?)
    }
}

#[cfg(test)]
#[path = "mac_reservation_create_bulk_tests.rs"]
mod tests;
