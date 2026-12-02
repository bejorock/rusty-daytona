//! Bounded, one-shot toolbox port inspection.

use crate::{toolbox_read_json::read_toolbox_json, Error, JsonParser, PreparedToolbox, TIMEOUT};
use serde_json::Value;

fn project_ports(value: Value) -> Result<Vec<i32>, Error> {
    let ports = value
        .as_object()
        .and_then(|object| object.get("ports"))
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)?;
    if ports.len() > 256 {
        return Err(Error::ResponseTooLarge);
    }
    ports
        .iter()
        .map(|value| {
            value
                .as_i64()
                .and_then(|number| i32::try_from(number).ok())
                .ok_or(Error::InvalidResponse)
        })
        .collect()
}

fn project_in_use(value: Value) -> Result<bool, Error> {
    value
        .as_object()
        .and_then(|object| object.get("isInUse"))
        .and_then(Value::as_bool)
        .ok_or(Error::InvalidResponse)
}

impl PreparedToolbox {
    /// Fetch one bounded list of reported ports, preserving order and duplicates.
    ///
    /// This signed-i32 projection deliberately accepts negative values unlike the
    /// pinned Python generated model. The response is limited to 256 entries and
    /// 65,536 bytes and is strictly validated. It is not a completeness, freshness,
    /// listener-state or live authorization guarantee. Trust the prepared endpoint;
    /// no refresh, redirect, retry, scan or follow-up is performed. Dropping the
    /// future cancels local work only.
    pub async fn list_ports(&self) -> Result<Vec<i32>, Error> {
        let value = read_toolbox_json(self, "/port", TIMEOUT, |body| {
            JsonParser::parse_port_inspection(body)
        })
        .await?;
        project_ports(value)
    }

    /// Ask the prepared toolbox whether a port is in use, with no local connection.
    ///
    /// Zero is rejected before I/O. Other `u16` values are sent unchanged; a
    /// server's 400 or 403 is an error, not `false`. The endpoint must be trusted;
    /// no discovery, redirect, refresh, retry, scan or follow-up occurs. This is a
    /// single observation, not a guarantee of live state or authorization.
    pub async fn is_port_in_use(&self, port: u16) -> Result<bool, Error> {
        if port == 0 {
            return Err(Error::InvalidConfig);
        }
        let route = format!("/port/{port}/in-use");
        let value =
            read_toolbox_json(self, &route, TIMEOUT, |body| JsonParser::parse(body)).await?;
        project_in_use(value)
    }
}

#[cfg(test)]
#[path = "port_inspection_tests.rs"]
mod tests;
