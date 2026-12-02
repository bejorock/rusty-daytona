//! One bounded Mac reservation page, based on official Python v2 at
//! 7559e8fccd41458acce94f3f6c04b318a8c12511, `services.py:915-925,1005-1040`.
//! This is a partial wire projection, not a Python model: raw status/origin and
//! dates are retained, nested resources are ignored, and strict bounded transport
//! and signed integer limits differ. No pagination, booking, or mutation is done.
//! A read does not establish authorization, availability, or completeness.

use crate::{encode_sandbox_id, take_int, take_string, DaytonaClient, Error};
use serde_json::{Map, Value};
use std::fmt;

/// Pagination for one request. An explicitly empty cursor is sent.
#[derive(Default)]
pub struct ListMacReservationsOptions<'a> {
    pub cursor: Option<&'a str>,
    pub limit: Option<u16>,
}
impl fmt::Debug for ListMacReservationsOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListMacReservationsOptions([REDACTED])")
    }
}

/// A single partial page; accessors deliberately disclose potentially sensitive data.
pub struct MacReservationPage {
    items: Vec<MacReservationSummary>,
    next_cursor: Option<String>,
}
impl fmt::Debug for MacReservationPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacReservationPage([REDACTED])")
    }
}
impl MacReservationPage {
    pub(crate) fn into_parts(self) -> (Vec<MacReservationSummary>, Option<String>) {
        (self.items, self.next_cursor)
    }
    pub fn expose_items(&self) -> &[MacReservationSummary] {
        &self.items
    }
    pub fn expose_next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
}

/// Selected fields only, not the complete generated Python reservation model.
pub struct MacReservationSummary {
    id: String,
    org_id: String,
    project_id: String,
    region_id: String,
    status: String,
    origin: String,
    created_at: String,
    period_n: i64,
    period_seconds: i64,
    slots_used: i64,
    renewal_pending: bool,
    auto_renew: bool,
    model: Option<String>,
    period_end: Option<String>,
}
impl fmt::Debug for MacReservationSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacReservationSummary([REDACTED])")
    }
}
impl MacReservationSummary {
    pub fn expose_id(&self) -> &str {
        &self.id
    }
    pub fn expose_org_id(&self) -> &str {
        &self.org_id
    }
    pub fn expose_project_id(&self) -> &str {
        &self.project_id
    }
    pub fn expose_region_id(&self) -> &str {
        &self.region_id
    }
    pub fn expose_status(&self) -> &str {
        &self.status
    }
    pub fn expose_origin(&self) -> &str {
        &self.origin
    }
    pub fn expose_created_at(&self) -> &str {
        &self.created_at
    }
    pub fn period_n(&self) -> i64 {
        self.period_n
    }
    pub fn period_seconds(&self) -> i64 {
        self.period_seconds
    }
    pub fn slots_used(&self) -> i64 {
        self.slots_used
    }
    pub fn renewal_pending(&self) -> bool {
        self.renewal_pending
    }
    pub fn auto_renew(&self) -> bool {
        self.auto_renew
    }
    pub fn expose_model(&self) -> Option<&str> {
        self.model.as_deref()
    }
    pub fn expose_period_end(&self) -> Option<&str> {
        self.period_end.as_deref()
    }
}

impl DaytonaClient {
    /// Fetches exactly one page without following cursors or making mutations.
    pub async fn list_mac_reservations(
        &self,
        options: ListMacReservationsOptions<'_>,
    ) -> Result<MacReservationPage, Error> {
        let url = format!("{}{}", self.base, list_route(options)?);
        parse_page(self.read_mac_resource_json(url, false).await?)
    }
}

pub(crate) fn list_route(options: ListMacReservationsOptions<'_>) -> Result<String, Error> {
    if options.limit.is_some_and(|n| !(1..=200).contains(&n)) {
        return Err(Error::InvalidListLimit);
    }
    let mut url = String::from("/reservations");
    let mut separator = '?';
    let mut add = |key: &str, value: &str| {
        url.push(separator);
        separator = '&';
        url.push_str(key);
        url.push('=');
        url.push_str(&encode_sandbox_id(value).replace("%20", "+"));
    };
    if let Some(cursor) = options.cursor {
        add("cursor", cursor);
    }
    if let Some(limit) = options.limit {
        add("limit", &limit.to_string());
    }
    Ok(url)
}

pub(crate) fn parse_page(value: Value) -> Result<MacReservationPage, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(items)) = object.remove("reservations") else {
        return Err(Error::InvalidResponse);
    };
    if items.len() > 200 {
        return Err(Error::ResponseTooLarge);
    }
    let next_cursor = optional_string(&mut object, "next_cursor")?;
    let items = items
        .into_iter()
        .map(parse_summary)
        .collect::<Result<_, _>>()?;
    Ok(MacReservationPage { items, next_cursor })
}
fn optional_string(object: &mut Map<String, Value>, key: &str) -> Result<Option<String>, Error> {
    match object.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(Error::InvalidResponse),
    }
}
fn boolean(object: &mut Map<String, Value>, key: &str) -> Result<bool, Error> {
    match object.remove(key) {
        Some(Value::Bool(value)) => Ok(value),
        _ => Err(Error::InvalidResponse),
    }
}
pub(crate) fn parse_summary(value: Value) -> Result<MacReservationSummary, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    Ok(MacReservationSummary {
        id: take_string(&mut object, "id")?,
        org_id: take_string(&mut object, "org_id")?,
        project_id: take_string(&mut object, "project_id")?,
        region_id: take_string(&mut object, "region_id")?,
        status: take_string(&mut object, "status")?,
        origin: take_string(&mut object, "origin")?,
        created_at: take_string(&mut object, "created_at")?,
        period_n: take_int(&mut object, "period_n")?,
        period_seconds: take_int(&mut object, "period_seconds")?,
        slots_used: take_int(&mut object, "slots_used")?,
        renewal_pending: boolean(&mut object, "renewal_pending")?,
        auto_renew: boolean(&mut object, "auto_renew")?,
        model: optional_string(&mut object, "model")?,
        period_end: optional_string(&mut object, "period_end")?,
    })
}
