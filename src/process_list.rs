//! One bounded, unfiltered prepared-toolbox process listing.
use crate::{
    filesystem::valid_stat_json_type, network_error, safe_client, Error, JsonParser,
    PreparedToolbox, ProcessStartState, TIMEOUT,
};
use serde_json::Value;
use std::{fmt, time::Duration};

/// One ordered, bounded observation. It is not a completeness guarantee.
pub struct ProcessList {
    items: Vec<ProcessListEntry>,
}
impl ProcessList {
    /// Sensitive entries in server-provided order, including duplicates.
    pub fn expose_items(&self) -> &[ProcessListEntry] {
        &self.items
    }
}
impl fmt::Debug for ProcessList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessList")
            .field("count", &self.items.len())
            .finish()
    }
}
/// Reduced process projection, not a Python process handle or full DTO.
pub struct ProcessListEntry {
    id: String,
    kind: String,
    state: ProcessStartState,
}
impl ProcessListEntry {
    /// Sensitive identifier; do not log.
    pub fn expose_id(&self) -> &str {
        &self.id
    }
    /// Sensitive exact server kind; do not log.
    pub fn expose_kind(&self) -> &str {
        &self.kind
    }
    /// Known state, or `Unknown` for any other server string.
    pub fn state(&self) -> ProcessStartState {
        self.state
    }
}
impl fmt::Debug for ProcessListEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessListEntry")
            .field("id", &"[REDACTED]")
            .field("kind", &"[REDACTED]")
            .field("state", &self.state)
            .finish()
    }
}
fn project(value: Value) -> Result<ProcessList, Error> {
    let items = value
        .as_object()
        .and_then(|o| o.get("items"))
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)?;
    if items.len() > 256 {
        return Err(Error::ResponseTooLarge);
    }
    let items = items
        .iter()
        .map(|v| {
            let o = v.as_object().ok_or(Error::InvalidResponse)?;
            let id = o
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(Error::InvalidResponse)?;
            let kind = o
                .get("kind")
                .and_then(Value::as_str)
                .ok_or(Error::InvalidResponse)?;
            let state = match o
                .get("state")
                .and_then(Value::as_str)
                .ok_or(Error::InvalidResponse)?
            {
                "starting" => ProcessStartState::Starting,
                "provisioning" => ProcessStartState::Provisioning,
                "running" => ProcessStartState::Running,
                "terminal" => ProcessStartState::Terminal,
                _ => ProcessStartState::Unknown,
            };
            Ok(ProcessListEntry {
                id: id.to_owned(),
                kind: kind.to_owned(),
                state,
            })
        })
        .collect::<Result<_, Error>>()?;
    Ok(ProcessList { items })
}
impl PreparedToolbox {
    /// Request one unfiltered process list, with no paging or follow-up.
    ///
    /// IDs and kinds are sensitive. The endpoint must be trusted. This bounded
    /// projection omits most Python DTO fields and filters, does not establish
    /// completeness or live authorization, and maps unrecognized states to Unknown.
    /// No retry, redirect, refresh or local filtering occurs. Cancellation is local.
    pub async fn list_processes(&self) -> Result<ProcessList, Error> {
        self.list_processes_inner(TIMEOUT).await
    }
    pub(crate) async fn list_processes_inner(
        &self,
        timeout: Duration,
    ) -> Result<ProcessList, Error> {
        let mut response = safe_client(timeout)?
            .get(format!("{}/processes", self.endpoint))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json")
            .header("Accept-Encoding", "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
            .send()
            .await
            .map_err(network_error)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let mut types = response
            .headers()
            .get_all(reqwest::header::CONTENT_TYPE)
            .iter();
        if !types
            .next()
            .is_some_and(|v| valid_stat_json_type(v.as_bytes()))
            || types.next().is_some()
        {
            return Err(Error::InvalidResponse);
        }
        if !response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter()
            .all(|v| {
                v.to_str()
                    .is_ok_and(|s| s.trim().eq_ignore_ascii_case("identity"))
            })
        {
            return Err(Error::InvalidResponse);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            #[cfg(test)]
            crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|observer| {
                if let Some(sender) = observer.borrow_mut().take() {
                    let _ = sender.send(());
                }
            });
            if chunk.len() > 65_536usize.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        project(JsonParser::parse(&body)?)
    }
}
