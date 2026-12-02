//! One bounded filtered search page, projected as wire details rather than handles.
//! Results may be stale or incomplete; no iteration, fallback or follow-up is performed.

use crate::{
    network_error, parse_detail, sandbox_search_label_bounds::labels_query_value, DaytonaClient,
    Error, SandboxDetail, SandboxSearchResourceBounds, SandboxSearchSelectors,
    SandboxSearchTimestampBounds,
};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};

/// Optional combined filters for one search page. Caller-sized inputs may cause
/// proportional URL allocations; no local total URL cap is imposed. Float text
/// may differ from Python, and Python datetime conversion is not supported.
#[derive(Clone, Default)]
pub struct SandboxSearchBounds<'a> {
    pub labels: Option<&'a BTreeMap<String, String>>,
    pub resources: SandboxSearchResourceBounds,
    pub timestamps: SandboxSearchTimestampBounds<'a>,
}
impl fmt::Debug for SandboxSearchBounds<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxSearchBounds([REDACTED])")
    }
}

// The same short-circuit path is observable with test closures, without global state.
fn validate_search<L>(
    limit: impl FnOnce() -> Result<(), Error>,
    selectors: impl FnOnce() -> Result<(), Error>,
    labels: impl FnOnce() -> Result<L, Error>,
    resources: impl FnOnce() -> Result<(), Error>,
    timestamps: impl FnOnce() -> Result<(), Error>,
) -> Result<L, Error> {
    limit()?;
    selectors()?;
    let labels = labels()?;
    resources()?;
    timestamps()?;
    Ok(labels)
}

/// Selected text and spot filters. Values are sent verbatim, including empty strings.
#[derive(Clone, Default)]
pub struct SearchSandboxesOptions<'a> {
    pub q: Option<&'a str>,
    pub name_prefix: Option<&'a str>,
    pub id_prefix: Option<&'a str>,
    pub image_ref: Option<&'a str>,
    pub image_ref_prefix: Option<&'a str>,
    pub forked_from: Option<&'a str>,
    pub cursor: Option<&'a str>,
    pub spot: Option<bool>,
    pub limit: Option<u16>,
}
impl fmt::Debug for SearchSandboxesOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SearchSandboxesOptions([REDACTED])")
    }
}

/// A single server response. Accessors explicitly expose potentially sensitive data.
pub struct SandboxSearchPage {
    items: Vec<SandboxDetail>,
    next_cursor: Option<String>,
    total: i64,
    total_relation: String,
}
impl fmt::Debug for SandboxSearchPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxSearchPage([REDACTED])")
    }
}
/// Meaning of the server's raw total relation, with future values preserved separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxSearchTotalRelation {
    Exact,
    AtLeast,
    Unknown,
}
impl SandboxSearchPage {
    pub fn expose_items(&self) -> &[SandboxDetail] {
        &self.items
    }
    pub fn expose_next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
    pub fn total(&self) -> i64 {
        self.total
    }
    pub fn expose_raw_total_relation(&self) -> &str {
        &self.total_relation
    }
    pub fn total_relation(&self) -> SandboxSearchTotalRelation {
        match self.total_relation.as_str() {
            "eq" => SandboxSearchTotalRelation::Exact,
            "gte" => SandboxSearchTotalRelation::AtLeast,
            _ => SandboxSearchTotalRelation::Unknown,
        }
    }
}
impl DaytonaClient {
    /// Send exactly one filtered search. No handles, freshness or completeness are implied.
    pub async fn search_sandboxes(
        &self,
        options: SearchSandboxesOptions<'_>,
    ) -> Result<SandboxSearchPage, Error> {
        self.search_sandboxes_inner(options, SandboxSearchSelectors::default())
            .await
    }
    pub(crate) async fn search_sandboxes_inner(
        &self,
        options: SearchSandboxesOptions<'_>,
        selectors: SandboxSearchSelectors<'_>,
    ) -> Result<SandboxSearchPage, Error> {
        self.search_sandboxes_with_bounds(options, selectors, SandboxSearchBounds::default())
            .await
    }

    /// Send one filtered page with typed bounds; no fallback or cursor following.
    /// Results are wire details, not Python handles, and may be stale or incomplete.
    pub async fn search_sandboxes_with_bounds(
        &self,
        options: SearchSandboxesOptions<'_>,
        selectors: SandboxSearchSelectors<'_>,
        bounds: SandboxSearchBounds<'_>,
    ) -> Result<SandboxSearchPage, Error> {
        let route = search_route(options, selectors, bounds)?;
        let url = format!("{}{route}", self.base);
        let response = self
            .platform_json_request(reqwest::Method::GET, url)
            .send()
            .await
            .map_err(network_error)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let value = self.decode_sandbox_name_json(response).await?;
        project_page(value)
    }
}
#[cfg(test)]
thread_local! {
    pub(crate) static SEARCH_VALIDATION_TRACE: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn trace_validation(stage: &'static str) {
    SEARCH_VALIDATION_TRACE.with(|trace| trace.borrow_mut().push(stage));
}

pub(crate) fn search_route(
    options: SearchSandboxesOptions<'_>,
    selectors: SandboxSearchSelectors<'_>,
    bounds: SandboxSearchBounds<'_>,
) -> Result<String, Error> {
    let labels = validate_search(
        || {
            #[cfg(test)]
            trace_validation("limit");
            if options
                .limit
                .is_some_and(|limit| !(1..=200).contains(&limit))
            {
                Err(Error::InvalidSearchLimit)
            } else {
                Ok(())
            }
        },
        || {
            #[cfg(test)]
            trace_validation("selectors");
            selectors.validate()
        },
        || {
            #[cfg(test)]
            trace_validation("labels");
            labels_query_value(bounds.labels)
        },
        || {
            #[cfg(test)]
            trace_validation("resources");
            bounds.resources.validate()
        },
        || {
            #[cfg(test)]
            trace_validation("timestamps");
            bounds.timestamps.validate()
        },
    )?;
    let mut url = String::from("/sandboxes/search");
    let mut first = true;
    let mut add = |key: &str, value: &str| {
        url.push(if first { '?' } else { '&' });
        first = false;
        url.push_str(key);
        url.push('=');
        form_encode_into(&mut url, value);
    };
    if let Some(v) = options.q {
        add("q", v);
    }
    if let Some(v) = selectors.status_value() {
        add("status", &v);
    }
    if let Some(v) = selectors.class_value() {
        add("class", &v);
    }
    if let Some(v) = selectors.region_value() {
        add("region_ids", &v);
    }
    if let Some(v) = options.image_ref {
        add("image_ref", v);
    }
    if let Some(v) = options.image_ref_prefix {
        add("image_ref_prefix", v);
    }
    if let Some(v) = labels.as_deref() {
        add("labels", v);
    }
    if let Some(v) = options.spot {
        add("spot", if v { "true" } else { "false" });
    }
    if let Some(v) = options.forked_from {
        add("forked_from", v);
    }
    bounds.resources.for_each_query(&mut add);
    bounds.timestamps.for_each_query(&mut add);
    if let Some(v) = selectors.sort_value() {
        add("sort", v);
    }
    if let Some(v) = selectors.order_value() {
        add("order", v);
    }
    if let Some(v) = options.name_prefix {
        add("name_prefix", v);
    }
    if let Some(v) = options.id_prefix {
        add("id_prefix", v);
    }
    if let Some(v) = options.cursor {
        add("cursor", v);
    }
    if let Some(v) = options.limit {
        add("limit", &v.to_string());
    }
    Ok(url)
}
fn form_encode_into(output: &mut String, value: &str) {
    use std::fmt::Write;
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            output.push(b as char);
        } else if b == b' ' {
            output.push('+');
        } else {
            let _ = write!(output, "%{b:02X}");
        }
    }
}
pub(crate) fn project_page(value: Value) -> Result<SandboxSearchPage, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(items)) = object.remove("sandboxes") else {
        return Err(Error::InvalidResponse);
    };
    if items.len() > 200 {
        return Err(Error::ResponseTooLarge);
    }
    let total = object
        .remove("total")
        .and_then(|v| v.as_i64())
        .filter(|v| *v >= 0)
        .ok_or(Error::InvalidResponse)?;
    let Some(Value::String(total_relation)) = object.remove("total_relation") else {
        return Err(Error::InvalidResponse);
    };
    let next_cursor = match object.remove("next_cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(v)) => Some(v),
        _ => return Err(Error::InvalidResponse),
    };
    let items = items
        .into_iter()
        .map(parse_detail)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SandboxSearchPage {
        items,
        next_cursor,
        total,
        total_relation,
    })
}

#[cfg(test)]
#[path = "sandbox_filtered_search_tests.rs"]
mod tests;
