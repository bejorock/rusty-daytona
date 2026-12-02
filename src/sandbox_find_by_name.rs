//! Bounded sandbox name search. This returns wire details, not Python handles.
//! Search may be stale, incomplete, or unordered; no server behavior is guaranteed.

use crate::{
    before_deadline, network_error, parse_detail, python_strip, DaytonaClient, Error, SandboxDetail,
};
use serde_json::Value;
use std::{collections::HashSet, fmt, time::Duration};

/// Ordered wire details, possibly incomplete. The explicit accessor exposes sensitive data.
pub struct SandboxNameMatches {
    items: Vec<SandboxDetail>,
}
impl fmt::Debug for SandboxNameMatches {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxNameMatches([REDACTED])")
    }
}
impl SandboxNameMatches {
    /// Returns sensitive server-supplied details, in server order including duplicates.
    pub fn expose_items(&self) -> &[SandboxDetail] {
        &self.items
    }
}

#[derive(Clone, Copy)]
enum SearchPoint {
    Projection,
    Page,
}
type Observer<'a> = Option<&'a (dyn Fn(SearchPoint) + Send + Sync)>;

impl DaytonaClient {
    /// Search by name with a fixed 60-second aggregate budget and at most 16 pages.
    /// This does not create handles, check freshness or completeness, retry, or clean up.
    /// Cancellation only stops local work and does not prove server cancellation.
    pub async fn find_sandboxes_by_name(
        &self,
        name: &str,
        region: Option<&str>,
    ) -> Result<SandboxNameMatches, Error> {
        self.find_name_with_budget(name, region, Duration::from_secs(60), None)
            .await
    }

    async fn find_name_with_budget(
        &self,
        name: &str,
        region: Option<&str>,
        budget: Duration,
        observer: Observer<'_>,
    ) -> Result<SandboxNameMatches, Error> {
        if python_strip(name).is_empty() || name.len() > 4096 {
            return Err(Error::InvalidSandboxName);
        }
        let region = select_region(region)?;
        let deadline = tokio::time::Instant::now() + budget;
        let result = before_deadline(
            deadline,
            self.find_name_work(name, region, deadline, observer),
        )
        .await;
        match result {
            Ok(result) => result,
            Err(Error::WaitTimeout) => Err(Error::Timeout),
            Err(error) => Err(error),
        }
    }

    async fn find_name_work(
        &self,
        name: &str,
        region: Option<&str>,
        deadline: tokio::time::Instant,
        observer: Observer<'_>,
    ) -> Result<SandboxNameMatches, Error> {
        let labels = python_name_labels(name);
        let mut seen = HashSet::new();
        let mut cursor: Option<String> = None;
        let mut found = Vec::new();
        for page in 1..=16 {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let mut url = format!(
                "{}/sandboxes/search?labels={}&limit=100",
                self.base,
                form_encode(&labels)
            );
            if let Some(cursor) = &cursor {
                url.push_str("&cursor=");
                url.push_str(&form_encode(cursor));
            }
            let mut request = self.platform_json_request(reqwest::Method::GET, url);
            if let Some(region) = region {
                request = request.header("x-daytona-region", region);
            }
            let response = request.send().await.map_err(network_error)?;
            if !response.status().is_success() {
                return Err(Error::HttpStatus {
                    status: response.status().as_u16(),
                });
            }
            let value = self.decode_sandbox_name_json(response).await?;
            let (items, next) = project_page(value, observer)?;
            found.extend(items);
            if let Some(observer) = observer {
                observer(SearchPoint::Page);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let next = match next {
                Some(next) if !next.is_empty() => next,
                _ => return Ok(SandboxNameMatches { items: found }),
            };
            if seen.contains(&next) {
                return Ok(SandboxNameMatches { items: found });
            }
            if next.len() > 4096 || page == 16 {
                return Err(Error::ResponseTooLarge);
            }
            seen.insert(next.clone());
            cursor = Some(next);
        }
        unreachable!()
    }
}

fn select_region(region: Option<&str>) -> Result<Option<&str>, Error> {
    let Some(region) = region else {
        return Ok(None);
    };
    let stripped = python_strip(region);
    if stripped.is_empty() || stripped.eq_ignore_ascii_case("local") {
        return Ok(None);
    }
    if region.len() > 256
        || region.starts_with(' ')
        || region.ends_with(' ')
        || !region.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(Error::InvalidRegion);
    }
    Ok(Some(region))
}

fn project_page(
    value: Value,
    observer: Observer<'_>,
) -> Result<(Vec<SandboxDetail>, Option<String>), Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(items)) = object.remove("sandboxes") else {
        return Err(Error::InvalidResponse);
    };
    if items.len() > 100 {
        return Err(Error::ResponseTooLarge);
    }
    if !object
        .remove("total")
        .and_then(|v| v.as_i64())
        .is_some_and(|v| v >= 0)
        || !matches!(object.remove("total_relation"), Some(Value::String(_)))
    {
        return Err(Error::InvalidResponse);
    }
    let cursor = match object.remove("next_cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(cursor)) => Some(cursor),
        _ => return Err(Error::InvalidResponse),
    };
    let mut output = Vec::new();
    for item in items {
        let detail = parse_detail(item)?;
        if let Some(observer) = observer {
            observer(SearchPoint::Projection);
        }
        if detail.status != "deleting" && detail.status != "deleted" {
            output.push(detail);
        }
    }
    Ok((output, cursor))
}

// Python json.dumps defaults to ensure_ascii=True and uses lowercase hex.
fn python_name_labels(name: &str) -> String {
    use std::fmt::Write;
    let mut output = String::from("{\"name\": \"");
    for c in name.chars() {
        match c {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{8}' => output.push_str("\\b"),
            '\u{c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if (' '..='~').contains(&c) => output.push(c),
            c => {
                let mut units = [0; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(output, "\\u{unit:04x}");
                }
            }
        }
    }
    output.push_str("\"}");
    output
}

fn form_encode(value: &str) -> String {
    use std::fmt::Write;
    let mut encoded = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            encoded.push(b as char);
        } else if b == b' ' {
            encoded.push('+');
        } else {
            let _ = write!(encoded, "%{b:02X}");
        }
    }
    encoded
}

#[cfg(test)]
#[path = "sandbox_find_by_name_tests.rs"]
mod tests;
