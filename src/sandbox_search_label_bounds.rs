//! Label containment encoding for a combined sandbox search.
//!
//! This borrowed BTreeMap subset is ordered by Rust key ordering, unlike Python's
//! insertion-ordered mappings. Python lone surrogates cannot be represented in
//! Rust strings. No input-size limit is imposed; caller-sized inputs can cause
//! proportional allocations during JSON and URL construction.

use crate::Error;
use std::collections::BTreeMap;
use std::fmt::Write;

/// Produce Python `json.dumps(..., separators=(",", ":"))` with ensure_ascii.
pub(crate) fn labels_query_value(
    labels: Option<&BTreeMap<String, String>>,
) -> Result<Option<String>, Error> {
    let Some(labels) = labels else {
        return Ok(None);
    };
    if labels.is_empty() || labels.keys().any(String::is_empty) {
        return Err(Error::InvalidConfig);
    }
    let mut out = String::from("{");
    for (index, (key, value)) in labels.iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        json_string(&mut out, key);
        out.push(':');
        json_string(&mut out, value);
    }
    out.push('}');
    Ok(Some(out))
}

fn json_string(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{20}'..='\u{7e}' => out.push(c),
            _ => {
                let mut utf16 = [0; 2];
                for code_unit in c.encode_utf16(&mut utf16) {
                    let _ = write!(out, "\\u{code_unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
#[path = "sandbox_search_label_bounds_tests.rs"]
mod tests;
