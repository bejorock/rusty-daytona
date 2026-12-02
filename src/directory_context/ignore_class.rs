//! Restricted scalar character classes for the bounded ignore matcher.
use crate::Error;

#[derive(Clone)]
pub(super) struct CharacterClass {
    negated: bool,
    // Each singleton is represented as a range with identical endpoints.
    items: Vec<(char, char)>,
}

impl CharacterClass {
    pub(super) fn matches(&self, value: char) -> bool {
        let included = self
            .items
            .iter()
            .any(|&(low, high)| low <= value && value <= high);
        included != self.negated
    }

    pub(super) fn cost(&self) -> usize {
        self.items.len()
    }
}

// Parse one endpoint. Raw structural and glob characters must never be
// interpreted as literal class members; escaped punctuation is handled by the
// shared escape parser, which also refuses escaped slash.
fn endpoint(chars: &[char], at: usize) -> Result<(char, usize), Error> {
    match chars.get(at).copied() {
        Some('\\') => super::escape::parse(chars, at),
        Some('[' | ']' | '-' | '*' | '?' | '/' | '\u{feff}') | None => Err(Error::InvalidConfig),
        Some(c) => Ok((c, at + 1)),
    }
}

/// Parse a nonempty class starting at `start`, returning the next absolute index.
pub(super) fn parse(chars: &[char], start: usize) -> Result<(CharacterClass, usize), Error> {
    if chars.get(start) != Some(&'[') {
        return Err(Error::InvalidConfig);
    }
    let mut at = start + 1;
    let negated = chars.get(at) == Some(&'^');
    if negated {
        at += 1;
    }
    let mut items = Vec::new();
    loop {
        if chars.get(at) == Some(&']') {
            if items.is_empty() {
                return Err(Error::InvalidConfig);
            }
            return Ok((CharacterClass { negated, items }, at + 1));
        }
        let (low, next) = endpoint(chars, at)?;
        at = next;
        let high = if chars.get(at) == Some(&'-') {
            let (high, next) = endpoint(chars, at + 1)?;
            if high < low {
                return Err(Error::InvalidConfig);
            }
            at = next;
            high
        } else {
            low
        };
        items.push((low, high));
    }
}

#[cfg(test)]
#[path = "ignore_class_tests.rs"]
mod tests;
