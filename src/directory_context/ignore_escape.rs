//! Restricted Dockerignore escape parsing shared by patterns and classes.
use crate::Error;

/// Parse one escape and return its scalar and the absolute index after it.
/// Only ASCII punctuation and space are supported; slash remains structural.
pub(super) fn parse(chars: &[char], start: usize) -> Result<(char, usize), Error> {
    if chars.get(start) != Some(&'\\') {
        return Err(Error::InvalidConfig);
    }
    let next = start.checked_add(1).ok_or(Error::InvalidConfig)?;
    let value = *chars.get(next).ok_or(Error::InvalidConfig)?;
    if value == '/' || !(value == ' ' || value.is_ascii_punctuation()) {
        return Err(Error::InvalidConfig);
    }
    Ok((value, next + 1))
}

#[cfg(test)]
#[path = "ignore_escape_tests.rs"]
mod tests;
