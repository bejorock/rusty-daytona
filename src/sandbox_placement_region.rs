//! Explicit Linux-create region selection; this does not establish live routing.

use crate::{python_strip, Error};

/// Select the default region for Python-strip blank or `local`, otherwise
/// preserve the original printable ASCII selector without padding.
pub(crate) fn create_region(region: Option<&str>) -> Result<Option<&str>, Error> {
    let Some(region) = region else {
        return Ok(None);
    };
    let stripped = python_strip(region);
    if stripped.is_empty() || stripped.eq_ignore_ascii_case("local") {
        return Ok(None);
    }
    let bytes = region.as_bytes();
    if bytes.first() == Some(&b' ')
        || bytes.last() == Some(&b' ')
        || !bytes.iter().all(|byte| (0x20..=0x7e).contains(byte))
    {
        return Err(Error::InvalidRegion);
    }
    Ok(Some(region))
}
