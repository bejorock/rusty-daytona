//! Validation of borrowed first-boot secret names; values are never looked up.

use crate::Error;

pub(crate) fn create_secrets<'a>(
    names: Option<&'a [&'a str]>,
) -> Result<Option<&'a [&'a str]>, Error> {
    if names.is_some_and(|names| names.iter().any(|name| name.is_empty())) {
        return Err(Error::InvalidConfig);
    }
    Ok(names)
}
