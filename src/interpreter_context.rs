use crate::{process::validate_process_id, Error, PreparedToolbox};
use serde_json::Value;
use std::fmt;

/// A literal interpreter identity bound to one borrowed prepared toolbox.
///
/// Connection does not verify server identity, existence, kind, or readiness.
/// Dropping this handle does not perform cleanup. The handle cannot outlive
/// its toolbox:
///
/// ```compile_fail
/// use rusty_daytona::{InterpreterContext, PreparedToolbox};
/// fn escape(toolbox: PreparedToolbox) -> InterpreterContext<'static> {
///     toolbox.connect_interpreter_context("example", "python").unwrap()
/// }
/// ```
pub struct InterpreterContext<'a> {
    pub(crate) toolbox: &'a PreparedToolbox,
    pub(crate) id: String,
    pub(crate) language: String,
}

impl fmt::Debug for InterpreterContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterpreterContext")
            .field("identity", &"[REDACTED]")
            .finish()
    }
}

impl PreparedToolbox {
    /// Bind a literal ID and language locally, without any request.
    ///
    /// Blank IDs and exact dot segments are invalid. Empty language and the
    /// exact language `shell` are rejected; other strings are kept literally.
    /// This does not establish the remote context's existence or readiness.
    pub fn connect_interpreter_context(
        &self,
        context_id: &str,
        language: &str,
    ) -> Result<InterpreterContext<'_>, Error> {
        validate_process_id(context_id)?;
        if language.is_empty() || language == "shell" {
            return Err(Error::InvalidConfig);
        }
        Ok(InterpreterContext {
            toolbox: self,
            id: context_id.to_owned(),
            language: language.to_owned(),
        })
    }
}

impl InterpreterContext<'_> {
    /// Return the exact stored ID. This is sensitive; do not log it.
    pub fn expose_id(&self) -> &str {
        &self.id
    }

    /// Return the exact stored language. This is sensitive; do not log it.
    pub fn expose_language(&self) -> &str {
        &self.language
    }
}

/// Project the identity fields without applying handle binding validation.
pub(crate) fn parse_interpreter_identity(value: Value) -> Result<(String, String), Error> {
    let Value::Object(mut fields) = value else {
        return Err(Error::InvalidResponse);
    };
    let id = match fields.remove("id") {
        Some(Value::String(id)) if !id.is_empty() => id,
        _ => return Err(Error::InvalidResponse),
    };
    let kernel = match fields.remove("kernel") {
        Some(Value::String(kernel)) => kernel,
        _ => return Err(Error::InvalidResponse),
    };
    Ok((id, kernel))
}
