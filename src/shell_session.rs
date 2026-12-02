use crate::{process::validate_process_id, Error, PreparedToolbox};
use std::fmt;

/// A literal session ID bound to one borrowed prepared toolbox.
///
/// Connecting does not verify existence, kind, readiness, or sandbox identity;
/// aliases are not resolved. Dropping this handle does not delete anything.
///
/// The handle cannot outlive its prepared toolbox:
///
/// ```compile_fail
/// use rusty_daytona::{PreparedToolbox, ShellSession};
/// fn escape(toolbox: PreparedToolbox) -> ShellSession<'static> {
///     toolbox.connect_shell_session("example").unwrap()
/// }
/// ```
pub struct ShellSession<'a> {
    pub(crate) toolbox: &'a PreparedToolbox,
    pub(crate) id: String,
}

impl fmt::Debug for ShellSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellSession")
            .field("identity", &"[REDACTED]")
            .finish()
    }
}

impl PreparedToolbox {
    /// Bind a literal session ID to this toolbox without performing I/O.
    ///
    /// This does not verify the ID or session remotely, and does not create,
    /// resolve, or delete a session. Blank IDs and exact dot segments are rejected.
    pub fn connect_shell_session(&self, session_id: &str) -> Result<ShellSession<'_>, Error> {
        validate_process_id(session_id)?;
        Ok(ShellSession {
            toolbox: self,
            id: session_id.to_owned(),
        })
    }
}

impl ShellSession<'_> {
    /// Return the exact stored ID. This value is sensitive; do not log it.
    pub fn expose_id(&self) -> &str {
        &self.id
    }
}
