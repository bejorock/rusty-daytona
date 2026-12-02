use crate::{
    process::validate_process_id, sandbox_capture_support::encode_capture_json,
    validate_sandbox_id, Error, JsonParser, SandboxBoundToolbox, ShellSession,
};
use serde::Serialize;
use serde_json::Value;
use std::fmt;

const IDENTITY_JSON_LIMIT: usize = 65_536;

/// An untrusted literal shell-session identity, not a credential or global identity.
///
/// IDs may contain sensitive caller data and sandbox IDs may collide across
/// installations. The explicit accessors and encoded bytes expose those values;
/// protect them accordingly. This type has no public constructor or general
/// Serde implementation. Parsing or encoding does not contact a server.
pub struct ShellSessionIdentity {
    sandbox_id: String,
    session_id: String,
}

impl fmt::Debug for ShellSessionIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellSessionIdentity")
            .field("identity", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IdentityJson<'a> {
    sandbox_id: &'a str,
    session_id: &'a str,
}

impl ShellSessionIdentity {
    /// Parse one strict JSON document with exact sandbox and session IDs.
    ///
    /// Input is limited to 65,536 bytes, including whitespace. Accepted IDs
    /// are preserved exactly; no remote verification is performed.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > IDENTITY_JSON_LIMIT {
            return Err(Error::ResponseTooLarge);
        }
        let Value::Object(mut fields) =
            JsonParser::parse(bytes).map_err(|_| Error::InvalidResponse)?
        else {
            return Err(Error::InvalidResponse);
        };
        let take_string =
            |fields: &mut serde_json::Map<String, Value>, key: &str| match fields.remove(key) {
                Some(Value::String(value)) => Ok(value),
                _ => Err(Error::InvalidResponse),
            };
        let sandbox_id = take_string(&mut fields, "sandboxId")?;
        let session_id = take_string(&mut fields, "sessionId")?;
        validate_sandbox_id(&sandbox_id).map_err(|_| Error::InvalidResponse)?;
        validate_process_id(&session_id).map_err(|_| Error::InvalidResponse)?;
        Ok(Self {
            sandbox_id,
            session_id,
        })
    }

    /// Encode compact ordered JSON with an inclusive 65,536-byte output cap.
    ///
    /// The returned bytes contain sensitive caller data and must be protected.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        encode_capture_json(&IdentityJson {
            sandbox_id: &self.sandbox_id,
            session_id: &self.session_id,
        })
        .map_err(|err| match err {
            Error::ResponseTooLarge => Error::ResponseTooLarge,
            _ => Error::InvalidResponse,
        })
    }

    /// Return the exact sensitive sandbox ID.
    pub fn expose_sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    /// Return the exact sensitive session ID.
    pub fn expose_session_id(&self) -> &str {
        &self.session_id
    }
}

impl SandboxBoundToolbox {
    /// Capture an identity only from a handle borrowed from this exact wrapper.
    ///
    /// This proves local ownership only, not remote existence or authorization.
    /// It makes no request and does not impose a new size limit on the IDs.
    pub fn shell_session_identity(
        &self,
        session: &ShellSession<'_>,
    ) -> Result<ShellSessionIdentity, Error> {
        if !std::ptr::eq(session.toolbox, &self.toolbox) {
            return Err(Error::InvalidConfig);
        }
        Ok(ShellSessionIdentity {
            sandbox_id: self.sandbox_id.clone(),
            session_id: session.id.clone(),
        })
    }

    /// Rebind an identity locally using this wrapper's own toolbox.
    ///
    /// Matching sandbox text proves neither authorization, availability, kind,
    /// tenant, installation identity nor remote existence. This makes no
    /// request. The returned handle borrows this wrapper, not the identity:
    ///
    /// ```compile_fail
    /// use rusty_daytona::{SandboxBoundToolbox, ShellSession, ShellSessionIdentity};
    /// fn escape(wrapper: SandboxBoundToolbox, identity: &ShellSessionIdentity) -> ShellSession<'static> {
    ///     wrapper.reconnect_shell_session(identity).unwrap()
    /// }
    /// ```
    pub fn reconnect_shell_session(
        &self,
        identity: &ShellSessionIdentity,
    ) -> Result<ShellSession<'_>, Error> {
        if identity.sandbox_id != self.sandbox_id {
            return Err(Error::InvalidConfig);
        }
        self.toolbox.connect_shell_session(&identity.session_id)
    }
}

#[cfg(test)]
#[path = "shell_session_identity_binding_tests.rs"]
mod binding_tests;
#[cfg(test)]
#[path = "shell_session_identity_bounds_tests.rs"]
mod bounds_tests;
#[cfg(test)]
#[path = "shell_session_identity_codec_tests.rs"]
mod codec_tests;
#[cfg(test)]
#[path = "shell_session_identity_wire_tests.rs"]
mod wire_tests;
