use crate::{process::validate_process_id, validate_sandbox_id, Error, JsonParser};
use serde::Serialize;
use serde_json::Value;
use std::fmt;

const IDENTITY_JSON_LIMIT: usize = 65_536;

/// Untrusted literal interpreter identity, not a credential or global identity.
///
/// Textual sandbox IDs may collide across installations. The explicit accessors
/// expose sensitive values, and caller-supplied values can themselves be secrets.
/// This type deliberately does not implement general Serde serialization:
///
/// ```compile_fail
/// use rusty_daytona::InterpreterContextIdentity;
/// fn serialize(identity: &InterpreterContextIdentity) {
///     let _ = serde_json::to_vec(identity);
/// }
/// ```
///
/// ```compile_fail
/// use rusty_daytona::InterpreterContextIdentity;
/// let _: InterpreterContextIdentity = serde_json::from_slice(b"{}").unwrap();
/// ```
///
/// Its fields cannot be constructed or changed by callers:
///
/// ```compile_fail
/// use rusty_daytona::InterpreterContextIdentity;
/// let _ = InterpreterContextIdentity { sandbox_id: String::new(), context_id: String::new(), language: String::new() };
/// ```
pub struct InterpreterContextIdentity {
    pub(crate) sandbox_id: String,
    pub(crate) context_id: String,
    pub(crate) language: String,
}

impl fmt::Debug for InterpreterContextIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterpreterContextIdentity")
            .field("identity", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IdentityJson<'a> {
    sandbox_id: &'a str,
    context_id: &'a str,
    language: &'a str,
}

impl InterpreterContextIdentity {
    /// Parse one strict JSON document, validating its three literal fields.
    /// Input is limited to 65,536 bytes. No remote verification is performed.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > IDENTITY_JSON_LIMIT {
            return Err(Error::ResponseTooLarge);
        }
        let Value::Object(mut fields) = JsonParser::parse(bytes)? else {
            return Err(Error::InvalidResponse);
        };
        let take_string =
            |fields: &mut serde_json::Map<String, Value>, key: &str| match fields.remove(key) {
                Some(Value::String(value)) => Ok(value),
                _ => Err(Error::InvalidResponse),
            };
        let sandbox_id = take_string(&mut fields, "sandboxId")?;
        let context_id = take_string(&mut fields, "contextId")?;
        let language = take_string(&mut fields, "language")?;
        validate_sandbox_id(&sandbox_id).map_err(|_| Error::InvalidResponse)?;
        validate_process_id(&context_id).map_err(|_| Error::InvalidResponse)?;
        if language.is_empty() || language == "shell" {
            return Err(Error::InvalidResponse);
        }
        Ok(Self {
            sandbox_id,
            context_id,
            language,
        })
    }

    /// Encode compact ordered JSON, refusing output above 65,536 bytes.
    /// Serialization allocates before checking the byte limit. The returned
    /// bytes contain sensitive caller data and must be protected.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        let bytes = serde_json::to_vec(&IdentityJson {
            sandbox_id: &self.sandbox_id,
            context_id: &self.context_id,
            language: &self.language,
        })
        .map_err(|_| Error::InvalidResponse)?;
        if bytes.len() > IDENTITY_JSON_LIMIT {
            return Err(Error::ResponseTooLarge);
        }
        Ok(bytes)
    }

    /// Return the exact sensitive sandbox ID.
    pub fn expose_sandbox_id(&self) -> &str {
        &self.sandbox_id
    }
    /// Return the exact sensitive context ID.
    pub fn expose_context_id(&self) -> &str {
        &self.context_id
    }
    /// Return the exact sensitive language.
    pub fn expose_language(&self) -> &str {
        &self.language
    }
}
