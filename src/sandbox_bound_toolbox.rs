use crate::{DaytonaClient, Error, PreparedToolbox};
use std::fmt;

/// Toolbox material associated with the exact ID verified by platform discovery.
///
/// This is local provenance only, not proof of readiness, authorization, token
/// claims, or identity across installations. The borrowed toolbox is not a
/// permission boundary; its existing sensitive accessors remain available.
pub struct SandboxBoundToolbox {
    pub(crate) sandbox_id: String,
    pub(crate) toolbox: PreparedToolbox,
}

impl fmt::Debug for SandboxBoundToolbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxBoundToolbox")
            .field("identity_and_material", &"[REDACTED]")
            .finish()
    }
}

impl SandboxBoundToolbox {
    /// Sensitive exact sandbox ID; do not log it.
    pub fn expose_sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    /// Borrow the existing prepared material; its endpoint and token are sensitive.
    pub fn toolbox(&self) -> &PreparedToolbox {
        &self.toolbox
    }
}

impl DaytonaClient {
    /// Discover the exact sandbox ID and prepare its existing exec-grant toolbox.
    ///
    /// This inherits all validation, trust requirements and failure semantics of
    /// [`DaytonaClient::prepare_toolbox`]. It makes no toolbox request or readiness
    /// check; failure or cancellation during mint may still have issued a token.
    pub async fn prepare_sandbox_bound_toolbox(
        &self,
        sandbox_id: &str,
    ) -> Result<SandboxBoundToolbox, Error> {
        let toolbox = self.prepare_toolbox(sandbox_id).await?;
        Ok(SandboxBoundToolbox {
            sandbox_id: sandbox_id.to_owned(),
            toolbox,
        })
    }
}
