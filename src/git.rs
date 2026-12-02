use std::fmt;

mod add;
mod add_remote;
mod branches;
mod checkout_branch;
mod clone_repository;
mod commit;
mod create_branch;
mod delete_branch;
mod get_config;
mod history;
mod init;
mod list_remotes;
mod pull;
mod push;
mod reset;
mod restore;
mod set_config;
mod status;
mod transport;
pub use branches::GitBranchList;
pub use clone_repository::GitCloneOptions;
pub use commit::{GitCommitOptions, GitCommitResponse};
pub use get_config::{GitConfigOptions, GitConfigScope, GitConfigValue};
pub use history::{GitCommit, GitHistory};
pub use init::GitInitOptions;
pub use list_remotes::{GitRemote, GitRemoteList};
pub use pull::GitPullOptions;
pub use push::GitPushOptions;
pub use reset::GitResetOptions;
pub use restore::GitRestoreOptions;
pub use set_config::PreparedGitConfig;
pub use status::{GitFileStatus, GitStatus};

/// Platform-issued Git grant material, not a connection or sandbox handle.
///
/// Trust the endpoint: validation is not SSRF protection. Plain HTTP is for trusted
/// local/private networks only. The grant's live sufficiency and complete authority
/// are unverified. Protect the endpoint and bearer from disclosure.
pub struct PreparedGit {
    pub(super) endpoint: String,
    pub(super) token: String,
    pub(super) expires_at: String,
}

impl fmt::Debug for PreparedGit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedGit")
            .field("material", &"[REDACTED]")
            .finish()
    }
}

impl PreparedGit {
    /// Sensitive endpoint; do not log it.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Sensitive bearer credential; do not log it.
    pub fn expose_access_token(&self) -> &str {
        &self.token
    }

    /// Server-supplied expiry, not a guarantee that the token is still valid.
    pub fn expires_at(&self) -> &str {
        &self.expires_at
    }
}
