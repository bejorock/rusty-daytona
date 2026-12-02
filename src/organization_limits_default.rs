use crate::{validate_sandbox_id, DaytonaClient, Error, OrganizationLimits};

impl DaytonaClient {
    /// Reads point-in-time organization limits. If no organization is supplied,
    /// the validated organization of the current API key is cached for this
    /// client and its clones; the limits themselves are read on every call.
    ///
    /// This cache has no refresh or invalidation and may become stale. Neither
    /// the returned values nor a successful read establish authorization,
    /// enforcement, or a reservation. Cancellation only drops local work.
    /// Unlike Python, invalid key-context IDs are rejected before caching. JWT
    /// authentication and the synchronous Python facade are not supported.
    pub async fn get_limits(
        &self,
        organization_id: Option<&str>,
    ) -> Result<OrganizationLimits, Error> {
        match organization_id {
            Some(id) => self.get_organization_limits(id).await,
            None => {
                let id = self
                    .key_organization_id
                    .get_or_try_init(|| async {
                        let key = self.current_api_key().await?;
                        let id = key.context().expose_org_id();
                        validate_sandbox_id(id).map_err(|_| Error::InvalidResponse)?;
                        Ok::<String, Error>(id.to_owned())
                    })
                    .await?;
                self.get_organization_limits(id).await
            }
        }
    }
}
