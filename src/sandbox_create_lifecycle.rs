//! Create-only Linux lifecycle preflight. This does not schedule or verify actions.

use crate::{Error, SandboxLifecycleAction, SandboxLifecyclePolicyOptions};

/// Validate a supplied create policy and borrow it for the shared serializer.
pub(crate) fn create_lifecycle(
    policy: Option<&SandboxLifecyclePolicyOptions>,
) -> Result<Option<&SandboxLifecyclePolicyOptions>, Error> {
    let Some(policy) = policy else {
        return Ok(None);
    };
    let positive = |n| (1..=i64::from(i32::MAX)).contains(&n);
    if policy.timeout_seconds.is_some_and(|n| !positive(n))
        || policy
            .idle_expiry_seconds
            .is_some_and(|n| n != -1 && !positive(n))
    {
        return Err(Error::InvalidConfig);
    }
    let idle_armed = policy.idle_expiry_seconds.is_some_and(positive);
    if idle_armed != policy.on_idle_timeout.is_some() {
        return Err(Error::InvalidConfig);
    }
    if [policy.on_timeout, policy.on_idle_timeout]
        .into_iter()
        .flatten()
        .any(|action| action != SandboxLifecycleAction::Delete)
    {
        return Err(Error::InvalidConfig);
    }
    if policy.timeout_seconds.is_none()
        && policy.on_timeout.is_none()
        && policy.idle_expiry_seconds.is_none()
        && policy.on_idle_timeout.is_none()
    {
        Ok(None)
    } else {
        Ok(Some(policy))
    }
}
