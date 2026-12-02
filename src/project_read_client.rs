//! Opt-in, bounded project-token reads of selected platform resources.
//!
//! These are partial projections, not Python sandbox handles or full models.
//! The sandbox decoder is intentionally stricter than the API-key sandbox read.
//! There is no wait, toolbox access, general transport, liveness or authorization
//! verification. Cancellation stops local work only, not necessarily remote work.

use std::{
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use reqwest::header::{HeaderValue, ACCEPT, ACCEPT_ENCODING, AUTHORIZATION};
use tokio::time::Instant;

use crate::{
    audit_actions, before_deadline, encode_sandbox_id, images, mac_catalog, mac_models,
    mac_reservation_get, mac_reservations, network_error, organization_limits, parse_detail,
    project_budget, resource_json::collect_resource_body, sandbox_filtered_search, secret_metadata,
    secret_metadata_list, snapshots, validate_sandbox_id, volumes, AuditActionList, Error,
    ImageSearchPage, ImageSummary, JsonParser, ListImagesOptions, ListMacReservationsOptions,
    ListSecretsOptions, ListSnapshotsOptions, ListVolumesOptions, MacCatalog, MacModel,
    MacReservationPage, MacReservationSummary, OrganizationLimits, ProjectAccessToken,
    ProjectBudget, ProjectTokenAuth, SandboxDetail, SandboxSearchBounds, SandboxSearchPage,
    SandboxSearchSelectors, SearchSandboxesOptions, SecretMetadata, SecretMetadataPage,
    SnapshotSearchPage, SnapshotSummary, VolumeListPage, VolumeSummary,
};

const BODY_LIMIT: usize = 65_536;

// Capability evidence has a narrower media policy than token and success bodies.
fn capability_json_type(value: &[u8]) -> bool {
    if !crate::project_token_auth::exact_json_type(value) {
        return false;
    }
    let mut names: Vec<&[u8]> = Vec::new();
    let mut pos = value.iter().position(|&b| b == b';').unwrap_or(value.len());
    while pos < value.len() {
        pos += 1;
        while matches!(value.get(pos), Some(b' ' | b'\t')) {
            pos += 1;
        }
        let start = pos;
        while value.get(pos).is_some_and(|&b| b != b'=') {
            pos += 1;
        }
        let name = &value[start..pos];
        if names
            .iter()
            .any(|previous| previous.eq_ignore_ascii_case(name))
        {
            return false;
        }
        names.push(name);
        pos += 1;
        let mut quoted = false;
        let mut escaped = false;
        while let Some(&b) = value.get(pos) {
            if escaped {
                escaped = false;
            } else if quoted && b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                quoted = !quoted;
            } else if !quoted && b == b';' {
                break;
            }
            pos += 1;
        }
    }
    true
}

#[cfg(test)]
type RefreshBarrier = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<Duration>,
);

#[cfg(test)]
type ProjectionObserver = (tokio::sync::oneshot::Sender<()>, Duration);

#[cfg(test)]
thread_local! {
    pub(crate) static REFRESH_READY_BARRIER: std::cell::RefCell<Option<RefreshBarrier>> = const { std::cell::RefCell::new(None) };
    pub(crate) static PROJECTION_COMPLETE_OBSERVER: std::cell::RefCell<Option<ProjectionObserver>> = const { std::cell::RefCell::new(None) };
}

/// An explicit read-only client using a shared project-token provider.
///
/// Construction performs no I/O. Clones share the provider's cache. The
/// provider's validated endpoint must be trusted; reads do not verify access or
/// remote state, and a timeout or cancellation does not undo remote effects.
#[derive(Clone)]
pub struct ProjectReadClient {
    auth: ProjectTokenAuth,
    timeout: Duration,
    image_list_mode: Arc<AtomicBool>,
    snapshot_list_mode: Arc<AtomicBool>,
}

impl fmt::Debug for ProjectReadClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProjectReadClient([REDACTED])")
    }
}

impl ProjectReadClient {
    /// Creates a client without acquiring a token or consulting the environment.
    pub fn new(auth: ProjectTokenAuth) -> Self {
        Self {
            auth,
            timeout: Duration::from_secs(60),
            image_list_mode: Arc::new(AtomicBool::new(false)),
            snapshot_list_mode: Arc::new(AtomicBool::new(false)),
        }
    }

    #[cfg(test)]
    pub(crate) fn new_with_timeout_for_test(auth: ProjectTokenAuth, timeout: Duration) -> Self {
        Self {
            auth,
            timeout,
            image_list_mode: Arc::new(AtomicBool::new(false)),
            snapshot_list_mode: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Lists one bounded Mac model registry response, preserving order and duplicates.
    /// This does not establish availability or project-token authorization.
    pub async fn list_mac_models(&self) -> Result<Vec<MacModel>, Error> {
        self.read("/mac-models", |body| {
            mac_models::project_list(JsonParser::parse_mac(body, true)?)
        })
        .await
    }

    /// Reads a bounded catalog; reported availability and prices are not guarantees.
    /// Project-token access and catalog accuracy are unverified.
    pub async fn get_mac_catalog(&self, region: Option<&str>) -> Result<MacCatalog, Error> {
        let route = mac_catalog::catalog_route(region);
        self.read(&route, |body| {
            mac_catalog::project(JsonParser::parse_mac_catalog(body)?)
        })
        .await
    }

    /// Reads the action catalog, not audit events or proof of privileges.
    /// Project-token access and catalog completeness are unverified.
    pub async fn list_audit_actions(&self) -> Result<AuditActionList, Error> {
        self.read("/audit/actions", |body| {
            audit_actions::project(JsonParser::parse(body)?)
        })
        .await
    }

    /// Reads advisory limits for an explicit organization, without a lookup.
    /// Project-token access and current enforcement are unverified.
    pub async fn get_organization_limits(
        &self,
        organization_id: &str,
    ) -> Result<OrganizationLimits, Error> {
        let route = organization_limits::limits_route(organization_id)?;
        self.read(&route, |body| {
            organization_limits::parse_organization_limits(JsonParser::parse_organization_limits(
                body,
            )?)
        })
        .await
    }

    /// Reads bounded secret metadata, never a secret value or a following page.
    pub async fn get_secret(&self, name: &str) -> Result<SecretMetadata, Error> {
        let route = secret_metadata::get_route(name)?;
        self.read(&route, |body| {
            secret_metadata::parse_secret_metadata(JsonParser::parse(body)?)
        })
        .await
    }

    /// Reads one bounded secret metadata page without following its cursor.
    pub async fn list_secrets(
        &self,
        options: ListSecretsOptions<'_>,
    ) -> Result<SecretMetadataPage, Error> {
        let route = secret_metadata_list::list_route(options)?;
        self.read(&route, |body| {
            secret_metadata_list::parse_page(JsonParser::parse(body)?)
        })
        .await
    }

    /// Reads a partial reservation, retaining raw state and date strings.
    /// This does not establish authorization or reservation availability.
    pub async fn get_mac_reservation(
        &self,
        reservation_id: &str,
    ) -> Result<MacReservationSummary, Error> {
        let route = mac_reservation_get::get_route(reservation_id)?;
        self.read(&route, |body| {
            mac_reservations::parse_summary(JsonParser::parse_mac_reservation_detail(body)?)
        })
        .await
    }

    /// Reads one partial reservation page without following its cursor.
    /// Project-token authorization and result completeness are not established.
    pub async fn list_mac_reservations(
        &self,
        options: ListMacReservationsOptions<'_>,
    ) -> Result<MacReservationPage, Error> {
        let route = mac_reservations::list_route(options)?;
        self.read(&route, |body| {
            mac_reservations::parse_page(JsonParser::parse_mac(body, false)?)
        })
        .await
    }

    /// Reads a partial sandbox detail, without creating a handle or waiting.
    pub async fn get_sandbox(&self, sandbox_id: &str) -> Result<SandboxDetail, Error> {
        validate_sandbox_id(sandbox_id)?;
        let route = format!("/sandboxes/{}", encode_sandbox_id(sandbox_id));
        self.read(&route, |body| parse_detail(JsonParser::parse(body)?))
            .await
    }

    /// Reads one partial image projection, without resolving or waiting on it.
    pub async fn get_image(&self, image_id: &str) -> Result<ImageSummary, Error> {
        images::validate_image_reference(image_id)?;
        let route = format!("/images/{}", encode_sandbox_id(image_id));
        self.read(&route, |body| {
            images::parse_summary(JsonParser::parse_image(body, false)?)
        })
        .await
    }

    /// Reads a partial snapshot without waiting or verifying alias resolution or readiness.
    pub async fn get_snapshot(&self, snapshot_id: &str) -> Result<SnapshotSummary, Error> {
        snapshots::validate_snapshot_reference(snapshot_id)?;
        let route = format!("/snapshots/{}", encode_sandbox_id(snapshot_id));
        self.read(&route, |body| {
            snapshots::parse_snapshot_summary(JsonParser::parse(body)?)
        })
        .await
    }

    /// Reads a partial volume by name or ID, without creating it on a miss.
    /// Resolution, authorization and readiness are not verified.
    pub async fn get_volume(&self, name_or_id: &str) -> Result<VolumeSummary, Error> {
        self.get_volume_impl(name_or_id, false).await
    }

    /// Reads a partial volume with server-side ID-only resolution, without
    /// checking ID syntax or requiring the returned ID to match.
    pub async fn get_volume_by_id(&self, volume_id: &str) -> Result<VolumeSummary, Error> {
        self.get_volume_impl(volume_id, true).await
    }

    async fn get_volume_impl(
        &self,
        reference: &str,
        id_only: bool,
    ) -> Result<VolumeSummary, Error> {
        let route = volumes::get_route(reference, id_only)?;
        self.read(&route, |body| {
            volumes::parse_volume_summary(JsonParser::parse(body)?)
        })
        .await
    }

    /// Reads an advisory budget report, not an invoice or enforcement guarantee.
    pub async fn get_project_budget(&self) -> Result<ProjectBudget, Error> {
        self.read("/usage/budget", |body| {
            project_budget::parse_project_budget(JsonParser::parse_project_budget(body)?)
        })
        .await
    }

    /// Searches one filtered page; results are partial and may be stale or incomplete.
    pub async fn search_sandboxes_with_bounds(
        &self,
        options: SearchSandboxesOptions<'_>,
        selectors: SandboxSearchSelectors<'_>,
        bounds: SandboxSearchBounds<'_>,
    ) -> Result<SandboxSearchPage, Error> {
        let route = sandbox_filtered_search::search_route(options, selectors, bounds)?;
        self.read(&route, |body| {
            sandbox_filtered_search::project_page(JsonParser::parse_sandbox_name(body)?)
        })
        .await
    }

    /// Reads one partial volume page without following its cursor.
    pub async fn list_volumes(
        &self,
        options: ListVolumesOptions<'_>,
    ) -> Result<VolumeListPage, Error> {
        let route = volumes::list_route(options)?;
        self.read(&route, |body| {
            volumes::parse_volume_page(JsonParser::parse(body)?)
        })
        .await
    }

    /// Reads one partial image page with a client-local search capability probe.
    pub async fn list_images(
        &self,
        options: ListImagesOptions<'_>,
    ) -> Result<ImageSearchPage, Error> {
        images::validate_list_options(&options)?;
        let query = images::list_query(options);
        let search_route = format!("/images/search{query}");
        let list_route = format!("/images{query}");
        self.list_with_capability(&search_route, &list_route, &self.image_list_mode, |body| {
            images::parse_page(JsonParser::parse_image(body, true)?)
        })
        .await
    }

    /// Reads one partial snapshot page without automatically following its cursor.
    /// Authorization, completeness and consistency are not established.
    pub async fn list_snapshots(
        &self,
        options: ListSnapshotsOptions<'_>,
    ) -> Result<SnapshotSearchPage, Error> {
        snapshots::validate_list_options(&options)?;
        let query = snapshots::list_query(options);
        let search_route = format!("/snapshots/search{query}");
        let list_route = format!("/snapshots{query}");
        self.list_with_capability(
            &search_route,
            &list_route,
            &self.snapshot_list_mode,
            |body| snapshots::parse_snapshot_page(JsonParser::parse(body)?),
        )
        .await
    }

    async fn list_with_capability<T>(
        &self,
        search_route: &str,
        list_route: &str,
        mode: &AtomicBool,
        project: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let list = mode.load(Ordering::SeqCst);
        let deadline = self.deadline()?;
        phase(deadline, async {
            let mut response = self
                .authenticated_get(deadline, if list { list_route } else { search_route })
                .await?;
            if !response.status().is_success() {
                let status = response.status().as_u16();
                let qualifies = match (list, status) {
                    (false, 404) => {
                        drop(response);
                        true
                    }
                    (false, 501) => {
                        self.capability_code(deadline, response, "SEARCH_NOT_CONFIGURED")
                            .await?
                    }
                    (true, 410) => self.capability_code(deadline, response, "GONE").await?,
                    _ => {
                        drop(response);
                        false
                    }
                };
                if !qualifies {
                    return Err(Error::HttpStatus { status });
                }
                phase(deadline, async {}).await?;
                mode.store(!list, Ordering::SeqCst);
                response = self
                    .authenticated_get(deadline, if list { search_route } else { list_route })
                    .await?;
            }
            self.decode_success(deadline, response, project).await
        })
        .await?
    }

    async fn capability_code(
        &self,
        deadline: Instant,
        response: reqwest::Response,
        expected: &str,
    ) -> Result<bool, Error> {
        let mut types = response
            .headers()
            .get_all(reqwest::header::CONTENT_TYPE)
            .iter();
        if !types
            .next()
            .is_some_and(|v| capability_json_type(v.as_bytes()))
            || types.next().is_some()
        {
            return Ok(false);
        }
        let body = match phase(
            deadline,
            collect_resource_body(response, BODY_LIMIT, |_| {}),
        )
        .await?
        {
            Ok(body) => body,
            Err(_) => return Ok(false),
        };
        Ok(JsonParser::parse(&body)
            .ok()
            .and_then(|value| {
                value
                    .get("code")
                    .and_then(|code| code.as_str())
                    .map(|code| code == expected)
            })
            .unwrap_or(false))
    }

    fn deadline(&self) -> Result<Instant, Error> {
        Instant::now()
            .checked_add(self.timeout)
            .ok_or(Error::Timeout)
    }

    async fn read<T>(
        &self,
        route: &str,
        project: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let deadline = self.deadline()?;
        phase(deadline, async {
            let response = self.authenticated_get(deadline, route).await?;
            self.decode_success(deadline, response, project).await
        })
        .await?
    }

    async fn authenticated_get(
        &self,
        deadline: Instant,
        route: &str,
    ) -> Result<reqwest::Response, Error> {
        let original = phase(deadline, self.auth.get_token()).await??;
        let mut response = phase(deadline, self.get(route, &original)).await??;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            drop(response);
            let fresh = phase(deadline, async {
                let result = self.auth.refresh_after_unauthorized(&original).await;
                #[cfg(test)]
                {
                    let barrier = REFRESH_READY_BARRIER.with(|slot| slot.borrow_mut().take());
                    if let Some((observed, release)) = barrier {
                        let _ = observed.send(());
                        if let Ok(advance) = release.await {
                            // Advance the paused clock inside this very poll, then
                            // let the already-complete real refresh become ready.
                            let mut advance = Box::pin(tokio::time::advance(advance));
                            std::future::poll_fn(|cx| {
                                use std::future::Future;
                                assert!(advance.as_mut().poll(cx).is_pending());
                                std::task::Poll::Ready(())
                            })
                            .await;
                        }
                    }
                }
                result
            })
            .await??;
            let Some(fresh) = fresh else {
                return Err(Error::HttpStatus { status: 401 });
            };
            response = phase(deadline, self.get(route, &fresh)).await??;
        }
        Ok(response)
    }

    async fn decode_success<T>(
        &self,
        deadline: Instant,
        response: reqwest::Response,
        project: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let body = phase(
            deadline,
            collect_resource_body(response, BODY_LIMIT, |_| {}),
        )
        .await??;
        let result = project(&body);
        #[cfg(test)]
        if result.is_ok() {
            let observer = PROJECTION_COMPLETE_OBSERVER.with(|slot| slot.borrow_mut().take());
            if let Some((observed, advance)) = observer {
                let mut advance = Box::pin(tokio::time::advance(advance));
                std::future::poll_fn(|cx| {
                    use std::future::Future;
                    assert!(advance.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                let _ = observed.send(());
            }
        }
        result
    }

    async fn get(
        &self,
        route: &str,
        token: &ProjectAccessToken,
    ) -> Result<reqwest::Response, Error> {
        let (prefix, client) = self.auth.resource_transport();
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {}", token.expose_access_token()))
                .map_err(|_| Error::InvalidResponse)?;
        authorization.set_sensitive(true);
        client
            .get(format!("{prefix}{route}"))
            .header(AUTHORIZATION, authorization)
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
            .send()
            .await
            .map_err(network_error)
    }
}

// The helper checks again after polling, including ready-at-deadline results.
async fn phase<T>(
    deadline: Instant,
    future: impl std::future::Future<Output = T>,
) -> Result<T, Error> {
    before_deadline(deadline, future)
        .await
        .map_err(|error| match error {
            Error::WaitTimeout => Error::Timeout,
            other => other,
        })
}

#[cfg(test)]
mod secret_reservation_preflight_tests {
    use super::*;

    #[tokio::test]
    async fn rejects_invalid_input_before_token_exchange() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/prefix", listener.local_addr().unwrap());
        let auth = ProjectTokenAuth::new(&url, "synthetic-jwt", "synthetic-project").unwrap();
        let client = ProjectReadClient::new(auth);
        for value in ["", "\u{1c}", ".", ".."] {
            assert!(matches!(
                client.get_secret(value).await,
                Err(Error::InvalidConfig)
            ));
            assert!(matches!(
                client.get_mac_reservation(value).await,
                Err(Error::InvalidConfig)
            ));
        }
        for limit in [0, 201] {
            assert!(matches!(
                client
                    .list_secrets(ListSecretsOptions {
                        cursor: Some(""),
                        limit: Some(limit)
                    })
                    .await,
                Err(Error::InvalidListLimit)
            ));
            assert!(matches!(
                client
                    .list_mac_reservations(ListMacReservationsOptions {
                        cursor: Some(""),
                        limit: Some(limit)
                    })
                    .await,
                Err(Error::InvalidListLimit)
            ));
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
    }

    #[test]
    fn shared_routes_preserve_valid_input_and_query() {
        assert_eq!(
            secret_metadata::get_route(" ./雪+").unwrap(),
            "/secrets/%20.%2F%E9%9B%AA%2B"
        );
        assert_eq!(
            mac_reservation_get::get_route(" ./雪+").unwrap(),
            "/reservations/%20.%2F%E9%9B%AA%2B"
        );
        assert_eq!(
            secret_metadata_list::list_route(ListSecretsOptions {
                cursor: Some(" +/雪"),
                limit: Some(200)
            })
            .unwrap(),
            "/secrets?cursor=+%2B%2F%E9%9B%AA&limit=200"
        );
        assert_eq!(
            mac_reservations::list_route(ListMacReservationsOptions {
                cursor: Some(""),
                limit: Some(1)
            })
            .unwrap(),
            "/reservations?cursor=&limit=1"
        );
    }
}
