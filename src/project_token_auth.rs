//! Explicit, standalone JWT-to-project-token exchange. This provider does not
//! validate credentials, make business requests, or automatically replay them.

use std::{fmt, sync::Arc, time::Duration};

use reqwest::header::{
    HeaderValue, ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE,
};
use serde::Serialize;
use tokio::{sync::Mutex, time::Instant};

use crate::{filesystem::valid_stat_json_type, network_error, safe_client, Error, JsonParser};

const BODY_LIMIT: usize = 65_536;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// A standalone, lazy project-token provider. Clones share its cache.
///
/// This does not verify JWTs or integrate with the API-key client. Construction
/// performs no network I/O and never reads ambient configuration.
#[derive(Clone)]
pub struct ProjectTokenAuth {
    inner: Arc<Provider>,
}

/// A sensitive token bound locally to its originating provider and its clones.
///
/// Explicit exposure must be handled as a secret. This value is not a proof of
/// authorization or token validity.
#[derive(Clone)]
pub struct ProjectAccessToken {
    text: Arc<str>,
    origin: Arc<()>,
}

struct Provider {
    url: reqwest::Url,
    authorization: HeaderValue,
    body: Vec<u8>,
    client: reqwest::Client,
    origin: Arc<()>,
    cache: Mutex<Option<Cached>>,
    // A per-provider fixture barrier, taken once after a body chunk is read.
    #[cfg(test)]
    body_barrier: std::sync::Mutex<Option<BodyBarrier>>,
}

#[cfg(test)]
struct BodyBarrier {
    observed: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

struct Cached {
    token: ProjectAccessToken,
    acquired: Instant,
    reuse_for: Duration,
}

#[derive(Serialize)]
struct ExchangeRequest<'a> {
    grant_type: &'static str,
    subject_token: &'a str,
    subject_token_type: &'static str,
    project_id: &'a str,
}

impl fmt::Debug for ProjectTokenAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProjectTokenAuth([REDACTED])")
    }
}

impl fmt::Debug for ProjectAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProjectAccessToken([REDACTED])")
    }
}

impl ProjectAccessToken {
    /// Exposes the sensitive project access token to the caller.
    pub fn expose_access_token(&self) -> &str {
        &self.text
    }
}

impl ProjectTokenAuth {
    // The exchange URL is constructed with this exact suffix after validation.
    // Reuse its serialized prefix and client rather than parsing another origin.
    pub(crate) fn resource_transport(&self) -> (&str, &reqwest::Client) {
        let prefix = self
            .inner
            .url
            .as_str()
            .strip_suffix("/auth/token")
            .expect("validated exchange URL has the fixed suffix");
        (prefix, &self.inner.client)
    }

    /// Constructs a provider from explicit inputs without making a request.
    pub fn new(api_url: &str, jwt_token: &str, project_id: &str) -> Result<Self, Error> {
        Self::construct(api_url, jwt_token, project_id, Duration::from_secs(60))
    }

    #[cfg(test)]
    pub(crate) fn new_with_timeout_for_test(
        api_url: &str,
        jwt_token: &str,
        project_id: &str,
        timeout: Duration,
    ) -> Result<Self, Error> {
        Self::construct(api_url, jwt_token, project_id, timeout)
    }

    #[cfg(test)]
    pub(crate) fn observe_body_for_test(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *self.inner.body_barrier.lock().unwrap() = Some(BodyBarrier {
            observed: observed_tx,
            release: release_rx,
        });
        (observed_rx, release_tx)
    }

    fn construct(
        api_url: &str,
        jwt_token: &str,
        project_id: &str,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let url = exchange_url(api_url)?;
        if !visible_ascii(jwt_token) {
            return Err(Error::InvalidConfig);
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {jwt_token}"))
            .map_err(|_| Error::InvalidConfig)?;
        authorization.set_sensitive(true);
        if project_id.is_empty() {
            return Err(Error::InvalidConfig);
        }
        let body = serde_json::to_vec(&ExchangeRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            subject_token: jwt_token,
            subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
            project_id,
        })
        .map_err(|_| Error::InvalidConfig)?;
        if body.len() > BODY_LIMIT {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(timeout)?;
        Ok(Self {
            inner: Arc::new(Provider {
                url,
                authorization,
                body,
                client,
                origin: Arc::new(()),
                cache: Mutex::new(None),
                #[cfg(test)]
                body_barrier: std::sync::Mutex::new(None),
            }),
        })
    }

    /// Returns a fresh-enough cached token or performs one exchange.
    ///
    /// Failure or cancellation leaves the previous cache unchanged; a failed
    /// call does not fall back to stale data.
    pub async fn get_token(&self) -> Result<ProjectAccessToken, Error> {
        let mut cache = self.inner.cache.lock().await;
        if let Some(cached) = cache.as_ref().filter(|c| c.is_fresh()) {
            return Ok(cached.token.clone());
        }
        let fresh = self.inner.exchange().await?;
        let token = fresh.token.clone();
        *cache = Some(fresh);
        Ok(token)
    }

    /// Signals a real service 401 for the token used, without replaying any
    /// business request. Tokens from independent providers are rejected locally.
    ///
    /// Returns `None` when a successful exchange yields the same token text;
    /// the validated exchange is cached even in that case.
    pub async fn refresh_after_unauthorized(
        &self,
        failed_token: &ProjectAccessToken,
    ) -> Result<Option<ProjectAccessToken>, Error> {
        if !Arc::ptr_eq(&self.inner.origin, &failed_token.origin) {
            return Err(Error::InvalidConfig);
        }
        let mut cache = self.inner.cache.lock().await;
        if let Some(cached) = cache
            .as_ref()
            .filter(|c| c.is_fresh() && c.token.text != failed_token.text)
        {
            return Ok(Some(cached.token.clone()));
        }
        let fresh = self.inner.exchange().await?;
        let result = if fresh.token.text == failed_token.text {
            None
        } else {
            Some(fresh.token.clone())
        };
        *cache = Some(fresh);
        Ok(result)
    }
}

impl Cached {
    fn is_fresh(&self) -> bool {
        self.acquired.elapsed() <= self.reuse_for
    }
}

impl Provider {
    async fn exchange(&self) -> Result<Cached, Error> {
        let mut response = self
            .client
            .post(self.url.clone())
            .header(AUTHORIZATION, self.authorization.clone())
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .header(CONTENT_TYPE, "application/json")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
            .body(self.body.clone())
            .send()
            .await
            .map_err(network_error)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let mut types = response.headers().get_all(CONTENT_TYPE).iter();
        let valid_type =
            types.next().is_some_and(|v| exact_json_type(v.as_bytes())) && types.next().is_none();
        let mut encodings = response.headers().get_all(CONTENT_ENCODING).iter();
        let valid_encoding = match encodings.next() {
            None => true,
            Some(v) => {
                v.to_str()
                    .is_ok_and(|s| s.trim_matches([' ', '\t']).eq_ignore_ascii_case("identity"))
                    && encodings.next().is_none()
            }
        };
        if !valid_type || !valid_encoding {
            return Err(Error::InvalidResponse);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if chunk.len() > BODY_LIMIT.saturating_sub(body.len()) {
                return Err(Error::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
            #[cfg(test)]
            {
                let barrier = self.body_barrier.lock().unwrap().take();
                if let Some(barrier) = barrier {
                    let _ = barrier.observed.send(());
                    let _ = barrier.release.await;
                }
            }
        }
        let value = JsonParser::parse(&body)?;
        let object = value.as_object().ok_or(Error::InvalidResponse)?;
        let text = object
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| visible_ascii(s))
            .ok_or(Error::InvalidResponse)?;
        let number = object
            .get("expires_in")
            .and_then(|v| v.as_number())
            .ok_or(Error::InvalidResponse)?;
        let seconds = if let Some(n) = number.as_u64() {
            n
        } else {
            let n = number
                .as_f64()
                .filter(|n| {
                    n.is_finite() && *n > 0.0 && *n <= MAX_SAFE_INTEGER as f64 && n.fract() == 0.0
                })
                .ok_or(Error::InvalidResponse)?;
            n as u64
        };
        if seconds == 0 || seconds > MAX_SAFE_INTEGER {
            return Err(Error::InvalidResponse);
        }
        let ttl = Duration::from_secs(seconds);
        let token = ProjectAccessToken {
            text: Arc::from(text),
            origin: self.origin.clone(),
        };
        Ok(Cached {
            token,
            acquired: Instant::now(),
            reuse_for: ttl - Duration::from_secs(30).min(ttl / 2),
        })
    }
}

fn visible_ascii(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

pub(crate) fn exact_json_type(value: &[u8]) -> bool {
    if !valid_stat_json_type(value) {
        return false;
    }
    let media = value.split(|&b| b == b';').next().unwrap_or_default();
    let start = media
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(media.len());
    let end = media
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t'))
        .map_or(start, |i| i + 1);
    media[start..end].eq_ignore_ascii_case(b"application/json")
}

fn exchange_url(input: &str) -> Result<reqwest::Url, Error> {
    if !(input.starts_with("https://") || input.starts_with("http://"))
        || input.bytes().any(|b| {
            b.is_ascii_whitespace() || b.is_ascii_control() || b == b'\\' || b == b'?' || b == b'#'
        })
    {
        return Err(Error::InvalidConfig);
    }
    let authority = input
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or_default())
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::InvalidConfig);
    }
    // WHATWG URL parsing removes literal and percent-encoded dot segments.
    // Reject them before parsing rather than silently changing a proxy prefix.
    let path = input
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|index| &rest[index..]))
        .unwrap_or_default();
    if path.split('/').any(|segment| {
        let dots = segment.to_ascii_lowercase().replace("%2e", ".");
        dots == "." || dots == ".."
    }) {
        return Err(Error::InvalidConfig);
    }
    let base = reqwest::Url::parse(input).map_err(|_| Error::InvalidConfig)?;
    if base.host().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(Error::InvalidConfig);
    }
    if base.scheme() == "http" {
        let loopback = base
            .host_str()
            .and_then(|host| {
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .ok()
            })
            .is_some_and(|ip| ip.is_loopback());
        if !loopback {
            return Err(Error::InvalidConfig);
        }
    }
    let combined = format!("{}/auth/token", input.trim_end_matches('/'));
    reqwest::Url::parse(&combined).map_err(|_| Error::InvalidConfig)
}
