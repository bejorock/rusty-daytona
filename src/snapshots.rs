//! A single, bounded snapshot search page. This is a partial wire projection,
//! not a Python `Snapshot` or a guarantee of index freshness or completeness.

use crate::{encode_sandbox_id, filesystem, python_strip, take_string, DaytonaClient, Error};
use serde_json::Value;
use std::{
    collections::{HashSet, VecDeque},
    fmt,
    sync::atomic::Ordering,
    time::Duration,
};

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct SnapshotProjectionObserver {
    pub deadline: std::sync::Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
    pub before_deadline: Duration,
    pub reached: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(test)]
impl SnapshotProjectionObserver {
    pub(crate) fn advance_clock(&self) {
        use std::{
            future::Future,
            task::{Context, Waker},
        };
        tokio::time::pause();
        let deadline = self.deadline.lock().unwrap().unwrap();
        let target = deadline - self.before_deadline;
        let now = tokio::time::Instant::now();
        assert!(now < target);
        // `advance` advances on its first poll, then yields. Poll it here so
        // projection completes synchronously at the controlled clock instant.
        let mut advance = std::pin::pin!(tokio::time::advance(target - now));
        let _ = advance
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert_eq!(tokio::time::Instant::now(), target);
        self.reached.store(true, Ordering::SeqCst);
    }
}

/// Bounded local observation budget and completion-to-next-request interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitSnapshotOptions {
    pub timeout: Duration,
    pub poll_interval: Duration,
}

impl Default for WaitSnapshotOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            poll_interval: Duration::from_secs(1),
        }
    }
}

pub(crate) fn validate_snapshot_reference(snapshot_id: &str) -> Result<(), Error> {
    if snapshot_id == "search"
        || python_strip(snapshot_id).is_empty()
        || snapshot_id == "."
        || snapshot_id == ".."
    {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}

/// Optional filters and pagination for one search request. Empty strings are sent.
#[derive(Default)]
pub struct ListSnapshotsOptions<'a> {
    pub name: Option<&'a str>,
    pub sandbox_id: Option<&'a str>,
    pub cursor: Option<&'a str>,
    pub limit: Option<u16>,
}

impl fmt::Debug for ListSnapshotsOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListSnapshotsOptions([REDACTED])")
    }
}

/// A partial search result. Accessors expose potentially sensitive server data.
pub struct SnapshotSearchPage {
    items: Vec<SnapshotSummary>,
    next_cursor: Option<String>,
}

impl fmt::Debug for SnapshotSearchPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SnapshotSearchPage([REDACTED])")
    }
}

impl SnapshotSearchPage {
    pub(crate) fn into_parts(self) -> (Vec<SnapshotSummary>, Option<String>) {
        (self.items, self.next_cursor)
    }

    /// Returns the ordered items, including duplicates.
    pub fn expose_items(&self) -> &[SnapshotSummary] {
        &self.items
    }

    /// Returns the exact page cursor, including an explicit empty string.
    pub fn expose_next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }
}

/// Partial snapshot data with exact wire strings, not a Python snapshot model.
/// Optional fields and search totals are discarded; no enum values are normalized.
pub struct SnapshotSummary {
    id: String,
    name: String,
    status: String,
    region_id: String,
    kind: String,
    sandbox_class: String,
    region_ids: Vec<String>,
    created_at: String,
    updated_at: String,
}

impl fmt::Debug for SnapshotSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SnapshotSummary([REDACTED])")
    }
}

impl SnapshotSummary {
    /// Exposes the snapshot ID.
    pub fn expose_id(&self) -> &str {
        &self.id
    }
    /// Exposes the name.
    pub fn expose_name(&self) -> &str {
        &self.name
    }
    /// Exposes the raw status.
    pub fn expose_status(&self) -> &str {
        &self.status
    }
    /// Exposes the home region ID.
    pub fn expose_region_id(&self) -> &str {
        &self.region_id
    }
    /// Exposes the raw kind.
    pub fn expose_kind(&self) -> &str {
        &self.kind
    }
    /// Exposes the raw sandbox class.
    pub fn expose_sandbox_class(&self) -> &str {
        &self.sandbox_class
    }
    /// Exposes the ordered region IDs.
    pub fn expose_region_ids(&self) -> &[String] {
        &self.region_ids
    }
    /// Exposes the exact validated creation timestamp.
    pub fn expose_created_at(&self) -> &str {
        &self.created_at
    }
    /// Exposes the exact validated update timestamp.
    pub fn expose_updated_at(&self) -> &str {
        &self.updated_at
    }
}

/// Lazy iteration over partial snapshot projections, not a consistent snapshot.
///
/// One page is buffered; distinct cursor history is unbounded. Empty nonterminal
/// pages are followed without an overall deadline or page bound. A repeated
/// nonempty cursor produces an error, unlike Python's silent stop. Dropping a
/// pending `next` permits retrying the same cursor, but does not guarantee
/// cancellation of transmitted service work. A fallback cache transition may
/// already have occurred, so a retry can use a different route. Existing per-leg
/// deadlines and response bounds still apply. Remote ordering, completeness,
/// authorization and readiness remain unverified.
pub struct SnapshotIterator {
    client: DaytonaClient,
    name: Option<String>,
    sandbox_id: Option<String>,
    cursor: Option<String>,
    limit: Option<u16>,
    seen: HashSet<String>,
    items: VecDeque<SnapshotSummary>,
    phase: SnapshotIterPhase,
}

enum SnapshotIterPhase {
    Fetch,
    Page(Option<String>),
    Done,
}

impl fmt::Debug for SnapshotIterator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SnapshotIterator([REDACTED])")
    }
}

impl SnapshotIterator {
    /// Returns the next item, fetching only after the buffered page is drained.
    /// A fetch or cycle error is returned once; later calls return `Ok(None)`.
    pub async fn next(&mut self) -> Result<Option<SnapshotSummary>, Error> {
        loop {
            if let Some(item) = self.items.pop_front() {
                return Ok(Some(item));
            }
            match &mut self.phase {
                SnapshotIterPhase::Done => return Ok(None),
                SnapshotIterPhase::Page(cursor) => match cursor.take() {
                    None => self.phase = SnapshotIterPhase::Done,
                    Some(cursor) if cursor.is_empty() => self.phase = SnapshotIterPhase::Done,
                    Some(cursor) if !self.seen.insert(cursor.clone()) => {
                        self.phase = SnapshotIterPhase::Done;
                        return Err(Error::PaginationCycle);
                    }
                    Some(cursor) => {
                        self.cursor = Some(cursor);
                        self.phase = SnapshotIterPhase::Fetch;
                    }
                },
                SnapshotIterPhase::Fetch => {
                    // Preserve the current cursor and phase across the await so
                    // cancellation leaves this same page ready to be retried.
                    match self
                        .client
                        .list_snapshots(ListSnapshotsOptions {
                            name: self.name.as_deref(),
                            sandbox_id: self.sandbox_id.as_deref(),
                            cursor: self.cursor.as_deref(),
                            limit: self.limit,
                        })
                        .await
                    {
                        Ok(page) => {
                            self.items = page.items.into();
                            self.phase = SnapshotIterPhase::Page(page.next_cursor);
                        }
                        Err(error) => {
                            self.phase = SnapshotIterPhase::Done;
                            return Err(error);
                        }
                    }
                }
            }
        }
    }
}

impl DaytonaClient {
    /// Constructs an owned snapshot iterator without validation or I/O.
    ///
    /// Results are partial wire projections, not Python snapshot models or
    /// proof of remote readiness, completeness, ordering or consistency.
    pub fn iter_snapshots(&self, options: ListSnapshotsOptions<'_>) -> SnapshotIterator {
        let cursor = options.cursor.map(str::to_owned);
        let mut seen = HashSet::new();
        if let Some(cursor) = &cursor {
            seen.insert(cursor.clone());
        }
        SnapshotIterator {
            client: self.clone(),
            name: options.name.map(str::to_owned),
            sandbox_id: options.sandbox_id.map(str::to_owned),
            cursor,
            limit: options.limit,
            seen,
            items: VecDeque::new(),
            phase: SnapshotIterPhase::Fetch,
        }
    }

    /// Requests deletion of a snapshot by ID or name, without waiting.
    ///
    /// An acknowledgement does not establish deletion, erasure, or cessation
    /// of costs. An error or cancellation may follow a remote deletion; reconcile
    /// separately before considering a replay. No lookup, retry, credential refresh,
    /// dependency cleanup, or follow-up request is performed. Unlike Python,
    /// acknowledgements are bounded and strictly checked when JSON-marked, and
    /// non-success responses expose only their status. Remote authorization and
    /// deletion behavior remain unverified.
    pub async fn request_snapshot_delete(&self, snapshot_id: &str) -> Result<(), Error> {
        if python_strip(snapshot_id).is_empty() || snapshot_id == "." || snapshot_id == ".." {
            return Err(Error::InvalidConfig);
        }
        let url = format!("{}/snapshots/{}", self.base, encode_sandbox_id(snapshot_id));
        let response = self
            .platform_json_request(reqwest::Method::DELETE, url)
            .send()
            .await
            .map_err(crate::network_error)?;
        filesystem::consume_write_ack(response).await
    }

    /// Reads one snapshot reference without waiting or checking readiness.
    ///
    /// Returns a partial wire projection, not the full Python snapshot model.
    /// A reference may resolve to a different ID. Optional detail fields are
    /// discarded; wait modes and follow-up requests are not supported. Remote
    /// authorization, alias resolution, and readability are not guaranteed.
    pub async fn get_snapshot(&self, snapshot_id: &str) -> Result<SnapshotSummary, Error> {
        validate_snapshot_reference(snapshot_id)?;
        self.get_snapshot_validated(snapshot_id).await
    }

    async fn get_snapshot_validated(&self, snapshot_id: &str) -> Result<SnapshotSummary, Error> {
        let url = format!("{}/snapshots/{}", self.base, encode_sandbox_id(snapshot_id));
        let value = self.read_resource_json(url).await?;
        let result = parse_snapshot_summary(value);
        #[cfg(test)]
        if let Some(observer) = &self.snapshot_projection_observer {
            observer.advance_clock();
        }
        result
    }

    /// Observe snapshot settlement with bounded, ordinary GET requests.
    ///
    /// Exact `ready`, `failed`, and `error` statuses settle successfully;
    /// only `ready` reports readiness. This partial projection is not a Python
    /// model or a guarantee of remote readiness or authorization. Unlike Python,
    /// requests do not use server holds, and intervals begin after completion.
    /// No retries, mutations, or cleanup are performed. Dropping the future stops
    /// local polling but cannot guarantee cancellation of transmitted requests.
    pub async fn wait_snapshot_settled(
        &self,
        snapshot_id: &str,
        options: WaitSnapshotOptions,
    ) -> Result<SnapshotSummary, Error> {
        validate_snapshot_reference(snapshot_id)?;
        if !(Duration::from_millis(1)..=Duration::from_secs(24 * 60 * 60))
            .contains(&options.timeout)
            || !(Duration::from_millis(200)..=Duration::from_secs(60))
                .contains(&options.poll_interval)
        {
            return Err(Error::InvalidWaitOptions);
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(options.timeout)
            .ok_or(Error::InvalidWaitOptions)?;
        #[cfg(test)]
        if let Some(observer) = &self.snapshot_projection_observer {
            *observer.deadline.lock().unwrap() = Some(deadline);
        }
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let summary =
                crate::before_deadline(deadline, self.get_snapshot_validated(snapshot_id))
                    .await
                    .map_err(|error| match error {
                        Error::WaitTimeout => Error::Timeout,
                        other => other,
                    })??;
            if matches!(summary.expose_status(), "ready" | "failed" | "error") {
                return Ok(summary);
            }
            let wake = tokio::time::Instant::now()
                .checked_add(options.poll_interval)
                .unwrap_or(deadline)
                .min(deadline);
            #[cfg(test)]
            if let Some(observer) = &self.wait_sleep_observer {
                let _ = observer.send(tokio::time::Instant::now());
            }
            tokio::time::sleep_until(wake).await;
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
        }
    }

    /// Reads one page with cached search/list capability fallback.
    /// No automatic pagination or general retry is performed. Search index lag,
    /// ordering, completeness and live authorization are unverified.
    pub async fn list_snapshots(
        &self,
        options: ListSnapshotsOptions<'_>,
    ) -> Result<SnapshotSearchPage, Error> {
        validate_list_options(&options)?;
        let list = self.snapshot_list_mode.load(Ordering::SeqCst);
        let query = list_query(options);

        let route = if list {
            "/snapshots"
        } else {
            "/snapshots/search"
        };
        let mut response = self
            .response(format!("{}{route}{query}", self.base))
            .await?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let fallback = match (list, status) {
                (false, 404) => true,
                (false, 501) => self.has_code(&mut response, "SEARCH_NOT_CONFIGURED").await,
                (true, 410) => self.has_code(&mut response, "GONE").await,
                _ => false,
            };
            if !fallback {
                return Err(Error::HttpStatus { status });
            }
            drop(response);
            self.snapshot_list_mode.store(!list, Ordering::SeqCst);
            let route = if list {
                "/snapshots/search"
            } else {
                "/snapshots"
            };
            response = self
                .response(format!("{}{route}{query}", self.base))
                .await?;
            if !response.status().is_success() {
                return Err(Error::HttpStatus {
                    status: response.status().as_u16(),
                });
            }
        }
        parse_snapshot_page(self.decode_resource_json(response).await?)
    }
}

pub(crate) fn validate_list_options(options: &ListSnapshotsOptions<'_>) -> Result<(), Error> {
    if options
        .limit
        .is_some_and(|limit| !(1..=200).contains(&limit))
    {
        return Err(Error::InvalidListLimit);
    }
    Ok(())
}

pub(crate) fn list_query(options: ListSnapshotsOptions<'_>) -> String {
    let mut query = String::new();
    let mut separator = '?';
    let mut add = |key: &str, value: &str| {
        query.push(separator);
        separator = '&';
        query.push_str(key);
        query.push('=');
        query.push_str(&encode_sandbox_id(value).replace("%20", "+"));
    };
    if let Some(cursor) = options.cursor {
        add("cursor", cursor);
    }
    if let Some(limit) = options.limit {
        add("limit", &limit.to_string());
    }
    if let Some(name) = options.name {
        add("name", name);
    }
    if let Some(sandbox_id) = options.sandbox_id {
        add("sandbox_id", sandbox_id);
    }

    query
}

pub(crate) fn parse_snapshot_page(value: Value) -> Result<SnapshotSearchPage, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let Some(Value::Array(items)) = object.remove("snapshots") else {
        return Err(Error::InvalidResponse);
    };
    if items.len() > 200 {
        return Err(Error::ResponseTooLarge);
    }
    let next_cursor = match object.remove("next_cursor") {
        None | Some(Value::Null) => None,
        Some(Value::String(cursor)) => Some(cursor),
        _ => return Err(Error::InvalidResponse),
    };
    let items = items
        .into_iter()
        .map(parse_snapshot_summary)
        .collect::<Result<_, _>>()?;
    Ok(SnapshotSearchPage { items, next_cursor })
}

pub(crate) fn parse_snapshot_summary(value: Value) -> Result<SnapshotSummary, Error> {
    let Value::Object(mut object) = value else {
        return Err(Error::InvalidResponse);
    };
    let id = take_string(&mut object, "id")?;
    let name = take_string(&mut object, "name")?;
    let status = take_string(&mut object, "status")?;
    let region_id = take_string(&mut object, "region_id")?;
    let kind = take_string(&mut object, "kind")?;
    let sandbox_class = take_string(&mut object, "class")?;
    let Some(Value::Array(regions)) = object.remove("region_ids") else {
        return Err(Error::InvalidResponse);
    };
    let region_ids = regions
        .into_iter()
        .map(|value| match value {
            Value::String(region) => Ok(region),
            _ => Err(Error::InvalidResponse),
        })
        .collect::<Result<_, _>>()?;
    let created_at = take_string(&mut object, "created_at")?;
    let updated_at = take_string(&mut object, "updated_at")?;
    if !filesystem::valid_file_timestamp(&created_at)
        || !filesystem::valid_file_timestamp(&updated_at)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(SnapshotSummary {
        id,
        name,
        status,
        region_id,
        kind,
        sandbox_class,
        region_ids,
        created_at,
        updated_at,
    })
}

#[cfg(test)]
mod wait_tests {
    use super::*;
    use crate::DaytonaConfig;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::{sleep, timeout, Instant},
    };

    fn options(timeout_ms: u64, interval_ms: u64) -> WaitSnapshotOptions {
        WaitSnapshotOptions {
            timeout: Duration::from_millis(timeout_ms),
            poll_interval: Duration::from_millis(interval_ms),
        }
    }
    async fn setup(cap: usize, request_timeout: Duration) -> (TcpListener, DaytonaClient) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = DaytonaConfig {
            api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
            api_key: Some("secret-key".into()),
        };
        let client = DaytonaClient::build(config, request_timeout, cap).unwrap();
        (listener, client)
    }
    async fn read_request(stream: &mut TcpStream) -> String {
        let mut bytes = Vec::new();
        let mut buf = [0; 1024];
        loop {
            let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buf[..n]);
            if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(bytes).unwrap()
    }
    fn item(status: &str) -> String {
        serde_json::json!({"id":"other-id", "name":"secret-name", "status":status,
            "region_id":"region", "kind":"future-kind", "class":"future-class",
            "region_ids":["b","a","b"], "created_at":"2024-02-29t23:59:59.123456789+23:59",
            "updated_at":"2020-01-02T03:04:05.001Z"})
        .to_string()
    }
    async fn respond(stream: &mut TcpStream, status: u16, headers: &str, body: &str) {
        let wire = format!("HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        stream.write_all(wire.as_bytes()).await.unwrap();
    }
    async fn no_extra(listener: &TcpListener, duration: Duration) {
        assert!(timeout(duration, listener.accept()).await.is_err());
    }
    fn assert_projection(summary: &SnapshotSummary, status: &str) {
        assert_eq!(summary.expose_id(), "other-id");
        assert_eq!(summary.expose_name(), "secret-name");
        assert_eq!(summary.expose_status(), status);
        assert_eq!(summary.expose_region_id(), "region");
        assert_eq!(summary.expose_kind(), "future-kind");
        assert_eq!(summary.expose_sandbox_class(), "future-class");
        assert_eq!(summary.expose_region_ids(), &["b", "a", "b"]);
        assert_eq!(
            summary.expose_created_at(),
            "2024-02-29t23:59:59.123456789+23:59"
        );
        assert_eq!(summary.expose_updated_at(), "2020-01-02T03:04:05.001Z");
        assert!(!format!("{summary:?}").contains("secret-name"));
    }

    #[tokio::test]
    async fn preflight_and_defaults() {
        let (listener, client) = setup(65536, Duration::from_secs(1)).await;
        assert_eq!(WaitSnapshotOptions::default(), options(60000, 1000));
        for reference in [
            "search",
            "",
            "\u{1c}\u{1d}\u{1e}\u{1f}",
            "\u{a0}",
            ".",
            "..",
        ] {
            assert_eq!(
                client
                    .wait_snapshot_settled(reference, options(0, 0))
                    .await
                    .unwrap_err(),
                Error::InvalidConfig
            );
        }
        for bad in [
            options(0, 200),
            options(86_400_001, 200),
            options(1, 199),
            options(1, 60_001),
            WaitSnapshotOptions {
                timeout: Duration::MAX,
                poll_interval: Duration::from_secs(1),
            },
        ] {
            assert_eq!(
                client
                    .wait_snapshot_settled("Search", bad)
                    .await
                    .unwrap_err(),
                Error::InvalidWaitOptions
            );
        }
        no_extra(&listener, Duration::from_millis(30)).await;
        assert_eq!(
            DaytonaClient::new(DaytonaConfig {
                api_url: Some("invalid://host".into()),
                api_key: Some("secret-key".into())
            })
            .unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(
            DaytonaClient::new(DaytonaConfig {
                api_url: Some("http://127.0.0.1:1".into()),
                api_key: Some(String::new())
            })
            .unwrap_err(),
            Error::InvalidConfig
        );
        for valid in [
            options(1, 200),
            options(86_400_000, 60_000),
            WaitSnapshotOptions {
                timeout: Duration::from_micros(1500),
                poll_interval: Duration::from_micros(200_001),
            },
        ] {
            // A valid budget reaches transport, rather than failing option validation.
            let result = client
                .wait_snapshot_settled("Search", valid)
                .await
                .unwrap_err();
            assert_ne!(result, Error::InvalidWaitOptions);
        }
    }

    #[tokio::test]
    async fn sequence_wire_and_completion_spacing() {
        let (listener, client) = setup(65536, Duration::from_secs(3)).await;
        let server = tokio::spawn(async move {
            let statuses = ["pending", "Ready", "FAILED", "future", "", "ready"];
            let mut last_finish = None;
            for status in statuses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let started = Instant::now();
                if let Some(previous) = last_finish {
                    assert!(started.duration_since(previous) >= Duration::from_millis(190));
                }
                let request = read_request(&mut stream).await;
                assert!(request
                    .starts_with("GET /prefix/snapshots/a%20%2F%3F%2B%E9%9B%AA HTTP/1.1\r\n"));
                let lower = request.to_ascii_lowercase();
                assert!(lower.contains("authorization: bearer secret-key\r\n"));
                assert!(lower.contains("accept: application/json\r\n"));
                assert!(lower.contains("accept-encoding: identity\r\n"));
                assert!(lower.contains("x-daytona-source: sdk-rust\r\n"));
                assert!(lower.contains(&format!(
                    "x-daytona-sdk-version: {}\r\n",
                    env!("CARGO_PKG_VERSION")
                )));
                assert!(lower.contains(&format!(
                    "user-agent: sdk-rust/{}\r\n",
                    env!("CARGO_PKG_VERSION")
                )));
                assert!(!request.contains('?'));
                sleep(Duration::from_millis(25)).await;
                respond(
                    &mut stream,
                    200,
                    "Content-Type: application/json\r\n",
                    &item(status),
                )
                .await;
                last_finish = Some(Instant::now());
            }
            no_extra(&listener, Duration::from_millis(250)).await;
        });
        let result = client
            .wait_snapshot_settled("a /?+雪", options(4000, 200))
            .await
            .unwrap();
        assert_projection(&result, "ready");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn initially_settled() {
        for status in ["ready", "failed", "error"] {
            let (listener, client) = setup(65536, Duration::from_secs(2)).await;
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                read_request(&mut stream).await;
                respond(
                    &mut stream,
                    200,
                    "Content-Type: application/json\r\n",
                    &item(status),
                )
                .await;
                no_extra(&listener, Duration::from_millis(250)).await;
            });
            let result = client
                .wait_snapshot_settled("alias", options(1000, 200))
                .await
                .unwrap();
            assert_projection(&result, status);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn errors_after_pending_do_not_retry() {
        let cases = [
            (404, "", "", Error::HttpStatus { status: 404 }),
            (408, "", "", Error::HttpStatus { status: 408 }),
            (429, "", "", Error::HttpStatus { status: 429 }),
            (500, "", "", Error::HttpStatus { status: 500 }),
            (
                302,
                "Location: /elsewhere\r\n",
                "",
                Error::HttpStatus { status: 302 },
            ),
            (
                200,
                "Content-Type: application/json\r\n",
                "{",
                Error::InvalidResponse,
            ),
            (
                200,
                "Content-Type: application/json\r\n",
                "{\"id\":1,\"id\":2}",
                Error::InvalidResponse,
            ),
            (
                200,
                "Content-Type: text/plain\r\n",
                "{}",
                Error::InvalidResponse,
            ),
            (
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                "{}",
                Error::InvalidResponse,
            ),
            (
                200,
                "Content-Type: application/json\r\n",
                "{}",
                Error::InvalidResponse,
            ),
        ];
        for (status, headers, body, expected) in cases {
            let (listener, client) = setup(65536, Duration::from_secs(2)).await;
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                read_request(&mut s).await;
                respond(
                    &mut s,
                    200,
                    "Content-Type: application/json\r\n",
                    &item("pending"),
                )
                .await;
                let (mut s, _) = listener.accept().await.unwrap();
                read_request(&mut s).await;
                respond(&mut s, status, headers, body).await;
                no_extra(&listener, Duration::from_millis(230)).await;
            });
            let error = client
                .wait_snapshot_settled("secret-reference", options(2000, 200))
                .await
                .unwrap_err();
            assert_eq!(error, expected);
            for text in [format!("{error:?}"), error.to_string()] {
                for secret in ["secret-reference", "secret-key", "secret-name", "127.0.0.1"] {
                    assert!(!text.contains(secret));
                }
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn deadline_and_cancellation() {
        // Pending response then deadline in sleep, with listener retained.
        let (listener, client) = setup(65536, Duration::from_secs(2)).await;
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_request(&mut s).await;
            respond(
                &mut s,
                200,
                "Content-Type: application/json\r\n",
                &item("pending"),
            )
            .await;
            no_extra(&listener, Duration::from_millis(350)).await;
        });
        assert_eq!(
            client
                .wait_snapshot_settled("x", options(80, 200))
                .await
                .unwrap_err(),
            Error::Timeout
        );
        server.await.unwrap();
        // Stalled headers; dropping a timed-out request closes the connection.
        let (listener, client) = setup(65536, Duration::from_secs(2)).await;
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_request(&mut s).await;
            let mut buf = [0; 1];
            let result = timeout(Duration::from_secs(2), s.read(&mut buf))
                .await
                .unwrap();
            assert!(matches!(result, Ok(0) | Err(_)));
            no_extra(&listener, Duration::from_millis(230)).await;
        });
        assert_eq!(
            client
                .wait_snapshot_settled("x", options(80, 200))
                .await
                .unwrap_err(),
            Error::Timeout
        );
        server.await.unwrap();
        // Independent request timeout wins an overall budget.
        let (listener, client) = setup(65536, Duration::from_millis(50)).await;
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_request(&mut s).await;
            sleep(Duration::from_millis(150)).await;
            no_extra(&listener, Duration::from_millis(230)).await;
        });
        assert_eq!(
            client
                .wait_snapshot_settled("x", options(1000, 200))
                .await
                .unwrap_err(),
            Error::Timeout
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn caps_and_invalid_timestamp() {
        let base = item("ready");
        for (cap, extra, expected) in [
            (1_000_000, 65_536, None),
            (1_000_000, 65_537, Some(Error::ResponseTooLarge)),
            (100, 101, Some(Error::ResponseTooLarge)),
        ] {
            let mut body = base.clone();
            if extra > body.len() {
                body.push_str(&" ".repeat(extra - body.len()));
            }
            let (listener, client) = setup(cap, Duration::from_secs(2)).await;
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                read_request(&mut s).await;
                respond(&mut s, 200, "Content-Type: application/json\r\n", &body).await;
                no_extra(&listener, Duration::from_millis(40)).await;
            });
            let result = client
                .wait_snapshot_settled("alias", options(1000, 200))
                .await;
            match expected {
                Some(e) => assert_eq!(result.unwrap_err(), e),
                None => assert_projection(&result.unwrap(), "ready"),
            }
            server.await.unwrap();
        }
        let (listener, client) = setup(65536, Duration::from_secs(2)).await;
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_request(&mut s).await;
            respond(
                &mut s,
                200,
                "Content-Type: application/json\r\n",
                &item("ready").replace("2020-01-02T03:04:05.001Z", "bad-date"),
            )
            .await;
        });
        assert_eq!(
            client
                .wait_snapshot_settled("x", options(1000, 200))
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn explicit_cancellation_during_request_and_sleep() {
        let (listener, client) = setup(65536, Duration::from_secs(2)).await;
        let (sent, received) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_request(&mut s).await;
            sent.send(()).unwrap();
            let mut b = [0; 1];
            assert!(matches!(
                timeout(Duration::from_secs(2), s.read(&mut b))
                    .await
                    .unwrap(),
                Ok(0) | Err(_)
            ));
            no_extra(&listener, Duration::from_millis(250)).await;
        });
        let task =
            tokio::spawn(
                async move { client.wait_snapshot_settled("x", options(1000, 200)).await },
            );
        received.await.unwrap();
        task.abort();
        let _ = task.await;
        server.await.unwrap();

        let (listener, mut client) = setup(65536, Duration::from_secs(2)).await;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        client.wait_sleep_observer = Some(tx);
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_request(&mut s).await;
            respond(
                &mut s,
                200,
                "Content-Type: application/json\r\n",
                &item("pending"),
            )
            .await;
            no_extra(&listener, Duration::from_millis(350)).await;
        });
        let task =
            tokio::spawn(
                async move { client.wait_snapshot_settled("x", options(1000, 200)).await },
            );
        timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        task.abort();
        let _ = task.await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn deadline_mid_body_and_status_first() {
        for status in [200, 404] {
            let (listener, client) = setup(65536, Duration::from_secs(2)).await;
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                read_request(&mut s).await;
                s.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: 999\r\n\r\n{{").as_bytes()).await.unwrap();
                sleep(Duration::from_millis(180)).await;
                no_extra(&listener, Duration::from_millis(230)).await;
            });
            let e = client
                .wait_snapshot_settled("x", options(80, 200))
                .await
                .unwrap_err();
            assert_eq!(
                e,
                if status == 200 {
                    Error::Timeout
                } else {
                    Error::HttpStatus { status }
                }
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn separate_clients_and_disconnect() {
        let (first, c1) = setup(65536, Duration::from_secs(2)).await;
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c2 = DaytonaClient::build(
            DaytonaConfig {
                api_url: Some(format!("http://{}/prefix", second.local_addr().unwrap())),
                api_key: Some("second-secret".into()),
            },
            Duration::from_secs(2),
            65536,
        )
        .unwrap();
        let server1 = tokio::spawn(async move {
            let (mut s, _) = first.accept().await.unwrap();
            let req = read_request(&mut s).await.to_ascii_lowercase();
            assert!(req.contains("authorization: bearer secret-key\r\n"));
            assert!(!req.contains("second-secret"));
            respond(
                &mut s,
                200,
                "Content-Type: application/json\r\n",
                &item("ready"),
            )
            .await;
            no_extra(&first, Duration::from_millis(50)).await;
        });
        let server2 = tokio::spawn(async move {
            let (mut s, _) = second.accept().await.unwrap();
            let req = read_request(&mut s).await.to_ascii_lowercase();
            assert!(req.contains("authorization: bearer second-secret\r\n"));
            assert!(!req.contains("bearer secret-key"));
            drop(s);
            no_extra(&second, Duration::from_millis(250)).await;
        });
        assert_projection(
            &c1.wait_snapshot_settled("Search", options(1000, 200))
                .await
                .unwrap(),
            "ready",
        );
        assert_eq!(
            c2.wait_snapshot_settled("alias", options(1000, 200))
                .await
                .unwrap_err(),
            Error::Transport
        );
        server1.await.unwrap();
        server2.await.unwrap();
    }
}

#[cfg(test)]
mod delete_unit_tests {
    use super::*;
    use crate::DaytonaConfig;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };

    #[tokio::test]
    async fn preflight_and_search_delete_wire() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = DaytonaClient::new(DaytonaConfig {
            api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
            api_key: Some("synthetic-key".into()),
        })
        .unwrap();
        for id in ["", " \u{1c}\u{1d}\u{1e}\u{1f}", ".", ".."] {
            assert_eq!(
                client.request_snapshot_delete(id).await,
                Err(Error::InvalidConfig)
            );
        }
        assert_eq!(
            client.get_snapshot("search").await.unwrap_err(),
            Error::InvalidConfig
        );
        assert!(timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0; 1024];
            while !bytes.windows(4).any(|v| v == b"\r\n\r\n") {
                let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
            }
            let request = String::from_utf8(bytes).unwrap();
            assert!(request.starts_with("DELETE /prefix/snapshots/search HTTP/1.1\r\n"));
            let lower = request.to_ascii_lowercase();
            assert!(lower.contains("authorization: bearer synthetic-key\r\n"));
            assert!(lower.contains("accept: application/json\r\n"));
            assert!(lower.contains("accept-encoding: identity\r\n"));
            assert!(!lower.contains("content-type:"));
            assert!(!lower.contains("idempotency-key:"));
            assert!(request.ends_with("\r\n\r\n"));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            assert!(timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err());
        });
        client.request_snapshot_delete("search").await.unwrap();
        server.await.unwrap();
    }
}
