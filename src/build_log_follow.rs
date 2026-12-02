use crate::{
    build_log_events::{is_known_event, validate_cursor, BuildLogEvent, BuildLogObserver},
    build_log_sse::BuildLogSse,
    filesystem::valid_event_stream_type,
    image_build_logs_download::trusted_origin,
    network_error, safe_client, validate_sandbox_id, DaytonaClient, Error, ImageBuildLogsUrl,
};
use bytes::Bytes;
use std::{fmt, future::Future, time::Duration};
use tokio::time::Instant;

/// Options for one bounded follow connection. Cursors can contain sensitive data.
pub struct BuildLogFollowOptions<'a> {
    pub cursor: Option<&'a str>,
    pub timeout: Duration,
}
impl Default for BuildLogFollowOptions<'_> {
    fn default() -> Self {
        Self {
            cursor: None,
            timeout: Duration::from_secs(60),
        }
    }
}
impl fmt::Debug for BuildLogFollowOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BuildLogFollowOptions([REDACTED])")
    }
}
fn validate_options(options: &BuildLogFollowOptions<'_>) -> Result<(), Error> {
    if !(Duration::from_millis(1)..=Duration::from_secs(86_400)).contains(&options.timeout)
        || options.cursor.is_some_and(|c| !validate_cursor(c))
    {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}
fn check(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Timeout)
    } else {
        Ok(())
    }
}
async fn timed<T>(deadline: Instant, future: impl Future<Output = T>) -> Result<T, Error> {
    check(deadline)?;
    let result = tokio::time::timeout_at(deadline, future).await;
    check(deadline)?;
    result.map_err(|_| Error::Timeout)
}

/// A sensitive, single-connection log observer. Explicitly exposed event fields
/// and cursors may contain secrets. No reconnect or completeness guarantee is made.
pub struct BuildLogFollow {
    response: Option<reqwest::Response>,
    chunk: Bytes,
    offset: usize,
    decoder: BuildLogSse,
    observer: BuildLogObserver,
    deadline: Instant,
    consumed: usize,
    limit: usize,
    events: usize,
}
impl fmt::Debug for BuildLogFollow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BuildLogFollow([REDACTED])")
    }
}
impl BuildLogFollow {
    /// Stop reading. The last accepted cursor remains available.
    pub fn close(&mut self) {
        self.response = None;
        self.chunk = Bytes::new();
        self.offset = 0;
    }
    /// Intentionally expose the last accepted, potentially sensitive checkpoint.
    pub fn expose_cursor(&self) -> Option<&str> {
        self.observer.expose_cursor()
    }
    /// Return the next projected event, or one error before fusing.
    pub async fn next(&mut self) -> Result<Option<BuildLogEvent>, Error> {
        if self.response.is_none() {
            return Ok(None);
        }
        let result = self.next_inner().await;
        if result.is_err()
            || result
                .as_ref()
                .is_ok_and(|v| v.as_ref().is_some_and(BuildLogEvent::is_terminal))
        {
            self.close();
        }
        result
    }
    async fn next_inner(&mut self) -> Result<Option<BuildLogEvent>, Error> {
        let mut work = 0usize;
        loop {
            check(self.deadline)?;
            if self.offset == self.chunk.len() {
                let response = self.response.as_mut().ok_or(Error::Transport)?;
                let chunk = timed(self.deadline, response.chunk())
                    .await?
                    .map_err(network_error)?;
                check(self.deadline)?;
                self.chunk = chunk.ok_or(Error::Transport)?;
                self.offset = 0;
                if self.chunk.is_empty() {
                    timed(self.deadline, tokio::task::yield_now()).await?;
                    continue;
                }
            }
            if self.consumed == self.limit {
                check(self.deadline)?;
                return Err(Error::ResponseTooLarge);
            }
            let available = (self.chunk.len() - self.offset)
                .min(self.limit - self.consumed)
                .min(16_384 - work);
            let parsed = self
                .decoder
                .feed(&self.chunk[self.offset..self.offset + available]);
            check(self.deadline)?;
            let (n, frame) = parsed?;
            self.offset += n;
            self.consumed += n;
            work += n;
            if let Some(frame) = frame {
                if is_known_event(&frame.event) && self.events == 256 {
                    check(self.deadline)?;
                    return Err(Error::ResponseTooLarge);
                }
                match self.observer.accept(frame, self.deadline) {
                    Ok(Some(event)) => {
                        // The observer checked the deadline immediately before committing.
                        self.events += 1;
                        return Ok(Some(event));
                    }
                    Ok(None) => check(self.deadline)?,
                    Err(error) => {
                        check(self.deadline)?;
                        return Err(error);
                    }
                }
            }
            if work == 16_384 {
                timed(self.deadline, tokio::task::yield_now()).await?;
                work = 0;
            }
        }
    }
}
impl DaytonaClient {
    /// Follow an already discovered destination with explicit origin trust.
    /// Unlike Python no credentials are forwarded; authorization may fail. Trust
    /// does not filter DNS/private networks and does not imply completeness.
    pub async fn follow_image_build_logs(
        &self,
        url: &ImageBuildLogsUrl,
        origin: &str,
        options: BuildLogFollowOptions<'_>,
    ) -> Result<BuildLogFollow, Error> {
        let origin = trusted_origin(origin)?;
        if origin.origin() != url.parsed_url().origin() {
            return Err(Error::InvalidConfig);
        }
        validate_options(&options)?;
        let deadline = Instant::now() + options.timeout;
        self.open_build_log_follow(url.parsed_url(), &origin, options, deadline)
            .await
    }
    /// Discover one sandbox destination, then follow it without platform credentials.
    pub async fn follow_sandbox_build_logs(
        &self,
        sandbox_id: &str,
        origin: &str,
        options: BuildLogFollowOptions<'_>,
    ) -> Result<BuildLogFollow, Error> {
        validate_sandbox_id(sandbox_id)?;
        let origin = trusted_origin(origin)?;
        validate_options(&options)?;
        let deadline = Instant::now() + options.timeout;
        let destination = timed(deadline, self.discover_sandbox_build_logs(sandbox_id)).await??;
        check(deadline)?;
        self.open_build_log_follow(&destination, &origin, options, deadline)
            .await
    }
    async fn open_build_log_follow(
        &self,
        destination: &reqwest::Url,
        origin: &reqwest::Url,
        options: BuildLogFollowOptions<'_>,
        deadline: Instant,
    ) -> Result<BuildLogFollow, Error> {
        check(deadline)?;
        if destination.origin() != origin.origin() {
            return Err(Error::InvalidConfig);
        }
        let mut destination = destination.clone();
        destination.set_query(None);
        {
            let mut query = destination.query_pairs_mut();
            query
                .append_pair("follow", "true")
                .append_pair("format", "sse");
            if let Some(cursor) = options.cursor {
                query.append_pair("cursor", cursor);
            }
        }
        let request = safe_client(options.timeout)?
            .get(destination)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send();
        let response = timed(deadline, request).await?.map_err(network_error)?;
        check(deadline)?;
        if !response.status().is_success() {
            return Err(Error::HttpStatus {
                status: response.status().as_u16(),
            });
        }
        let mut types = response
            .headers()
            .get_all(reqwest::header::CONTENT_TYPE)
            .iter();
        let valid_type = types
            .next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(valid_event_stream_type)
            && types.next().is_none();
        let mut encodings = response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter();
        let valid_encoding = match encodings.next() {
            None => true,
            Some(v) => {
                v.to_str()
                    .is_ok_and(|s| s.trim_matches([' ', '\t']).eq_ignore_ascii_case("identity"))
                    && encodings.next().is_none()
            }
        };
        check(deadline)?;
        if !valid_type || !valid_encoding {
            return Err(Error::InvalidResponse);
        }
        Ok(BuildLogFollow {
            response: Some(response),
            chunk: Bytes::new(),
            offset: 0,
            decoder: BuildLogSse::new(),
            observer: BuildLogObserver::new(options.cursor),
            deadline,
            consumed: 0,
            limit: self.max_body.min(2_097_152),
            events: 0,
        })
    }
}
