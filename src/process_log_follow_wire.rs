use crate::{
    encode_sandbox_id,
    filesystem::valid_event_stream_type,
    network_error,
    process::validate_process_id,
    process_log_follow::{before_follow_deadline, check_follow_deadline, ProcessLogFollow},
    process_log_follow_events::validate_cursor,
    safe_client, Error, PreparedToolbox,
};
use std::{fmt, time::Duration};
use tokio::time::Instant;

/// Options for a single bounded follow connection. The cursor is sensitive.
pub struct ProcessLogFollowOptions<'a> {
    /// Optional resume cursor. An empty cursor is sent as a query value only.
    pub cursor: Option<&'a str>,
    /// Optional maximum server page size, from 1 through 256.
    pub limit: Option<u16>,
    /// Overall local deadline, from one millisecond through 24 hours.
    pub timeout: Duration,
}
impl Default for ProcessLogFollowOptions<'_> {
    fn default() -> Self {
        Self {
            cursor: None,
            limit: None,
            timeout: Duration::from_secs(60),
        }
    }
}
impl fmt::Debug for ProcessLogFollowOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProcessLogFollowOptions([REDACTED])")
    }
}

/// Validation for nonempty resume checkpoints, shared with event projection.
pub(crate) fn valid_follow_cursor(cursor: &str) -> bool {
    validate_cursor(cursor)
}

pub(crate) fn validate_follow_options(options: &ProcessLogFollowOptions<'_>) -> Result<(), Error> {
    if options.limit.is_some_and(|n| !(1..=256).contains(&n))
        || !(Duration::from_millis(1)..=Duration::from_secs(24 * 60 * 60))
            .contains(&options.timeout)
        || options
            .cursor
            .is_some_and(|c| !c.is_empty() && !valid_follow_cursor(c))
    {
        Err(Error::InvalidLogOptions)
    } else {
        Ok(())
    }
}

impl PreparedToolbox {
    /// Open one HTTP SSE follow connection with this prepared bearer.
    ///
    /// Endpoint, IDs, cursors and output are sensitive. Trust the endpoint; HTTP
    /// is only for trusted networks. There is no retry, reconnect, refresh or
    /// remote cancellation. An EOF is a server claim, not proof of complete logs
    /// or successful exit. The local deadline does not stop remote work or costs.
    pub async fn follow_process_logs(
        &self,
        process_id: &str,
        options: ProcessLogFollowOptions<'_>,
    ) -> Result<ProcessLogFollow, Error> {
        validate_process_id(process_id)?;
        validate_follow_options(&options)?;
        let deadline = Instant::now()
            .checked_add(options.timeout)
            .ok_or(Error::InvalidLogOptions)?;
        check_follow_deadline(deadline)?;
        let mut url = reqwest::Url::parse(&format!(
            "{}/processes/{}/logs",
            self.endpoint,
            encode_sandbox_id(process_id)
        ))
        .map_err(|_| Error::InvalidConfig)?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("encoding", "base64");
            if let Some(cursor) = options.cursor {
                query.append_pair("cursor", cursor);
            }
            if let Some(limit) = options.limit {
                query.append_pair("limit", &limit.to_string());
            }
            query.append_pair("follow", "true");
        }
        let client = safe_client(options.timeout)?;
        let mut request = client
            .get(url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "text/event-stream")
            .header("Accept-Encoding", "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            );
        if let Some(cursor) = options.cursor.filter(|c| !c.is_empty()) {
            request = request.header("Last-Event-ID", cursor);
        }
        let result = before_follow_deadline(deadline, request.send()).await?;
        check_follow_deadline(deadline)?;
        let response = result.map_err(network_error)?;
        let status = response.status();
        check_follow_deadline(deadline)?;
        if !status.is_success() {
            return Err(Error::HttpStatus {
                status: status.as_u16(),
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
        check_follow_deadline(deadline)?;
        if !valid_type || !valid_encoding {
            return Err(Error::InvalidResponse);
        }
        Ok(ProcessLogFollow::new(
            response,
            process_id.to_owned(),
            deadline,
        ))
    }
}
