use super::*;
use crate::sse_decoder::{SseDecodeError, SseDecoder, SseMessage};
use bytes::Bytes;
use std::collections::VecDeque;
use tokio::time::Instant;

const START_BYTES: usize = 1_048_576;
const TOTAL_BYTES: usize = 2_097_152;
const EVENT_LIMIT: usize = 256;
const QUANTUM: usize = 16_384;

/// Sensitive filesystem event. Use the explicit accessors only in trusted contexts.
pub struct FilesystemWatchEvent {
    kind: String,
    name: String,
    is_dir: bool,
    timestamp: i64,
}
impl FilesystemWatchEvent {
    /// Exposes the sensitive, possibly unknown event type.
    pub fn expose_type(&self) -> &str {
        &self.kind
    }
    /// Exposes the sensitive name.
    pub fn expose_name(&self) -> &str {
        &self.name
    }
    /// Exposes the directory flag.
    pub fn is_dir(&self) -> bool {
        self.is_dir
    }
    /// Exposes the signed timestamp in milliseconds.
    pub fn timestamp_ms(&self) -> i64 {
        self.timestamp
    }
}
impl fmt::Debug for FilesystemWatchEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FilesystemWatchEvent([REDACTED])")
    }
}
/// A sensitive filesystem change or overflow marker.
pub enum DirectoryWatchEvent {
    /// A filesystem event.
    Fs(FilesystemWatchEvent),
    /// Overflow, preserving even a false dropped flag.
    Overflow { dropped: bool },
}
impl fmt::Debug for DirectoryWatchEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DirectoryWatchEvent([REDACTED])")
    }
}
/// Caller-driven bounded stream. No background reader or remote cleanup is provided.
/// A transport chunk may exceed decoder budgets; transport buffering is not bounded here.
pub struct DirectoryWatch {
    response: Option<reqwest::Response>,
    chunk: Bytes,
    offset: usize,
    decoder: Option<SseDecoder>,
    held: VecDeque<DirectoryWatchEvent>,
    total: usize,
    delivered: usize,
    ready: bool,
    eof: bool,
    deadline: Instant,
    startup_deadline: Instant,
    closed: bool,
}
impl fmt::Debug for DirectoryWatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DirectoryWatch([REDACTED])")
    }
}
impl PreparedFilesystem {
    /// Opens one bounded pull-driven watch with this prepared fs bearer.
    /// Paths and events are sensitive. No retry, refresh, callback, remote stop,
    /// delivery completeness, authorization or containment guarantee is provided.
    pub async fn watch_dir(&self, path: &str, recursive: bool) -> Result<DirectoryWatch, Error> {
        self.watch_dir_inner(
            path,
            recursive,
            Duration::from_secs(10),
            Duration::from_secs(60),
        )
        .await
    }
    pub(crate) async fn watch_dir_inner(
        &self,
        path: &str,
        recursive: bool,
        startup: Duration,
        lifetime: Duration,
    ) -> Result<DirectoryWatch, Error> {
        if !path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        let client = safe_client(lifetime)?;
        let start = Instant::now();
        let startup_deadline = start.checked_add(startup).ok_or(Error::InvalidConfig)?;
        let deadline = start.checked_add(lifetime).ok_or(Error::InvalidConfig)?;
        let active = startup_deadline.min(deadline);
        let url = format!(
            "{}/files/watch?path={}{}",
            self.endpoint,
            encode_sandbox_id(path),
            if recursive { "&recursive=true" } else { "" }
        );
        let request = client
            .get(url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "text/event-stream")
            .header("Accept-Encoding", "identity")
            .header("X-Daytona-Source", "sdk-rust")
            .header("X-Daytona-SDK-Version", env!("CARGO_PKG_VERSION"))
            .header(
                "User-Agent",
                concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
            )
            .send();
        let response = timed(active, request).await?.map_err(network_error)?;
        check_status(&response, active)?;
        let mut types = response
            .headers()
            .get_all(reqwest::header::CONTENT_TYPE)
            .iter();
        let valid_type = types
            .next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(valid_event_stream_type)
            && types.next().is_none();
        let mut enc = response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter();
        let valid_enc = match enc.next() {
            None => true,
            Some(v) => {
                v.to_str()
                    .is_ok_and(|s| s.trim().eq_ignore_ascii_case("identity"))
                    && enc.next().is_none()
            }
        };
        check(active)?;
        if !valid_type || !valid_enc {
            return Err(Error::InvalidResponse);
        }
        let mut watch = DirectoryWatch {
            response: Some(response),
            chunk: Bytes::new(),
            offset: 0,
            decoder: Some(SseDecoder::new()),
            held: VecDeque::new(),
            total: 0,
            delivered: 0,
            ready: false,
            eof: false,
            deadline,
            startup_deadline,
            closed: false,
        };
        let result = watch.drive().await;
        check(active)?;
        result?;
        Ok(watch)
    }
}
// HTTP media type grammar, including nonempty token parameter values and quoted strings.
pub(crate) fn valid_event_stream_type(value: &str) -> bool {
    fn token(c: u8) -> bool {
        c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
    }
    let b = value.as_bytes();
    let mut i = 0;
    let skip_ws = |i: &mut usize| {
        while *i < b.len() && matches!(b[*i], b' ' | b'\t') {
            *i += 1;
        }
    };
    skip_ws(&mut i);
    let start = i;
    while i < b.len() && token(b[i]) {
        i += 1;
    }
    if !b[start..i].eq_ignore_ascii_case(b"text") || b.get(i) != Some(&b'/') {
        return false;
    }
    i += 1;
    let start = i;
    while i < b.len() && token(b[i]) {
        i += 1;
    }
    if !b[start..i].eq_ignore_ascii_case(b"event-stream") {
        return false;
    }
    loop {
        skip_ws(&mut i);
        if i == b.len() {
            return true;
        }
        if b[i] != b';' {
            return false;
        }
        i += 1;
        skip_ws(&mut i);
        let start = i;
        while i < b.len() && token(b[i]) {
            i += 1;
        }
        if i == start || b.get(i) != Some(&b'=') {
            return false;
        }
        i += 1;
        if b.get(i) == Some(&b'"') {
            i += 1;
            loop {
                match b.get(i).copied() {
                    Some(b'"') => {
                        i += 1;
                        break;
                    }
                    Some(b'\\') => {
                        i += 1;
                        if !matches!(b.get(i), Some(b'\t' | b' ' | 0x21..=0x7e)) {
                            return false;
                        }
                        i += 1;
                    }
                    Some(b'\t' | b' ' | 0x21 | 0x23..=0x5b | 0x5d..=0x7e) => i += 1,
                    _ => return false,
                }
            }
        } else {
            let start = i;
            while i < b.len() && token(b[i]) {
                i += 1;
            }
            if i == start {
                return false;
            }
        }
    }
}
fn check(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Timeout)
    } else {
        Ok(())
    }
}
fn check_status(response: &reqwest::Response, deadline: Instant) -> Result<(), Error> {
    check(deadline)?;
    if !response.status().is_success() {
        return Err(Error::HttpStatus {
            status: response.status().as_u16(),
        });
    }
    Ok(())
}
async fn timed<F: std::future::Future>(deadline: Instant, future: F) -> Result<F::Output, Error> {
    check(deadline)?;
    let result = tokio::time::timeout_at(deadline, future).await;
    check(deadline)?;
    result.map_err(|_| Error::Timeout)
}
fn decode_error(e: SseDecodeError) -> Error {
    match e {
        SseDecodeError::FrameTooLarge => Error::ResponseTooLarge,
        _ => Error::InvalidResponse,
    }
}
fn parse_event(message: SseMessage) -> Result<Option<DirectoryWatchEvent>, Error> {
    if message.event != "fs" && message.event != "overflow" {
        return Ok(None);
    }
    let input = if message.data.is_empty() {
        b"{}".as_slice()
    } else {
        message.data.as_bytes()
    };
    let value = if message.event == "fs" {
        JsonParser::parse_modes_inner(input, false, false, false, false, false, false, true)?
    } else {
        JsonParser::parse(input)?
    };
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    if message.event == "overflow" {
        return Ok(Some(DirectoryWatchEvent::Overflow {
            dropped: object
                .get("dropped")
                .and_then(Value::as_bool)
                .ok_or(Error::InvalidResponse)?,
        }));
    }
    Ok(Some(DirectoryWatchEvent::Fs(FilesystemWatchEvent {
        kind: object
            .get("type")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?
            .to_owned(),
        name: object
            .get("name")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?
            .to_owned(),
        is_dir: object
            .get("isDir")
            .and_then(Value::as_bool)
            .ok_or(Error::InvalidResponse)?,
        timestamp: object
            .get("timestamp")
            .and_then(Value::as_i64)
            .ok_or(Error::InvalidResponse)?,
    })))
}
impl DirectoryWatch {
    /// Releases local ownership only. No remote stop or cleanup is guaranteed.
    pub fn close(&mut self) {
        self.closed = true;
        self.response = None;
        self.chunk = Bytes::new();
        self.offset = 0;
        self.decoder = None;
        self.held.clear();
    }
    /// Returns the next sensitive event; EOF is an error, never normal termination.
    /// Cancelling a pending pull retains this handle and its already-received bytes.
    pub async fn next(&mut self) -> Result<Option<DirectoryWatchEvent>, Error> {
        if self.closed {
            return Ok(None);
        }
        let result = self.drive().await;
        let result = match check(self.deadline) {
            Err(e) => Err(e),
            Ok(()) => result,
        };
        match result {
            Ok(event) => Ok(event),
            Err(e) => {
                self.close();
                Err(e)
            }
        }
    }
    async fn drive(&mut self) -> Result<Option<DirectoryWatchEvent>, Error> {
        let mut work = 0usize;
        let mut frames = 0usize;
        loop {
            let deadline = if self.ready {
                self.deadline
            } else {
                self.deadline.min(self.startup_deadline)
            };
            check(deadline)?;
            if self.ready {
                if self.delivered == EVENT_LIMIT {
                    return Err(Error::ResponseTooLarge);
                }
                if let Some(event) = self.held.pop_front() {
                    check(deadline)?;
                    self.delivered += 1;
                    return Ok(Some(event));
                }
            }
            if work >= QUANTUM || frames >= 256 {
                tokio::task::yield_now().await;
                check(deadline)?;
                work = 0;
                frames = 0;
            }
            if self.offset == self.chunk.len() {
                self.chunk = Bytes::new();
                self.offset = 0;
                if self.eof {
                    return Err(Error::Transport);
                }
                // reqwest 0.12 chunk() borrows response and polls its owned body;
                // cancellation safety relies on body polls not consuming unreturned chunks.
                let next = timed(
                    deadline,
                    self.response.as_mut().ok_or(Error::Transport)?.chunk(),
                )
                .await?
                .map_err(network_error)?;
                match next {
                    Some(bytes) => {
                        self.chunk = bytes;
                        continue;
                    }
                    None => {
                        self.eof = true;
                        let message = self
                            .decoder
                            .as_mut()
                            .ok_or(Error::Transport)?
                            .finish()
                            .map_err(decode_error)?;
                        if let Some(message) = message {
                            if let Some(result) = self.message(message, deadline)? {
                                return Ok(result);
                            }
                        }
                        continue;
                    }
                }
            }
            let remaining = (TOTAL_BYTES - self.total).min(if self.ready {
                usize::MAX
            } else {
                START_BYTES - self.total
            });
            let decoder = self.decoder.as_mut().ok_or(Error::Transport)?;
            let message = if remaining == 0 {
                match decoder
                    .lookahead(self.chunk[self.offset])
                    .map_err(decode_error)?
                {
                    Some(message) => message,
                    None => return Err(Error::ResponseTooLarge),
                }
            } else {
                let count = remaining
                    .min(QUANTUM - work)
                    .min(self.chunk.len() - self.offset);
                let (used, message) = decoder
                    .feed(&self.chunk[self.offset..self.offset + count])
                    .map_err(decode_error)?;
                self.offset += used;
                self.total += used;
                work += used;
                message
            };
            if let Some(message) = message {
                frames += 1;
                if let Some(result) = self.message(message, deadline)? {
                    return Ok(result);
                }
            }
        }
    }
    fn message(
        &mut self,
        message: SseMessage,
        deadline: Instant,
    ) -> Result<Option<Option<DirectoryWatchEvent>>, Error> {
        if message.event == "start" {
            if !self.ready {
                check(deadline)?;
                self.ready = true;
                return Ok(Some(None));
            }
            return Ok(None);
        }
        let event = parse_event(message)?;
        check(deadline)?;
        if let Some(event) = event {
            if !self.ready {
                if self.held.len() == EVENT_LIMIT {
                    return Err(Error::ResponseTooLarge);
                }
                self.held.push_back(event);
            } else {
                self.delivered += 1;
                return Ok(Some(Some(event)));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod deadline_and_quantum_tests {
    use super::*;
    use std::{future::Future, task::Poll};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{advance, Duration},
    };

    const START: &[u8] = b"event: start\ndata:\n\n";
    const EVENT: &[u8] = b"event: overflow\ndata: {\"dropped\":false}\n\n";
    const BAD: &[u8] = b"event: overflow\ndata: {}\n\n";

    // In these tests the retained chunk and EOF state are already available;
    // no response is needed for paths that terminate before polling transport.
    fn buffered(bytes: Vec<u8>, ready: bool, deadline: Instant) -> DirectoryWatch {
        DirectoryWatch {
            response: None,
            chunk: Bytes::from(bytes),
            offset: 0,
            decoder: Some(SseDecoder::new()),
            held: VecDeque::new(),
            total: 0,
            delivered: 0,
            ready,
            eof: false,
            deadline,
            startup_deadline: deadline,
            closed: false,
        }
    }

    // Obtain a real response before pausing time, so socket scheduling cannot
    // advance the virtual deadline. The body is empty and the peer closes.
    async fn loopback_status() -> reqwest::Response {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            assert_ne!(stream.read(&mut request).await.unwrap(), 0);
            stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap();
        server.await.unwrap();
        response
    }

    async fn poll_once<F: Future>(future: std::pin::Pin<&mut F>) -> Poll<F::Output> {
        let mut future = future;
        std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
    }

    fn expect_overflow(event: Option<DirectoryWatchEvent>) {
        assert!(matches!(
            event,
            Some(DirectoryWatchEvent::Overflow { dropped: false })
        ));
    }

    #[tokio::test]
    async fn exact_ties_precede_ready_event_invalid_eof_cap_and_status() {
        let status = loopback_status().await;
        tokio::time::pause();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut start = buffered(START.to_vec(), false, deadline);
        let mut event = buffered(EVENT.to_vec(), true, deadline);
        let mut invalid = buffered(BAD.to_vec(), true, deadline);
        let mut eof = buffered(Vec::new(), true, deadline);
        eof.eof = true;
        let mut cap = buffered(EVENT.to_vec(), true, deadline);
        cap.delivered = EVENT_LIMIT;
        let mut held = buffered(Vec::new(), true, deadline);
        held.held
            .push_back(DirectoryWatchEvent::Overflow { dropped: false });
        advance(Duration::from_secs(10)).await;
        assert_eq!(Instant::now(), deadline);
        assert!(matches!(start.drive().await, Err(Error::Timeout)));
        assert_eq!(start.offset, 0);
        assert!(matches!(
            check_status(&status, deadline),
            Err(Error::Timeout)
        ));
        for watch in [&mut event, &mut invalid, &mut eof, &mut cap, &mut held] {
            assert!(matches!(watch.next().await, Err(Error::Timeout)));
            assert!(matches!(watch.next().await, Ok(None)));
            assert!(matches!(watch.next().await, Ok(None)));
        }
    }

    #[tokio::test]
    async fn competing_outcomes_are_ready_without_deadline_expiry() {
        let status = loopback_status().await;
        tokio::time::pause();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut start = buffered(START.to_vec(), false, deadline);
        assert!(matches!(start.drive().await, Ok(None)));
        assert!(start.ready);
        let mut event = buffered(EVENT.to_vec(), true, deadline);
        expect_overflow(event.next().await.unwrap());
        let mut invalid = buffered(BAD.to_vec(), true, deadline);
        assert!(matches!(invalid.next().await, Err(Error::InvalidResponse)));
        assert!(matches!(invalid.next().await, Ok(None)));
        let mut eof = buffered(Vec::new(), true, deadline);
        eof.eof = true;
        assert!(matches!(eof.next().await, Err(Error::Transport)));
        assert!(matches!(eof.next().await, Ok(None)));
        let mut cap = buffered(EVENT.to_vec(), true, deadline);
        cap.delivered = EVENT_LIMIT;
        assert!(matches!(cap.next().await, Err(Error::ResponseTooLarge)));
        assert!(matches!(cap.next().await, Ok(None)));
        assert!(matches!(
            check_status(&status, deadline),
            Err(Error::HttpStatus { status: 403 })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn lifetime_is_from_request_start_even_after_delayed_readiness() {
        let request_start = Instant::now();
        let lifetime = request_start + Duration::from_secs(10);
        let mut stream = START.to_vec();
        stream.extend_from_slice(EVENT);
        let mut watch = buffered(stream, false, lifetime);
        watch.startup_deadline = request_start + Duration::from_secs(8);
        advance(Duration::from_secs(6)).await;
        assert!(matches!(watch.drive().await, Ok(None)));
        assert!(watch.ready);
        assert_eq!(watch.offset, START.len());
        advance(Duration::from_secs(4)).await;
        assert_eq!(Instant::now(), lifetime);
        assert!(matches!(watch.next().await, Err(Error::Timeout)));
        assert!(matches!(watch.next().await, Ok(None)));
    }

    #[tokio::test]
    async fn cancellation_at_byte_and_frame_yields_preserves_order_and_eof() {
        let response = loopback_status().await;
        tokio::time::pause();
        // First batch hits exactly the byte quantum without completing its frame;
        // subsequent batches hit the independent 256-message quantum.
        let mut stream = b":".to_vec();
        stream.extend(std::iter::repeat_n(b'x', QUANTUM - 2));
        stream.extend_from_slice(b"\n\n");
        for _ in 0..600 {
            stream.extend_from_slice(b"event: ignored\ndata: x\n\n");
        }
        stream.extend_from_slice(EVENT);
        stream.extend_from_slice(EVENT);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut watch = buffered(stream, true, deadline);
        watch.response = Some(response);
        {
            let mut next = Box::pin(watch.next());
            assert!(matches!(poll_once(next.as_mut()).await, Poll::Pending));
        }
        assert_eq!(watch.offset, QUANTUM);
        assert_eq!(watch.total, QUANTUM);
        let before = watch.offset;
        {
            let mut next = Box::pin(watch.next());
            assert!(matches!(poll_once(next.as_mut()).await, Poll::Pending));
        }
        // One byte ends the first comment frame, followed by 256 short messages.
        assert_eq!(
            watch.offset - before,
            1 + 256 * b"event: ignored\ndata: x\n\n".len()
        );
        expect_overflow(watch.next().await.unwrap());
        expect_overflow(watch.next().await.unwrap());
        assert!(matches!(watch.next().await, Err(Error::Transport)));
        assert!(matches!(watch.next().await, Ok(None)));
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_is_rechecked_after_cooperative_yield_before_ready_event() {
        let mut stream = Vec::new();
        for _ in 0..256 {
            stream.extend_from_slice(b"event: ignored\ndata: x\n\n");
        }
        stream.extend_from_slice(EVENT);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut watch = buffered(stream, true, deadline);
        {
            let mut next = Box::pin(watch.next());
            assert!(matches!(poll_once(next.as_mut()).await, Poll::Pending));
            advance(Duration::from_secs(10)).await;
            assert!(matches!(next.await, Err(Error::Timeout)));
        }
        assert!(matches!(watch.next().await, Ok(None)));
    }
}
