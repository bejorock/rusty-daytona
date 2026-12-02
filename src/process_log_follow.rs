//! Pull-only process-log SSE driver. Opening and event projection are separate.
use crate::{
    network_error,
    process_log_follow_events::{is_deliverable, project_process_log_event, ProcessLogEvent},
    sse_decoder::{SseDecodeError, SseDecoder, SseMessage},
    Error,
};
use bytes::Bytes;
use std::{fmt, future::Future};
use tokio::time::Instant;

const RAW_LIMIT: usize = 2_097_152;
const EVENT_LIMIT: usize = 256;
const WORK_QUANTUM: usize = 16_384;

pub(crate) fn check_follow_deadline(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::Timeout)
    } else {
        Ok(())
    }
}

pub(crate) async fn before_follow_deadline<T>(
    deadline: Instant,
    future: impl Future<Output = T>,
) -> Result<T, Error> {
    check_follow_deadline(deadline)?;
    let result = tokio::time::timeout_at(deadline, future).await;
    check_follow_deadline(deadline)?;
    result.map_err(|_| Error::Timeout)
}

fn decode_error(error: SseDecodeError) -> Error {
    match error {
        SseDecodeError::FrameTooLarge => Error::ResponseTooLarge,
        SseDecodeError::InvalidUtf8 | SseDecodeError::Finished => Error::InvalidResponse,
    }
}

/// A single, bounded HTTP stream. Explicitly exposed checkpoints and events may
/// contain secrets. An EOF event is not a guarantee of process success or log
/// completeness. There is no reconnect, background reader, or remote signal.
pub struct ProcessLogFollow {
    response: Option<reqwest::Response>,
    chunk: Bytes,
    offset: usize,
    decoder: Option<SseDecoder>,
    process_id: String,
    deadline: Instant,
    consumed: usize,
    delivered: usize,
    cursor: Option<String>,
    http_ended: bool,
    #[cfg(test)]
    before_read: Option<(usize, tokio::sync::oneshot::Sender<()>)>,
    #[cfg(test)]
    expire_after_frame: bool,
    #[cfg(test)]
    expire_after_projection: bool,
    #[cfg(test)]
    unread_at_accept: usize,
}

impl fmt::Debug for ProcessLogFollow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProcessLogFollow([REDACTED])")
    }
}

impl ProcessLogFollow {
    pub(crate) fn new(response: reqwest::Response, process_id: String, deadline: Instant) -> Self {
        Self {
            response: Some(response),
            chunk: Bytes::new(),
            offset: 0,
            decoder: Some(SseDecoder::with_ids()),
            process_id,
            deadline,
            consumed: 0,
            delivered: 0,
            cursor: None,
            http_ended: false,
            #[cfg(test)]
            before_read: None,
            #[cfg(test)]
            expire_after_frame: false,
            #[cfg(test)]
            expire_after_projection: false,
            #[cfg(test)]
            unread_at_accept: 0,
        }
    }

    /// Stop local reading and release the response, buffered chunk, and framer.
    /// This does not signal the remote process; the accepted cursor is retained.
    pub fn close(&mut self) {
        self.response = None;
        self.chunk = Bytes::new();
        self.offset = 0;
        self.decoder = None;
    }

    /// Deliberately expose the last fully accepted event checkpoint, if any.
    pub fn expose_cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }

    /// Pull one event. A terminal event or error fuses this handle. Dropping a
    /// borrowed pending pull does not start background work or discard buffered
    /// input; a later pull can continue from the same state.
    pub async fn next(&mut self) -> Result<Option<ProcessLogEvent>, Error> {
        if self.response.is_none() {
            return Ok(None);
        }
        let result = self.next_inner().await;
        if result.is_err()
            || result
                .as_ref()
                .is_ok_and(|event| event.as_ref().is_some_and(ProcessLogEvent::is_eof))
        {
            self.close();
        }
        result
    }

    // No await between framing, projection, the last deadline check, and
    // committing the checkpoint: cancellation cannot lose an accepted event.
    fn accept(&mut self, frame: SseMessage) -> Result<Option<ProcessLogEvent>, Error> {
        check_follow_deadline(self.deadline)?;
        if is_deliverable(&frame.event) && self.delivered == EVENT_LIMIT {
            check_follow_deadline(self.deadline)?;
            return Err(Error::ResponseTooLarge);
        }
        let projected = project_process_log_event(frame, &self.process_id);
        #[cfg(test)]
        if std::mem::take(&mut self.expire_after_projection) {
            self.deadline = Instant::now();
        }
        check_follow_deadline(self.deadline)?;
        let event = projected?;
        if let Some(ref event) = event {
            let cursor = event.expose_cursor().to_owned();
            check_follow_deadline(self.deadline)?;
            self.cursor = Some(cursor);
            self.delivered += 1;
            #[cfg(test)]
            {
                self.unread_at_accept = self.chunk.len() - self.offset;
            }
        }
        Ok(event)
    }

    async fn next_inner(&mut self) -> Result<Option<ProcessLogEvent>, Error> {
        let mut work = 0usize;
        loop {
            check_follow_deadline(self.deadline)?;
            if self.offset == self.chunk.len() {
                if self.http_ended {
                    return Err(Error::Transport);
                }
                self.chunk = Bytes::new();
                self.offset = 0;
                #[cfg(test)]
                if self
                    .before_read
                    .as_ref()
                    .is_some_and(|(minimum, _)| self.consumed > *minimum)
                {
                    if let Some((_, observer)) = self.before_read.take() {
                        let _ = observer.send(());
                    }
                }
                let response = self.response.as_mut().ok_or(Error::Transport)?;
                let next = before_follow_deadline(self.deadline, response.chunk()).await?;
                check_follow_deadline(self.deadline)?;
                match next.map_err(network_error)? {
                    Some(chunk) => {
                        self.chunk = chunk;
                        if self.chunk.is_empty() {
                            before_follow_deadline(self.deadline, tokio::task::yield_now()).await?;
                            continue;
                        }
                    }
                    None => {
                        self.http_ended = true;
                        // finish handles only a held CR, never an unterminated line.
                        let framed = self.decoder.as_mut().ok_or(Error::Transport)?.finish();
                        check_follow_deadline(self.deadline)?;
                        if let Some(frame) = framed.map_err(decode_error)? {
                            if let Some(event) = self.accept(frame)? {
                                return Ok(Some(event));
                            }
                        }
                        check_follow_deadline(self.deadline)?;
                        return Err(Error::Transport);
                    }
                }
            }
            if self.consumed == RAW_LIMIT {
                // A pending bare CR can complete a frame without consuming this
                // lookahead byte. CRLF needs another raw byte and exceeds cap.
                let framed = self
                    .decoder
                    .as_mut()
                    .ok_or(Error::Transport)?
                    .lookahead(self.chunk[self.offset]);
                check_follow_deadline(self.deadline)?;
                if let Some(Some(frame)) = framed.map_err(decode_error)? {
                    if let Some(event) = self.accept(frame)? {
                        return Ok(Some(event));
                    }
                }
                check_follow_deadline(self.deadline)?;
                return Err(Error::ResponseTooLarge);
            }
            let available = (self.chunk.len() - self.offset)
                .min(RAW_LIMIT - self.consumed)
                .min(WORK_QUANTUM - work);
            let framed = self
                .decoder
                .as_mut()
                .ok_or(Error::Transport)?
                .feed(&self.chunk[self.offset..self.offset + available]);
            #[cfg(test)]
            if self.expire_after_frame && (framed.is_err() || matches!(&framed, Ok((_, Some(_))))) {
                self.expire_after_frame = false;
                self.deadline = Instant::now();
            }
            check_follow_deadline(self.deadline)?;
            let (used, frame) = framed.map_err(decode_error)?;
            self.offset += used;
            self.consumed += used;
            work += used;
            if let Some(frame) = frame {
                if let Some(event) = self.accept(frame)? {
                    return Ok(Some(event));
                }
            }
            if work == WORK_QUANTUM {
                before_follow_deadline(self.deadline, tokio::task::yield_now()).await?;
                work = 0;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn observe_before_read(&mut self, sender: tokio::sync::oneshot::Sender<()>) {
        self.before_read = Some((self.consumed, sender));
    }

    #[cfg(test)]
    pub(crate) fn consumed_raw(&self) -> usize {
        self.consumed
    }

    #[cfg(test)]
    pub(crate) fn expire_during_next_frame(&mut self) {
        self.expire_after_frame = true;
    }

    #[cfg(test)]
    pub(crate) fn expire_during_next_projection(&mut self) {
        self.expire_after_projection = true;
    }

    #[cfg(test)]
    pub(crate) fn unread_at_accept(&self) -> usize {
        self.unread_at_accept
    }
}
