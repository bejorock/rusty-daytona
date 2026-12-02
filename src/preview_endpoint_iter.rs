//! Lazy preview endpoint traversal over the one-page platform operation.
use crate::{DaytonaClient, Error, PreviewEndpoint, PreviewEndpointListOptions};
use std::{
    collections::{HashSet, VecDeque},
    fmt,
};

/// Lazy traversal of bounded preview endpoint pages, not a snapshot or stream.
///
/// At most one page is buffered, but cursor history requires O(distinct nonempty
/// cursors) memory without a global bound. Page count, item count, consecutive
/// empty pages and traversal time are also unbounded. Per-page timeouts are not
/// traversal deadlines. Items retain the order and duplicates received; this is
/// not a completeness, consistency, reachability or service ordering guarantee.
/// Unlike Python, a repeated nonempty cursor returns one error. Dropping a pending
/// `next` permits retry of that page, but the server may already have seen or
/// completed the canceled request. No background work is started.
pub struct PreviewEndpointIterator {
    client: DaytonaClient,
    sandbox_id: String,
    options: PreviewEndpointListOptions,
    seen: HashSet<String>,
    items: VecDeque<PreviewEndpoint>,
    phase: Phase,
}

enum Phase {
    Fetch,
    Page(Option<String>),
    Done,
}

impl fmt::Debug for PreviewEndpointIterator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreviewEndpointIterator([REDACTED])")
    }
}

impl PreviewEndpointIterator {
    /// Returns the next endpoint, fetching only after buffered items are drained.
    /// A page error or cursor cycle is returned once and fuses the iterator.
    pub async fn next(&mut self) -> Result<Option<PreviewEndpoint>, Error> {
        loop {
            if let Some(item) = self.items.pop_front() {
                return Ok(Some(item));
            }
            match &mut self.phase {
                Phase::Done => return Ok(None),
                Phase::Page(cursor) => match cursor.take() {
                    None => self.phase = Phase::Done,
                    Some(cursor) if cursor.is_empty() => self.phase = Phase::Done,
                    Some(cursor) if !self.seen.insert(cursor.clone()) => {
                        self.phase = Phase::Done;
                        return Err(Error::PaginationCycle);
                    }
                    Some(cursor) => {
                        self.options.cursor = Some(cursor);
                        self.phase = Phase::Fetch;
                    }
                },
                Phase::Fetch => {
                    // Commit neither page nor error before completion. If this
                    // future is dropped, this exact cursor remains retryable.
                    match self
                        .client
                        .list_preview_endpoints(&self.sandbox_id, self.options.clone())
                        .await
                    {
                        Ok(page) => {
                            let (items, cursor) = page.into_parts();
                            self.items = items.into();
                            self.phase = Phase::Page(cursor);
                        }
                        Err(error) => {
                            self.phase = Phase::Done;
                            return Err(error);
                        }
                    }
                }
            }
        }
    }
}

impl DaytonaClient {
    /// Construct an owned, lazy iterator without validation or network I/O.
    /// Each fetch delegates unchanged to `list_preview_endpoints`.
    pub fn iter_preview_endpoints(
        &self,
        sandbox_id: &str,
        options: PreviewEndpointListOptions,
    ) -> PreviewEndpointIterator {
        let mut seen = HashSet::new();
        if let Some(cursor) = options.cursor.as_ref().filter(|cursor| !cursor.is_empty()) {
            seen.insert(cursor.clone());
        }
        PreviewEndpointIterator {
            client: self.clone(),
            sandbox_id: sandbox_id.to_owned(),
            options,
            seen,
            items: VecDeque::new(),
            phase: Phase::Fetch,
        }
    }
}

#[cfg(test)]
#[path = "preview_endpoint_iter_tests.rs"]
mod tests;
