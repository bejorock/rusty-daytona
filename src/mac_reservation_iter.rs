//! Lazy reservation traversal based on official Python v2 at commit
//! 7559e8fccd41458acce94f3f6c04b318a8c12511, `services.py:111-127,928-936`.
use crate::{DaytonaClient, Error, ListMacReservationsOptions, MacReservationSummary};
use std::{
    collections::{HashSet, VecDeque},
    fmt,
};

/// Lazy traversal of partial reservation projections, not a consistent snapshot.
///
/// One bounded page is buffered. Cursor history, page count and traversal time
/// are unbounded. Unlike Python's silent termination, a repeated nonempty cursor
/// produces one error. Dropping a pending request permits retry of the same cursor
/// but does not guarantee the server canceled it. This is not a full Python model
/// or proof of authorization, availability, ordering or completeness.
pub struct MacReservationIterator {
    client: DaytonaClient,
    cursor: Option<String>,
    limit: Option<u16>,
    seen: HashSet<String>,
    items: VecDeque<MacReservationSummary>,
    phase: Phase,
}

enum Phase {
    Fetch,
    Page(Option<String>),
    Done,
}

impl fmt::Debug for MacReservationIterator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacReservationIterator([REDACTED])")
    }
}

impl MacReservationIterator {
    /// Returns the next item without prefetching. An error is returned once and
    /// fuses the iterator. Cancellation while fetching leaves that cursor retryable.
    pub async fn next(&mut self) -> Result<Option<MacReservationSummary>, Error> {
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
                        self.cursor = Some(cursor);
                        self.phase = Phase::Fetch;
                    }
                },
                Phase::Fetch => {
                    // Do not commit a page or error until the future completes.
                    match self
                        .client
                        .list_mac_reservations(ListMacReservationsOptions {
                            cursor: self.cursor.as_deref(),
                            limit: self.limit,
                        })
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
    /// Constructs an owned iterator without validation or network I/O.
    /// Results are partial projections and traversal is not a snapshot.
    pub fn iter_mac_reservations(
        &self,
        options: ListMacReservationsOptions<'_>,
    ) -> MacReservationIterator {
        let cursor = options.cursor.map(str::to_owned);
        let mut seen = HashSet::new();
        if let Some(cursor) = &cursor {
            seen.insert(cursor.clone());
        }
        MacReservationIterator {
            client: self.clone(),
            cursor,
            limit: options.limit,
            seen,
            items: VecDeque::new(),
            phase: Phase::Fetch,
        }
    }
}
