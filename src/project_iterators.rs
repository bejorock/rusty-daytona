//! Lazy project-token traversal through the existing bounded page operations.
//! Based on Python v2 `services.py:111-127` at commit
//! 7559e8fccd41458acce94f3f6c04b318a8c12511.
use crate::{
    Error, ImagePlatformFilter, ImageSummary, ListImagesOptions, ListMacReservationsOptions,
    ListSecretsOptions, ListSnapshotsOptions, ListVolumesOptions, MacReservationSummary,
    ProjectReadClient, SecretMetadata, SnapshotSummary, VolumeSummary,
};
use std::{
    collections::{HashSet, VecDeque},
    fmt,
};

trait PageSource {
    type Item;
    async fn fetch(&self, cursor: Option<&str>)
        -> Result<(Vec<Self::Item>, Option<String>), Error>;
}

enum Phase {
    Fetch,
    Page(Option<String>),
    Done,
}

// State transitions are shared by all five resource wrappers. In particular,
// nothing from an in-flight page is committed until its future completes.
struct State<S: PageSource> {
    source: S,
    cursor: Option<String>,
    seen: HashSet<String>,
    items: VecDeque<S::Item>,
    phase: Phase,
}

impl<S: PageSource> State<S> {
    fn new(source: S, cursor: Option<&str>) -> Self {
        let cursor = cursor.map(str::to_owned);
        let mut seen = HashSet::new();
        if let Some(cursor) = &cursor {
            seen.insert(cursor.clone());
        }
        Self {
            source,
            cursor,
            seen,
            items: VecDeque::new(),
            phase: Phase::Fetch,
        }
    }

    async fn next(&mut self) -> Result<Option<S::Item>, Error> {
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
                Phase::Fetch => match self.source.fetch(self.cursor.as_deref()).await {
                    Ok((items, cursor)) => {
                        self.items = items.into();
                        self.phase = Phase::Page(cursor);
                    }
                    Err(error) => {
                        self.phase = Phase::Done;
                        return Err(error);
                    }
                },
            }
        }
    }
}

struct ImageSource {
    client: ProjectReadClient,
    limit: Option<u16>,
    anonymous: bool,
    platform: Option<ImagePlatformFilter>,
    sandbox_id: Option<String>,
    name: Option<String>,
}
impl PageSource for ImageSource {
    type Item = ImageSummary;
    async fn fetch(
        &self,
        cursor: Option<&str>,
    ) -> Result<(Vec<Self::Item>, Option<String>), Error> {
        self.client
            .list_images(ListImagesOptions {
                cursor,
                limit: self.limit,
                anonymous: self.anonymous,
                platform: self.platform,
                sandbox_id: self.sandbox_id.as_deref(),
                name: self.name.as_deref(),
            })
            .await
            .map(|page| page.into_parts())
    }
}

struct SnapshotSource {
    client: ProjectReadClient,
    limit: Option<u16>,
    sandbox_id: Option<String>,
    name: Option<String>,
}
impl PageSource for SnapshotSource {
    type Item = SnapshotSummary;
    async fn fetch(
        &self,
        cursor: Option<&str>,
    ) -> Result<(Vec<Self::Item>, Option<String>), Error> {
        self.client
            .list_snapshots(ListSnapshotsOptions {
                cursor,
                limit: self.limit,
                sandbox_id: self.sandbox_id.as_deref(),
                name: self.name.as_deref(),
            })
            .await
            .map(|page| page.into_parts())
    }
}

macro_rules! simple_source {
    ($source:ident, $item:ty, $options:ident, $method:ident) => {
        struct $source {
            client: ProjectReadClient,
            limit: Option<u16>,
        }
        impl PageSource for $source {
            type Item = $item;
            async fn fetch(
                &self,
                cursor: Option<&str>,
            ) -> Result<(Vec<Self::Item>, Option<String>), Error> {
                self.client
                    .$method($options {
                        cursor,
                        limit: self.limit,
                    })
                    .await
                    .map(|page| page.into_parts())
            }
        }
    };
}
simple_source!(
    VolumeSource,
    VolumeSummary,
    ListVolumesOptions,
    list_volumes
);
simple_source!(
    SecretSource,
    SecretMetadata,
    ListSecretsOptions,
    list_secrets
);
simple_source!(
    ReservationSource,
    MacReservationSummary,
    ListMacReservationsOptions,
    list_mac_reservations
);

macro_rules! iterator {
    ($name:ident, $source:ident, $item:ty, $doc:literal) => {
        #[doc = $doc]
        ///
        /// At most one whole page is buffered. Each page retains the existing
        /// per-operation deadline (normally 60 seconds), bounds and replay rules;
        /// there is no global iterator deadline or cursor-count bound. An endless
        /// server can hold one `next` across unlimited empty pages and distinct
        /// cursor history can grow without bound. Results are partial projections,
        /// not proof of authorization, remote completeness or a consistent snapshot.
        /// Unlike Python's silent stop, repeated nonempty cursors yield one cycle
        /// error after the current page's items. Errors fuse the iterator. No
        /// background fetching occurs. Dropping an in-flight `next` permits retry
        /// at the same fetch cursor; shared token or fallback state may have changed,
        /// and cancellation cannot undo requests already sent.
        pub struct $name {
            state: State<$source>,
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
        impl $name {
            /// Returns the next item, fetching only after buffered items are drained.
            pub async fn next(&mut self) -> Result<Option<$item>, Error> {
                self.state.next().await
            }
        }
    };
}
iterator!(
    ProjectImageIterator,
    ImageSource,
    ImageSummary,
    "Lazy traversal of project images."
);
iterator!(
    ProjectSnapshotIterator,
    SnapshotSource,
    SnapshotSummary,
    "Lazy traversal of project snapshots."
);
iterator!(
    ProjectVolumeIterator,
    VolumeSource,
    VolumeSummary,
    "Lazy traversal of project volumes."
);
iterator!(
    ProjectSecretMetadataIterator,
    SecretSource,
    SecretMetadata,
    "Lazy traversal of project secret metadata, never secret values."
);
iterator!(
    ProjectMacReservationIterator,
    ReservationSource,
    MacReservationSummary,
    "Lazy traversal of Mac reservations."
);

impl ProjectReadClient {
    /// Constructs an owned lazy iterator without validation or I/O.
    pub fn iter_images(&self, options: ListImagesOptions<'_>) -> ProjectImageIterator {
        ProjectImageIterator {
            state: State::new(
                ImageSource {
                    client: self.clone(),
                    limit: options.limit,
                    anonymous: options.anonymous,
                    platform: options.platform,
                    sandbox_id: options.sandbox_id.map(str::to_owned),
                    name: options.name.map(str::to_owned),
                },
                options.cursor,
            ),
        }
    }

    /// Constructs an owned lazy iterator without validation or I/O.
    pub fn iter_snapshots(&self, options: ListSnapshotsOptions<'_>) -> ProjectSnapshotIterator {
        ProjectSnapshotIterator {
            state: State::new(
                SnapshotSource {
                    client: self.clone(),
                    limit: options.limit,
                    sandbox_id: options.sandbox_id.map(str::to_owned),
                    name: options.name.map(str::to_owned),
                },
                options.cursor,
            ),
        }
    }

    /// Constructs an owned lazy iterator without validation or I/O.
    pub fn iter_volumes(&self, options: ListVolumesOptions<'_>) -> ProjectVolumeIterator {
        ProjectVolumeIterator {
            state: State::new(
                VolumeSource {
                    client: self.clone(),
                    limit: options.limit,
                },
                options.cursor,
            ),
        }
    }

    /// Constructs an owned lazy iterator without validation or I/O.
    pub fn iter_secrets(&self, options: ListSecretsOptions<'_>) -> ProjectSecretMetadataIterator {
        ProjectSecretMetadataIterator {
            state: State::new(
                SecretSource {
                    client: self.clone(),
                    limit: options.limit,
                },
                options.cursor,
            ),
        }
    }

    /// Constructs an owned lazy iterator without validation or I/O.
    pub fn iter_mac_reservations(
        &self,
        options: ListMacReservationsOptions<'_>,
    ) -> ProjectMacReservationIterator {
        ProjectMacReservationIterator {
            state: State::new(
                ReservationSource {
                    client: self.clone(),
                    limit: options.limit,
                },
                options.cursor,
            ),
        }
    }
}
