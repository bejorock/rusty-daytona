//! Lazy iteration through the existing image page operation.
use super::{DaytonaClient, Error, ImagePlatformFilter, ImageSummary, ListImagesOptions};
use std::{
    collections::{HashSet, VecDeque},
    fmt,
};

/// Lazy iteration over partial image projections, not a consistent snapshot.
///
/// At most one page is buffered, but distinct cursor history and the number of
/// empty pages are unbounded. A repeated nonempty cursor produces an error,
/// unlike Python's silent stop. Dropping a pending `next` allows retrying the
/// same cursor but cannot undo transmitted work; shared fallback state may have
/// changed, so the route may differ. Per-request bounds and deadlines still
/// apply. No ordering, completeness, readiness or live authorization is proven.
pub struct ImageIterator {
    client: DaytonaClient,
    cursor: Option<String>,
    limit: Option<u16>,
    anonymous: bool,
    platform: Option<ImagePlatformFilter>,
    sandbox_id: Option<String>,
    name: Option<String>,
    seen: HashSet<String>,
    items: VecDeque<ImageSummary>,
    phase: Phase,
}

enum Phase {
    Fetch,
    Page(Option<String>),
    Done,
}

impl fmt::Debug for ImageIterator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImageIterator([REDACTED])")
    }
}

impl ImageIterator {
    /// Returns the next item, fetching only when the buffered page is drained.
    /// Errors are returned once; subsequent calls return `Ok(None)`.
    pub async fn next(&mut self) -> Result<Option<ImageSummary>, Error> {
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
                    // Nothing is committed until the list future completes.
                    match self
                        .client
                        .list_images(ListImagesOptions {
                            cursor: self.cursor.as_deref(),
                            limit: self.limit,
                            anonymous: self.anonymous,
                            platform: self.platform,
                            sandbox_id: self.sandbox_id.as_deref(),
                            name: self.name.as_deref(),
                        })
                        .await
                    {
                        Ok(page) => {
                            self.items = page.items.into();
                            self.phase = Phase::Page(page.next_cursor);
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
    /// Constructs an owned image iterator without validation or network I/O.
    ///
    /// Results are partial wire projections, not full Python image models or
    /// proof of remote readiness, completeness, ordering or consistency.
    pub fn iter_images(&self, options: ListImagesOptions<'_>) -> ImageIterator {
        let cursor = options.cursor.map(str::to_owned);
        let mut seen = HashSet::new();
        if let Some(cursor) = &cursor {
            seen.insert(cursor.clone());
        }
        ImageIterator {
            client: self.clone(),
            cursor,
            limit: options.limit,
            anonymous: options.anonymous,
            platform: options.platform,
            sandbox_id: options.sandbox_id.map(str::to_owned),
            name: options.name.map(str::to_owned),
            seen,
            items: VecDeque::new(),
            phase: Phase::Fetch,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DaytonaConfig;
    use serde_json::{json, Value};
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    const KEY: &str = "synthetic-image-key";
    const WAIT: Duration = Duration::from_secs(3);

    async fn fixture(cap: usize, request_timeout: Duration) -> (TcpListener, DaytonaClient) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/prefix", listener.local_addr().unwrap());
        let client = DaytonaClient::build(
            DaytonaConfig {
                api_key: Some(KEY.into()),
                api_url: Some(url),
            },
            request_timeout,
            cap,
        )
        .unwrap();
        (listener, client)
    }
    fn item(id: &str) -> Value {
        json!({"id":id,"name":"secret-image-name","status":"future-status", "class":"future-class", "origin":"future-origin", "retention":"idle", "region_id":"region", "region_ids":[], "created_at":"2024-01-02T03:04:05Z", "updated_at":"2024-01-02T03:04:05Z", "format_version":1, "anonymous":false, "format_outdated":false, "platform":false, "default":false, "deprecated":false})
    }
    fn page(ids: &[&str], cursor: Option<&str>) -> String {
        json!({"images": ids.iter().map(|id| item(id)).collect::<Vec<_>>(), "next_cursor": cursor})
            .to_string()
    }
    async fn no_request(listener: &TcpListener) {
        assert!(timeout(Duration::from_millis(60), listener.accept())
            .await
            .is_err());
    }
    async fn receive(listener: &TcpListener) -> (TcpStream, String) {
        let (mut socket, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        let mut bytes = Vec::new();
        loop {
            let mut buf = [0; 1024];
            let n = timeout(WAIT, socket.read(&mut buf)).await.unwrap().unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
            assert!(bytes.len() < 16384);
            if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        (socket, String::from_utf8(bytes).unwrap())
    }
    fn check_request(request: &str, path: &str) {
        assert!(
            request.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
            "{request}"
        );
        let lower = request.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(
                lower.contains(&format!("\r\n{header}\r\n")),
                "missing {header}"
            );
        }
        assert!(request.ends_with("\r\n\r\n"));
        assert!(!lower.contains("content-length:"));
    }
    async fn respond(socket: &mut TcpStream, status: u16, body: &str) {
        let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        timeout(WAIT, socket.write_all(wire.as_bytes()))
            .await
            .unwrap()
            .unwrap();
    }
    async fn fetch(
        iter: &mut ImageIterator,
        listener: &TcpListener,
        path: &str,
        status: u16,
        body: &str,
    ) -> Result<Option<ImageSummary>, Error> {
        let server = async {
            let (mut socket, request) = receive(listener).await;
            check_request(&request, path);
            respond(&mut socket, status, body).await;
        };
        let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
        result.unwrap()
    }
    async fn next(iter: &mut ImageIterator) -> Result<Option<ImageSummary>, Error> {
        timeout(WAIT, iter.next()).await.unwrap()
    }
    async fn id(iter: &mut ImageIterator) -> String {
        next(iter).await.unwrap().unwrap().expose_id().to_owned()
    }
    async fn fused(iter: &mut ImageIterator, listener: &TcpListener) {
        assert!(next(iter).await.unwrap().is_none());
        assert!(next(iter).await.unwrap().is_none());
        no_request(listener).await;
    }

    #[tokio::test]
    async fn owns_filters_is_lazy_preserves_duplicates_and_skips_empty_pages() {
        let (listener, client) = fixture(65536, WAIT).await;
        let mut iter = {
            let cursor = String::from(" +/é");
            let name = String::from("n +/雪");
            let sandbox = String::from("s +/é");
            let iter = client.iter_images(ListImagesOptions {
                cursor: Some(&cursor),
                limit: Some(17),
                anonymous: true,
                platform: Some(ImagePlatformFilter::Any),
                sandbox_id: Some(&sandbox),
                name: Some(&name),
            });
            drop(cursor);
            drop(name);
            drop(sandbox);
            drop(client);
            iter
        };
        assert_eq!(format!("{iter:?}"), "ImageIterator([REDACTED])");
        no_request(&listener).await;
        let first = fetch(&mut iter, &listener, "/prefix/images/search?cursor=+%2B%2F%C3%A9&limit=17&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA", 200, &page(&["one", "duplicate", "duplicate"], Some("next +"))).await.unwrap().unwrap();
        assert_eq!(first.expose_id(), "one");
        assert_eq!(first.expose_status(), "future-status");
        assert_eq!(format!("{iter:?}"), "ImageIterator([REDACTED])");
        no_request(&listener).await;
        assert_eq!(id(&mut iter).await, "duplicate");
        no_request(&listener).await;
        assert_eq!(id(&mut iter).await, "duplicate");
        no_request(&listener).await;
        let server = async {
            for (cursor, response) in [
                ("next+%2B", page(&[], Some("middle"))),
                ("middle", page(&[], Some("last"))),
                ("last", page(&["tail-a", "tail-b"], None)),
            ] {
                let (mut socket, request) = receive(&listener).await;
                check_request(&request, &format!("/prefix/images/search?cursor={cursor}&limit=17&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA"));
                respond(&mut socket, 200, &response).await;
            }
        };
        let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
        assert_eq!(result.unwrap().unwrap().unwrap().expose_id(), "tail-a");
        no_request(&listener).await;
        assert_eq!(id(&mut iter).await, "tail-b");
        fused(&mut iter, &listener).await;
    }

    #[tokio::test]
    async fn platform_empty_and_absent_filters_terminal_cursors() {
        let (listener, client) = fixture(65536, WAIT).await;
        for (cursor, platform, name, sandbox, path, end, items) in [
            (
                None,
                None,
                None,
                None,
                "/prefix/images/search?anonymous=false",
                None,
                vec![],
            ),
            (
                Some(""),
                Some(ImagePlatformFilter::ProjectOnly),
                Some(""),
                Some(""),
                "/prefix/images/search?cursor=&anonymous=false&platform=false&sandbox_id=&name=",
                Some(""),
                vec!["a", "b"],
            ),
            (
                None,
                Some(ImagePlatformFilter::PlatformOnly),
                None,
                None,
                "/prefix/images/search?anonymous=false&platform=true",
                Some(""),
                vec!["a", "b"],
            ),
        ] {
            let mut iter = client.iter_images(ListImagesOptions {
                cursor,
                platform,
                name,
                sandbox_id: sandbox,
                ..Default::default()
            });
            let first = fetch(&mut iter, &listener, path, 200, &page(&items, end))
                .await
                .unwrap();
            if items.is_empty() {
                assert!(first.is_none());
            } else {
                assert_eq!(first.unwrap().expose_id(), "a");
                no_request(&listener).await;
                assert_eq!(id(&mut iter).await, "b");
            }
            fused(&mut iter, &listener).await;
        }
    }

    #[tokio::test]
    async fn repeated_cursors_report_after_page_items_once() {
        let (listener, client) = fixture(65536, WAIT).await;
        // Initial-cursor repetition, with multiple items.
        let mut iter = client.iter_images(ListImagesOptions {
            cursor: Some("start"),
            ..Default::default()
        });
        assert_eq!(
            fetch(
                &mut iter,
                &listener,
                "/prefix/images/search?cursor=start&anonymous=false",
                200,
                &page(&["a", "b"], Some("start"))
            )
            .await
            .unwrap()
            .unwrap()
            .expose_id(),
            "a"
        );
        assert_eq!(id(&mut iter).await, "b");
        assert_eq!(next(&mut iter).await.unwrap_err(), Error::PaginationCycle);
        fused(&mut iter, &listener).await;
        // Longer cycle with an empty repeated-cursor page.
        let mut iter = client.iter_images(Default::default());
        let server = async {
            for (path, body) in [
                (
                    "/prefix/images/search?anonymous=false",
                    page(&[], Some("one")),
                ),
                (
                    "/prefix/images/search?cursor=one&anonymous=false",
                    page(&[], Some("two")),
                ),
                (
                    "/prefix/images/search?cursor=two&anonymous=false",
                    page(&[], Some("one")),
                ),
            ] {
                let (mut socket, request) = receive(&listener).await;
                check_request(&request, path);
                respond(&mut socket, 200, &body).await;
            }
        };
        let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
        assert_eq!(result.unwrap().unwrap_err(), Error::PaginationCycle);
        fused(&mut iter, &listener).await;
        // A noninitial current cursor repeats itself after its page's items.
        let mut iter = client.iter_images(Default::default());
        assert_eq!(
            fetch(
                &mut iter,
                &listener,
                "/prefix/images/search?anonymous=false",
                200,
                &page(&["first"], Some("self"))
            )
            .await
            .unwrap()
            .unwrap()
            .expose_id(),
            "first"
        );
        assert_eq!(
            fetch(
                &mut iter,
                &listener,
                "/prefix/images/search?cursor=self&anonymous=false",
                200,
                &page(&["second", "third"], Some("self"))
            )
            .await
            .unwrap()
            .unwrap()
            .expose_id(),
            "second"
        );
        assert_eq!(id(&mut iter).await, "third");
        assert_eq!(next(&mut iter).await.unwrap_err(), Error::PaginationCycle);
        fused(&mut iter, &listener).await;
    }

    #[tokio::test]
    async fn validation_response_and_transport_errors_fuse_and_are_redacted() {
        let (listener, client) = fixture(512, Duration::from_millis(150)).await;
        for limit in [0, 201] {
            let mut iter = client.iter_images(ListImagesOptions {
                limit: Some(limit),
                cursor: Some("secret-cursor"),
                name: Some("secret-filter"),
                ..Default::default()
            });
            no_request(&listener).await;
            assert_eq!(next(&mut iter).await.unwrap_err(), Error::InvalidListLimit);
            fused(&mut iter, &listener).await;
        }
        for (status, body, expected) in [
            (
                403,
                "secret-body".to_owned(),
                Error::HttpStatus { status: 403 },
            ),
            (
                200,
                "{\"images\":\"secret-body\"}".to_owned(),
                Error::InvalidResponse,
            ),
            (200, "x".repeat(513), Error::ResponseTooLarge),
        ] {
            let mut iter = client.iter_images(ListImagesOptions {
                name: Some("secret-filter"),
                ..Default::default()
            });
            let err = fetch(
                &mut iter,
                &listener,
                "/prefix/images/search?anonymous=false&name=secret-filter",
                status,
                &body,
            )
            .await
            .unwrap_err();
            assert_eq!(err, expected);
            for representation in [format!("{err:?}"), format!("{err}")] {
                for secret in [KEY, "secret-body", "secret-filter", "127.0.0.1"] {
                    assert!(!representation.contains(secret));
                }
            }
            fused(&mut iter, &listener).await;
        }
        // An error following an empty nonterminal page propagates.
        let mut iter = client.iter_images(Default::default());
        let server = async {
            let (mut socket, request) = receive(&listener).await;
            check_request(&request, "/prefix/images/search?anonymous=false");
            respond(&mut socket, 200, &page(&[], Some("later"))).await;
            let (mut socket, request) = receive(&listener).await;
            check_request(
                &request,
                "/prefix/images/search?cursor=later&anonymous=false",
            );
            respond(&mut socket, 403, "secret-body").await;
        };
        let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
        assert_eq!(
            result.unwrap().unwrap_err(),
            Error::HttpStatus { status: 403 }
        );
        fused(&mut iter, &listener).await;
        // A held response times out, once.
        let mut iter = client.iter_images(Default::default());
        let server = async {
            let (socket, request) = receive(&listener).await;
            check_request(&request, "/prefix/images/search?anonymous=false");
            tokio::time::sleep(Duration::from_millis(250)).await;
            drop(socket);
        };
        let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
        assert_eq!(result.unwrap().unwrap_err(), Error::Timeout);
        fused(&mut iter, &listener).await;
        // An accepted connection reset before headers is a transport failure.
        let mut iter = client.iter_images(Default::default());
        let server = async {
            let (socket, request) = receive(&listener).await;
            check_request(&request, "/prefix/images/search?anonymous=false");
            drop(socket);
        };
        let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
        assert_eq!(result.unwrap().unwrap_err(), Error::Transport);
        fused(&mut iter, &listener).await;
    }

    #[tokio::test]
    async fn cancellation_retries_same_later_cursor_and_all_filters() {
        let (listener, client) = fixture(65536, WAIT).await;
        let mut iter = client.iter_images(ListImagesOptions {
            cursor: Some("initial"),
            limit: Some(7),
            anonymous: true,
            platform: Some(ImagePlatformFilter::PlatformOnly),
            sandbox_id: Some("s +"),
            name: Some("n /"),
        });
        let initial = "/prefix/images/search?cursor=initial&limit=7&anonymous=true&platform=true&sandbox_id=s+%2B&name=n+%2F";
        let later = "/prefix/images/search?cursor=later&limit=7&anonymous=true&platform=true&sandbox_id=s+%2B&name=n+%2F";
        assert_eq!(
            fetch(
                &mut iter,
                &listener,
                initial,
                200,
                &page(&["first"], Some("later"))
            )
            .await
            .unwrap()
            .unwrap()
            .expose_id(),
            "first"
        );
        let mut pending = Box::pin(iter.next());
        let (mut socket, request) = tokio::select! {
            result = &mut pending => panic!("unexpected completion: {result:?}"),
            request = receive(&listener) => request,
        };
        check_request(&request, later);
        drop(pending);
        let mut byte = [0; 1];
        match timeout(WAIT, socket.read(&mut byte)).await.unwrap() {
            Ok(0) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("expected canceled connection closure: {other:?}"),
        }
        assert_eq!(
            fetch(&mut iter, &listener, later, 200, &page(&["last"], None))
                .await
                .unwrap()
                .unwrap()
                .expose_id(),
            "last"
        );
        fused(&mut iter, &listener).await;
    }

    #[tokio::test]
    async fn pagination_crosses_fallback_and_uses_shared_cache() {
        let (listener, client) = fixture(65536, WAIT).await;
        let mut iter = client.iter_images(ListImagesOptions {
            limit: Some(5),
            anonymous: true,
            platform: Some(ImagePlatformFilter::Any),
            sandbox_id: Some("sb /"),
            name: Some("nm +"),
            ..Default::default()
        });
        let suffix = "limit=5&anonymous=true&platform=any&sandbox_id=sb+%2F&name=nm+%2B";
        assert_eq!(
            fetch(
                &mut iter,
                &listener,
                &format!("/prefix/images/search?{suffix}"),
                200,
                &page(&["first"], Some("one"))
            )
            .await
            .unwrap()
            .unwrap()
            .expose_id(),
            "first"
        );
        let server = async {
            let (mut socket, request) = receive(&listener).await;
            check_request(
                &request,
                &format!("/prefix/images/search?cursor=one&{suffix}"),
            );
            respond(&mut socket, 404, "").await;
            let (mut socket, request) = receive(&listener).await;
            check_request(&request, &format!("/prefix/images?cursor=one&{suffix}"));
            respond(&mut socket, 200, &page(&["second"], Some("two"))).await;
        };
        let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
        assert_eq!(result.unwrap().unwrap().unwrap().expose_id(), "second");
        assert_eq!(
            fetch(
                &mut iter,
                &listener,
                &format!("/prefix/images?cursor=two&{suffix}"),
                200,
                &page(&["third"], None)
            )
            .await
            .unwrap()
            .unwrap()
            .expose_id(),
            "third"
        );
        fused(&mut iter, &listener).await;
        // A separately built client at the same endpoint starts at search.
        let url = format!("http://{}/prefix", listener.local_addr().unwrap());
        let independent = DaytonaClient::new(DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(url),
        })
        .unwrap();
        let mut other = independent.iter_images(Default::default());
        assert!(fetch(
            &mut other,
            &listener,
            "/prefix/images/search?anonymous=false",
            200,
            &page(&[], None)
        )
        .await
        .unwrap()
        .is_none());
        fused(&mut other, &listener).await;
    }

    #[tokio::test]
    async fn cancellation_after_fallback_transition_retries_cursor_on_cached_route() {
        let (listener, client) = fixture(65536, WAIT).await;
        let mut iter = client.iter_images(ListImagesOptions {
            cursor: Some("secret-cursor"),
            name: Some("secret-name"),
            ..Default::default()
        });
        let mut pending = Box::pin(iter.next());
        let (mut first, request) = tokio::select! {
            result = &mut pending => panic!("unexpected completion: {result:?}"),
            request = receive(&listener) => request,
        };
        check_request(
            &request,
            "/prefix/images/search?cursor=secret-cursor&anonymous=false&name=secret-name",
        );
        respond(&mut first, 404, "").await;
        let (mut held, request) = tokio::select! {
            result = &mut pending => panic!("unexpected completion: {result:?}"),
            request = receive(&listener) => request,
        };
        let fallback = "/prefix/images?cursor=secret-cursor&anonymous=false&name=secret-name";
        check_request(&request, fallback);
        drop(pending);
        let mut byte = [0; 1];
        match timeout(WAIT, held.read(&mut byte)).await.unwrap() {
            Ok(0) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("expected canceled connection closure: {other:?}"),
        }
        assert_eq!(
            fetch(
                &mut iter,
                &listener,
                fallback,
                200,
                &page(&["result"], None)
            )
            .await
            .unwrap()
            .unwrap()
            .expose_id(),
            "result"
        );
        fused(&mut iter, &listener).await;
    }
}
