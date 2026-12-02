use super::*;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-secret-key";
const WAIT: Duration = Duration::from_secs(3);

async fn fixture() -> (TcpListener, DaytonaClient, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", listener.local_addr().unwrap());
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(url.clone()),
    })
    .unwrap();
    (listener, client, url)
}

fn item(id: &str) -> Value {
    json!({"id":id,"name":"synthetic-secret-name","status":"future-state","region_id":"r","kind":"future-kind","class":"future-class","region_ids":["r","r"], "created_at":"2024-01-02T03:04:05Z","updated_at":"2024-01-02T03:04:05Z"})
}

fn page(ids: &[&str], cursor: Option<&str>) -> String {
    json!({"snapshots":ids.iter().map(|id| item(id)).collect::<Vec<_>>(), "next_cursor":cursor})
        .to_string()
}

async fn no_request(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(60), listener.accept())
        .await
        .is_err());
}

async fn receive(listener: &TcpListener) -> (TcpStream, String) {
    let (mut socket, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
    let mut buf = Vec::new();
    loop {
        let mut part = [0; 1024];
        let n = timeout(WAIT, socket.read(&mut part))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        buf.extend_from_slice(&part[..n]);
        assert!(buf.len() < 16384);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    (socket, String::from_utf8(buf).unwrap())
}

fn check_request(request: &str, path: &str) {
    assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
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
            "missing header {header}"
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
    iter: &mut SnapshotIterator,
    listener: &TcpListener,
    path: &str,
    status: u16,
    body: &str,
) -> Result<Option<SnapshotSummary>, Error> {
    let server = async {
        let (mut socket, request) = receive(listener).await;
        check_request(&request, path);
        respond(&mut socket, status, body).await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    result.expect("next timed out")
}

async fn next(iter: &mut SnapshotIterator) -> Result<Option<SnapshotSummary>, Error> {
    timeout(WAIT, iter.next()).await.expect("next timed out")
}

async fn id(iter: &mut SnapshotIterator) -> String {
    next(iter).await.unwrap().unwrap().expose_id().to_owned()
}

async fn fused(iter: &mut SnapshotIterator, listener: &TcpListener) {
    assert!(next(iter).await.unwrap().is_none());
    assert!(next(iter).await.unwrap().is_none());
    no_request(listener).await;
}

#[tokio::test]
async fn owned_lazy_encoded_cursor_buffer_and_empty_page() {
    let (listener, client, _) = fixture().await;
    let mut iter = {
        let cursor = String::from(" +/é");
        let name = String::from("n +/雪");
        let sandbox = String::from("s +/é");
        let iter = client.iter_snapshots(ListSnapshotsOptions {
            cursor: Some(&cursor),
            limit: Some(17),
            name: Some(&name),
            sandbox_id: Some(&sandbox),
        });
        drop(cursor);
        drop(name);
        drop(sandbox);
        drop(client);
        iter
    };
    no_request(&listener).await;
    let body = page(&["one", "duplicate", "duplicate"], Some("next +"));
    let first = fetch(
        &mut iter,
        &listener,
        "/prefix/snapshots/search?cursor=+%2B%2F%C3%A9&limit=17&name=n+%2B%2F%E9%9B%AA&sandbox_id=s+%2B%2F%C3%A9",
        200,
        &body,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(first.expose_id(), "one");
    assert_eq!(first.expose_name(), "synthetic-secret-name");
    assert_eq!(first.expose_status(), "future-state");
    assert_eq!(first.expose_region_id(), "r");
    assert_eq!(first.expose_kind(), "future-kind");
    assert_eq!(first.expose_sandbox_class(), "future-class");
    assert_eq!(first.expose_region_ids(), ["r", "r"]);
    assert_eq!(first.expose_created_at(), "2024-01-02T03:04:05Z");
    assert_eq!(first.expose_updated_at(), "2024-01-02T03:04:05Z");
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "duplicate");
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "duplicate");
    no_request(&listener).await;
    let server = async {
        let (mut socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/snapshots/search?cursor=next+%2B&limit=17&name=n+%2B%2F%E9%9B%AA&sandbox_id=s+%2B%2F%C3%A9");
        respond(&mut socket, 200, &page(&[], Some("last"))).await;
        let (mut socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/snapshots/search?cursor=last&limit=17&name=n+%2B%2F%E9%9B%AA&sandbox_id=s+%2B%2F%C3%A9");
        respond(&mut socket, 200, &page(&["tail-a", "tail-b"], None)).await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap().unwrap().expose_id(), "tail-a");
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "tail-b");
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn default_and_explicit_empty_cursor_terminal_with_buffer() {
    let (listener, client, _) = fixture().await;
    for (cursor, path) in [
        (None, "/prefix/snapshots/search"),
        (Some(""), "/prefix/snapshots/search?cursor="),
    ] {
        let mut iter = client.iter_snapshots(ListSnapshotsOptions {
            cursor,
            limit: None,
            ..Default::default()
        });
        let body = page(&["first", "second"], Some(""));
        assert_eq!(
            fetch(&mut iter, &listener, path, 200, &body)
                .await
                .unwrap()
                .unwrap()
                .expose_id(),
            "first"
        );
        no_request(&listener).await;
        assert_eq!(id(&mut iter).await, "second");
        fused(&mut iter, &listener).await;
    }
}

#[tokio::test]
async fn immediate_and_long_cycle_report_once_after_draining() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("start"),
        limit: None,
        ..Default::default()
    });
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/snapshots/search?cursor=start",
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

    let mut iter = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("initial"),
        limit: Some(2),
        ..Default::default()
    });
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/snapshots/search?cursor=initial&limit=2",
            200,
            &page(&["one"], Some("middle"))
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "one"
    );
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/snapshots/search?cursor=middle&limit=2",
            200,
            &page(&["two", "three"], Some("initial"))
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "two"
    );
    assert_eq!(id(&mut iter).await, "three");
    assert_eq!(next(&mut iter).await.unwrap_err(), Error::PaginationCycle);
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn errors_once_fused_and_redacted() {
    let (listener, client, url) = fixture().await;
    for limit in [0, 201] {
        let mut iter = client.iter_snapshots(ListSnapshotsOptions {
            cursor: Some("synthetic-secret-cursor"),
            limit: Some(limit),
            ..Default::default()
        });
        no_request(&listener).await;
        assert_eq!(next(&mut iter).await.unwrap_err(), Error::InvalidListLimit);
        fused(&mut iter, &listener).await;
    }
    for (status, body, expected) in [
        (
            403,
            "synthetic-secret-server",
            Error::HttpStatus { status: 403 },
        ),
        (
            200,
            "{\"snapshots\":[{\"synthetic-secret-server\": invalid}]}",
            Error::InvalidResponse,
        ),
    ] {
        let mut iter = client.iter_snapshots(ListSnapshotsOptions {
            cursor: Some("synthetic-secret-cursor"),
            limit: None,
            ..Default::default()
        });
        let err = fetch(
            &mut iter,
            &listener,
            "/prefix/snapshots/search?cursor=synthetic-secret-cursor",
            status,
            body,
        )
        .await
        .unwrap_err();
        assert_eq!(err, expected);
        for rendered in [format!("{err:?}"), format!("{err}")] {
            assert!(!rendered.contains("synthetic-secret"));
            assert!(!rendered.contains(&url));
        }
        fused(&mut iter, &listener).await;
    }
}

#[tokio::test]
async fn independent_iterators_do_not_share_cursors() {
    let (listener, client, _) = fixture().await;
    let mut a = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("a"),
        limit: Some(1),
        ..Default::default()
    });
    let mut b = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("b"),
        limit: Some(2),
        ..Default::default()
    });
    assert_eq!(
        fetch(
            &mut a,
            &listener,
            "/prefix/snapshots/search?cursor=a&limit=1",
            200,
            &page(&["a1"], Some("a-next"))
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "a1"
    );
    assert_eq!(
        fetch(
            &mut b,
            &listener,
            "/prefix/snapshots/search?cursor=b&limit=2",
            200,
            &page(&["b1"], Some("b-next"))
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "b1"
    );
    assert_eq!(
        fetch(
            &mut b,
            &listener,
            "/prefix/snapshots/search?cursor=b-next&limit=2",
            200,
            &page(&["b2"], None)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "b2"
    );
    assert_eq!(
        fetch(
            &mut a,
            &listener,
            "/prefix/snapshots/search?cursor=a-next&limit=1",
            200,
            &page(&["a2"], None)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "a2"
    );
    fused(&mut a, &listener).await;
    fused(&mut b, &listener).await;
}

#[tokio::test]
async fn cancelled_actual_fetch_retries_same_cursor_then_progresses() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("initial"),
        limit: Some(9),
        name: Some("filter +"),
        sandbox_id: Some("box/雪"),
    });
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/snapshots/search?cursor=initial&limit=9&name=filter+%2B&sandbox_id=box%2F%E9%9B%AA",
            200,
            &page(&["buffer-a", "buffer-b"], Some("retry"))
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "buffer-a"
    );
    assert_eq!(id(&mut iter).await, "buffer-b");
    let mut stalled_socket = {
        let pending = iter.next();
        tokio::pin!(pending);
        let accept = receive(&listener);
        tokio::pin!(accept);
        tokio::select! {
            result = &mut pending => panic!("stalled next completed: {result:?}"),
            result = timeout(WAIT, &mut accept) => {
                let (socket, request) = result.unwrap();
                check_request(&request, "/prefix/snapshots/search?cursor=retry&limit=9&name=filter+%2B&sandbox_id=box%2F%E9%9B%AA");
                socket
            }
        }
    };
    let mut byte = [0; 1];
    match timeout(WAIT, stalled_socket.read(&mut byte)).await.unwrap() {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected local peer close: {other:?}"),
    }
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/snapshots/search?cursor=retry&limit=9&name=filter+%2B&sandbox_id=box%2F%E9%9B%AA",
            200,
            &page(&["retry-a", "retry-b"], Some("after"))
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "retry-a"
    );
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "retry-b");
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/snapshots/search?cursor=after&limit=9&name=filter+%2B&sandbox_id=box%2F%E9%9B%AA",
            200,
            &page(&["end"], None)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "end"
    );
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn iterator_debug_is_fully_redacted_in_fetch_and_buffered_states() {
    let (listener, client, url) = fixture().await;
    let mut iter = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("synthetic-secret-cursor"),
        limit: Some(173),
        name: Some("synthetic-secret-filter"),
        sandbox_id: Some("synthetic-secret-box"),
    });
    let before = format!("{iter:?}");
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/snapshots/search?cursor=synthetic-secret-cursor&limit=173&name=synthetic-secret-filter&sandbox_id=synthetic-secret-box",
            200,
            &page(
                &["synthetic-secret-item-a", "synthetic-secret-item-b"],
                Some("synthetic-secret-next")
            )
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "synthetic-secret-item-a"
    );
    let buffered = format!("{iter:?}");
    assert_eq!(
        before, buffered,
        "debug must not reveal state, count, cursor or contents"
    );
    for rendered in [before, buffered] {
        assert!(!rendered.contains("synthetic-secret"));
        assert!(!rendered.contains(KEY));
        assert!(!rendered.contains(&url));
        assert!(!rendered.contains("173"));
    }
    assert_eq!(id(&mut iter).await, "synthetic-secret-item-b");
    no_request(&listener).await;
}

#[tokio::test]
async fn empty_filters_missing_cursor_whitespace_and_empty_pages() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_snapshots(ListSnapshotsOptions {
        name: Some(""),
        sandbox_id: Some(""),
        cursor: Some(""),
        limit: None,
    });
    let server = async {
        for (path, body) in [
            (
                "/prefix/snapshots/search?cursor=&name=&sandbox_id=",
                page(&[], Some(" ")),
            ),
            (
                "/prefix/snapshots/search?cursor=+&name=&sandbox_id=",
                page(&[], Some("next")),
            ),
            (
                "/prefix/snapshots/search?cursor=next&name=&sandbox_id=",
                json!({"snapshots":[item("a"),item("b")]}).to_string(),
            ),
        ] {
            let (mut socket, request) = receive(&listener).await;
            check_request(&request, path);
            respond(&mut socket, 200, &body).await;
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap().unwrap().expose_id(), "a");
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "b");
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn empty_cycle_page_reports_once() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("start"),
        ..Default::default()
    });
    let server = async {
        for (path, body) in [
            (
                "/prefix/snapshots/search?cursor=start",
                page(&[], Some("next")),
            ),
            (
                "/prefix/snapshots/search?cursor=next",
                page(&[], Some("start")),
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
}

#[tokio::test]
async fn fallback_cache_shared_across_interleaved_iterators_and_isolated_client() {
    let (listener, client, url) = fixture().await;
    let other = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(url),
    })
    .unwrap();
    let mut a = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("a"),
        limit: Some(3),
        ..Default::default()
    });
    let mut b = client.clone().iter_snapshots(ListSnapshotsOptions {
        cursor: Some("b"),
        ..Default::default()
    });
    let server = async {
        for (path, status, body) in [
            (
                "/prefix/snapshots/search?cursor=a&limit=3",
                404,
                String::new(),
            ),
            (
                "/prefix/snapshots?cursor=a&limit=3",
                200,
                page(&["a1", "a2"], Some("a-next")),
            ),
        ] {
            let (mut socket, request) = receive(&listener).await;
            check_request(&request, path);
            respond(&mut socket, status, &body).await;
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, a.next()), server);
    assert_eq!(result.unwrap().unwrap().unwrap().expose_id(), "a1");
    assert_eq!(
        fetch(
            &mut b,
            &listener,
            "/prefix/snapshots?cursor=b",
            200,
            &page(&["b1"], Some("b-next"))
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "b1"
    );
    assert_eq!(id(&mut a).await, "a2");
    no_request(&listener).await;
    let server = async {
        let (mut socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/snapshots");
        respond(&mut socket, 200, &page(&[], None)).await;
    };
    let (result, ()) = tokio::join!(
        timeout(WAIT, client.list_snapshots(Default::default())),
        server
    );
    assert!(result.unwrap().is_ok());
    let mut independent = other.iter_snapshots(Default::default());
    assert_eq!(
        fetch(
            &mut independent,
            &listener,
            "/prefix/snapshots/search",
            200,
            &page(&["independent"], None)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "independent"
    );
    let server = async {
        for (path, status, body) in [
            (
                "/prefix/snapshots?cursor=a-next&limit=3",
                410,
                r#"{"code":"GONE"}"#.to_owned(),
            ),
            (
                "/prefix/snapshots/search?cursor=a-next&limit=3",
                200,
                page(&["a3"], Some("end")),
            ),
        ] {
            let (mut socket, request) = receive(&listener).await;
            check_request(&request, path);
            respond(&mut socket, status, &body).await;
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, a.next()), server);
    assert_eq!(result.unwrap().unwrap().unwrap().expose_id(), "a3");
    assert_eq!(
        fetch(
            &mut b,
            &listener,
            "/prefix/snapshots/search?cursor=b-next",
            200,
            &page(&["b2"], None)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "b2"
    );
    assert_eq!(
        fetch(
            &mut a,
            &listener,
            "/prefix/snapshots/search?cursor=end&limit=3",
            200,
            &page(&["a4"], None)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "a4"
    );
    let server = async {
        let (mut socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/sandboxes/search");
        respond(&mut socket, 200, r#"{"sandboxes":[]}"#).await;
    };
    let (result, ()) = tokio::join!(
        timeout(WAIT, client.list_sandboxes(Default::default())),
        server
    );
    result.unwrap().unwrap();
    fused(&mut a, &listener).await;
    fused(&mut b, &listener).await;
    fused(&mut independent, &listener).await;
}

#[tokio::test]
async fn cancellation_after_fallback_retries_cursor_in_updated_mode() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("start"),
        limit: Some(8),
        name: Some("n +"),
        sandbox_id: Some("s/雪"),
    });
    let mut stalled = {
        let pending = iter.next();
        tokio::pin!(pending);
        let server = async {
            let (mut first, request) = receive(&listener).await;
            check_request(
                &request,
                "/prefix/snapshots/search?cursor=start&limit=8&name=n+%2B&sandbox_id=s%2F%E9%9B%AA",
            );
            respond(&mut first, 404, "").await;
            let (second, request) = receive(&listener).await;
            check_request(
                &request,
                "/prefix/snapshots?cursor=start&limit=8&name=n+%2B&sandbox_id=s%2F%E9%9B%AA",
            );
            second
        };
        tokio::pin!(server);
        tokio::select! {
            result = &mut pending => panic!("unexpected completion: {result:?}"),
            result = timeout(WAIT, &mut server) => result.unwrap(),
        }
    };
    let mut byte = [0; 1];
    match timeout(WAIT, stalled.read(&mut byte)).await.unwrap() {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected local peer close: {other:?}"),
    }
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/snapshots?cursor=start&limit=8&name=n+%2B&sandbox_id=s%2F%E9%9B%AA",
            200,
            &page(&["one"], Some("next"))
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "one"
    );
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/snapshots?cursor=next&limit=8&name=n+%2B&sandbox_id=s%2F%E9%9B%AA",
            200,
            &page(&["two"], None)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "two"
    );
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn invalid_later_item_rejects_entire_page_and_fuses() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_snapshots(Default::default());
    let body =
        json!({"snapshots":[item("valid-first"), {"id":"bad"}], "next_cursor":"next"}).to_string();
    assert_eq!(
        fetch(&mut iter, &listener, "/prefix/snapshots/search", 200, &body)
            .await
            .unwrap_err(),
        Error::InvalidResponse
    );
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn fallback_second_leg_error_is_terminal_and_fused() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_snapshots(ListSnapshotsOptions {
        cursor: Some("same"),
        ..Default::default()
    });
    let server = async {
        for (path, status, body) in [
            ("/prefix/snapshots/search?cursor=same", 404, ""),
            ("/prefix/snapshots?cursor=same", 410, r#"{"code":"GONE"}"#),
        ] {
            let (mut socket, request) = receive(&listener).await;
            check_request(&request, path);
            respond(&mut socket, status, body).await;
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(
        result.unwrap().unwrap_err(),
        Error::HttpStatus { status: 410 }
    );
    fused(&mut iter, &listener).await;
}
