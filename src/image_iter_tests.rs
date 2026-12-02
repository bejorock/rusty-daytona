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
    json!({"id":id,"name":"synthetic-secret-image-name","status":"future-state", "class":"future-class", "origin":"future-origin", "retention":"idle", "region_id":"r", "region_ids":["r","r"], "created_at":"2024-01-02T03:04:05Z", "updated_at":"2024-01-02T03:04:05Z", "format_version":1, "anonymous":true, "format_outdated":false, "platform":true, "default":false, "deprecated":false})
}

fn page(ids: &[&str], cursor: Option<&str>) -> String {
    json!({"images":ids.iter().map(|id| item(id)).collect::<Vec<_>>(), "next_cursor":cursor})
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
    result.expect("next timed out")
}

async fn next(iter: &mut ImageIterator) -> Result<Option<ImageSummary>, Error> {
    timeout(WAIT, iter.next()).await.expect("next timed out")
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
async fn owned_inputs_lazy_full_filters_order_and_empty_pages() {
    let (listener, client, _) = fixture().await;
    let mut iter = {
        let cursor = String::from(" +/é");
        let name = String::from("n +/雪");
        let sandbox = String::from("s +/é");
        client.iter_images(ListImagesOptions {
            cursor: Some(&cursor),
            limit: Some(17),
            anonymous: true,
            platform: Some(ImagePlatformFilter::Any),
            sandbox_id: Some(&sandbox),
            name: Some(&name),
        })
    };
    drop(client);
    no_request(&listener).await;
    let first = fetch(&mut iter, &listener,
        "/prefix/images/search?cursor=+%2B%2F%C3%A9&limit=17&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA",
        200, &page(&["one", "dup", "dup"], Some("next +"))).await.unwrap().unwrap();
    assert_eq!(first.expose_id(), "one");
    assert_eq!(first.expose_status(), "future-state");
    assert_eq!(first.expose_name(), Some("synthetic-secret-image-name"));
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "dup");
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "dup");
    no_request(&listener).await;
    let server = async {
        for (path, body) in [
            ("/prefix/images/search?cursor=next+%2B&limit=17&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA", page(&[], Some("middle"))),
            ("/prefix/images/search?cursor=middle&limit=17&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA", page(&[], Some("end"))),
            ("/prefix/images/search?cursor=end&limit=17&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA", page(&["tail-a", "tail-b"], None)),
        ] {
            let (mut socket, request) = receive(&listener).await;
            check_request(&request, path);
            respond(&mut socket, 200, &body).await;
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap().unwrap().expose_id(), "tail-a");
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "tail-b");
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn empty_and_absent_filters_platforms_and_terminal_cursors() {
    let (listener, client, _) = fixture().await;
    for (options, path, returned) in [
        (
            ListImagesOptions::default(),
            "/prefix/images/search?anonymous=false",
            None,
        ),
        (
            ListImagesOptions {
                cursor: Some(""),
                name: Some(""),
                sandbox_id: Some(""),
                platform: Some(ImagePlatformFilter::ProjectOnly),
                ..Default::default()
            },
            "/prefix/images/search?cursor=&anonymous=false&platform=false&sandbox_id=&name=",
            Some(""),
        ),
        (
            ListImagesOptions {
                platform: Some(ImagePlatformFilter::PlatformOnly),
                ..Default::default()
            },
            "/prefix/images/search?anonymous=false&platform=true",
            Some(""),
        ),
    ] {
        let mut iter = client.iter_images(options);
        assert_eq!(
            fetch(
                &mut iter,
                &listener,
                path,
                200,
                &page(&["a", "b"], returned)
            )
            .await
            .unwrap()
            .unwrap()
            .expose_id(),
            "a"
        );
        no_request(&listener).await;
        assert_eq!(id(&mut iter).await, "b");
        fused(&mut iter, &listener).await;
    }
    let mut iter = client.iter_images(Default::default());
    assert!(fetch(
        &mut iter,
        &listener,
        "/prefix/images/search?anonymous=false",
        200,
        &page(&[], None)
    )
    .await
    .unwrap()
    .is_none());
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn repeated_cursors_return_once_only_after_page_items() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_images(ListImagesOptions {
        cursor: Some("initial"),
        ..Default::default()
    });
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/images/search?cursor=initial&anonymous=false",
            200,
            &page(&["a", "b"], Some("initial"))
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

    let mut iter = client.iter_images(ListImagesOptions {
        cursor: Some("initial"),
        ..Default::default()
    });
    for (path, ids, cursor, expected) in [
        (
            "/prefix/images/search?cursor=initial&anonymous=false",
            vec!["a"],
            "middle",
            "a",
        ),
        (
            "/prefix/images/search?cursor=middle&anonymous=false",
            vec!["b"],
            "last",
            "b",
        ),
        (
            "/prefix/images/search?cursor=last&anonymous=false",
            vec!["c", "d"],
            "middle",
            "c",
        ),
    ] {
        assert_eq!(
            fetch(&mut iter, &listener, path, 200, &page(&ids, Some(cursor)))
                .await
                .unwrap()
                .unwrap()
                .expose_id(),
            expected
        );
    }
    assert_eq!(id(&mut iter).await, "d");
    assert_eq!(next(&mut iter).await.unwrap_err(), Error::PaginationCycle);
    fused(&mut iter, &listener).await;

    let mut iter = client.iter_images(ListImagesOptions {
        cursor: Some("start"),
        ..Default::default()
    });
    let server = async {
        for (path, body) in [
            (
                "/prefix/images/search?cursor=start&anonymous=false",
                page(&[], Some("next")),
            ),
            (
                "/prefix/images/search?cursor=next&anonymous=false",
                page(&[], Some("start")),
            ),
        ] {
            let (mut s, req) = receive(&listener).await;
            check_request(&req, path);
            respond(&mut s, 200, &body).await;
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap_err(), Error::PaginationCycle);
    fused(&mut iter, &listener).await;
}
#[tokio::test]
async fn list_errors_are_lazy_once_fused_and_sanitized() {
    let (listener, client, url) = fixture().await;
    for limit in [0, 201] {
        let mut iter = client.iter_images(ListImagesOptions {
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
            "{\"images\":[{\"synthetic-secret-server\":invalid}]}",
            Error::InvalidResponse,
        ),
    ] {
        let mut iter = client.iter_images(ListImagesOptions {
            cursor: Some("synthetic-secret-cursor"),
            ..Default::default()
        });
        let err = fetch(
            &mut iter,
            &listener,
            "/prefix/images/search?cursor=synthetic-secret-cursor&anonymous=false",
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
    let mut iter = client.iter_images(Default::default());
    let server = async {
        let (mut s, req) = receive(&listener).await;
        check_request(&req, "/prefix/images/search?anonymous=false");
        respond(&mut s, 200, &page(&[], Some("next"))).await;
        let (mut s, req) = receive(&listener).await;
        check_request(&req, "/prefix/images/search?cursor=next&anonymous=false");
        respond(&mut s, 403, "secret").await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(
        result.unwrap().unwrap_err(),
        Error::HttpStatus { status: 403 }
    );
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn response_cap_timeout_and_transport_are_once_and_fused() {
    let (listener, _, url) = fixture().await;
    let config = || DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(url.clone()),
    };
    let client = DaytonaClient::build(config(), Duration::from_secs(2), 16).unwrap();
    let mut iter = client.iter_images(Default::default());
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/images/search?anonymous=false",
            200,
            &page(&[], Some("long-cursor"))
        )
        .await
        .unwrap_err(),
        Error::ResponseTooLarge
    );
    fused(&mut iter, &listener).await;

    let client = DaytonaClient::build(config(), Duration::from_millis(100), 65536).unwrap();
    let mut iter = client.iter_images(Default::default());
    let server = async {
        let (_socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/images/search?anonymous=false");
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap_err(), Error::Timeout);
    fused(&mut iter, &listener).await;

    let client = DaytonaClient::build(config(), Duration::from_secs(2), 65536).unwrap();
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

async fn assert_closed(socket: &mut TcpStream) {
    let mut byte = [0; 1];
    match timeout(WAIT, socket.read(&mut byte)).await.unwrap() {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected local peer close: {other:?}"),
    }
}

#[tokio::test]
async fn cancelled_later_request_retries_exact_cursor_and_filters() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_images(ListImagesOptions {
        cursor: Some("initial"),
        limit: Some(9),
        anonymous: true,
        platform: Some(ImagePlatformFilter::PlatformOnly),
        name: Some("n +"),
        sandbox_id: Some("s/雪"),
    });
    assert_eq!(fetch(&mut iter, &listener, "/prefix/images/search?cursor=initial&limit=9&anonymous=true&platform=true&sandbox_id=s%2F%E9%9B%AA&name=n+%2B", 200, &page(&["a", "b"], Some("retry"))).await.unwrap().unwrap().expose_id(), "a");
    assert_eq!(id(&mut iter).await, "b");
    let path = "/prefix/images/search?cursor=retry&limit=9&anonymous=true&platform=true&sandbox_id=s%2F%E9%9B%AA&name=n+%2B";
    let mut stalled = {
        let pending = iter.next();
        tokio::pin!(pending);
        let incoming = receive(&listener);
        tokio::pin!(incoming);
        tokio::select! {
            result = &mut pending => panic!("stalled next completed: {result:?}"),
            result = timeout(WAIT, &mut incoming) => {let (socket, request) = result.unwrap(); check_request(&request, path); socket}
        }
    };
    assert_closed(&mut stalled).await;
    assert_eq!(
        fetch(&mut iter, &listener, path, 200, &page(&["retry"], None))
            .await
            .unwrap()
            .unwrap()
            .expose_id(),
        "retry"
    );
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn debug_redacts_values_and_state() {
    let (listener, client, url) = fixture().await;
    let mut iter = client.iter_images(ListImagesOptions {
        cursor: Some("synthetic-secret-cursor"),
        limit: Some(173),
        anonymous: true,
        platform: Some(ImagePlatformFilter::Any),
        name: Some("synthetic-secret-filter"),
        sandbox_id: Some("synthetic-secret-box"),
    });
    let before = format!("{iter:?}");
    assert_eq!(fetch(&mut iter, &listener, "/prefix/images/search?cursor=synthetic-secret-cursor&limit=173&anonymous=true&platform=any&sandbox_id=synthetic-secret-box&name=synthetic-secret-filter", 200, &page(&["synthetic-secret-item-a", "synthetic-secret-item-b"], Some("synthetic-secret-next"))).await.unwrap().unwrap().expose_id(), "synthetic-secret-item-a");
    let after = format!("{iter:?}");
    assert_eq!(before, after);
    for rendered in [before, after] {
        assert!(!rendered.contains("synthetic-secret"));
        assert!(!rendered.contains(KEY));
        assert!(!rendered.contains(&url));
        assert!(!rendered.contains("173"));
    }
    assert_eq!(id(&mut iter).await, "synthetic-secret-item-b");
    no_request(&listener).await;
}
#[tokio::test]
async fn later_page_fallback_is_shared_with_subsequent_pages_and_isolated_client() {
    let (listener, client, url) = fixture().await;
    let independent = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(url),
    })
    .unwrap();
    let mut iter = client.iter_images(ListImagesOptions {
        cursor: Some("start"),
        limit: Some(8),
        anonymous: true,
        platform: Some(ImagePlatformFilter::ProjectOnly),
        name: Some("n +"),
        sandbox_id: Some("s/雪"),
    });
    assert_eq!(fetch(&mut iter, &listener, "/prefix/images/search?cursor=start&limit=8&anonymous=true&platform=false&sandbox_id=s%2F%E9%9B%AA&name=n+%2B", 200, &page(&["a"], Some("middle"))).await.unwrap().unwrap().expose_id(), "a");
    let server = async {
        for (path, status, body) in [
            ("/prefix/images/search?cursor=middle&limit=8&anonymous=true&platform=false&sandbox_id=s%2F%E9%9B%AA&name=n+%2B", 404, String::new()),
            ("/prefix/images?cursor=middle&limit=8&anonymous=true&platform=false&sandbox_id=s%2F%E9%9B%AA&name=n+%2B", 200, page(&["b", "c"], Some("last"))),
        ] {
            let (mut s, req) = receive(&listener).await;
            check_request(&req, path);
            respond(&mut s, status, &body).await;
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap().unwrap().expose_id(), "b");
    assert_eq!(id(&mut iter).await, "c");
    no_request(&listener).await;
    assert_eq!(fetch(&mut iter, &listener, "/prefix/images?cursor=last&limit=8&anonymous=true&platform=false&sandbox_id=s%2F%E9%9B%AA&name=n+%2B", 200, &page(&["d"], None)).await.unwrap().unwrap().expose_id(), "d");
    fused(&mut iter, &listener).await;
    let mut separate = independent.iter_images(Default::default());
    assert_eq!(
        fetch(
            &mut separate,
            &listener,
            "/prefix/images/search?anonymous=false",
            200,
            &page(&["independent"], None)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "independent"
    );
    fused(&mut separate, &listener).await;
}

#[tokio::test]
async fn cancellation_after_fallback_retries_cursor_on_cached_route() {
    let (listener, client, _) = fixture().await;
    let mut iter = client.iter_images(ListImagesOptions {
        cursor: Some("start"),
        limit: Some(8),
        anonymous: true,
        platform: Some(ImagePlatformFilter::Any),
        name: Some("n +"),
        sandbox_id: Some("s/雪"),
    });
    let search = "/prefix/images/search?cursor=start&limit=8&anonymous=true&platform=any&sandbox_id=s%2F%E9%9B%AA&name=n+%2B";
    let list = "/prefix/images?cursor=start&limit=8&anonymous=true&platform=any&sandbox_id=s%2F%E9%9B%AA&name=n+%2B";
    let mut stalled = {
        let pending = iter.next();
        tokio::pin!(pending);
        let server = async {
            let (mut first, req) = receive(&listener).await;
            check_request(&req, search);
            respond(&mut first, 404, "").await;
            let (second, req) = receive(&listener).await;
            check_request(&req, list);
            second
        };
        tokio::pin!(server);
        tokio::select! {
            result = &mut pending => panic!("unexpected completion: {result:?}"),
            result = timeout(WAIT, &mut server) => result.unwrap(),
        }
    };
    assert_closed(&mut stalled).await;
    assert_eq!(
        fetch(&mut iter, &listener, list, 200, &page(&["one"], None))
            .await
            .unwrap()
            .unwrap()
            .expose_id(),
        "one"
    );
    fused(&mut iter, &listener).await;
}
