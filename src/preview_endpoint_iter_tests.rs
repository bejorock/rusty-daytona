//! Synthetic loopback tests of the public iterator and its real page operation.
use crate::{
    DaytonaClient, DaytonaConfig, Error, PreviewEndpoint, PreviewEndpointIterator,
    PreviewEndpointListOptions,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-iterator-key";
const WAIT: Duration = Duration::from_secs(3);

async fn fixture(cap: usize, key: &str, prefix: &str) -> (TcpListener, DaytonaClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(format!("http://{}{prefix}", listener.local_addr().unwrap())),
        },
        WAIT,
        cap,
    )
    .unwrap();
    (listener, client)
}
fn item(port: i32) -> Value {
    json!({"port":port,"public":port % 2 == 0,"url":format!("https://url-sentinel.invalid/{port}"),"created_at":"2024-02-29T12:34:56Z"})
}
fn page(ports: &[i32], cursor: Option<&str>) -> String {
    json!({"ports":ports.iter().map(|p| item(*p)).collect::<Vec<_>>(),"next_cursor":cursor})
        .to_string()
}
fn projection(item: &PreviewEndpoint, port: i32) {
    assert_eq!(item.port(), port);
    assert_eq!(item.public(), port % 2 == 0);
    assert_eq!(
        item.expose_url(),
        format!("https://url-sentinel.invalid/{port}")
    );
    assert_eq!(item.expose_created_at(), "2024-02-29T12:34:56Z");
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
fn check(request: &str, path: &str, key: &str) {
    assert!(
        request.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
        "{request}"
    );
    let lower = request.to_ascii_lowercase();
    for header in [
        format!("authorization: bearer {key}"),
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
    iter: &mut PreviewEndpointIterator,
    listener: &TcpListener,
    path: &str,
    status: u16,
    body: &str,
) -> Result<Option<PreviewEndpoint>, Error> {
    let server = async {
        let (mut socket, request) = receive(listener).await;
        check(&request, path, KEY);
        respond(&mut socket, status, body).await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    result.unwrap()
}
async fn next(iter: &mut PreviewEndpointIterator) -> Result<Option<PreviewEndpoint>, Error> {
    timeout(WAIT, iter.next()).await.unwrap()
}
async fn fused(iter: &mut PreviewEndpointIterator, listener: &TcpListener) {
    assert!(next(iter).await.unwrap().is_none());
    assert!(next(iter).await.unwrap().is_none());
    no_request(listener).await;
}

#[tokio::test]
async fn owns_inputs_lazy_wire_and_order_through_empty_pages() {
    let (listener, client) = fixture(65536, KEY, "/prefix").await;
    let mut iter = {
        let id = String::from("id /é");
        let options = PreviewEndpointListOptions {
            cursor: Some(" +/é".into()),
            limit: Some(17),
        };
        let iter = client.iter_preview_endpoints(&id, options);
        drop(id);
        drop(client);
        iter
    };
    let redacted = "PreviewEndpointIterator([REDACTED])";
    assert_eq!(format!("{iter:?}"), redacted);
    no_request(&listener).await;
    let first = fetch(
        &mut iter,
        &listener,
        "/prefix/sandboxes/id%20%2F%C3%A9/ports?cursor=+%2B%2F%C3%A9&limit=17",
        200,
        &page(&[1, 2, 2], Some("next +")),
    )
    .await
    .unwrap()
    .unwrap();
    projection(&first, 1);
    assert_eq!(format!("{iter:?}"), redacted);
    no_request(&listener).await;
    projection(&next(&mut iter).await.unwrap().unwrap(), 2);
    no_request(&listener).await;
    projection(&next(&mut iter).await.unwrap().unwrap(), 2);
    no_request(&listener).await;
    let server = async {
        for (cursor, body) in [
            ("next+%2B", page(&[], Some("middle"))),
            ("middle", page(&[], Some("last"))),
            ("last", page(&[3, 4], None)),
        ] {
            let (mut socket, request) = receive(&listener).await;
            check(
                &request,
                &format!("/prefix/sandboxes/id%20%2F%C3%A9/ports?cursor={cursor}&limit=17"),
                KEY,
            );
            respond(&mut socket, 200, &body).await;
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    projection(&result.unwrap().unwrap().unwrap(), 3);
    no_request(&listener).await;
    projection(&next(&mut iter).await.unwrap().unwrap(), 4);
    fused(&mut iter, &listener).await;
    assert_eq!(format!("{iter:?}"), redacted);
}

#[tokio::test]
async fn terminal_cursors_and_preflight_match_direct_page() {
    let (listener, client) = fixture(65536, KEY, "/prefix").await;
    for (initial, path, body) in [
        (
            None,
            "/prefix/sandboxes/id/ports",
            "{\"ports\":[]}".to_owned(),
        ),
        (
            Some(""),
            "/prefix/sandboxes/id/ports?cursor=",
            page(&[7], Some("")),
        ),
        (None, "/prefix/sandboxes/id/ports", page(&[], None)),
    ] {
        let mut iter = client.iter_preview_endpoints(
            "id",
            PreviewEndpointListOptions {
                cursor: initial.map(str::to_owned),
                limit: None,
            },
        );
        let got = fetch(&mut iter, &listener, path, 200, &body).await.unwrap();
        if initial.is_some() {
            projection(&got.unwrap(), 7);
        } else {
            assert!(got.is_none());
        }
        fused(&mut iter, &listener).await;
    }
    for (id, limit) in [
        ("", Some(1)),
        ("valid", Some(0)),
        ("valid", Some(201)),
        ("..", Some(0)),
        ("..", Some(201)),
    ] {
        let options = PreviewEndpointListOptions {
            cursor: Some("secret-cursor".into()),
            limit,
        };
        let mut iter = client.iter_preview_endpoints(id, options.clone());
        no_request(&listener).await;
        let direct = client
            .list_preview_endpoints(id, options)
            .await
            .unwrap_err();
        assert_eq!(next(&mut iter).await.unwrap_err(), direct);
        fused(&mut iter, &listener).await;
    }
}

#[tokio::test]
async fn cycle_is_reported_after_items_once_including_seed_and_empty_pages() {
    let (listener, client) = fixture(65536, KEY, "/prefix").await;
    let mut iter = client.iter_preview_endpoints(
        "id",
        PreviewEndpointListOptions {
            cursor: Some("seed".into()),
            limit: None,
        },
    );
    projection(
        &fetch(
            &mut iter,
            &listener,
            "/prefix/sandboxes/id/ports?cursor=seed",
            200,
            &page(&[1, 2], Some("seed")),
        )
        .await
        .unwrap()
        .unwrap(),
        1,
    );
    projection(&next(&mut iter).await.unwrap().unwrap(), 2);
    assert_eq!(next(&mut iter).await.unwrap_err(), Error::PaginationCycle);
    fused(&mut iter, &listener).await;
    let mut iter = client.iter_preview_endpoints("id", Default::default());
    projection(
        &fetch(
            &mut iter,
            &listener,
            "/prefix/sandboxes/id/ports",
            200,
            &page(&[3], Some("same")),
        )
        .await
        .unwrap()
        .unwrap(),
        3,
    );
    projection(
        &fetch(
            &mut iter,
            &listener,
            "/prefix/sandboxes/id/ports?cursor=same",
            200,
            &page(&[4], Some("same")),
        )
        .await
        .unwrap()
        .unwrap(),
        4,
    );
    assert_eq!(next(&mut iter).await.unwrap_err(), Error::PaginationCycle);
    fused(&mut iter, &listener).await;
    let mut iter = client.iter_preview_endpoints("id", Default::default());
    let server = async {
        for (path, body) in [
            ("/prefix/sandboxes/id/ports", page(&[], Some("one"))),
            (
                "/prefix/sandboxes/id/ports?cursor=one",
                page(&[], Some("two")),
            ),
            (
                "/prefix/sandboxes/id/ports?cursor=two",
                page(&[], Some("one")),
            ),
        ] {
            let (mut socket, request) = receive(&listener).await;
            check(&request, path, KEY);
            respond(&mut socket, 200, &body).await;
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap_err(), Error::PaginationCycle);
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn bad_pages_status_and_limits_are_errors_once_without_partial_results() {
    let (listener, client) = fixture(65536, KEY, "/prefix").await;
    let bad_item = json!({"ports":[item(5),{"port":"bad","public":true,"url":"url-sentinel","created_at":"2024-02-29T12:34:56Z"}],"next_cursor":"next"}).to_string();
    let oversized_items = json!({"ports":vec![json!(null); 201]}).to_string();
    for (body, expected) in [
        ("{}".to_owned(), Error::InvalidResponse),
        ("{\"ports\":{}}".to_owned(), Error::InvalidResponse),
        (bad_item, Error::InvalidResponse),
        (
            json!({"ports":[item(5)],"next_cursor":4}).to_string(),
            Error::InvalidResponse,
        ),
        (oversized_items, Error::ResponseTooLarge),
        ("x".repeat(65537), Error::ResponseTooLarge),
    ] {
        let mut iter = client.iter_preview_endpoints(
            "id-sentinel",
            PreviewEndpointListOptions {
                cursor: Some("cursor-sentinel".into()),
                limit: None,
            },
        );
        let err = fetch(
            &mut iter,
            &listener,
            "/prefix/sandboxes/id-sentinel/ports?cursor=cursor-sentinel",
            200,
            &body,
        )
        .await
        .unwrap_err();
        assert_eq!(err, expected);
        for repr in [format!("{err:?}"), format!("{err}")] {
            for secret in [
                KEY,
                "id-sentinel",
                "cursor-sentinel",
                "url-sentinel",
                "127.0.0.1",
            ] {
                assert!(!repr.contains(secret));
            }
        }
        assert_eq!(format!("{iter:?}"), "PreviewEndpointIterator([REDACTED])");
        fused(&mut iter, &listener).await;
    }
    let mut iter = client.iter_preview_endpoints(
        "id-sentinel",
        PreviewEndpointListOptions {
            cursor: Some("cursor-sentinel".into()),
            limit: None,
        },
    );
    let server = async {
        let (mut socket, request) = receive(&listener).await;
        check(
            &request,
            "/prefix/sandboxes/id-sentinel/ports?cursor=cursor-sentinel",
            KEY,
        );
        socket.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 100\r\n\r\nbody-sentinel").await.unwrap();
        let mut byte = [0; 1];
        match timeout(WAIT, socket.read(&mut byte)).await.unwrap() {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("expected status-first closure: {other:?}"),
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    let err = result.unwrap().unwrap_err();
    assert_eq!(err, Error::HttpStatus { status: 409 });
    for repr in [format!("{err:?}"), format!("{err}")] {
        for secret in [
            KEY,
            "id-sentinel",
            "cursor-sentinel",
            "body-sentinel",
            "127.0.0.1",
        ] {
            assert!(!repr.contains(secret));
        }
    }
    fused(&mut iter, &listener).await;
    let mut iter = client.iter_preview_endpoints("id", Default::default());
    let server = async {
        let (mut socket, request) = receive(&listener).await;
        check(&request, "/prefix/sandboxes/id/ports", KEY);
        respond(&mut socket, 200, &page(&[], Some("later"))).await;
        let (mut socket, request) = receive(&listener).await;
        check(&request, "/prefix/sandboxes/id/ports?cursor=later", KEY);
        respond(&mut socket, 200, "{\"ports\":null}").await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap_err(), Error::InvalidResponse);
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn cancellation_after_accept_retries_same_page_and_never_replays_items() {
    let (listener, client) = fixture(65536, KEY, "/prefix").await;
    let mut iter = client.iter_preview_endpoints(
        "id",
        PreviewEndpointListOptions {
            cursor: Some("initial".into()),
            limit: Some(7),
        },
    );
    projection(
        &fetch(
            &mut iter,
            &listener,
            "/prefix/sandboxes/id/ports?cursor=initial&limit=7",
            200,
            &page(&[1], Some("later")),
        )
        .await
        .unwrap()
        .unwrap(),
        1,
    );
    let path = "/prefix/sandboxes/id/ports?cursor=later&limit=7";
    let mut pending = Box::pin(iter.next());
    let (mut socket, request) = tokio::select! {
        result = &mut pending => panic!("unexpected completion: {result:?}"),
        request = receive(&listener) => request,
    };
    check(&request, path, KEY);
    drop(pending);
    let mut byte = [0; 1];
    match timeout(WAIT, socket.read(&mut byte)).await.unwrap() {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("expected local cancellation closure: {other:?}"),
    }
    no_request(&listener).await;
    projection(
        &fetch(&mut iter, &listener, path, 200, &page(&[2, 3], None))
            .await
            .unwrap()
            .unwrap(),
        2,
    );
    no_request(&listener).await;
    projection(&next(&mut iter).await.unwrap().unwrap(), 3);
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn independently_configured_clients_are_isolated() {
    let (first_listener, first_client) = fixture(65536, KEY, "/prefix").await;
    let second_key = "synthetic-second-key";
    let (second_listener, second_client) = fixture(65536, second_key, "/other").await;
    let mut first = first_client.iter_preview_endpoints("one", Default::default());
    let mut second = second_client.iter_preview_endpoints("two", Default::default());
    let server = async {
        let (mut socket, request) = receive(&second_listener).await;
        check(&request, "/other/sandboxes/two/ports", second_key);
        assert!(!request.contains(KEY));
        respond(&mut socket, 200, &page(&[2], None)).await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, second.next()), server);
    projection(&result.unwrap().unwrap().unwrap(), 2);
    no_request(&first_listener).await;
    projection(
        &fetch(
            &mut first,
            &first_listener,
            "/prefix/sandboxes/one/ports",
            200,
            &page(&[1], None),
        )
        .await
        .unwrap()
        .unwrap(),
        1,
    );
    fused(&mut first, &first_listener).await;
    fused(&mut second, &second_listener).await;
}

#[tokio::test]
async fn item_limit_boundary_and_transport_failure_fuse() {
    let (listener, client) = fixture(65536, KEY, "/prefix").await;
    let ports = vec![9; 200];
    let mut iter = client.iter_preview_endpoints("id", Default::default());
    projection(
        &fetch(
            &mut iter,
            &listener,
            "/prefix/sandboxes/id/ports",
            200,
            &page(&ports, None),
        )
        .await
        .unwrap()
        .unwrap(),
        9,
    );
    for _ in 1..200 {
        projection(&next(&mut iter).await.unwrap().unwrap(), 9);
    }
    fused(&mut iter, &listener).await;
    let mut iter = client.iter_preview_endpoints("id", Default::default());
    let server = async {
        let (socket, request) = receive(&listener).await;
        check(&request, "/prefix/sandboxes/id/ports", KEY);
        drop(socket);
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap_err(), Error::Transport);
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn timeout_and_redirect_fuse_without_followup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
        },
        Duration::from_millis(200),
        65536,
    )
    .unwrap();
    let mut iter = client.iter_preview_endpoints("id", Default::default());
    let server = async {
        let (mut socket, request) = receive(&listener).await;
        check(&request, "/prefix/sandboxes/id/ports", KEY);
        let mut byte = [0; 1];
        match timeout(WAIT, socket.read(&mut byte)).await.unwrap() {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("expected timed-out connection closure: {other:?}"),
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap_err(), Error::Timeout);
    fused(&mut iter, &listener).await;
    let mut iter = client.iter_preview_endpoints("id", Default::default());
    let server = async {
        let (mut socket, request) = receive(&listener).await;
        check(&request, "/prefix/sandboxes/id/ports", KEY);
        let wire = format!("HTTP/1.1 302 Found\r\nLocation: http://{}/unexpected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", listener.local_addr().unwrap());
        timeout(WAIT, socket.write_all(wire.as_bytes()))
            .await
            .unwrap()
            .unwrap();
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(
        result.unwrap().unwrap_err(),
        Error::HttpStatus { status: 302 }
    );
    fused(&mut iter, &listener).await;
}
