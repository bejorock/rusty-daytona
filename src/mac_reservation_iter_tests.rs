//! Loopback-only behavioral tests for the public reservation iterator.
use crate::{
    DaytonaClient, DaytonaConfig, Error, ListMacReservationsOptions, MacReservationIterator,
    MacReservationSummary,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-reservation-key";
const WAIT: Duration = Duration::from_secs(3);

async fn fixture(cap: usize, request_timeout: Duration) -> (TcpListener, DaytonaClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(format!("http://{}/prefix", listener.local_addr().unwrap())),
        },
        request_timeout,
        cap,
    )
    .unwrap();
    (listener, client)
}
fn item(id: &str) -> Value {
    json!({"id":id,"org_id":"org","project_id":"project","region_id":"region", "status":"future-status", "origin":"future-origin", "created_at":"date-text", "period_n":1, "period_seconds":2, "slots_used":0, "renewal_pending":false, "auto_renew":true})
}
fn page(ids: &[&str], cursor: Option<&str>) -> String {
    json!({"reservations":ids.iter().map(|id| item(id)).collect::<Vec<_>>(), "next_cursor":cursor})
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
    check_request_key(request, path, KEY);
}
fn check_request_key(request: &str, path: &str, key: &str) {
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
    iter: &mut MacReservationIterator,
    listener: &TcpListener,
    path: &str,
    status: u16,
    body: &str,
) -> Result<Option<MacReservationSummary>, Error> {
    let server = async {
        let (mut socket, request) = receive(listener).await;
        check_request(&request, path);
        respond(&mut socket, status, body).await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    result.unwrap()
}
async fn next(iter: &mut MacReservationIterator) -> Result<Option<MacReservationSummary>, Error> {
    timeout(WAIT, iter.next()).await.unwrap()
}
async fn id(iter: &mut MacReservationIterator) -> String {
    next(iter).await.unwrap().unwrap().expose_id().to_owned()
}
async fn fused(iter: &mut MacReservationIterator, listener: &TcpListener) {
    assert!(next(iter).await.unwrap().is_none());
    assert!(next(iter).await.unwrap().is_none());
    no_request(listener).await;
}

#[tokio::test]
async fn owns_options_is_lazy_preserves_duplicates_and_skips_empty_pages() {
    let (listener, client) = fixture(65536, WAIT).await;
    let mut iter = {
        let cursor = String::from(" +/é");
        let iter = client.iter_mac_reservations(ListMacReservationsOptions {
            cursor: Some(&cursor),
            limit: Some(17),
        });
        drop(cursor);
        drop(client);
        iter
    };
    let redacted = "MacReservationIterator([REDACTED])";
    assert_eq!(format!("{iter:?}"), redacted);
    no_request(&listener).await;
    let first = fetch(
        &mut iter,
        &listener,
        "/prefix/reservations?cursor=+%2B%2F%C3%A9&limit=17",
        200,
        &page(&["secret-item", "duplicate", "duplicate"], Some("next +")),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(first.expose_id(), "secret-item");
    assert_eq!(first.expose_status(), "future-status");
    assert_eq!(first.expose_origin(), "future-origin");
    assert_eq!(format!("{iter:?}"), redacted);
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "duplicate");
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "duplicate");
    no_request(&listener).await;
    let server = async {
        for (cursor, body) in [
            ("next+%2B", page(&[], Some("middle"))),
            ("middle", page(&[], Some("last"))),
            ("last", page(&["tail-a", "tail-b"], None)),
        ] {
            let (mut socket, request) = receive(&listener).await;
            check_request(
                &request,
                &format!("/prefix/reservations?cursor={cursor}&limit=17"),
            );
            respond(&mut socket, 200, &body).await;
        }
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap().unwrap().expose_id(), "tail-a");
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "tail-b");
    fused(&mut iter, &listener).await;
    assert_eq!(format!("{iter:?}"), redacted);
}

#[tokio::test]
async fn absent_and_empty_initial_and_terminal_cursors() {
    let (listener, client) = fixture(65536, WAIT).await;
    for (initial, path, body, items) in [
        (
            None,
            "/prefix/reservations",
            "{\"reservations\":[]}".to_owned(),
            false,
        ),
        (
            Some(""),
            "/prefix/reservations?cursor=",
            page(&["a", "b"], Some("")),
            true,
        ),
        (None, "/prefix/reservations", page(&[], Some("")), false),
    ] {
        let mut iter = client.iter_mac_reservations(ListMacReservationsOptions {
            cursor: initial,
            limit: None,
        });
        let first = fetch(&mut iter, &listener, path, 200, &body).await.unwrap();
        if items {
            assert_eq!(first.unwrap().expose_id(), "a");
            no_request(&listener).await;
            assert_eq!(id(&mut iter).await, "b");
        } else {
            assert!(first.is_none());
        }
        fused(&mut iter, &listener).await;
    }
}

#[tokio::test]
async fn cycles_follow_all_items_and_error_once() {
    let (listener, client) = fixture(65536, WAIT).await;
    let mut iter = client.iter_mac_reservations(ListMacReservationsOptions {
        cursor: Some("seed"),
        limit: None,
    });
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/reservations?cursor=seed",
            200,
            &page(&["a", "b"], Some("seed"))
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
    let mut iter = client.iter_mac_reservations(Default::default());
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/reservations",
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
            "/prefix/reservations?cursor=self",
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
    let mut iter = client.iter_mac_reservations(Default::default());
    let server = async {
        for (path, body) in [
            ("/prefix/reservations", page(&[], Some("one"))),
            ("/prefix/reservations?cursor=one", page(&[], Some("two"))),
            ("/prefix/reservations?cursor=two", page(&[], Some("one"))),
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
async fn validation_and_http_failures_fuse_and_redact() {
    let (listener, client) = fixture(512, Duration::from_millis(300)).await;
    for limit in [0, 201] {
        let mut iter = client.iter_mac_reservations(ListMacReservationsOptions {
            cursor: Some("secret-cursor"),
            limit: Some(limit),
        });
        no_request(&listener).await;
        assert_eq!(next(&mut iter).await.unwrap_err(), Error::InvalidListLimit);
        fused(&mut iter, &listener).await;
    }
    let invalid = json!({"reservations":[item("valid-secret-item"), {"id":"secret-body"}],"next_cursor":"later"}).to_string();
    for (status, body, expected) in [
        (
            403,
            "secret-body".to_owned(),
            Error::HttpStatus { status: 403 },
        ),
        (200, invalid, Error::InvalidResponse),
        (200, "x".repeat(513), Error::ResponseTooLarge),
    ] {
        let mut iter = client.iter_mac_reservations(ListMacReservationsOptions {
            cursor: Some("secret-cursor"),
            limit: None,
        });
        let err = fetch(
            &mut iter,
            &listener,
            "/prefix/reservations?cursor=secret-cursor",
            status,
            &body,
        )
        .await
        .unwrap_err();
        assert_eq!(err, expected);
        for repr in [format!("{err:?}"), format!("{err}")] {
            for secret in [
                KEY,
                "secret-body",
                "secret-cursor",
                "valid-secret-item",
                "127.0.0.1",
            ] {
                assert!(!repr.contains(secret));
            }
        }
        fused(&mut iter, &listener).await;
    }
    let mut iter = client.iter_mac_reservations(Default::default());
    let server = async {
        let (mut socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/reservations");
        respond(&mut socket, 200, &page(&[], Some("later"))).await;
        let (mut socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/reservations?cursor=later");
        respond(&mut socket, 403, "secret-body").await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(
        result.unwrap().unwrap_err(),
        Error::HttpStatus { status: 403 }
    );
    fused(&mut iter, &listener).await;
    let mut iter = client.iter_mac_reservations(Default::default());
    let server = async {
        let (socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/reservations");
        tokio::time::sleep(Duration::from_millis(450)).await;
        drop(socket);
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap_err(), Error::Timeout);
    fused(&mut iter, &listener).await;
    let mut iter = client.iter_mac_reservations(Default::default());
    let server = async {
        let (socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/reservations");
        drop(socket);
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    assert_eq!(result.unwrap().unwrap_err(), Error::Transport);
    fused(&mut iter, &listener).await;
}

#[tokio::test]
async fn cancellation_retries_same_later_cursor_without_background_work() {
    let (listener, client) = fixture(65536, WAIT).await;
    let mut iter = client.iter_mac_reservations(ListMacReservationsOptions {
        cursor: Some("initial"),
        limit: Some(7),
    });
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/reservations?cursor=initial&limit=7",
            200,
            &page(&["first"], Some("later"))
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "first"
    );
    let later = "/prefix/reservations?cursor=later&limit=7";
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
    no_request(&listener).await;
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
async fn independent_clients_do_not_cross_endpoints_or_credentials() {
    let (first_listener, first_client) = fixture(65536, WAIT).await;
    let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_key = "synthetic-second-key";
    let second_client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(second_key.into()),
            api_url: Some(format!(
                "http://{}/different",
                second_listener.local_addr().unwrap()
            )),
        },
        WAIT,
        65536,
    )
    .unwrap();
    let mut first = first_client.iter_mac_reservations(Default::default());
    let mut second = second_client.iter_mac_reservations(Default::default());
    let server = async {
        let (mut socket, request) = receive(&second_listener).await;
        check_request_key(&request, "/different/reservations", second_key);
        assert!(!request.contains(KEY));
        respond(&mut socket, 200, &page(&["second"], None)).await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, second.next()), server);
    assert_eq!(result.unwrap().unwrap().unwrap().expose_id(), "second");
    no_request(&first_listener).await;
    assert_eq!(
        fetch(
            &mut first,
            &first_listener,
            "/prefix/reservations",
            200,
            &page(&["first"], None)
        )
        .await
        .unwrap()
        .unwrap()
        .expose_id(),
        "first"
    );
    fused(&mut first, &first_listener).await;
    fused(&mut second, &second_listener).await;
    assert_eq!(format!("{first:?}"), format!("{second:?}"));
}
