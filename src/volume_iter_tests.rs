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
    json!({"id":id,"name":"synthetic-secret-name","status":"future-state","type":"future-type", "created_at":"2024-01-02T03:04:05Z","updated_at":"2024-01-02T03:04:05Z"})
}

fn page(ids: &[&str], cursor: Option<&str>) -> String {
    json!({"volumes":ids.iter().map(|id| item(id)).collect::<Vec<_>>(), "next_cursor":cursor})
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
}

async fn respond(socket: &mut TcpStream, status: u16, body: &str) {
    let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WAIT, socket.write_all(wire.as_bytes()))
        .await
        .unwrap()
        .unwrap();
}

async fn fetch(
    iter: &mut VolumeIterator,
    listener: &TcpListener,
    path: &str,
    status: u16,
    body: &str,
) -> Result<Option<VolumeSummary>, Error> {
    let server = async {
        let (mut socket, request) = receive(listener).await;
        check_request(&request, path);
        respond(&mut socket, status, body).await;
    };
    let (result, ()) = tokio::join!(timeout(WAIT, iter.next()), server);
    result.expect("next timed out")
}

async fn next(iter: &mut VolumeIterator) -> Result<Option<VolumeSummary>, Error> {
    timeout(WAIT, iter.next()).await.expect("next timed out")
}

async fn id(iter: &mut VolumeIterator) -> String {
    next(iter).await.unwrap().unwrap().expose_id().to_owned()
}

async fn fused(iter: &mut VolumeIterator, listener: &TcpListener) {
    assert!(next(iter).await.unwrap().is_none());
    assert!(next(iter).await.unwrap().is_none());
    no_request(listener).await;
}

#[tokio::test]
async fn owned_lazy_encoded_cursor_buffer_and_empty_page() {
    let (listener, client, _) = fixture().await;
    let mut iter = {
        let cursor = String::from(" +/é");
        let iter = client.iter_volumes(ListVolumesOptions {
            cursor: Some(&cursor),
            limit: Some(17),
        });
        drop(cursor);
        drop(client);
        iter
    };
    no_request(&listener).await;
    let body = page(&["one", "duplicate", "duplicate"], Some("next +"));
    let first = fetch(
        &mut iter,
        &listener,
        "/prefix/volumes?cursor=+%2B%2F%C3%A9&limit=17",
        200,
        &body,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(first.expose_id(), "one");
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "duplicate");
    no_request(&listener).await;
    assert_eq!(id(&mut iter).await, "duplicate");
    no_request(&listener).await;
    let server = async {
        let (mut socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/volumes?cursor=next+%2B&limit=17");
        respond(&mut socket, 200, &page(&[], Some("last"))).await;
        let (mut socket, request) = receive(&listener).await;
        check_request(&request, "/prefix/volumes?cursor=last&limit=17");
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
        (None, "/prefix/volumes"),
        (Some(""), "/prefix/volumes?cursor="),
    ] {
        let mut iter = client.iter_volumes(ListVolumesOptions {
            cursor,
            limit: None,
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
    let mut iter = client.iter_volumes(ListVolumesOptions {
        cursor: Some("start"),
        limit: None,
    });
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/volumes?cursor=start",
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

    let mut iter = client.iter_volumes(ListVolumesOptions {
        cursor: Some("initial"),
        limit: Some(2),
    });
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/volumes?cursor=initial&limit=2",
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
            "/prefix/volumes?cursor=middle&limit=2",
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
        let mut iter = client.iter_volumes(ListVolumesOptions {
            cursor: Some("synthetic-secret-cursor"),
            limit: Some(limit),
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
            "{\"volumes\":[{\"synthetic-secret-server\": invalid}]}",
            Error::InvalidResponse,
        ),
    ] {
        let mut iter = client.iter_volumes(ListVolumesOptions {
            cursor: Some("synthetic-secret-cursor"),
            limit: None,
        });
        let err = fetch(
            &mut iter,
            &listener,
            "/prefix/volumes?cursor=synthetic-secret-cursor",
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
    let mut a = client.iter_volumes(ListVolumesOptions {
        cursor: Some("a"),
        limit: Some(1),
    });
    let mut b = client.iter_volumes(ListVolumesOptions {
        cursor: Some("b"),
        limit: Some(2),
    });
    assert_eq!(
        fetch(
            &mut a,
            &listener,
            "/prefix/volumes?cursor=a&limit=1",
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
            "/prefix/volumes?cursor=b&limit=2",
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
            "/prefix/volumes?cursor=b-next&limit=2",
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
            "/prefix/volumes?cursor=a-next&limit=1",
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
    let mut iter = client.iter_volumes(ListVolumesOptions {
        cursor: Some("initial"),
        limit: Some(9),
    });
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/volumes?cursor=initial&limit=9",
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
                check_request(&request, "/prefix/volumes?cursor=retry&limit=9");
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
            "/prefix/volumes?cursor=retry&limit=9",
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
            "/prefix/volumes?cursor=after&limit=9",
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
    let mut iter = client.iter_volumes(ListVolumesOptions {
        cursor: Some("synthetic-secret-cursor"),
        limit: Some(173),
    });
    let before = format!("{iter:?}");
    assert_eq!(
        fetch(
            &mut iter,
            &listener,
            "/prefix/volumes?cursor=synthetic-secret-cursor&limit=173",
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
