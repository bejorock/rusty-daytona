//! Synthetic loopback transport tests for archive context storage transfer.
use crate::{DaytonaClient, DaytonaConfig, Error, ImageContextBuildOptions};
use bytes::Bytes;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(150);
const KEY: &str = "synthetic-platform-key";
const QUERY: &str = "synthetic-storage-credential";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    (listener, origin)
}

fn client(origin: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(format!("{origin}/prefix")),
        },
        WATCH,
        65_536,
    )
    .unwrap()
}

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WATCH, listener.accept()).await.unwrap().unwrap().0
}

async fn no_more(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected connection"
    );
}

async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut buf = [0u8; 4096];
    let split = loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
        assert!(all.len() <= 70_000);
        if let Some(pos) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8(all[..split].to_vec()).unwrap();
    let length: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .expect("fixed content length");
    assert!(length <= 65_536);
    while all.len() - split < length {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
    }
    assert_eq!(all.len() - split, length);
    (head, all[split..].to_vec())
}

async fn respond(stream: &mut TcpStream, status: &str, headers: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    timeout(WATCH, stream.write_all(head.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    timeout(WATCH, stream.write_all(body))
        .await
        .unwrap()
        .unwrap();
}

async fn json(stream: &mut TcpStream, status: &str, body: &str) {
    respond(
        stream,
        status,
        "Content-Type: application/json\r\n",
        body.as_bytes(),
    )
    .await;
}

fn upload(origin: &str) -> String {
    format!(
        r#"{{"id":"ctx/a 雪","region_id":"server-region","state":"uploading","parts":[{{"part_number":1,"bytes":2,"url":"{origin}/first%2Fpart?token={QUERY}&n=1"}},{{"part_number":2,"bytes":4,"url":"{origin}/second?token={QUERY}&n=2"}}]}}"#
    )
}

fn ready() -> &'static str {
    r#"{"id":"ctx/a 雪","region_id":"server-region","state":"ready","parts":[]}"#
}

fn platform_headers(head: &str, route: &str) {
    assert!(head.starts_with(&format!("POST {route} HTTP/1.1\r\n")));
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains(&format!("authorization: bearer {KEY}")));
    assert!(lower.contains("x-daytona-source: sdk-rust"));
    assert!(lower.contains("x-daytona-sdk-version:"));
    assert!(lower.contains("content-type: application/json"));
    assert!(!head.contains(QUERY));
    assert!(!lower.contains("x-daytona-region:"));
}

fn storage_request(head: &str, body: &[u8], path: &str, expected: &[u8]) {
    assert!(head.starts_with(&format!("PUT {path} HTTP/1.1\r\n")));
    assert_eq!(body, expected);
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains(&format!("content-length: {}\r\n", expected.len())));
    for prohibited in [
        "authorization:",
        "cookie:",
        "x-daytona-",
        "user-agent:",
        "transfer-encoding:",
        "content-type:",
        "content-encoding:",
    ] {
        assert!(
            !lower.contains(prohibited),
            "unexpected storage header {prohibited}"
        );
    }
    assert!(!head.contains(KEY));
}

#[tokio::test]
async fn ordered_two_part_transfer_and_isolated_credentials() {
    let (platform, platform_origin) = listener().await;
    let (storage, storage_origin) = listener().await;
    let c = client(&platform_origin);
    let destination = storage_origin.clone();
    let platform_task = tokio::spawn(async move {
        let mut s = accept(&platform).await;
        let (head, body) = request(&mut s).await;
        platform_headers(&head, "/prefix/build-contexts");
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"dockerfile":"Dockerfile","bytes":6,"sha256":"bef57ec7f53a6d40beb640a780a639c83bc29ac8a9816f1fc6c5c6dcd93c4721"})
        );
        json(&mut s, "200 OK", &upload(&destination)).await;
        drop(s);
        let mut s = accept(&platform).await;
        let (head, body) = request(&mut s).await;
        platform_headers(&head, "/prefix/build-contexts/ctx%2Fa%20%E9%9B%AA/complete");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"region_id":"server-region"})
        );
        json(&mut s, "200 OK", ready()).await;
        drop(s);
        let mut s = accept(&platform).await;
        let (head, body) = request(&mut s).await;
        platform_headers(&head, "/prefix/images");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"context_upload_id":"ctx/a 雪","region_id":"server-region"})
        );
        json(&mut s, "202 Accepted", r#"{"id":"image-id"}"#).await;
        drop(s);
        no_more(&platform).await;
    });
    let storage_task = tokio::spawn(async move {
        for (path, bytes) in [
            (format!("/first%2Fpart?token={QUERY}&n=1"), &b"ab"[..]),
            (format!("/second?token={QUERY}&n=2"), &b"cdef"[..]),
        ] {
            let mut s = accept(&storage).await;
            let (head, body) = request(&mut s).await;
            storage_request(&head, &body, &path, bytes);
            respond(&mut s, "200 OK", "", b"").await;
        }
        no_more(&storage).await;
    });
    let accepted = timeout(
        WATCH,
        c.request_image_build_from_archive(
            Bytes::from_static(b"abcdef"),
            &storage_origin,
            ImageContextBuildOptions::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(accepted.expose_image_id(), "image-id");
    assert!(!format!("{accepted:?}").contains(QUERY));
    timeout(WATCH, platform_task).await.unwrap().unwrap();
    timeout(WATCH, storage_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn storage_failure_and_redirect_do_not_continue_or_leak() {
    for status in ["403 Forbidden", "307 Temporary Redirect"] {
        let (platform, platform_origin) = listener().await;
        let (storage, storage_origin) = listener().await;
        let (target, target_origin) = listener().await;
        let c = client(&platform_origin);
        let dest = storage_origin.clone();
        let platform_task = tokio::spawn(async move {
            let mut s = accept(&platform).await;
            let (head, _) = request(&mut s).await;
            platform_headers(&head, "/prefix/build-contexts");
            json(&mut s, "200 OK", &upload(&dest)).await;
            drop(s);
            no_more(&platform).await;
        });
        let storage_task = tokio::spawn(async move {
            let mut s = accept(&storage).await;
            let (head, body) = request(&mut s).await;
            storage_request(
                &head,
                &body,
                &format!("/first%2Fpart?token={QUERY}&n=1"),
                b"ab",
            );
            respond(
                &mut s,
                status,
                &format!("Location: {target_origin}/redirect?token={QUERY}\r\n"),
                b"untrusted error",
            )
            .await;
            drop(s);
            no_more(&storage).await;
            no_more(&target).await;
        });
        let err = timeout(
            WATCH,
            c.request_image_build_from_archive(
                Bytes::from_static(b"abcdef"),
                &storage_origin,
                ImageContextBuildOptions::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        let expected = if status.starts_with("403") { 403 } else { 307 };
        assert!(matches!(err, Error::HttpStatus { status } if status == expected));
        for text in [format!("{err:?}"), err.to_string()] {
            assert!(!text.contains(KEY));
            assert!(!text.contains(QUERY));
            assert!(!text.contains(&storage_origin));
        }
        timeout(WATCH, platform_task).await.unwrap().unwrap();
        timeout(WATCH, storage_task).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn response_body_is_not_awaited_before_next_part() {
    let (platform, platform_origin) = listener().await;
    let (storage, storage_origin) = listener().await;
    let c = client(&platform_origin);
    let dest = storage_origin.clone();
    let platform_task = tokio::spawn(async move {
        let mut s = accept(&platform).await;
        request(&mut s).await;
        json(&mut s, "200 OK", &upload(&dest)).await;
        drop(s);
        let mut s = accept(&platform).await;
        let (head, _) = request(&mut s).await;
        platform_headers(&head, "/prefix/build-contexts/ctx%2Fa%20%E9%9B%AA/complete");
        json(&mut s, "200 OK", ready()).await;
        drop(s);
        let mut s = accept(&platform).await;
        let (head, _) = request(&mut s).await;
        platform_headers(&head, "/prefix/images");
        json(&mut s, "202 Accepted", r#"{"id":"image-id"}"#).await;
        drop(s);
        no_more(&platform).await;
    });
    let storage_task = tokio::spawn(async move {
        let mut first = accept(&storage).await;
        let (head, body) = request(&mut first).await;
        storage_request(
            &head,
            &body,
            &format!("/first%2Fpart?token={QUERY}&n=1"),
            b"ab",
        );
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
            .await
            .unwrap();
        // The first response intentionally stays incomplete until after the second PUT.
        let mut second = accept(&storage).await;
        let (head, body) = request(&mut second).await;
        storage_request(&head, &body, &format!("/second?token={QUERY}&n=2"), b"cdef");
        respond(&mut second, "200 OK", "", b"").await;
        drop(second);
        no_more(&storage).await;
        drop(first);
    });
    let accepted = timeout(
        WATCH,
        c.request_image_build_from_archive(
            Bytes::from_static(b"abcdef"),
            &storage_origin,
            ImageContextBuildOptions::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(accepted.expose_image_id(), "image-id");
    timeout(WATCH, platform_task).await.unwrap().unwrap();
    timeout(WATCH, storage_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn cancel_in_flight_put_closes_socket_and_stops_flow() {
    let (platform, platform_origin) = listener().await;
    let (storage, storage_origin) = listener().await;
    let c = client(&platform_origin);
    let dest = storage_origin.clone();
    let platform_task = tokio::spawn(async move {
        let mut s = accept(&platform).await;
        request(&mut s).await;
        json(&mut s, "200 OK", &upload(&dest)).await;
        drop(s);
        // Wait until cancellation was observed before watching for forbidden phases.
        platform
    });
    let (observed_tx, observed_rx) = oneshot::channel();
    let storage_task = tokio::spawn(async move {
        let mut s = accept(&storage).await;
        let (head, body) = request(&mut s).await;
        storage_request(
            &head,
            &body,
            &format!("/first%2Fpart?token={QUERY}&n=1"),
            b"ab",
        );
        observed_tx.send(()).unwrap();
        let mut b = [0u8; 1];
        let closed = timeout(WATCH, s.read(&mut b)).await.unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)), "socket remained open");
        no_more(&storage).await;
    });
    let task = tokio::spawn(async move {
        c.request_image_build_from_archive_with_budget(
            Bytes::from_static(b"abcdef"),
            &storage_origin,
            ImageContextBuildOptions::default(),
            WATCH,
        )
        .await
    });
    timeout(WATCH, observed_rx).await.unwrap().unwrap();
    task.abort();
    assert!(timeout(WATCH, task)
        .await
        .unwrap()
        .unwrap_err()
        .is_cancelled());
    let platform = timeout(WATCH, platform_task).await.unwrap().unwrap();
    no_more(&platform).await;
    timeout(WATCH, storage_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn overall_deadline_during_storage_headers_stops_later_phases() {
    let (platform, platform_origin) = listener().await;
    let (storage, storage_origin) = listener().await;
    let c = client(&platform_origin);
    let dest = storage_origin.clone();
    let platform_task = tokio::spawn(async move {
        let mut s = accept(&platform).await;
        request(&mut s).await;
        json(&mut s, "200 OK", &upload(&dest)).await;
        drop(s);
        platform
    });
    let (seen_tx, seen_rx) = oneshot::channel();
    let storage_task = tokio::spawn(async move {
        let mut s = accept(&storage).await;
        let (head, body) = request(&mut s).await;
        storage_request(
            &head,
            &body,
            &format!("/first%2Fpart?token={QUERY}&n=1"),
            b"ab",
        );
        seen_tx.send(()).unwrap();
        let mut byte = [0u8; 1];
        let closed = timeout(WATCH, s.read(&mut byte)).await.unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)));
        no_more(&storage).await;
    });
    let task = tokio::spawn(async move {
        c.request_image_build_from_archive_with_budget(
            Bytes::from_static(b"abcdef"),
            &storage_origin,
            ImageContextBuildOptions::default(),
            Duration::from_secs(1),
        )
        .await
    });
    timeout(WATCH, seen_rx).await.unwrap().unwrap();
    let err = timeout(WATCH, task).await.unwrap().unwrap().unwrap_err();
    assert_eq!(err, Error::WaitTimeout);
    let platform = timeout(WATCH, platform_task).await.unwrap().unwrap();
    no_more(&platform).await;
    timeout(WATCH, storage_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn part_timeout_precedes_longer_overall_deadline_and_stops_flow() {
    let (platform, platform_origin) = listener().await;
    let (storage, storage_origin) = listener().await;
    let c = client(&platform_origin);
    let dest = storage_origin.clone();
    let platform_task = tokio::spawn(async move {
        let mut s = accept(&platform).await;
        request(&mut s).await;
        json(&mut s, "200 OK", &upload(&dest)).await;
        drop(s);
        platform
    });
    let (seen_tx, seen_rx) = oneshot::channel();
    let storage_task = tokio::spawn(async move {
        let mut s = accept(&storage).await;
        let (head, body) = request(&mut s).await;
        storage_request(
            &head,
            &body,
            &format!("/first%2Fpart?token={QUERY}&n=1"),
            b"ab",
        );
        seen_tx.send(()).unwrap();
        let mut byte = [0u8; 1];
        let closed = timeout(WATCH, s.read(&mut byte)).await.unwrap();
        assert!(matches!(closed, Ok(0) | Err(_)));
        no_more(&storage).await;
    });
    let task = tokio::spawn(async move {
        c.request_image_build_from_archive_with_controls(
            Bytes::from_static(b"abcdef"),
            &storage_origin,
            ImageContextBuildOptions::default(),
            Duration::from_secs(30),
            Duration::from_secs(2),
            None,
        )
        .await
    });
    timeout(WATCH, seen_rx).await.unwrap().unwrap();
    let err = timeout(WATCH, task).await.unwrap().unwrap().unwrap_err();
    assert_eq!(err, Error::Timeout);
    let platform = timeout(WATCH, platform_task).await.unwrap().unwrap();
    no_more(&platform).await;
    timeout(WATCH, storage_task).await.unwrap().unwrap();
}
