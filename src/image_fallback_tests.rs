use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "synthetic-secret-key";
const PAGE: &[u8] = br#"{"images":[{"id":"id","name":"name","status":"future","region_id":"r","origin":"o","retention":"idle","class":"c","region_ids":["b","a","b"],"created_at":"2024-01-01T00:00:00Z","updated_at":"2024-01-02T00:00:00Z","format_version":-0,"anonymous":true,"format_outdated":false,"platform":true,"default":false,"deprecated":false}],"next_cursor":"next"}"#;
const EMPTY: &[u8] = br#"{"images":[]}"#;

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, url)
}
fn client(url: &str, cap: usize, deadline: Duration) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(url.into()),
        },
        deadline,
        cap,
    )
    .unwrap()
}
fn wire(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
fn json(status: u16, body: &[u8]) -> Vec<u8> {
    wire(status, "Content-Type: application/json\r\n", body)
}
async fn accept(l: &TcpListener) -> (TcpStream, String) {
    let (mut s, _) = timeout(Duration::from_secs(2), l.accept())
        .await
        .unwrap()
        .unwrap();
    let mut bytes = Vec::new();
    loop {
        let mut buf = [0; 2048];
        let n = timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    (s, String::from_utf8(bytes).unwrap())
}
async fn no_extra(l: &TcpListener) {
    assert!(timeout(Duration::from_millis(50), l.accept())
        .await
        .is_err());
}
async fn closed(s: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(Duration::from_secs(2), s.read(&mut b))
        .await
        .unwrap()
    {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        other => panic!("expected closed connection: {other:?}"),
    }
}
fn route(req: &str, path: &str) {
    assert!(
        req.starts_with(&format!("GET /prefix{path} HTTP/1.1\r\n")),
        "{req}"
    );
    let lower = req.to_ascii_lowercase();
    for h in [
        format!("authorization: bearer {KEY}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.contains(&format!("\r\n{h}\r\n")), "missing {h}");
    }
    assert!(req.ends_with("\r\n\r\n"));
    assert!(!lower.contains("content-length:"));
}
fn projection(p: &ImageSearchPage) {
    assert_eq!(p.expose_next_cursor(), Some("next"));
    let i = &p.expose_items()[0];
    assert_eq!(i.expose_id(), "id");
    assert_eq!(i.expose_name(), Some("name"));
    assert_eq!(i.expose_status(), "future");
    assert_eq!(i.expose_region_id(), "r");
    assert_eq!(i.expose_origin(), "o");
    assert_eq!(i.format_version(), 0);
    assert!(i.is_anonymous());
    assert_eq!(i.expose_sandbox_class(), "c");
    assert_eq!(i.expose_region_ids(), ["b", "a", "b"]);
    assert_eq!(i.expose_created_at(), "2024-01-01T00:00:00Z");
    assert_eq!(i.expose_updated_at(), "2024-01-02T00:00:00Z");
}

#[tokio::test]
async fn stalled_404_immediate_clone_independent_and_recovery() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, r) = accept(&l).await;
        route(&r, "/images/search?cursor=+%2B%2F%C3%A9&limit=7&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA");
        s.write_all(b"HTTP/1.1 404 Missing\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 999\r\n\r\n")
            .await
            .unwrap();
        // The first body remains open until the fallback has actually arrived.
        let (mut next, r) = accept(&l).await;
        route(&r, "/images?cursor=+%2B%2F%C3%A9&limit=7&anonymous=true&platform=any&sandbox_id=s+%2B%2F%C3%A9&name=n+%2B%2F%E9%9B%AA");
        closed(&mut s).await;
        next.write_all(&json(200, PAGE)).await.unwrap();
        for (path, response) in [
            ("/images?anonymous=false", json(200, PAGE)),
            ("/images/search?anonymous=false", json(200, PAGE)),
            ("/images?anonymous=false", json(410, br#"{"code":"GONE"}"#)),
            ("/images/search?anonymous=false", json(200, PAGE)),
            ("/images/search?anonymous=false", json(200, PAGE)),
        ] {
            let (mut s, r) = accept(&l).await;
            route(&r, path);
            s.write_all(&response).await.unwrap();
        }
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(2));
    let other = client(&url, 65536, Duration::from_secs(2));
    let p = timeout(
        Duration::from_secs(1),
        c.list_images(ListImagesOptions {
            cursor: Some(" +/é"),
            limit: Some(7),
            anonymous: true,
            platform: Some(ImagePlatformFilter::Any),
            name: Some("n +/雪"),
            sandbox_id: Some("s +/é"),
        }),
    )
    .await
    .unwrap()
    .unwrap();
    projection(&p);
    projection(&c.clone().list_images(Default::default()).await.unwrap());
    projection(&other.list_images(Default::default()).await.unwrap());
    projection(&c.list_images(Default::default()).await.unwrap());
    projection(&c.list_images(Default::default()).await.unwrap());
    server.await.unwrap();
}

#[tokio::test]
async fn exact_501_and_terminal_second_legs_remember_only_first_transition() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for (path, response) in [
            (
                "/images/search?anonymous=false",
                json(501, br#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
            ),
            ("/images?anonymous=false", json(410, br#"{"code":"GONE"}"#)),
            ("/images?anonymous=false", json(410, br#"{"code":"GONE"}"#)),
            ("/images/search?anonymous=false", json(404, b"")),
            ("/images/search?anonymous=false", json(404, b"")),
            ("/images?anonymous=false", json(410, br#"{"code":"GONE"}"#)),
            ("/images?anonymous=false", json(200, EMPTY)),
        ] {
            let (mut s, r) = accept(&l).await;
            route(&r, path);
            s.write_all(&response).await.unwrap();
        }
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(2));
    for status in [410, 404, 410] {
        assert_eq!(
            c.list_images(Default::default()).await.unwrap_err(),
            Error::HttpStatus { status }
        );
    }
    c.list_images(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn nonqualifying_codes_headers_and_statuses_return_original_status() {
    let cases: Vec<(u16, &str, &[u8])> = vec![
        (
            503,
            "Content-Type: application/json\r\n",
            br#"{"code":"SEARCH_UNAVAILABLE"}"#,
        ),
        (
            500,
            "Content-Type: application/json\r\n",
            br#"{"code":"SEARCH_NOT_CONFIGURED"}"#,
        ),
        (
            501,
            "Content-Type: application/json\r\n",
            br#"{"code":"other"}"#,
        ),
        (
            501,
            "Content-Type: application/json\r\n",
            br#"{"code":"search_not_configured"}"#,
        ),
        (
            501,
            "Content-Type: application/json\r\n",
            br#"{"nested":{"code":"SEARCH_NOT_CONFIGURED"}}"#,
        ),
        (501, "Content-Type: application/json\r\n", br#"{"code":1}"#),
        (501, "Content-Type: application/json\r\n", br#"[]"#),
        (
            501,
            "Content-Type: application/json\r\n",
            br#"{"code":"SEARCH_NOT_CONFIGURED"} trailing"#,
        ),
        (
            501,
            "Content-Type: application/json\r\n",
            br#"{"code":"SEARCH_NOT_CONFIGURED","x":{"a":1,"a":2}}"#,
        ),
        (
            501,
            "Content-Type: application/json\r\n",
            br#"{"code":"SEARCH_NOT_CONFIGURED","code":"SEARCH_NOT_CONFIGURED"}"#,
        ),
        (
            501,
            "Content-Type: text/plain\r\n",
            br#"{"code":"SEARCH_NOT_CONFIGURED"}"#,
        ),
        (
            501,
            "Content-Type: application/problem+json\r\n",
            br#"{"code":"SEARCH_NOT_CONFIGURED"}"#,
        ),
        (
            501,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            br#"{"code":"SEARCH_NOT_CONFIGURED"}"#,
        ),
        (
            501,
            "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n",
            br#"{"code":"SEARCH_NOT_CONFIGURED"}"#,
        ),
        (
            501,
            "Content-Type: application/json\r\n",
            b"{bad secret-server",
        ),
    ];
    for (status, headers, body) in cases {
        let (l, url) = listener().await;
        let bytes = wire(status, headers, body);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, r) = accept(&l).await;
            route(&r, "/images/search?anonymous=false");
            s.write_all(&bytes).await.unwrap();
            // A bad response must neither retry immediately nor poison the
            // same client's route for its next call.
            no_extra(&l).await;
            ready_tx.send(()).unwrap();
            let (mut s, r) = accept(&l).await;
            route(&r, "/images/search?anonymous=false");
            s.write_all(&json(200, EMPTY)).await.unwrap();
            no_extra(&l).await;
        });
        let c = client(&url, 65536, Duration::from_secs(2));
        let e = c.list_images(Default::default()).await.unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        for t in [format!("{e:?}"), format!("{e}")] {
            assert!(!t.contains("secret"));
            assert!(!t.contains(&url));
        }
        // Let the server finish checking for an immediate fallback before
        // making a separate call on the very same client.
        timeout(Duration::from_secs(2), ready_rx)
            .await
            .unwrap()
            .unwrap();
        c.list_images(Default::default()).await.unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn search_410_is_status_first_and_does_not_change_mode() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut first, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false");
        first.write_all(b"HTTP/1.1 410 Gone\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 999\r\n\r\n").await.unwrap();
        // Hold the body open: search-side 410 must not inspect it.
        let (mut second, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false");
        closed(&mut first).await;
        second.write_all(&json(200, EMPTY)).await.unwrap();
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(2));
    let e = timeout(Duration::from_secs(1), c.list_images(Default::default()))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(e, Error::HttpStatus { status: 410 });
    c.list_images(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn streamed_error_cap_inclusive_and_over() {
    for (size, cap, expected) in [
        (65536, 100000, true),
        (65537, 100000, false),
        (128, 128, true),
        (129, 128, false),
    ] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, r) = accept(&l).await;
            route(&r, "/images/search?anonymous=false");
            s.write_all(b"HTTP/1.1 501 X\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\nConnection: close\r\n\r\n").await.unwrap();
            let mut body = br#"{"code":"SEARCH_NOT_CONFIGURED"}"#.to_vec();
            body.resize(size, b' ');
            for chunk in body.chunks(1024) {
                if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if s.write_all(chunk).await.is_err() {
                    break;
                }
                if s.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
            if expected {
                let (mut s, r) = accept(&l).await;
                route(&r, "/images?anonymous=false");
                s.write_all(&json(200, EMPTY)).await.unwrap();
            }
            no_extra(&l).await;
        });
        let c = client(&url, cap, Duration::from_secs(2));
        let result = c.list_images(Default::default()).await;
        if expected {
            assert!(result.is_ok(), "{size}");
        } else {
            assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 501 });
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn cancellation_before_and_after_store_and_sandbox_isolation() {
    for after in [false, true] {
        let (l, url) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut first, r) = accept(&l).await;
            route(&r, "/images/search?anonymous=false");
            if after {
                first
                    .write_all(&json(501, br#"{"code":"SEARCH_NOT_CONFIGURED"}"#))
                    .await
                    .unwrap();
                let (mut second, r) = accept(&l).await;
                route(&r, "/images?anonymous=false");
                tx.send(()).unwrap();
                closed(&mut second).await;
            } else {
                first.write_all(b"HTTP/1.1 501 X\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                tx.send(()).unwrap();
                closed(&mut first).await;
            }
            let (mut s, r) = accept(&l).await;
            route(
                &r,
                if after {
                    "/images?anonymous=false"
                } else {
                    "/images/search?anonymous=false"
                },
            );
            s.write_all(&json(200, EMPTY)).await.unwrap();
            let (mut s, r) = accept(&l).await;
            route(&r, "/sandboxes/search");
            s.write_all(&json(200, br#"{"sandboxes":[]}"#))
                .await
                .unwrap();
            no_extra(&l).await;
        });
        let c = client(&url, 65536, Duration::from_secs(3));
        let clone = c.clone();
        let task = tokio::spawn(async move { clone.list_images(Default::default()).await });
        timeout(Duration::from_secs(2), rx).await.unwrap().unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        c.list_images(Default::default()).await.unwrap();
        c.list_sandboxes(Default::default()).await.unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn eligible_stalled_body_times_out_as_original_status() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false");
        s.write_all(
            b"HTTP/1.1 501 X\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
        )
        .await
        .unwrap();
        closed(&mut s).await;
        let (mut s, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false");
        s.write_all(&json(200, EMPTY)).await.unwrap();
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_millis(150));
    assert_eq!(
        c.list_images(Default::default()).await.unwrap_err(),
        Error::HttpStatus { status: 501 }
    );
    c.list_images(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn invalid_success_and_transport_never_transition() {
    for (response, expected) in [
        (
            wire(200, "Content-Type: text/plain\r\n", EMPTY),
            Error::InvalidResponse,
        ),
        (
            wire(
                200,
                "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                EMPTY,
            ),
            Error::InvalidResponse,
        ),
        (json(200, b"{bad"), Error::InvalidResponse),
        (json(200, br#"{"images":[{}]}"#), Error::InvalidResponse),
        (json(200, &[b' '; 129]), Error::ResponseTooLarge),
    ] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            let (mut s, r) = accept(&l).await;
            route(&r, "/images/search?anonymous=false");
            s.write_all(&response).await.unwrap();
            let (mut s, r) = accept(&l).await;
            route(&r, "/images/search?anonymous=false");
            s.write_all(&json(200, EMPTY)).await.unwrap();
            no_extra(&l).await;
        });
        let c = client(&url, 128, Duration::from_secs(2));
        assert_eq!(
            c.list_images(Default::default()).await.unwrap_err(),
            expected
        );
        c.list_images(Default::default()).await.unwrap();
        server.await.unwrap();
    }
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (s, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false");
        drop(s);
        let (mut s, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false");
        s.write_all(&json(200, EMPTY)).await.unwrap();
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(2));
    assert!(c.list_images(Default::default()).await.is_err());
    c.list_images(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn sandbox_fallback_does_not_change_image_mode() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for (path, response) in [
            ("/sandboxes/search", json(404, b"")),
            ("/sandboxes", json(200, br#"{"sandboxes":[]}"#)),
            ("/images/search?anonymous=false", json(200, EMPTY)),
            ("/sandboxes", json(200, br#"{"sandboxes":[]}"#)),
        ] {
            let (mut s, r) = accept(&l).await;
            route(&r, path);
            s.write_all(&response).await.unwrap();
        }
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(2));
    c.list_sandboxes(Default::default()).await.unwrap();
    c.list_images(Default::default()).await.unwrap();
    c.list_sandboxes(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn overlapping_calls_capture_mode_and_last_store_wins() {
    let (l, url) = listener().await;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        // Hold the first search; the second search switches to list first.
        let (mut stale, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false&name=stale");
        ready_tx.send(()).unwrap();
        let (mut s, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false&name=current");
        s.write_all(&json(404, b"")).await.unwrap();
        let (mut s, r) = accept(&l).await;
        route(&r, "/images?anonymous=false&name=current");
        s.write_all(&json(200, EMPTY)).await.unwrap();
        timeout(Duration::from_secs(2), release_rx)
            .await
            .unwrap()
            .unwrap();
        // Recover to search, then allow stale captured search to overwrite to list.
        let (mut s, r) = accept(&l).await;
        route(&r, "/images?anonymous=false&name=recover");
        s.write_all(&json(410, br#"{"code":"GONE"}"#))
            .await
            .unwrap();
        let (mut s, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false&name=recover");
        s.write_all(&json(200, EMPTY)).await.unwrap();
        stale.write_all(&json(404, b"")).await.unwrap();
        let (mut s, r) = accept(&l).await;
        route(&r, "/images?anonymous=false&name=stale");
        s.write_all(&json(200, EMPTY)).await.unwrap();
        let (mut s, r) = accept(&l).await;
        route(&r, "/images?anonymous=false");
        s.write_all(&json(200, EMPTY)).await.unwrap();
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(3));
    let clone = c.clone();
    let stale = tokio::spawn(async move {
        clone
            .list_images(ListImagesOptions {
                name: Some("stale"),
                ..Default::default()
            })
            .await
    });
    timeout(Duration::from_secs(2), ready_rx)
        .await
        .unwrap()
        .unwrap();
    c.list_images(ListImagesOptions {
        name: Some("current"),
        ..Default::default()
    })
    .await
    .unwrap();
    release_tx.send(()).unwrap();
    c.list_images(ListImagesOptions {
        name: Some("recover"),
        ..Default::default()
    })
    .await
    .unwrap();
    timeout(Duration::from_secs(2), stale)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    c.list_images(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn exact_501_with_case_insensitive_media_and_multiple_identity_encodings() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false");
        s.write_all(&wire(501, "Content-Type: Application/JSON; charset=utf-8\r\nContent-Type: text/plain\r\nContent-Encoding: Identity\r\nContent-Encoding: identity\r\n", br#"{"code":"SEARCH_NOT_\u0043ONFIGURED"}"#)).await.unwrap();
        let (mut s, r) = accept(&l).await;
        route(&r, "/images?anonymous=false");
        s.write_all(&json(200, PAGE)).await.unwrap();
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(2));
    projection(&c.list_images(Default::default()).await.unwrap());
    server.await.unwrap();
}

#[tokio::test]
async fn list_nonqualifying_410_stays_in_list_mode() {
    for body in [
        br#"{"code":"gone"}"#.as_slice(),
        br#"{}"#,
        br#"{"code":1}"#,
        br#"[]"#,
        br#"{bad"#,
        br#"{"code":"GONE"} trailing"#,
        br#"{"other":{"code":"GONE"}}"#,
        br#"{"code":"GONE","x":{"a":1,"a":2}}"#,
    ] {
        let (l, url) = listener().await;
        let body = body.to_vec();
        let server = tokio::spawn(async move {
            for (path, response) in [
                ("/images/search?anonymous=false", json(404, b"")),
                ("/images?anonymous=false", json(200, EMPTY)),
                ("/images?anonymous=false", json(410, &body)),
                ("/images?anonymous=false", json(200, EMPTY)),
            ] {
                let (mut s, r) = accept(&l).await;
                route(&r, path);
                s.write_all(&response).await.unwrap();
            }
            no_extra(&l).await;
        });
        let c = client(&url, 65536, Duration::from_secs(2));
        c.list_images(Default::default()).await.unwrap();
        assert_eq!(
            c.list_images(Default::default()).await.unwrap_err(),
            Error::HttpStatus { status: 410 }
        );
        c.list_images(Default::default()).await.unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn exact_501_preserves_full_query_and_failed_leg_persists() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let query = "?cursor=+%2B%2F%C3%A9%25%3F%26%3D&limit=200&anonymous=true&platform=false&sandbox_id=s+%2B%2F%E9%9B%AA%25&name=n+%2B%2F%C3%A9%25";
        for (path, response) in [
            (
                format!("/images/search{query}"),
                json(501, br#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
            ),
            (format!("/images{query}"), json(503, b"")),
            ("/images?anonymous=false".to_string(), json(200, PAGE)),
        ] {
            let (mut s, r) = accept(&l).await;
            route(&r, &path);
            s.write_all(&response).await.unwrap();
        }
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(2));
    assert_eq!(
        c.list_images(ListImagesOptions {
            cursor: Some(" +/é%?&="),
            limit: Some(200),
            anonymous: true,
            platform: Some(ImagePlatformFilter::ProjectOnly),
            sandbox_id: Some("s +/雪%"),
            name: Some("n +/é%"),
        })
        .await
        .unwrap_err(),
        Error::HttpStatus { status: 503 }
    );
    projection(&c.list_images(Default::default()).await.unwrap());
    server.await.unwrap();
}

#[tokio::test]
async fn all_resource_modes_are_independent_both_directions() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for (path, response) in [
            ("/images/search?anonymous=false", json(404, b"")),
            ("/images?anonymous=false", json(200, EMPTY)),
            ("/sandboxes/search", json(404, b"")),
            ("/sandboxes", json(200, br#"{"sandboxes":[]}"#)),
            ("/snapshots/search", json(404, b"")),
            ("/snapshots", json(200, br#"{"snapshots":[]}"#)),
            ("/images?anonymous=false", json(410, br#"{"code":"GONE"}"#)),
            ("/images/search?anonymous=false", json(200, EMPTY)),
            ("/sandboxes", json(200, br#"{"sandboxes":[]}"#)),
            ("/snapshots", json(200, br#"{"snapshots":[]}"#)),
            ("/images/search?anonymous=false", json(200, EMPTY)),
        ] {
            let (mut s, r) = accept(&l).await;
            route(&r, path);
            s.write_all(&response).await.unwrap();
        }
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(2));
    let clone = c.clone();
    c.list_images(Default::default()).await.unwrap();
    clone.list_sandboxes(Default::default()).await.unwrap();
    c.list_snapshots(Default::default()).await.unwrap();
    clone.list_images(Default::default()).await.unwrap();
    c.list_sandboxes(Default::default()).await.unwrap();
    clone.list_snapshots(Default::default()).await.unwrap();
    c.list_images(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn unsupported_list_status_and_headers_do_not_recover() {
    for (status, headers, body) in [
        (
            410,
            "Content-Type: text/plain\r\n",
            br#"{"code":"GONE"}"#.as_slice(),
        ),
        (
            410,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            br#"{"code":"GONE"}"#,
        ),
        (
            501,
            "Content-Type: application/json\r\n",
            br#"{"code":"SEARCH_NOT_CONFIGURED"}"#,
        ),
        (
            404,
            "Content-Type: application/json\r\n",
            br#"{"code":"GONE"}"#,
        ),
    ] {
        let (l, url) = listener().await;
        let response = wire(status, headers, body);
        let server = tokio::spawn(async move {
            for (path, response) in [
                ("/images/search?anonymous=false", json(404, b"")),
                ("/images?anonymous=false", json(200, EMPTY)),
                ("/images?anonymous=false", response),
                ("/images?anonymous=false", json(200, EMPTY)),
            ] {
                let (mut s, r) = accept(&l).await;
                route(&r, path);
                s.write_all(&response).await.unwrap();
            }
            no_extra(&l).await;
        });
        let c = client(&url, 65536, Duration::from_secs(2));
        c.list_images(Default::default()).await.unwrap();
        assert_eq!(
            c.list_images(Default::default()).await.unwrap_err(),
            Error::HttpStatus { status }
        );
        c.list_images(Default::default()).await.unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn list_410_stalled_and_oversized_bodies_do_not_recover() {
    for stalled in [true, false] {
        let (l, url) = listener().await;
        let server = tokio::spawn(async move {
            for (path, response) in [
                ("/images/search?anonymous=false", json(404, b"")),
                ("/images?anonymous=false", json(200, EMPTY)),
            ] {
                let (mut s, r) = accept(&l).await;
                route(&r, path);
                s.write_all(&response).await.unwrap();
            }
            let (mut s, r) = accept(&l).await;
            route(&r, "/images?anonymous=false");
            if stalled {
                s.write_all(b"HTTP/1.1 410 Gone\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
                closed(&mut s).await;
            } else {
                let mut body = br#"{"code":"GONE"}"#.to_vec();
                body.resize(129, b' ');
                s.write_all(&json(410, &body)).await.unwrap();
            }
            let (mut s, r) = accept(&l).await;
            route(&r, "/images?anonymous=false");
            s.write_all(&json(200, EMPTY)).await.unwrap();
            no_extra(&l).await;
        });
        let c = client(&url, 128, Duration::from_millis(200));
        c.list_images(Default::default()).await.unwrap();
        assert_eq!(
            c.list_images(Default::default()).await.unwrap_err(),
            Error::HttpStatus { status: 410 }
        );
        c.list_images(Default::default()).await.unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn unsupported_status_is_immediate_despite_bad_headers_and_stalled_body() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false");
        s.write_all(b"HTTP/1.1 503 X\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: 100\r\n\r\n").await.unwrap();
        closed(&mut s).await;
        let (mut s, r) = accept(&l).await;
        route(&r, "/images/search?anonymous=false");
        s.write_all(&json(200, EMPTY)).await.unwrap();
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(2));
    assert_eq!(
        timeout(
            Duration::from_millis(500),
            c.list_images(Default::default())
        )
        .await
        .unwrap()
        .unwrap_err(),
        Error::HttpStatus { status: 503 }
    );
    c.list_images(Default::default()).await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn recovery_second_search_501_is_terminal() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for (path, response) in [
            ("/images/search?anonymous=false", json(404, b"")),
            ("/images?anonymous=false", json(200, EMPTY)),
            ("/images?anonymous=false", json(410, br#"{"code":"GONE"}"#)),
            (
                "/images/search?anonymous=false",
                json(501, br#"{"code":"SEARCH_NOT_CONFIGURED"}"#),
            ),
            ("/images/search?anonymous=false", json(200, EMPTY)),
        ] {
            let (mut s, r) = accept(&l).await;
            route(&r, path);
            s.write_all(&response).await.unwrap();
        }
        no_extra(&l).await;
    });
    let c = client(&url, 65536, Duration::from_secs(2));
    c.list_images(Default::default()).await.unwrap();
    assert_eq!(
        c.list_images(Default::default()).await.unwrap_err(),
        Error::HttpStatus { status: 501 }
    );
    c.list_images(Default::default()).await.unwrap();
    server.await.unwrap();
}
