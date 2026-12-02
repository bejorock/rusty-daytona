//! Synthetic loopback wire tests for build-log follow. No ambient configuration.
use crate::{BuildLogFollowOptions, DaytonaClient, DaytonaConfig, Error, ImageBuildLogsUrl};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(50);
const KEY_ONE: &str = "platform-key-one-sentinel";
const KEY_TWO: &str = "platform-key-two-sentinel";
const ID: &str = "sandbox-sentinel";
const DONE: &[u8] = b"event: done\ndata: {\"status\":\"ready\",\"reason\":\"terminal\",\"output_complete\":true}\n\n";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    (listener, origin)
}
fn client(origin: &str, key: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(origin.into()),
        },
        WATCH,
        2_097_152,
    )
    .unwrap()
}
fn retained(origin: &str) -> ImageBuildLogsUrl {
    ImageBuildLogsUrl::from_test_url(
        reqwest::Url::parse(&format!("{origin}/build-logs/images/image-sentinel")).unwrap(),
    )
}
fn options(cursor: Option<&str>, timeout: Duration) -> BuildLogFollowOptions<'_> {
    BuildLogFollowOptions { cursor, timeout }
}
async fn no_more(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected extra connection"
    );
}
async fn request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        let n = timeout(WATCH, stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buffer[..n]);
        assert!(bytes.len() < 65536);
        if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(bytes.len(), end, "unexpected request body");
    let text = String::from_utf8(bytes).unwrap();
    assert!(header(&text, "transfer-encoding").is_none());
    if let Some(length) = header(&text, "content-length") {
        assert_eq!(length, "0");
    }
    text
}
fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
fn reply(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}
fn discovery(url: &str) -> Vec<u8> {
    reply(
        "200 OK",
        "Content-Type: application/json\r\n",
        serde_json::json!({"url":url}).to_string().as_bytes(),
    )
}
fn check_destination(req: &str) {
    assert_eq!(header(req, "accept"), Some("text/event-stream"));
    assert_eq!(header(req, "accept-encoding"), Some("identity"));
    for forbidden in [
        "authorization",
        "proxy-authorization",
        "cookie",
        "referer",
        "referrer",
        "x-daytona-source",
        "x-daytona-sdk-version",
        "user-agent",
    ] {
        assert!(
            header(req, forbidden).is_none(),
            "unexpected destination header {forbidden}"
        );
    }
    for secret in [KEY_ONE, KEY_TWO, "toolbox-secret-sentinel"] {
        assert!(!req.contains(secret));
    }
}
fn check_redacted(error: &Error, secrets: &[&str]) {
    for s in [error.to_string(), format!("{error:?}")] {
        for secret in secrets {
            assert!(
                secret.is_empty() || !s.contains(secret),
                "error leaked sentinel"
            );
        }
    }
}
async fn serve_one(listener: TcpListener, bytes: Vec<u8>) -> String {
    let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
    let req = request(&mut stream).await;
    stream.write_all(&bytes).await.unwrap();
    no_more(&listener).await;
    req
}

#[tokio::test]
async fn discovered_image_direct_get_opaque_cursor_and_no_platform_followup() {
    let (platform, base) = listener().await;
    let (destination, origin) = listener().await;
    let c = client(&base, KEY_ONE);
    let discovered_url = format!("{origin}/build-logs/images/image-sentinel");
    let platform_reply = discovery(&discovered_url);
    let (release_platform, held_platform) = oneshot::channel::<()>();
    let p = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
        let req = request(&mut stream).await;
        stream.write_all(&platform_reply).await.unwrap();
        timeout(WATCH, held_platform).await.unwrap().unwrap();
        no_more(&platform).await;
        req
    });
    let url = timeout(WATCH, c.discover_image_build_logs("image-sentinel"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(url.expose_url(), discovered_url);
    let d = tokio::spawn(serve_one(
        destination,
        reply(
            "200 OK",
            "Content-Type: text/event-stream; charset=utf-8\r\n",
            DONE,
        ),
    ));
    let cursor = "space +/&?=雪";
    let opts = options(Some(cursor), WATCH);
    assert!(!format!("{opts:?}").contains(cursor));
    let mut follow = timeout(WATCH, c.follow_image_build_logs(&url, &origin, opts))
        .await
        .unwrap()
        .unwrap();
    assert!(!format!("{follow:?}").contains(cursor));
    assert!(follow.next().await.unwrap().is_some());
    assert!(follow.next().await.unwrap().is_none());
    let req = d.await.unwrap();
    assert!(req.starts_with("GET /build-logs/images/image-sentinel?follow=true&format=sse&cursor=space+%2B%2F%26%3F%3D%E9%9B%AA HTTP/1.1\r\n"), "unexpected request target");
    check_destination(&req);
    release_platform.send(()).unwrap();
    let p_req = p.await.unwrap();
    assert!(p_req.starts_with("GET /images/image-sentinel/build-logs-url HTTP/1.1\r\n"));
    assert_eq!(
        header(&p_req, "authorization"),
        Some(format!("Bearer {KEY_ONE}").as_str())
    );
}

#[tokio::test]
async fn preflight_zero_io_cursor_and_timeout_boundaries() {
    let (platform, base) = listener().await;
    let (target, origin) = listener().await;
    let (other, wrong) = listener().await;
    let c = client(&base, KEY_ONE);
    let url = retained(&origin);
    for bad in [
        "",
        "http://localhost",
        "http://127.1",
        "http://127.0.0.1/a",
        "http://127.0.0.1?",
        "http://@127.0.0.1",
        "http://127.0.0.1:",
    ] {
        let err = c
            .follow_image_build_logs(&url, bad, options(Some(""), Duration::ZERO))
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidConfig);
        let err = c
            .follow_sandbox_build_logs(ID, bad, options(Some(""), Duration::ZERO))
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidConfig);
    }
    for id in ["", " \t", ".", ".."] {
        assert_eq!(
            c.follow_sandbox_build_logs(id, "invalid", options(Some(""), Duration::ZERO))
                .await
                .unwrap_err(),
            Error::InvalidSandboxId
        );
    }
    assert_eq!(
        c.follow_image_build_logs(&url, &wrong, options(None, WATCH))
            .await
            .unwrap_err(),
        Error::InvalidConfig
    );
    let too_many = "雪".repeat(2049);
    for bad in ["", "\0x", "x\n", "x\u{7f}", too_many.as_str()] {
        for err in [
            c.follow_image_build_logs(&url, &origin, options(Some(bad), WATCH))
                .await
                .unwrap_err(),
            c.follow_sandbox_build_logs(ID, &origin, options(Some(bad), WATCH))
                .await
                .unwrap_err(),
        ] {
            assert_eq!(err, Error::InvalidConfig);
            check_redacted(&err, &[KEY_ONE, ID, &origin, bad]);
        }
    }
    for bad in [
        Duration::ZERO,
        Duration::from_micros(999),
        Duration::from_secs(86_400) + Duration::from_nanos(1),
    ] {
        assert_eq!(
            c.follow_image_build_logs(&url, &origin, options(None, bad))
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
        assert_eq!(
            c.follow_sandbox_build_logs(ID, &origin, options(None, bad))
                .await
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    no_more(&platform).await;
    no_more(&target).await;
    no_more(&other).await;
}

#[tokio::test]
async fn inclusive_cursor_and_timeout_max_send_exact_data() {
    let (platform, base) = listener().await;
    let (destination, origin) = listener().await;
    let c = client(&base, KEY_ONE);
    let url = retained(&origin);
    let cursor = "雪".repeat(2048);
    let d = tokio::spawn(serve_one(
        destination,
        reply("200 OK", "Content-Type: text/event-stream\r\n", DONE),
    ));
    let mut follow = timeout(
        WATCH,
        c.follow_image_build_logs(
            &url,
            &origin,
            options(Some(&cursor), Duration::from_secs(86_400)),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(follow.next().await.unwrap().is_some());
    let req = d.await.unwrap();
    let target = req
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap();
    let parsed = reqwest::Url::parse(&format!("{origin}{target}")).unwrap();
    let pairs: Vec<_> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("follow".into(), "true".into()),
            ("format".into(), "sse".into()),
            ("cursor".into(), cursor)
        ]
    );
    check_destination(&req);
    no_more(&platform).await;
}

#[tokio::test]
async fn minimum_timeout_is_accepted_before_network_wait() {
    let (platform, base) = listener().await;
    let (_destination, origin) = listener().await;
    let c = client(&base, KEY_ONE);
    let url = retained(&origin);
    // An unserviced retained listener forces expiry without relying on the
    // timing of a 1ms loopback exchange. Timeout proves validation accepted it.
    let err = timeout(
        WATCH,
        c.follow_image_build_logs(&url, &origin, options(None, Duration::from_millis(1))),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(err, Error::Timeout);
    no_more(&platform).await;
}

#[tokio::test]
async fn sandbox_identity_routes_and_discovery_fail_closed() {
    let uuid = "12345678-1234-1234-1234-123456789abc";
    let b58 = "3FP9SaFP7qfRTj4GM9xtju-region-a";
    for (id, suffix, ok) in [
        (ID, ID, true),
        (uuid, b58, true),
        ("opaque?#雪", "opaque?#雪", false),
        (ID, "other-sandbox", false),
        (ID, "sandbox-sentinel/extra", false),
        (ID, "sandbox%2Dsentinel", false),
    ] {
        let (platform, base) = listener().await;
        let (destination, origin) = listener().await;
        let c = client(&base, KEY_ONE);
        let u = format!("{origin}/build-logs/sandboxes/{suffix}");
        let p = tokio::spawn(serve_one(platform, discovery(&u)));
        if ok {
            let d = tokio::spawn(serve_one(
                destination,
                reply("200 OK", "Content-Type: text/event-stream\r\n", DONE),
            ));
            let mut f = timeout(
                WATCH,
                c.follow_sandbox_build_logs(id, &origin, BuildLogFollowOptions::default()),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(f.next().await.unwrap().is_some());
            assert!(f.next().await.unwrap().is_none());
            let req = d.await.unwrap();
            assert!(req.starts_with(&format!(
                "GET /build-logs/sandboxes/{suffix}?follow=true&format=sse HTTP/1.1\r\n"
            )));
            check_destination(&req);
        } else {
            let err = timeout(
                WATCH,
                c.follow_sandbox_build_logs(id, &origin, BuildLogFollowOptions::default()),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(err, Error::InvalidResponse);
            check_redacted(&err, &[KEY_ONE, id, &origin]);
            no_more(&destination).await;
        }
        let req = p.await.unwrap();
        let encoded_id = if id == "opaque?#雪" {
            "opaque%3F%23%E9%9B%AA"
        } else {
            id
        };
        assert!(req.starts_with(&format!(
            "GET /sandboxes/{encoded_id}/build-logs-url HTTP/1.1\r\n"
        )));
        assert_eq!(
            header(&req, "authorization"),
            Some(format!("Bearer {KEY_ONE}").as_str())
        );
    }
}

#[tokio::test]
async fn sandbox_origin_mismatch_discovery_only() {
    let (platform, base) = listener().await;
    let (destination, origin) = listener().await;
    let (wrong_listener, wrong) = listener().await;
    let c = client(&base, KEY_ONE);
    let p = tokio::spawn(serve_one(
        platform,
        discovery(&format!("{origin}/build-logs/sandboxes/{ID}")),
    ));
    let err = timeout(
        WATCH,
        c.follow_sandbox_build_logs(ID, &wrong, BuildLogFollowOptions::default()),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(err, Error::InvalidConfig);
    check_redacted(&err, &[KEY_ONE, ID, &origin, &wrong]);
    let req = p.await.unwrap();
    assert_eq!(
        header(&req, "authorization"),
        Some(format!("Bearer {KEY_ONE}").as_str())
    );
    no_more(&destination).await;
    no_more(&wrong_listener).await;
}

#[tokio::test]
async fn two_platforms_two_destinations_credential_isolation() {
    let (p1, base1) = listener().await;
    let (p2, base2) = listener().await;
    let (d1, origin1) = listener().await;
    let (d2, origin2) = listener().await;
    let c1 = client(&base1, KEY_ONE);
    let c2 = client(&base2, KEY_TWO);
    let p1 = tokio::spawn(serve_one(
        p1,
        discovery(&format!("{origin1}/build-logs/sandboxes/{ID}")),
    ));
    let p2 = tokio::spawn(serve_one(
        p2,
        discovery(&format!("{origin2}/build-logs/sandboxes/{ID}")),
    ));
    let d1 = tokio::spawn(serve_one(
        d1,
        reply("200 OK", "Content-Type: text/event-stream\r\n", DONE),
    ));
    let d2 = tokio::spawn(serve_one(
        d2,
        reply("200 OK", "Content-Type: text/event-stream\r\n", DONE),
    ));
    let (a, b) = tokio::join!(
        c1.follow_sandbox_build_logs(ID, &origin1, BuildLogFollowOptions::default()),
        c2.follow_sandbox_build_logs(ID, &origin2, BuildLogFollowOptions::default())
    );
    let (mut a, mut b) = (a.unwrap(), b.unwrap());
    assert!(a.next().await.unwrap().is_some());
    assert!(b.next().await.unwrap().is_some());
    let (p1, p2, d1, d2) = (
        p1.await.unwrap(),
        p2.await.unwrap(),
        d1.await.unwrap(),
        d2.await.unwrap(),
    );
    assert_eq!(
        header(&p1, "authorization"),
        Some(format!("Bearer {KEY_ONE}").as_str())
    );
    assert_eq!(
        header(&p2, "authorization"),
        Some(format!("Bearer {KEY_TWO}").as_str())
    );
    assert!(!p1.contains(KEY_TWO));
    assert!(!p2.contains(KEY_ONE));
    check_destination(&d1);
    check_destination(&d2);
}

// The server holds an unfinished diagnostic body until the call has returned;
// an implementation that reads it before reporting status hits the watchdog.
#[tokio::test]
async fn status_precedes_headers_and_stalled_body_without_redirect() {
    for sandbox in [false, true] {
        for status in [301u16, 302, 307, 308, 401, 404, 409, 500] {
            let (platform, base) = listener().await;
            let (destination, origin) = listener().await;
            let (redirect, redirect_origin) = listener().await;
            let c = client(&base, KEY_ONE);
            let image = retained(&origin);
            let platform_task = if sandbox {
                Some(tokio::spawn(serve_one(
                    platform,
                    discovery(&format!("{origin}/build-logs/sandboxes/{ID}")),
                )))
            } else {
                no_more(&platform).await;
                None
            };
            let (release, held) = oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                let (mut stream, _) = timeout(WATCH, destination.accept()).await.unwrap().unwrap();
                let req = request(&mut stream).await;
                let head = format!("HTTP/1.1 {status} Test\r\nLocation: {redirect_origin}/redirect-secret\r\nContent-Type: broken\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: 9999\r\n\r\nbody-secret");
                stream.write_all(head.as_bytes()).await.unwrap();
                timeout(WATCH, held).await.unwrap().unwrap();
                no_more(&destination).await;
                req
            });
            let result = if sandbox {
                timeout(
                    WATCH,
                    c.follow_sandbox_build_logs(ID, &origin, BuildLogFollowOptions::default()),
                )
                .await
                .unwrap()
            } else {
                timeout(
                    WATCH,
                    c.follow_image_build_logs(&image, &origin, BuildLogFollowOptions::default()),
                )
                .await
                .unwrap()
            };
            let err = result.unwrap_err();
            assert_eq!(err, Error::HttpStatus { status });
            check_redacted(
                &err,
                &[KEY_ONE, ID, &origin, "body-secret", "redirect-secret"],
            );
            release.send(()).unwrap();
            check_destination(&task.await.unwrap());
            if let Some(p) = platform_task {
                let _ = p.await.unwrap();
            }
            no_more(&redirect).await;
        }
    }
}

#[tokio::test]
async fn discovery_status_does_not_contact_destination_or_redirect() {
    for status in [302u16, 409, 500] {
        let (platform, base) = listener().await;
        let (destination, origin) = listener().await;
        let (redirect, redirect_origin) = listener().await;
        let c = client(&base, KEY_ONE);
        let (release, held) = oneshot::channel::<()>();
        let p = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
            let req = request(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {redirect_origin}/secret\r\nContent-Type: broken\r\nContent-Length: 9999\r\n\r\n").as_bytes()).await.unwrap();
            timeout(WATCH, held).await.unwrap().unwrap();
            no_more(&platform).await;
            req
        });
        let err = timeout(
            WATCH,
            c.follow_sandbox_build_logs(ID, &origin, BuildLogFollowOptions::default()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
        check_redacted(&err, &[KEY_ONE, ID, &origin]);
        release.send(()).unwrap();
        let req = p.await.unwrap();
        assert_eq!(
            header(&req, "authorization"),
            Some(format!("Bearer {KEY_ONE}").as_str())
        );
        no_more(&destination).await;
        no_more(&redirect).await;
    }
}

async fn image_response_case(headers: &str, body: &[u8], ok: bool) {
    let (platform, base) = listener().await;
    let (destination, origin) = listener().await;
    let c = client(&base, KEY_ONE);
    let url = retained(&origin);
    let server = tokio::spawn(serve_one(destination, reply("200 OK", headers, body)));
    let result = timeout(
        WATCH,
        c.follow_image_build_logs(&url, &origin, BuildLogFollowOptions::default()),
    )
    .await
    .unwrap();
    if ok {
        let mut follower = result.unwrap();
        assert!(follower.next().await.unwrap().is_some());
        assert!(follower.next().await.unwrap().is_none());
    } else {
        let err = result.unwrap_err();
        assert_eq!(err, Error::InvalidResponse, "headers: {headers:?}");
        check_redacted(&err, &[KEY_ONE, "image-sentinel", &origin, "body-secret"]);
    }
    check_destination(&server.await.unwrap());
    no_more(&platform).await;
}

#[tokio::test]
async fn response_media_and_content_encoding_are_strict() {
    for headers in [
        "Content-Type: text/event-stream\r\n",
        "Content-Type: TEXT/EVENT-STREAM; charset=utf-8\r\n",
        "Content-Type: text/event-stream; x=\"quoted value\"\r\nContent-Encoding: identity\r\n",
    ] {
        image_response_case(headers, DONE, true).await;
    }
    for headers in [
        "",
        "Content-Type: application/json\r\n",
        "Content-Type: text/event-stream, text/event-stream\r\n",
        "Content-Type: text/event-stream; charset=\r\n",
        "Content-Type: text/event-stream; x=\"unterminated\r\n",
        "Content-Type: text/event-stream\r\nContent-Type: text/event-stream\r\n",
        "Content-Type: text/event-stream\r\nContent-Encoding: gzip\r\n",
        "Content-Type: text/event-stream\r\nContent-Encoding: identity, identity\r\n",
        "Content-Type: text/event-stream\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
        "Content-Type: text/event-stream\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n",
        "Content-Type: text/event-stream\r\nContent-Encoding:\r\n",
        "Content-Type: text/event-stream\r\nContent-Encoding: id entity\r\n",
    ] {
        image_response_case(headers, b"body-secret", false).await;
    }
    // A real gzip member under reqwest's unified decompression features must
    // still be rejected on the header, never transparently decoded.
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(DONE).unwrap();
    let compressed = gzip.finish().unwrap();
    image_response_case(
        "Content-Type: text/event-stream\r\nContent-Encoding: gzip\r\n",
        &compressed,
        false,
    )
    .await;
}

#[tokio::test]
async fn normalized_origin_matches_and_event_debug_is_redacted() {
    let (platform, base) = listener().await;
    let (destination, origin) = listener().await;
    let c = client(&base, KEY_ONE);
    let url = retained(&origin);
    let body = b"event: state\ndata: {\"status\":\"event-secret\",\"error\":\"detail-secret\"}\n\nevent: done\ndata: {\"status\":\"ready\",\"reason\":\"terminal\",\"output_complete\":true}\n\n";
    let d = tokio::spawn(serve_one(
        destination,
        reply("200 OK", "Content-Type: text/event-stream\r\n", body),
    ));
    let normalized = format!("HTTP://{}/", origin.strip_prefix("http://").unwrap());
    let mut f = timeout(
        WATCH,
        c.follow_image_build_logs(&url, &normalized, BuildLogFollowOptions::default()),
    )
    .await
    .unwrap()
    .unwrap();
    let event = f.next().await.unwrap().unwrap();
    let debug = format!("{event:?}");
    assert!(!debug.contains("event-secret"));
    assert!(!debug.contains("detail-secret"));
    assert!(f.next().await.unwrap().is_some());
    check_destination(&d.await.unwrap());
    no_more(&platform).await;
}
