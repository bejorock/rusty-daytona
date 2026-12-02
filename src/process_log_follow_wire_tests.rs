//! Synthetic loopback tests; no external credentials or services.
use crate::{DaytonaClient, DaytonaConfig, Error, PreparedToolbox, ProcessLogFollowOptions};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(40);

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (l, url)
}
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut b = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        b.extend_from_slice(&buf[..n]);
        assert!(b.len() < 65536);
        if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&b[..i]).unwrap();
            let len = header(h, "content-length").map_or(0, |x| x.parse().unwrap());
            if b.len() >= i + 4 + len {
                assert_eq!(b.len(), i + 4 + len);
                return (h.to_owned(), b[i + 4..].to_vec());
            }
        }
    }
}
fn header<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    s.lines()
        .filter_map(|s| s.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
fn reply(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
async fn quiet(l: &TcpListener) {
    assert!(
        timeout(QUIET, l.accept()).await.is_err(),
        "unexpected second request"
    );
}
fn direct(url: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!("{url}/prefix-secret"),
        token: "bearer-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
fn opts(
    cursor: Option<&str>,
    limit: Option<u16>,
    timeout: Duration,
) -> ProcessLogFollowOptions<'_> {
    ProcessLogFollowOptions {
        cursor,
        limit,
        timeout,
    }
}
fn assert_private(e: &Error, origin: &str) {
    let mut error: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(e) = error {
        for s in [format!("{e:?}"), e.to_string()] {
            for secret in [
                "bearer-secret",
                "platform-secret",
                "id-secret",
                "cursor-secret",
                "prefix-secret",
                "response-secret",
                origin,
            ] {
                assert!(!s.contains(secret), "error disclosed secret");
            }
        }
        error = e.source();
    }
}

#[tokio::test]
async fn prepared_pairs_bind_endpoints_bearers_and_resume_query() {
    let (platform, base) = listener().await;
    let (one, u1) = listener().await;
    let (two, u2) = listener().await;
    let endpoints = [format!("{u1}/prefix-one"), format!("{u2}/prefix-two")];
    let (release, released) = oneshot::channel();
    let p = tokio::spawn(async move {
        for (i, endpoint) in endpoints.iter().enumerate() {
            let id = if i == 0 { "sandbox-one" } else { "sandbox-two" };
            for step in 0..2 {
                let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                let (h, body) = request(&mut s).await;
                assert_eq!(header(&h, "authorization"), Some("Bearer platform-secret"));
                let json = if step == 0 {
                    assert!(h.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1")));
                    serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
                } else {
                    assert!(h.starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1")));
                    assert_eq!(body, br#"{"operations":["toolbox:exec"],"ports":[]}"#);
                    serde_json::json!({"access_token":if i == 0 {"token-one"} else {"token-two"},"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
                };
                s.write_all(&reply(
                    "200 OK",
                    "Content-Type: application/json\r\n",
                    json.to_string().as_bytes(),
                ))
                .await
                .unwrap();
            }
        }
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&platform).await;
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(base),
    })
    .unwrap();
    let a = c.prepare_toolbox("sandbox-one").await.unwrap();
    let b = c.prepare_toolbox("sandbox-two").await.unwrap();
    let serve = |l: TcpListener,
                 expected: &'static str,
                 token: &'static str,
                 last: Option<&'static str>| {
        tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let (h, body) = request(&mut s).await;
            assert_eq!(h.lines().next(), Some(expected));
            assert!(body.is_empty());
            assert!(header(&h, "transfer-encoding").is_none());
            for (k, v) in [
                ("authorization", token),
                ("accept", "text/event-stream"),
                ("accept-encoding", "identity"),
                ("x-daytona-source", "sdk-rust"),
                ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
                (
                    "user-agent",
                    concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
                ),
            ] {
                assert_eq!(header(&h, k), Some(v));
            }
            assert_eq!(header(&h, "last-event-id"), last);
            assert!(!h.contains("platform-secret"));
            s.write_all(&reply(
                "200 OK",
                "Content-Type: text/event-stream; charset=utf-8\r\n",
                b"",
            ))
            .await
            .unwrap();
            quiet(&l).await;
        })
    };
    let t1 = serve(one, "GET /prefix-one/sandbox-one/processes/id%2F%3F%E9%9B%AA/logs?encoding=base64&cursor=a+b%2B%2F%26%3F%3D&limit=256&follow=true HTTP/1.1", "Bearer token-one", Some("a b+/&?="));
    let t2 = serve(
        two,
        "GET /prefix-two/sandbox-two/processes/id-two/logs?encoding=base64&cursor=&follow=true HTTP/1.1",
        "Bearer token-two",
        None,
    );
    let o = opts(Some("a b+/&?="), Some(256), WATCH);
    assert!(!format!("{o:?}").contains("a b+/&?="));
    let f = a.follow_process_logs("id/?雪", o).await.unwrap();
    assert!(!format!("{f:?}").contains("token-one"));
    let f2 = b
        .follow_process_logs("id-two", opts(Some(""), None, WATCH))
        .await
        .unwrap();
    assert!(!format!("{f2:?}").contains("token-two"));
    t1.await.unwrap();
    t2.await.unwrap();
    release.send(()).unwrap();
    p.await.unwrap();
}

#[tokio::test]
async fn preflight_boundaries_and_absent_cursor() {
    let (l, url) = listener().await;
    let p = direct(&url);
    let bad = opts(Some(" bad"), Some(0), Duration::ZERO);
    assert!(matches!(
        p.follow_process_logs("", bad).await,
        Err(Error::InvalidProcessId)
    ));
    let long = "a".repeat(4097);
    for cursor in [
        Some(" a"),
        Some("a "),
        Some("a\n"),
        Some("é"),
        Some("\u{7f}"),
        Some(long.as_str()),
    ] {
        assert!(matches!(
            p.follow_process_logs("id-secret", opts(cursor, None, WATCH))
                .await,
            Err(Error::InvalidLogOptions)
        ));
    }
    for limit in [Some(0), Some(257), Some(u16::MAX)] {
        assert!(matches!(
            p.follow_process_logs("id-secret", opts(None, limit, WATCH))
                .await,
            Err(Error::InvalidLogOptions)
        ));
    }
    for d in [
        Duration::ZERO,
        Duration::from_nanos(999_999),
        Duration::from_secs(86400) + Duration::from_nanos(1),
    ] {
        assert!(matches!(
            p.follow_process_logs("id-secret", opts(None, None, d))
                .await,
            Err(Error::InvalidLogOptions)
        ));
    }
    quiet(&l).await;
    let server = tokio::spawn(async move {
        for expected in ["GET /prefix-secret/processes/id-secret/logs?encoding=base64&follow=true HTTP/1.1", "GET /prefix-secret/processes/id-secret/logs?encoding=base64&cursor=&limit=1&follow=true HTTP/1.1"] {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let (h, body) = request(&mut s).await;
            assert_eq!(h.lines().next(), Some(expected)); assert!(body.is_empty()); assert!(header(&h, "last-event-id").is_none());
            s.write_all(&reply("200 OK", "Content-Type: text/event-stream\r\n", b"")).await.unwrap();
        }
        quiet(&l).await;
    });
    p.follow_process_logs("id-secret", ProcessLogFollowOptions::default())
        .await
        .unwrap();
    p.follow_process_logs(
        "id-secret",
        opts(Some(""), Some(1), Duration::from_secs(86400)),
    )
    .await
    .unwrap();
    server.await.unwrap();
    let maximum = "x".repeat(4096);
    assert!(
        crate::process_log_follow_wire::validate_follow_options(&opts(
            Some(&maximum),
            Some(256),
            Duration::from_millis(1)
        ))
        .is_ok()
    );
    assert!(crate::process_log_follow_wire::valid_follow_cursor("x y"));
}

async fn exchange(status: &'static str, headers: &'static str) -> Result<(), Error> {
    let (l, url) = listener().await;
    let p = direct(&url);
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(&reply(status, headers, b"response-secret"))
            .await
            .unwrap();
        quiet(&l).await;
    });
    let result = p
        .follow_process_logs("id-secret", opts(Some("cursor-secret"), None, WATCH))
        .await
        .map(|_| ());
    if let Err(e) = &result {
        assert_private(e, &url);
    }
    task.await.unwrap();
    result
}

#[tokio::test]
async fn maximum_cursor_is_sent_unmodified_as_header() {
    let (l, url) = listener().await;
    let p = direct(&url);
    let cursor = format!("x{}y", " ".repeat(4094));
    let expected = cursor.clone();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        let (h, body) = request(&mut s).await;
        assert!(body.is_empty());
        assert_eq!(header(&h, "last-event-id"), Some(expected.as_str()));
        let target = h.lines().next().unwrap();
        assert!(target
            .starts_with("GET /prefix-secret/processes/id-secret/logs?encoding=base64&cursor=x"));
        assert!(target.ends_with("y&limit=256&follow=true HTTP/1.1"));
        assert_eq!(target.matches('+').count(), 4094);
        s.write_all(&reply("200 OK", "Content-Type: text/event-stream\r\n", b""))
            .await
            .unwrap();
        quiet(&l).await;
    });
    p.follow_process_logs("id-secret", opts(Some(&cursor), Some(256), WATCH))
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn content_type_and_encoding_are_strict_under_unified_features() {
    for h in [
        "Content-Type: text/event-stream\r\n",
        "Content-Type: TEXT/EVENT-STREAM; charset=\"utf-8\"\r\nContent-Encoding: IdEnTiTy\r\n",
        "Content-Type: text/event-stream; a=token; b=\"a b\"\r\n",
    ] {
        assert!(
            exchange("200 OK", h).await.is_ok(),
            "valid headers rejected"
        );
    }
    for h in ["", "Content-Type: application/json\r\n", "Content-Type: text/event-stream; x=\r\n", "Content-Type: text/event-stream; x=\"unterminated\r\n", "Content-Type: text/event-stream\r\nContent-Type: text/event-stream\r\n", "Content-Type: text/event-stream\r\nContent-Encoding: gzip\r\n", "Content-Type: text/event-stream\r\nContent-Encoding: identity, identity\r\n", "Content-Type: text/event-stream\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert!(matches!(exchange("200 OK", h).await, Err(Error::InvalidResponse)), "invalid headers accepted");
    }
}

#[tokio::test]
async fn status_first_redirect_and_no_secondary_request() {
    let (l, url) = listener().await;
    let (other, destination) = listener().await;
    let p = direct(&url);
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {destination}/stolen\r\nContent-Length: 999\r\nContent-Type: invalid\r\n\r\n").as_bytes()).await.unwrap();
        quiet(&other).await;
        quiet(&l).await;
    });
    let e = p
        .follow_process_logs("id-secret", opts(Some("cursor-secret"), None, WATCH))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::HttpStatus { status: 302 }));
    assert_private(&e, &url);
    server.await.unwrap();
}

#[tokio::test]
async fn cancel_and_expire_pending_headers_only_after_request_observed() {
    for expire in [false, true] {
        let (l, url) = listener().await;
        let p = direct(&url);
        let (seen, observed) = oneshot::channel();
        let (release, held) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            seen.send(()).unwrap();
            timeout(WATCH, held).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let d = if expire {
            Duration::from_millis(150)
        } else {
            WATCH
        };
        let mut open =
            Box::pin(p.follow_process_logs("id-secret", opts(Some("cursor-secret"), None, d)));
        tokio::select! { _ = &mut open => panic!("unexpected early open"), result = observed => result.unwrap() }
        if expire {
            let e = timeout(WATCH, &mut open).await.unwrap().unwrap_err();
            assert!(matches!(e, Error::Timeout));
            assert_private(&e, &url);
        }
        drop(open);
        release.send(()).unwrap();
        server.await.unwrap();
    }
}
