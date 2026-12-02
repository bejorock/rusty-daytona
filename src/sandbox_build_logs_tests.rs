use super::*;
use crate::DaytonaConfig;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(60);
const KEY: &str = "synthetic-secret-key";
const ID: &str = "sandbox-sentinel";

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", l.local_addr().unwrap());
    (l, origin)
}
fn client(base: &str, cap: usize, deadline: Duration) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(base.into()),
        },
        deadline,
        cap,
    )
    .unwrap()
}
async fn request(s: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 1024];
    loop {
        let n = timeout(WAIT, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if data.windows(4).any(|b| b == b"\r\n\r\n") {
            break;
        }
        assert!(data.len() < 16384);
    }
    assert!(data.ends_with(b"\r\n\r\n"));
    let req = String::from_utf8(data).unwrap();
    assert!(!req.to_ascii_lowercase().contains("transfer-encoding:"));
    if let Some(line) = req
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
    {
        assert_eq!(line.split_once(':').unwrap().1.trim(), "0");
    }
    req
}
async fn no_more(l: &TcpListener) {
    assert!(timeout(QUIET, l.accept()).await.is_err());
}
async fn closed(s: &mut TcpStream) {
    let mut b = [0; 1];
    match timeout(WAIT, s.read(&mut b)).await.unwrap() {
        Ok(0) => (),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
        other => panic!("expected peer closure: {other:?}"),
    }
}
fn reply(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut b = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    b.extend_from_slice(body);
    b
}
fn chunks(headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out =
        format!("HTTP/1.1 200 OK\r\n{headers}Transfer-Encoding: chunked\r\n\r\n").into_bytes();
    for chunk in body.chunks(2048) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}
fn json_url(url: &str) -> Vec<u8> {
    serde_json::json!({"url":url,"extra":{"valid":true}})
        .to_string()
        .into_bytes()
}
fn redact(error: &Error, secrets: &[&str]) {
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in secrets {
            assert!(!text.contains(secret), "error leaked a sentinel");
        }
    }
}

#[test]
fn identities_match_pinned_rules() {
    let uuid = "12345678-1234-1234-1234-123456789abc";
    let b58 = "3FP9SaFP7qfRTj4GM9xtju";
    for variant in [
        "12345678123412341234123456789ABC",
        "{12345678-1234-1234-1234-123456789ABC}",
        "urn:uuid:12345678-1234-1234-1234-123456789abc",
        b58,
        "3FP9SaFP7qfRTj4GM9xtju-region-a",
    ] {
        assert!(same_sandbox_id(uuid, variant), "{variant}");
    }
    assert!(same_sandbox_id("opaque?invalid", "opaque?invalid"));
    assert!(same_sandbox_id(
        "1111111111111111-region-a",
        "00000000000000000000000000000000"
    ));
    assert!(same_sandbox_id(
        "1111111111111112-a",
        "00000000000000000000000000000001"
    ));
    assert!(same_sandbox_id(&format!("{b58}-{}", "r".repeat(64)), uuid));
    assert!(same_sandbox_id(&format!("{b58}-A_0--"), uuid));
    assert!(same_sandbox_id(&format!("{b58}-a"), &format!("{b58}-a")));
    assert!(!same_sandbox_id(&format!("{b58}-a"), &format!("{b58}-A")));
    assert!(!same_sandbox_id(&format!("{b58}-a"), &format!("{b58}-b")));
    for bad in [
        "URN:UUID:12345678-1234-1234-1234-123456789abc",
        "urn:uuid:{12345678-1234-1234-1234-123456789abc}",
        "{urn:uuid:12345678-1234-1234-1234-123456789abc}",
        "12345678-1234-1234-1234123456789abc",
        "111111111111111",
        "11111111111111111",
        "1111111111111110",
        "zzzzzzzzzzzzzzzzzzzzzz",
        "11111111111111111111111",
        "3FP9SaFP7qfRTj4GM9xtju-",
        "3FP9SaFP7qfRTj4GM9xtju-a.b",
        "3FP9SaFP7qfRTj4GM9xtju-é",
    ] {
        assert!(!same_sandbox_id(uuid, bad), "{bad}");
    }
    assert!(!same_sandbox_id(uuid, &format!("{b58}-{}", "r".repeat(65))));
    assert_eq!(identity("YcVfxkQb6JRzqk5kF2tNLv").unwrap().0, u128::MAX);
    assert!(identity("YcVfxkQb6JRzqk5kF2tNLw").is_none());
    assert!(identity("1111111111111112").is_some());
    assert!(identity("111111111111112").is_none());
}

#[tokio::test]
async fn preflight_priority_and_no_io() {
    let (platform, base) = listener().await;
    let (target, origin) = listener().await;
    let (other, wrong) = listener().await;
    let c = client(&base, 65536, WAIT);
    for (id, origin_input, max, expected) in [
        ("", "bad", 0, vec!["id"]),
        (ID, "bad", 0, vec!["id", "origin"]),
        (ID, origin.as_str(), 0, vec!["id", "origin", "limit"]),
        (ID, origin.as_str(), 1, vec!["id", "origin", "limit"]),
    ] {
        let mut trace = Vec::new();
        let _ = preflight(id, origin_input, max, |phase| trace.push(phase));
        assert_eq!(trace, expected);
    }
    for id in ["", " \u{2003}\t", ".", ".."] {
        assert_eq!(
            c.get_sandbox_build_logs(id, "bad-origin", 0)
                .await
                .unwrap_err(),
            Error::InvalidSandboxId
        );
    }
    for bad in [
        "",
        "http://localhost",
        "http://127.1",
        "http://127.0.0.1:",
        "http://127.0.0.1/a",
        "http://127.0.0.1?",
        "http://127.0.0.1#",
        "http://@127.0.0.1",
        "http://127.0.0.1:99999",
    ] {
        assert_eq!(
            c.get_sandbox_build_logs(ID, bad, 0).await.unwrap_err(),
            Error::InvalidConfig
        );
    }
    for max in [0, 2_097_153, usize::MAX] {
        let e = c.get_sandbox_build_logs(ID, &wrong, max).await.unwrap_err();
        assert_eq!(e, Error::InvalidConfig);
        redact(&e, &[ID, KEY, &origin, &wrong]);
    }
    no_more(&platform).await;
    no_more(&target).await;
    no_more(&other).await;
}

// One platform reply, optionally followed by one target reply. Sockets/listeners
// remain owned until after the result and bounded no-extra checks.
#[allow(clippy::too_many_arguments)]
async fn exercise(
    id: &str,
    destination_path: &str,
    discovery: Option<Vec<u8>>,
    target_reply: Option<Vec<u8>>,
    cap: usize,
    max: usize,
    mismatch: bool,
) -> (Result<ImageBuildLogs, Error>, String, Option<String>) {
    let (platform, base) = listener().await;
    let (target, origin) = listener().await;
    let (other, other_origin) = listener().await;
    let c = client(&base, cap, WAIT);
    let dest = format!("{origin}{destination_path}");
    let wire = discovery.unwrap_or_else(|| {
        reply(
            "200 OK",
            "Content-Type: application/json\r\n",
            &json_url(&dest),
        )
    });
    let target_expected = target_reply.is_some();
    let server = tokio::spawn(async move {
        let (mut p, _) = timeout(WAIT, platform.accept()).await.unwrap().unwrap();
        let preq = request(&mut p).await;
        p.write_all(&wire).await.unwrap();
        let mut target_socket = None;
        let mut treq = None;
        if let Some(wire) = target_reply {
            let (mut s, _) = timeout(WAIT, target.accept()).await.unwrap().unwrap();
            treq = Some(request(&mut s).await);
            // Oversize responses can be closed by the reader while the writer is active.
            let _ = s.write_all(&wire).await;
            target_socket = Some(s);
        }
        (platform, target, other, p, target_socket, preq, treq)
    });
    let chosen = if mismatch { &other_origin } else { &origin };
    let result = timeout(WAIT, c.get_sandbox_build_logs(id, chosen, max))
        .await
        .unwrap();
    let (platform, target, other, _p, _s, preq, treq) =
        timeout(WAIT, server).await.unwrap().unwrap();
    assert_eq!(treq.is_some(), target_expected);
    no_more(&platform).await;
    no_more(&target).await;
    no_more(&other).await;
    if let Err(e) = &result {
        redact(e, &[id, KEY, &origin, &other_origin, "body-sentinel"]);
    }
    (result, preq, treq)
}

#[tokio::test]
async fn wire_isolation_and_prevalidation_boundaries() {
    for max in [1, 2_097_152] {
        let (r, p, t) = exercise(
            ID,
            "/build-logs/sandboxes/sandbox-sentinel",
            None,
            Some(reply("200 OK", "Content-Type: text/plain\r\n", b"x")),
            65536,
            max,
            false,
        )
        .await;
        let logs = r.unwrap();
        assert_eq!(logs.expose_text(), "x");
        assert_eq!(format!("{logs:?}"), "ImageBuildLogs([REDACTED])");
        assert!(p.starts_with("GET /sandboxes/sandbox-sentinel/build-logs-url HTTP/1.1\r\n"));
        let p = p.to_ascii_lowercase();
        for h in [
            format!("authorization: bearer {KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(p.contains(&h.to_ascii_lowercase()), "{h}");
        }
        let t = t.unwrap();
        assert!(t.starts_with(
            "GET /build-logs/sandboxes/sandbox-sentinel?follow=false&format=text HTTP/1.1\r\n"
        ));
        let t = t.to_ascii_lowercase();
        for h in ["accept: text/plain", "accept-encoding: identity", "host:"] {
            assert!(t.contains(h));
        }
        for h in [
            "authorization:",
            "cookie:",
            "referer:",
            "x-daytona",
            "synthetic-secret",
            "user-agent:",
        ] {
            assert!(!t.contains(h));
        }
    }
    let (r, p, _) = exercise(
        " a/;?#%雪",
        "/build-logs/sandboxes/sandbox-sentinel",
        None,
        None,
        65536,
        1,
        false,
    )
    .await;
    assert_eq!(r.unwrap_err(), Error::InvalidResponse);
    assert!(
        p.starts_with("GET /sandboxes/%20a%2F%3B%3F%23%25%E9%9B%AA/build-logs-url HTTP/1.1\r\n")
    );
    let (r, _, _) = exercise(
        ID,
        "/build-logs/sandboxes/sandbox-sentinel",
        None,
        None,
        65536,
        1,
        true,
    )
    .await;
    assert_eq!(r.unwrap_err(), Error::InvalidConfig);
}

#[tokio::test]
async fn route_validation_and_equivalent_ids() {
    for path in [
        "/build-logs/images/sandbox-sentinel",
        "/prefix/build-logs/sandboxes/sandbox-sentinel",
        "/build-logs/sandboxes/sandbox%2Dsentinel",
        "/build-logs/sandboxes/other",
        "/build-logs/sandboxes/a/../sandbox-sentinel",
        "/build-logs/sandboxes/sandbox-sentinel/",
    ] {
        let (r, _, _) = exercise(ID, path, None, None, 65536, 100, false).await;
        assert_eq!(r.unwrap_err(), Error::InvalidResponse, "{path}");
    }
    let (r, _, t) = exercise(
        "12345678-1234-1234-1234-123456789abc",
        "/build-logs/sandboxes/3FP9SaFP7qfRTj4GM9xtju-region-a",
        None,
        Some(reply("200 OK", "Content-Type: text/plain\r\n", b"ok")),
        65536,
        100,
        false,
    )
    .await;
    assert_eq!(r.unwrap().expose_text(), "ok");
    assert!(t.is_some());
}

#[tokio::test]
async fn strict_discovery_rejects_malformed_documents_with_valid_destination() {
    for case in 0..3 {
        let (platform, base) = listener().await;
        let (target, origin) = listener().await;
        let destination = format!("{origin}/build-logs/sandboxes/{ID}");
        let url = serde_json::to_string(&destination).unwrap();
        let body = match case {
            0 => format!(r#"{{"url":{url},"url":{url}}}"#),
            1 => format!(r#"{{"url":{url},"extra":{{"x":1,"x":2}}}}"#),
            _ => format!(r#"{{"url":{url}}} trailing"#),
        };
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WAIT, platform.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(&reply(
                "200 OK",
                "Content-Type: application/json\r\n",
                body.as_bytes(),
            ))
            .await
            .unwrap();
            timeout(WAIT, released).await.unwrap().unwrap();
            no_more(&platform).await;
            no_more(&target).await;
        });
        let result = timeout(
            WAIT,
            client(&base, 65536, WAIT).get_sandbox_build_logs(ID, &origin, 100),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
        release.send(()).unwrap();
        timeout(WAIT, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn malformed_successes_and_lossy_text() {
    for body in [b"{}".as_slice(), b"{\"url\":42}"] {
        let (r, _, _) = exercise(
            ID,
            "/unused",
            Some(reply("200 OK", "Content-Type: application/json\r\n", body)),
            None,
            65536,
            100,
            false,
        )
        .await;
        assert_eq!(r.unwrap_err(), Error::InvalidResponse);
    }
    for headers in [
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip, identity\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
    ] {
        let (platform, base) = listener().await;
        let (target, origin) = listener().await;
        let destination = format!("{origin}/build-logs/sandboxes/{ID}");
        let body = json_url(&destination);
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WAIT, platform.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(&reply("200 OK", headers, &body)).await.unwrap();
            timeout(WAIT, released).await.unwrap().unwrap();
            no_more(&platform).await;
            no_more(&target).await;
        });
        let result = timeout(
            WAIT,
            client(&base, 65536, WAIT).get_sandbox_build_logs(ID, &origin, 100),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err(), Error::InvalidResponse);
        release.send(()).unwrap();
        timeout(WAIT, server).await.unwrap().unwrap();
    }
    for headers in [
        "Content-Type: application/json\r\n",
        "Content-Type: text/plain\r\nContent-Type: text/plain\r\n",
        "Content-Type: text/plain\r\nContent-Encoding: gzip, identity\r\n",
    ] {
        let (r, _, _) = exercise(
            ID,
            "/build-logs/sandboxes/sandbox-sentinel",
            None,
            Some(reply("200 OK", headers, b"body-sentinel")),
            65536,
            100,
            false,
        )
        .await;
        assert_eq!(r.unwrap_err(), Error::InvalidResponse);
    }
    for body in [b"".as_slice(), b"\xef\xbb\xbf\0\n\xe2\x82\xac\xff\xe2"] {
        let (r, _, _) = exercise(
            ID,
            "/build-logs/sandboxes/sandbox-sentinel",
            None,
            Some(chunks("Content-Type: text/plain; charset=utf-8\r\n", body)),
            65536,
            100,
            false,
        )
        .await;
        assert_eq!(r.unwrap().expose_text(), String::from_utf8_lossy(body));
    }
}

#[tokio::test]
async fn chunked_aggregate_caps_in_both_phases() {
    for (cap, length, succeeds) in [
        (65536, 65536, true),
        (65536, 65537, false),
        (300, 300, true),
        (300, 301, false),
    ] {
        let (platform, base) = listener().await;
        let (target, origin) = listener().await;
        let c = client(&base, cap, WAIT);
        let url = format!("{origin}/build-logs/sandboxes/{ID}");
        let mut body = json_url(&url);
        assert!(body.len() < length);
        body.resize(length, b' ');
        let server = tokio::spawn(async move {
            let (mut p, _) = timeout(WAIT, platform.accept()).await.unwrap().unwrap();
            request(&mut p).await;
            let write_result = p
                .write_all(&chunks("Content-Type: application/json\r\n", &body))
                .await;
            if succeeds {
                write_result.unwrap();
            }
            let mut target_socket = None;
            if succeeds {
                let (mut t, _) = timeout(WAIT, target.accept()).await.unwrap().unwrap();
                request(&mut t).await;
                t.write_all(&reply("200 OK", "Content-Type: text/plain\r\n", b"ok"))
                    .await
                    .unwrap();
                target_socket = Some(t);
            }
            (platform, target, p, target_socket)
        });
        let result = timeout(WAIT, c.get_sandbox_build_logs(ID, &origin, 100))
            .await
            .unwrap();
        if succeeds {
            assert_eq!(result.unwrap().expose_text(), "ok");
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
        let (platform, target, _p, _t) = timeout(WAIT, server).await.unwrap().unwrap();
        no_more(&platform).await;
        no_more(&target).await;
    }
    for (cap, max, len, succeeds) in [
        (65536, 7, 7, true),
        (65536, 7, 8, false),
        (2_097_152, 2_097_152, 2_097_152, true),
        (2_097_153, 2_097_152, 2_097_153, false),
    ] {
        let (r, _, _) = exercise(
            ID,
            "/build-logs/sandboxes/sandbox-sentinel",
            None,
            Some(chunks("Content-Type: text/plain\r\n", &vec![b'x'; len])),
            cap,
            max,
            false,
        )
        .await;
        if succeeds {
            assert_eq!(r.unwrap().expose_text().len(), len);
        } else {
            assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
        }
    }
    for len in [300, 301] {
        let (r, _, _) = exercise(
            ID,
            "/build-logs/sandboxes/sandbox-sentinel",
            None,
            Some(chunks("Content-Type: text/plain\r\n", &vec![b'x'; len])),
            300,
            400,
            false,
        )
        .await;
        if len == 300 {
            assert_eq!(r.unwrap().expose_text().len(), 300);
        } else {
            assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
        }
    }
}

#[tokio::test]
async fn non_success_is_status_first_and_never_redirects() {
    for target_phase in [false, true] {
        for status in ["302 Found", "404 Not Found"] {
            let (platform, base) = listener().await;
            let (target, origin) = listener().await;
            let (redirect, redirect_origin) = listener().await;
            let c = client(&base, 65536, WAIT);
            let url = format!("{origin}/build-logs/sandboxes/{ID}");
            let server = tokio::spawn(async move {
                let (mut p, _) = timeout(WAIT, platform.accept()).await.unwrap().unwrap();
                request(&mut p).await;
                let mut t = None;
                if target_phase {
                    p.write_all(&reply(
                        "200 OK",
                        "Content-Type: application/json\r\n",
                        &json_url(&url),
                    ))
                    .await
                    .unwrap();
                    let (mut s, _) = timeout(WAIT, target.accept()).await.unwrap().unwrap();
                    request(&mut s).await;
                    s.write_all(format!("HTTP/1.1 {status}\r\nLocation: {redirect_origin}/redirect\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nContent-Length: 500\r\n\r\nbody-sentinel").as_bytes()).await.unwrap();
                    t = Some(s);
                } else {
                    p.write_all(format!("HTTP/1.1 {status}\r\nLocation: {redirect_origin}/redirect\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nContent-Length: 500\r\n\r\nbody-sentinel").as_bytes()).await.unwrap();
                }
                (platform, target, redirect, p, t)
            });
            let result = timeout(
                Duration::from_secs(2),
                c.get_sandbox_build_logs(ID, &origin, 100),
            )
            .await
            .unwrap();
            let e = result.unwrap_err();
            assert_eq!(
                e,
                Error::HttpStatus {
                    status: if status.starts_with("302") { 302 } else { 404 }
                }
            );
            redact(&e, &[ID, KEY, &origin, "body-sentinel"]);
            let (platform, target, redirect, _p, _t) =
                timeout(WAIT, server).await.unwrap().unwrap();
            no_more(&platform).await;
            no_more(&target).await;
            no_more(&redirect).await;
        }
    }
}

#[tokio::test]
async fn observed_partial_body_cancellation_in_each_phase() {
    for target_phase in [false, true] {
        let (platform, base) = listener().await;
        let (target, origin) = listener().await;
        let mut c = client(&base, 65536, WAIT);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        c.test_body_chunk_observer = Some(tx);
        let url = format!("{origin}/build-logs/sandboxes/{ID}");
        let task = tokio::spawn(async move { c.get_sandbox_build_logs(ID, &origin, 100).await });
        let (mut p, _) = timeout(WAIT, platform.accept()).await.unwrap().unwrap();
        request(&mut p).await;
        let mut socket = if target_phase {
            p.write_all(&reply(
                "200 OK",
                "Content-Type: application/json\r\n",
                &json_url(&url),
            ))
            .await
            .unwrap();
            // Drain the discovery chunk notification before observing target data.
            assert!(timeout(WAIT, rx.recv()).await.unwrap().unwrap() > 0);
            let (mut s, _) = timeout(WAIT, target.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            while rx.try_recv().is_ok() {}
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 200\r\n\r\nbody-sentinel").await.unwrap();
            s
        } else {
            p.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"url\":\"").await.unwrap();
            p
        };
        assert!(timeout(WAIT, rx.recv()).await.unwrap().unwrap() > 0);
        task.abort();
        assert!(timeout(WAIT, task)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled());
        closed(&mut socket).await;
        no_more(&platform).await;
        no_more(&target).await;
    }
}

#[tokio::test]
async fn discovery_header_timeout_and_transport_are_redacted() {
    let (platform, base) = listener().await;
    let (target, origin) = listener().await;
    let c = client(&base, 65536, Duration::from_millis(500));
    let task_origin = origin.clone();
    let task = tokio::spawn(async move { c.get_sandbox_build_logs(ID, &task_origin, 100).await });
    let (mut s, _) = timeout(WAIT, platform.accept()).await.unwrap().unwrap();
    request(&mut s).await;
    let e = timeout(WAIT, task).await.unwrap().unwrap().unwrap_err();
    assert_eq!(e, Error::Timeout);
    redact(&e, &[ID, KEY, &base, &origin]);
    closed(&mut s).await;
    no_more(&platform).await;
    no_more(&target).await;
    drop(platform);
    let c = client(&base, 65536, WAIT);
    let e = timeout(WAIT, c.get_sandbox_build_logs(ID, &origin, 100))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(e, Error::Transport);
    redact(&e, &[ID, KEY, &base, &origin]);
    no_more(&target).await;
}

#[test]
fn origin_canonicalization_is_not_network_trust() {
    assert_eq!(
        trusted_origin("https://EXAMPLE.invalid:443/")
            .unwrap()
            .origin(),
        trusted_origin("https://example.invalid").unwrap().origin()
    );
    assert_ne!(
        trusted_origin("https://example.invalid").unwrap().origin(),
        trusted_origin("https://example.invalid:444")
            .unwrap()
            .origin()
    );
    assert_ne!(
        trusted_origin("https://127.0.0.1").unwrap().origin(),
        trusted_origin("http://127.0.0.1").unwrap().origin()
    );
}

#[tokio::test]
async fn split_utf8_is_decoded_only_after_aggregation() {
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n\xe2\r\n1\r\n\x82\r\n1\r\n\xac\r\n1\r\n\xff\r\n0\r\n\r\n".to_vec();
    let (r, _, _) = exercise(
        ID,
        "/build-logs/sandboxes/sandbox-sentinel",
        None,
        Some(std::mem::take(&mut wire)),
        65536,
        100,
        false,
    )
    .await;
    assert_eq!(r.unwrap().expose_text(), "€�");
}

#[tokio::test]
async fn distinct_clients_do_not_cross_credentials() {
    let (p1, base1) = listener().await;
    let (p2, base2) = listener().await;
    let (t1, origin1) = listener().await;
    let (t2, origin2) = listener().await;
    let c1 = client(&base1, 65536, WAIT);
    let c2 = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("another-synthetic-key".into()),
            api_url: Some(base2),
        },
        WAIT,
        65536,
    )
    .unwrap();
    async fn server(
        p: TcpListener,
        t: TcpListener,
        origin: String,
    ) -> (
        TcpListener,
        TcpListener,
        TcpStream,
        TcpStream,
        String,
        String,
    ) {
        let (mut ps, _) = timeout(WAIT, p.accept()).await.unwrap().unwrap();
        let pr = request(&mut ps).await;
        ps.write_all(&reply(
            "200 OK",
            "Content-Type: application/json\r\n",
            &json_url(&format!("{origin}/build-logs/sandboxes/{ID}")),
        ))
        .await
        .unwrap();
        let (mut ts, _) = timeout(WAIT, t.accept()).await.unwrap().unwrap();
        let tr = request(&mut ts).await;
        ts.write_all(&reply("200 OK", "Content-Type: text/plain\r\n", b"ok"))
            .await
            .unwrap();
        (p, t, ps, ts, pr, tr)
    }
    let s1 = tokio::spawn(server(p1, t1, origin1.clone()));
    let s2 = tokio::spawn(server(p2, t2, origin2.clone()));
    let (r1, r2) = tokio::join!(
        c1.get_sandbox_build_logs(ID, &origin1, 10),
        c2.get_sandbox_build_logs(ID, &origin2, 10)
    );
    assert_eq!(r1.unwrap().expose_text(), "ok");
    assert_eq!(r2.unwrap().expose_text(), "ok");
    for (s, expected, absent) in [
        (s1, KEY, "another-synthetic-key"),
        (s2, "another-synthetic-key", KEY),
    ] {
        let (p, t, _ps, _ts, pr, tr) = timeout(WAIT, s).await.unwrap().unwrap();
        assert!(pr.contains(expected));
        assert!(!pr.contains(absent));
        assert!(!tr.contains(expected));
        assert!(!tr.contains(absent));
        no_more(&p).await;
        no_more(&t).await;
    }
}
