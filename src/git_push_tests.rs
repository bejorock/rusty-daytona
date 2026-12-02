use super::*;
use serde_json::json;
use std::{future::Future, io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "platform-secret-060";
const TOKEN: &str = "git-token-secret-060";
const PATH: &str = "path-secret-060";
const USER: &str = "username-secret-060";
const PASSWORD: &str = "password-secret-060";
const BRANCH: &str = "branch-secret-060";
const REMOTE: &str = "remote-secret-060";
const PREFIX: &str = "/endpoint-secret-060";
const SERVER: &str = "server-secret-060";

fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&bytes[..end]).unwrap();
            let len: usize = header(headers, "content-length")
                .unwrap_or("0")
                .parse()
                .unwrap();
            if bytes.len() >= end + 4 + len {
                return (headers.to_owned(), bytes[end + 4..end + 4 + len].to_vec());
            }
        }
    }
}

fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}

// Keep the platform socket bound until the prepared grant has finished its
// operations. A refused connection after preparation would not establish that
// push avoided discovery, reminting, or refresh.
struct ObservedGit {
    git: PreparedGit,
    platform: std::net::TcpListener,
}

impl ObservedGit {
    fn assert_no_platform_requests(&self) {
        match self.platform.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok(_) => panic!("unexpected platform connection after preparation"),
            Err(error) => panic!("platform listener failed: {error}"),
        }
    }
}

impl std::ops::Deref for ObservedGit {
    type Target = PreparedGit;

    fn deref(&self) -> &Self::Target {
        &self.git
    }
}

impl Drop for ObservedGit {
    fn drop(&mut self) {
        self.assert_no_platform_requests();
    }
}

async fn prepare(endpoint: &str, token: &str, key: &str) -> ObservedGit {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let replies = [
        json!({"id":"id","name":"n","status":"future","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint}),
        json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:git"],"ports":[]}),
    ];
    let key = key.to_owned();
    let server_key = key.clone();
    let server = tokio::spawn(async move {
        for reply in replies {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (headers, _) = request(&mut stream).await;
            assert_eq!(
                header(&headers, "authorization"),
                Some(format!("Bearer {server_key}").as_str())
            );
            stream
                .write_all(&response(
                    200,
                    "Content-Type: application/json\r\n",
                    reply.to_string().as_bytes(),
                ))
                .await
                .unwrap();
        }
        listener
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(key),
        api_url: Some(base),
    })
    .unwrap();
    let git = client.prepare_git("id").await.unwrap();
    let platform = server.await.unwrap().into_std().unwrap();
    ObservedGit { git, platform }
}

fn assert_request(headers: &str, body: &[u8], prefix: &str, token: &str) {
    assert_eq!(
        headers.lines().next().unwrap(),
        format!("POST {prefix}/id/git/push HTTP/1.1")
    );
    for (name, expected) in [
        ("authorization", format!("Bearer {token}")),
        ("content-type", "application/json".to_owned()),
        ("accept", "application/json".to_owned()),
        ("accept-encoding", "identity".to_owned()),
        ("x-daytona-source", "sdk-rust".to_owned()),
        (
            "x-daytona-sdk-version",
            env!("CARGO_PKG_VERSION").to_owned(),
        ),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")).to_owned(),
        ),
        ("content-length", body.len().to_string()),
    ] {
        assert_eq!(header(headers, name), Some(expected.as_str()), "{name}");
    }
    assert!(!headers.contains(KEY));
    assert!(!body.windows(KEY.len()).any(|w| w == KEY.as_bytes()));
}

async fn serve(reply: Vec<u8>) -> (ObservedGit, tokio::task::JoinHandle<(String, Vec<u8>)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = prepare(
        &format!("http://{}{PREFIX}", listener.local_addr().unwrap()),
        TOKEN,
        KEY,
    )
    .await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let req = request(&mut stream).await;
        for chunk in reply.chunks(4093) {
            if stream.write_all(chunk).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
        req
    });
    (git, server)
}

fn redact(error: &Error) {
    let text = format!("{error} {error:?}");
    for secret in [
        KEY, TOKEN, PATH, USER, PASSWORD, BRANCH, REMOTE, PREFIX, SERVER,
    ] {
        assert!(!text.contains(secret), "error leaked {secret}");
    }
}

#[tokio::test]
async fn public_wire_options_and_debug_redaction() {
    let unicode = "雪\n\t\u{1}\"\\";
    let variants = [
        (GitPushOptions::default(), format!("{{\"path\":\"{PATH}\"}}")),
        (GitPushOptions { username: Some(USER), ..Default::default() }, format!("{{\"path\":\"{PATH}\",\"username\":\"{USER}\"}}")),
        (GitPushOptions { password: Some(PASSWORD), ..Default::default() }, format!("{{\"path\":\"{PATH}\",\"password\":\"{PASSWORD}\"}}")),
        (GitPushOptions { username: Some(""), password: Some(unicode), branch: Some(unicode), remote: Some(""), set_upstream: true }, format!("{{\"path\":\"{PATH}\",\"username\":\"\",\"password\":{},\"branch\":{},\"remote\":\"\",\"setUpstream\":true}}", serde_json::to_string(unicode).unwrap(), serde_json::to_string(unicode).unwrap())),
    ];
    let empty_debug = format!("{:?}", GitPushOptions::default());
    for (options, expected) in variants {
        assert_eq!(format!("{options:?}"), empty_debug);
        for secret in [USER, PASSWORD, unicode, "Some", "None", "true", "false"] {
            assert!(!empty_debug.contains(secret));
        }
        let (git, task) = serve(response(200, "", b"")).await;
        git.push(PATH, options).await.unwrap();
        let (headers, body) = task.await.unwrap();
        assert_request(&headers, &body, PREFIX, TOKEN);
        assert_eq!(body, expected.as_bytes());
    }
    let odd_path = format!("{PATH}/雪\n\t\u{1}\"\\?#");
    let (git, task) = serve(response(200, "", b"")).await;
    git.push(&odd_path, GitPushOptions::default())
        .await
        .unwrap();
    let (headers, body) = task.await.unwrap();
    assert_request(&headers, &body, PREFIX, TOKEN);
    assert_eq!(
        body,
        format!("{{\"path\":{}}}", serde_json::to_string(&odd_path).unwrap()).as_bytes()
    );
    let options = GitPushOptions {
        username: Some(USER),
        password: Some(PASSWORD),
        branch: Some(BRANCH),
        remote: Some(REMOTE),
        set_upstream: false,
    };
    assert_eq!(format!("{options:?}"), empty_debug);
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\n",
        SERVER.as_bytes(),
    ))
    .await;
    let error = git.push(PATH, options).await.unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    redact(&error);
    let (headers, body) = task.await.unwrap();
    assert_request(&headers, &body, PREFIX, TOKEN);
    assert_eq!(body, format!("{{\"path\":\"{PATH}\",\"username\":\"{USER}\",\"password\":\"{PASSWORD}\",\"branch\":\"{BRANCH}\",\"remote\":\"{REMOTE}\"}}").as_bytes());
}

#[tokio::test]
async fn independent_preparations_never_cross_or_follow_up() {
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_token = "other-token-secret-060";
    let other_key = "other-platform-secret-060";
    let ga = prepare(
        &format!("http://{}/one", a.local_addr().unwrap()),
        TOKEN,
        KEY,
    )
    .await;
    let gb = prepare(
        &format!("http://{}/two", b.local_addr().unwrap()),
        other_token,
        other_key,
    )
    .await;
    let mut tasks = Vec::new();
    let mut release = Vec::new();
    for (listener, prefix, token, forbidden) in [
        (a, "/one", TOKEN, other_token),
        (b, "/two", other_token, TOKEN),
    ] {
        let (tx, rx) = tokio::sync::oneshot::channel();
        release.push(tx);
        tasks.push(tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (headers, body) = request(&mut stream).await;
            assert_request(&headers, &body, prefix, token);
            for secret in [forbidden, KEY, other_key] {
                assert!(!headers.contains(secret));
                assert!(!body.windows(secret.len()).any(|w| w == secret.as_bytes()));
            }
            assert_eq!(body, format!("{{\"path\":\"{PATH}\"}}").as_bytes());
            stream.write_all(&response(204, "", b"")).await.unwrap();
            rx.await.unwrap();
            assert!(timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err());
        }));
    }
    ga.push(PATH, GitPushOptions::default()).await.unwrap();
    gb.push(PATH, GitPushOptions::default()).await.unwrap();
    ga.assert_no_platform_requests();
    gb.assert_no_platform_requests();
    for tx in release {
        tx.send(()).unwrap();
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn escaped_serialized_byte_limit_precedes_network() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = prepare(
        &format!("http://{}{PREFIX}", listener.local_addr().unwrap()),
        TOKEN,
        KEY,
    )
    .await;
    let base = format!("{{\"path\":\"{PATH}\"}}").len();
    let path = format!(
        "{PATH}{}{}",
        "\n".repeat((65536 - base) / 2),
        "x".repeat((65536 - base) % 2)
    );
    let expected = format!("{{\"path\":{}}}", serde_json::to_string(&path).unwrap());
    assert_eq!(expected.len(), 65536);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = request(&mut stream).await;
        assert_request(&headers, &body, PREFIX, TOKEN);
        assert_eq!(body, expected.as_bytes());
        stream.write_all(&response(200, "", b"")).await.unwrap();
        assert!(timeout(Duration::from_millis(250), listener.accept())
            .await
            .is_err());
    });
    git.push(&path, GitPushOptions::default()).await.unwrap();
    let oversized = format!("{path}x");
    assert_eq!(
        format!(
            "{{\"path\":{}}}",
            serde_json::to_string(&oversized).unwrap()
        )
        .len(),
        65537
    );
    let error = git
        .push(&oversized, GitPushOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidConfig));
    redact(&error);
    server.await.unwrap();
    git.assert_no_platform_requests();
}

#[test]
fn public_default_deadline_is_fixed_in_production_source() {
    let source = include_str!("git/push.rs");
    let public = source
        .split("pub async fn push(")
        .nth(1)
        .expect("public push")
        .split("pub(crate) async fn push_inner")
        .next()
        .unwrap();
    assert!(public.contains("Duration::from_secs(1800)"));
    assert!(public.contains("push_inner"));
}

#[tokio::test]
async fn acknowledgements_media_encoding_and_actual_error_redaction() {
    let cases: Vec<(u16, &str, &[u8], bool)> = vec![
        (200, "", b"", true),
        (201, "", b"", true),
        (202, "Content-Type: application/json\r\n", b"", true),
        (204, "", b"", true),
        (
            200,
            "Content-Type: application/json\r\n",
            br#"{"a":[1,true,null]}"#,
            true,
        ),
        (
            200,
            "Content-Type: application/problem+json; charset=utf-8\r\n",
            br#"["x",false]"#,
            true,
        ),
        (
            200,
            "Content-Type: text/plain\r\n",
            b"not json server-secret-060",
            true,
        ),
        (200, "", b"\xff server-secret-060", true),
        (
            200,
            "Content-Type: application/json\r\n",
            br#"{"x":{"y":1,"y":2}}"#,
            false,
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            b"{server-secret-060",
            false,
        ),
        (
            200,
            "Content-Type: application/problem+json\r\n",
            b"{} server-secret-060",
            false,
        ),
        (200, "Content-Type: application/json\r\n", b"\xff", false),
        (
            200,
            "Content-Type: text/plain\r\nContent-Type: application/json\r\n",
            b"not json",
            true,
        ),
        (
            200,
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            b"not json",
            false,
        ),
        (
            200,
            "Content-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",
            b"",
            true,
        ),
        (200, "Content-Encoding: identity, identity\r\n", b"", false),
        (
            200,
            "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
            b"",
            false,
        ),
        (200, "Content-Encoding:  IdEnTiTy  \r\n", b"", true),
        (200, "Content-Encoding: br\r\n", b"", false),
    ];
    for (status, headers, body, ok) in cases {
        let (git, task) = serve(response(status, headers, body)).await;
        let result = git.push(PATH, GitPushOptions::default()).await;
        if ok {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert!(matches!(error, Error::InvalidResponse));
            redact(&error);
        }
        let (headers, body) = task.await.unwrap();
        assert_request(&headers, &body, PREFIX, TOKEN);
    }
    // A real gzip member, not just an encoding label, must stay compressed even
    // when reqwest's decompression features are unified through dev dependencies.
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(br#"{"server-secret-060":true}"#).unwrap();
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &encoder.finish().unwrap(),
    ))
    .await;
    let error = git.push(PATH, GitPushOptions::default()).await.unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    redact(&error);
    task.await.unwrap();
}

#[tokio::test]
async fn push_acknowledgement_handles_invalid_media_encoding_and_parser_limit() {
    // Header values can contain non-UTF-8 bytes on the wire, so construct the
    // responses as bytes rather than passing them through the string helper.
    for media in [b"application/j son".as_slice(), b"application/\xff+json"] {
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Type: ".to_vec();
        reply.extend_from_slice(media);
        reply.extend_from_slice(b"\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnot json");
        let (git, task) = serve(reply).await;
        git.push(PATH, GitPushOptions::default()).await.unwrap();
        let (headers, body) = task.await.unwrap();
        assert_request(&headers, &body, PREFIX, TOKEN);
    }

    let reply = b"HTTP/1.1 200 OK\r\nContent-Encoding: \xff\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (git, task) = serve(reply).await;
    let error = git.push(PATH, GitPushOptions::default()).await.unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    redact(&error);
    let (headers, body) = task.await.unwrap();
    assert_request(&headers, &body, PREFIX, TOKEN);

    // Balanced arrays are valid JSON, but exceed the strict parser's depth limit
    // while remaining far below the acknowledgement byte cap.
    let nested = format!("{}0{}", "[".repeat(256), "]".repeat(256));
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\n",
        nested.as_bytes(),
    ))
    .await;
    let error = git.push(PATH, GitPushOptions::default()).await.unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    redact(&error);
    let (headers, body) = task.await.unwrap();
    assert_request(&headers, &body, PREFIX, TOKEN);
}

#[tokio::test]
async fn actual_streamed_response_limits_for_json_and_opaque() {
    for json in [false, true] {
        for size in [65536, 65537] {
            let mut body = if json { b"\"".to_vec() } else { Vec::new() };
            body.extend(vec![b'x'; size - if json { 2 } else { 0 }]);
            if json {
                body.push(b'"');
            }
            let media = if json {
                "application/json"
            } else {
                "application/octet-stream"
            };
            // Chunked framing permits both an absent length and a misleading one.
            let length_header = if size == 65536 {
                ""
            } else {
                "Content-Length: 1\r\n"
            };
            let mut reply = format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\n{length_header}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").into_bytes();
            for chunk in body.chunks(4093) {
                reply.extend(format!("{:x}\r\n", chunk.len()).as_bytes());
                reply.extend(chunk);
                reply.extend(b"\r\n");
            }
            reply.extend(b"0\r\n\r\n");
            let (git, task) = serve(reply).await;
            let result = git.push(PATH, GitPushOptions::default()).await;
            if size == 65536 {
                result.unwrap();
            } else {
                let error = result.unwrap_err();
                assert!(matches!(error, Error::ResponseTooLarge));
                redact(&error);
            }
            task.await.unwrap();
        }
    }
}

#[tokio::test]
async fn stalled_non_success_is_status_first_and_redirect_is_not_followed() {
    for status in [302, 400, 401, 404, 408, 409, 500] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!("http://{}/{SERVER}", redirect.local_addr().unwrap());
        let git = prepare(
            &format!("http://{}{PREFIX}", listener.local_addr().unwrap()),
            TOKEN,
            KEY,
        )
        .await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (headers, body) = request(&mut stream).await;
            assert_request(&headers, &body, PREFIX, TOKEN);
            stream.write_all(format!("HTTP/1.1 {status} X\r\nContent-Encoding: gzip\r\nLocation: {location}\r\nContent-Length: 9999\r\n\r\n{SERVER}").as_bytes()).await.unwrap();
            assert!(timeout(Duration::from_millis(200), redirect.accept())
                .await
                .is_err());
            assert!(timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err());
        });
        let error = timeout(
            Duration::from_millis(150),
            git.push(PATH, GitPushOptions::default()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(error, Error::HttpStatus { status: actual } if actual == status));
        redact(&error);
        server.await.unwrap();
        git.assert_no_platform_requests();
    }
}

#[tokio::test]
async fn timeout_and_genuine_in_flight_cancellation_after_request_observed() {
    for (cancel, headers_first) in [(false, false), (false, true), (true, false), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let git = prepare(
            &format!("http://{}{PREFIX}", listener.local_addr().unwrap()),
            TOKEN,
            KEY,
        )
        .await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (headers, body) = request(&mut stream).await;
            assert_request(&headers, &body, PREFIX, TOKEN);
            if headers_first {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            }
            tx.send(()).unwrap();
            let mut buf = [0; 1];
            let result = timeout(Duration::from_secs(2), stream.read(&mut buf))
                .await
                .unwrap();
            assert!(
                matches!(result, Ok(0))
                    || matches!(result, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset)
            );
            assert!(timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err());
        });
        if cancel {
            let future = git.push(PATH, GitPushOptions::default());
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("completed before observation"), r = rx => r.unwrap() }
            assert!(matches!(
                future
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(std::task::Waker::noop())),
                std::task::Poll::Pending
            ));
            // Drop closes local connection; the observed request may have taken effect remotely.
        } else {
            let future =
                git.push_inner(PATH, GitPushOptions::default(), Duration::from_millis(150));
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("completed before observation"), r = rx => r.unwrap() }
            let error = future.await.unwrap_err();
            assert!(matches!(error, Error::Timeout));
            redact(&error);
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn disconnected_peer_is_sanitized_transport_error_without_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = prepare(
        &format!("http://{}{PREFIX}", listener.local_addr().unwrap()),
        TOKEN,
        KEY,
    )
    .await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (headers, body) = request(&mut stream).await;
        assert_request(&headers, &body, PREFIX, TOKEN);
        drop(stream);
        assert!(timeout(Duration::from_millis(150), listener.accept())
            .await
            .is_err());
    });
    let error = git
        .push(
            PATH,
            GitPushOptions {
                username: Some(USER),
                password: Some(PASSWORD),
                branch: Some(BRANCH),
                remote: Some(REMOTE),
                set_upstream: true,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Transport));
    redact(&error);
    server.await.unwrap();
    git.assert_no_platform_requests();
}
