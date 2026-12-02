use super::*;
use serde_json::{json, Value};
use std::{future::Future, io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "platform-secret-057";
const TOKEN: &str = "git-token-secret-057";
const PATH: &str = "path-secret-057";
const FILE: &str = "file-secret-057";
const PREFIX: &str = "/endpoint-secret-057";
const SERVER: &str = "server-secret-057";
const MODE: &str = "mode-secret-057";
const TARGET: &str = "target-secret-057";

// Serialization happens synchronously on the polling thread. Thread-local
// observation keeps parallel tests isolated and does not alter serialization.
thread_local! {
    static RESET_PATH_SERIALIZATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn observe_reset_path<S: serde::Serializer>(
    path: &&str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    RESET_PATH_SERIALIZATIONS.with(|count| count.set(count.get() + 1));
    serializer.serialize_str(path)
}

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
// reset avoided discovery, reminting, or refresh.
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
        format!("POST {prefix}/id/git/reset HTTP/1.1")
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
    for secret in [KEY, TOKEN, PATH, FILE, PREFIX, SERVER, MODE, TARGET] {
        assert!(!text.contains(secret), "error leaked {secret}");
    }
}

#[tokio::test]
async fn default_omissions_explicit_empties_and_full_opaque_body() {
    let files: Vec<String> = ["", "../雪\n\t\u{1}\"\\", FILE, FILE, ":(exclude)**/*"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let path = format!("{PATH}/雪\n\t\u{1}\"\\?#");
    let mode = format!("{MODE}-nonstandard-雪\n\"\\");
    let target = format!("{TARGET}~^:?\t\u{1}");
    let variants = [
        (
            GitResetOptions::default(),
            format!("{{\"path\":{}}}", serde_json::to_string(&path).unwrap()),
        ),
        (
            GitResetOptions {
                mode: Some(""),
                target: Some(""),
                files: Some(&[]),
            },
            format!(
                "{{\"path\":{},\"mode\":\"\",\"target\":\"\",\"files\":[]}}",
                serde_json::to_string(&path).unwrap()
            ),
        ),
        (
            GitResetOptions {
                mode: Some(&mode),
                target: Some(&target),
                files: Some(&files),
            },
            format!(
                "{{\"path\":{},\"mode\":{},\"target\":{},\"files\":{}}}",
                serde_json::to_string(&path).unwrap(),
                serde_json::to_string(&mode).unwrap(),
                serde_json::to_string(&target).unwrap(),
                serde_json::to_string(&files).unwrap()
            ),
        ),
        (
            GitResetOptions {
                mode: Some("hard"),
                target: None,
                files: Some(&files),
            },
            format!(
                "{{\"path\":{},\"mode\":\"hard\",\"files\":{}}}",
                serde_json::to_string(&path).unwrap(),
                serde_json::to_string(&files).unwrap()
            ),
        ),
    ];
    for (options, expected) in variants {
        let (git, server) = serve(response(200, "", b"")).await;
        git.reset(&path, options).await.unwrap();
        let (headers, body) = server.await.unwrap();
        assert_request(&headers, &body, PREFIX, TOKEN);
        assert_eq!(body, expected.as_bytes());
        let actual: Value = serde_json::from_slice(&body).unwrap();
        let expected_value: Value = serde_json::from_str(&expected).unwrap();
        assert_eq!(actual, expected_value);
    }
    let options = GitResetOptions {
        mode: Some(&mode),
        target: Some(&target),
        files: Some(&files),
    };
    let debug = format!("{options:?}");
    for secret in [&mode, &target, &files[2]] {
        assert!(!debug.contains(secret));
    }
    assert!(!debug.contains(&files.len().to_string()));
}

#[tokio::test]
async fn populated_options_and_remote_failure_are_redacted() {
    let files = [FILE.to_owned()];
    let options = GitResetOptions {
        mode: Some(MODE),
        target: Some(TARGET),
        files: Some(&files),
    };
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\n",
        SERVER.as_bytes(),
    ))
    .await;
    let error = git.reset(PATH, options).await.unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    redact(&error);
    let (headers, body) = task.await.unwrap();
    assert_request(&headers, &body, PREFIX, TOKEN);
    assert_eq!(body, format!("{{\"path\":\"{PATH}\",\"mode\":\"{MODE}\",\"target\":\"{TARGET}\",\"files\":[\"{FILE}\"]}}").as_bytes());
}

#[tokio::test]
async fn public_wire_preserves_paths_files_order_and_empty_list() {
    let files: Vec<String> = [
        "",
        ".",
        "..",
        "/absolute",
        "relative/../x",
        "*.rs",
        ":(exclude)**/x",
        "--",
        "雪\n\t\u{1}\"\\",
        FILE,
        FILE,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for path in ["", ".", "relative/../雪\n\t\u{1}\"\\", "/absolute", PATH] {
        for entries in [files.as_slice(), &[]] {
            let (git, task) = serve(response(201, "", b"")).await;
            git.reset(
                path,
                GitResetOptions {
                    files: Some(entries),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let (headers, body) = task.await.unwrap();
            assert_request(&headers, &body, PREFIX, TOKEN);
            let expected = format!(
                "{{\"path\":{},\"files\":{}}}",
                serde_json::to_string(path).unwrap(),
                serde_json::to_string(entries).unwrap()
            );
            assert_eq!(body, expected.as_bytes());
            let object: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(object.as_object().unwrap().len(), 2);
            assert_eq!(object["path"], json!(path));
            assert_eq!(object["files"], json!(entries));
        }
    }
}

#[tokio::test]
async fn independent_preparations_never_cross_credentials_or_follow_up() {
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_token = "other-token-secret-057";
    let other_key = "other-platform-secret-057";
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
            assert!(!headers.contains(forbidden));
            assert!(!headers.contains(other_key));
            assert!(!String::from_utf8_lossy(&body).contains(other_key));
            assert_eq!(
                body,
                br#"{"path":"path-secret-057","files":["file-secret-057"]}"#
            );
            stream.write_all(&response(204, "", b"")).await.unwrap();
            rx.await.unwrap();
            assert!(timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err());
        }));
    }
    ga.reset(
        PATH,
        GitResetOptions {
            files: Some(&[FILE.into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    gb.reset(
        PATH,
        GitResetOptions {
            files: Some(&[FILE.into()]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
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
async fn count_and_encoded_byte_limits_preflight_without_traffic() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = prepare(
        &format!("http://{}{PREFIX}", listener.local_addr().unwrap()),
        TOKEN,
        KEY,
    )
    .await;
    let files = vec![FILE.to_owned(); 256];
    let base = format!("{{\"path\":\"{PATH}\",\"files\":[]}}").len();
    let path = format!(
        "{PATH}{}{}",
        "\n".repeat((65536 - base) / 2),
        "x".repeat((65536 - base) % 2)
    );
    let expected = format!(
        "{{\"path\":{},\"files\":[]}}",
        serde_json::to_string(&path).unwrap()
    );
    assert_eq!(expected.len(), 65536);
    let count_expected = format!(
        "{{\"path\":\"{PATH}\",\"files\":{}}}",
        serde_json::to_string(&files).unwrap()
    );
    let server = tokio::spawn(async move {
        for expected in [count_expected, expected] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (headers, body) = request(&mut stream).await;
            assert_request(&headers, &body, PREFIX, TOKEN);
            assert_eq!(body, expected.as_bytes());
            stream.write_all(&response(200, "", b"")).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(250), listener.accept())
            .await
            .is_err());
    });
    git.reset(
        PATH,
        GitResetOptions {
            files: Some(&files),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    git.reset(
        &path,
        GitResetOptions {
            files: Some(&[]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let oversized = format!("{path}x");
    assert_eq!(
        format!(
            "{{\"path\":{},\"files\":[]}}",
            serde_json::to_string(&oversized).unwrap()
        )
        .len(),
        65537
    );
    let too_many = vec![FILE.to_owned(); 257];
    for (p, f, should_serialize) in [
        (oversized.as_str(), too_many.as_slice(), false),
        (PATH, too_many.as_slice(), false),
        (oversized.as_str(), &[][..], true),
    ] {
        RESET_PATH_SERIALIZATIONS.with(|count| count.set(0));
        let future = git.reset(
            p,
            GitResetOptions {
                files: Some(f),
                ..Default::default()
            },
        );
        tokio::pin!(future);
        let result = future
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        assert!(matches!(
            result,
            std::task::Poll::Ready(Err(Error::InvalidConfig))
        ));
        // Both over-limit inputs return the same error. Observe serialization
        // itself to distinguish the count check from the byte limit; the
        // byte-only case is a positive control for this test seam.
        RESET_PATH_SERIALIZATIONS.with(|count| {
            assert_eq!(count.get() > 0, should_serialize);
        });
        if let std::task::Poll::Ready(Err(error)) = result {
            redact(&error);
        }
    }
    server.await.unwrap();
    git.assert_no_platform_requests();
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
            b"not json server-secret-057",
            true,
        ),
        (200, "", b"\xff server-secret-057", true),
        (
            200,
            "Content-Type: application/json\r\n",
            br#"{"x":{"y":1,"y":2}}"#,
            false,
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            b"{server-secret-057",
            false,
        ),
        (
            200,
            "Content-Type: application/problem+json\r\n",
            b"{} server-secret-057",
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
        (200, "Content-Encoding: br\r\n", b"", false),
    ];
    for (status, headers, body, ok) in cases {
        let (git, task) = serve(response(status, headers, body)).await;
        let result = git
            .reset(
                PATH,
                GitResetOptions {
                    files: Some(&[FILE.into()]),
                    ..Default::default()
                },
            )
            .await;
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
    encoder.write_all(br#"{"server-secret-057":true}"#).unwrap();
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &encoder.finish().unwrap(),
    ))
    .await;
    let error = git
        .reset(
            PATH,
            GitResetOptions {
                files: Some(&[FILE.into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    redact(&error);
    task.await.unwrap();
}

#[tokio::test]
async fn reset_acknowledgement_handles_invalid_media_encoding_and_parser_limit() {
    // Header values can contain non-UTF-8 bytes on the wire, so construct the
    // responses as bytes rather than passing them through the string helper.
    for media in [b"application/j son".as_slice(), b"application/\xff+json"] {
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Type: ".to_vec();
        reply.extend_from_slice(media);
        reply.extend_from_slice(b"\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnot json");
        let (git, task) = serve(reply).await;
        git.reset(
            PATH,
            GitResetOptions {
                files: Some(&[FILE.into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let (headers, body) = task.await.unwrap();
        assert_request(&headers, &body, PREFIX, TOKEN);
    }

    let reply = b"HTTP/1.1 200 OK\r\nContent-Encoding: \xff\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (git, task) = serve(reply).await;
    let error = git
        .reset(
            PATH,
            GitResetOptions {
                files: Some(&[FILE.into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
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
    let error = git
        .reset(
            PATH,
            GitResetOptions {
                files: Some(&[FILE.into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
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
            let result = git
                .reset(
                    PATH,
                    GitResetOptions {
                        files: Some(&[FILE.into()]),
                        ..Default::default()
                    },
                )
                .await;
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
    let files = [FILE.to_owned()];
    for status in [302, 400, 401, 404, 408, 500] {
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
            git.reset(
                PATH,
                GitResetOptions {
                    files: Some(&files),
                    ..Default::default()
                },
            ),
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
        let files = [FILE.to_owned()];
        if cancel {
            let future = git.reset(
                PATH,
                GitResetOptions {
                    files: Some(&files),
                    ..Default::default()
                },
            );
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
            let future = git.reset_inner(
                PATH,
                GitResetOptions {
                    files: Some(&files),
                    ..Default::default()
                },
                Duration::from_millis(150),
            );
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("completed before observation"), r = rx => r.unwrap() }
            let error = future.await.unwrap_err();
            assert!(matches!(error, Error::Timeout));
            redact(&error);
        }
        server.await.unwrap();
    }
}
