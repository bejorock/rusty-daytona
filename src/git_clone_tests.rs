use super::*;
use serde_json::{json, Value};
use std::{future::Future, io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "platform-secret-046";
const TOKEN: &str = "git-token-secret-046";
const REMOTE_USER: &str = "remote-user-secret-046";
const REMOTE_PASS: &str = "remote-password-secret-046";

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
    let mut reply = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    reply.extend_from_slice(body);
    reply
}
fn json_response(value: Value) -> Vec<u8> {
    response(
        200,
        "Content-Type: application/json\r\n",
        value.to_string().as_bytes(),
    )
}
async fn prepare(endpoint: &str, token: &str) -> PreparedGit {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let replies = [
        json_response(
            json!({"id":"id","name":"n","status":"future","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint}),
        ),
        json_response(
            json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:git"],"ports":[]}),
        ),
    ];
    let server = tokio::spawn(async move {
        for reply in replies {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (h, _) = request(&mut stream).await;
            assert_eq!(
                header(&h, "authorization"),
                Some(format!("Bearer {KEY}").as_str())
            );
            stream.write_all(&reply).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(base),
    })
    .unwrap();
    let result = client.prepare_git("id").await.unwrap();
    server.await.unwrap();
    result
}
fn assert_request(headers: &str, body: &[u8], prefix: &str, token: &str) {
    assert_eq!(
        headers.lines().next().unwrap(),
        format!("POST {prefix}/id/git/clone HTTP/1.1")
    );
    for (name, value) in [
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
        assert_eq!(header(headers, name), Some(value.as_str()), "{name}");
    }
    for secret in [KEY, REMOTE_USER, REMOTE_PASS] {
        assert!(!headers.contains(secret));
    }
}
async fn serve(reply: Vec<u8>) -> (PreparedGit, tokio::task::JoinHandle<(String, Vec<u8>)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = prepare(
        &format!("http://{}/prefix-secret", listener.local_addr().unwrap()),
        TOKEN,
    )
    .await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let req = request(&mut stream).await;
        let _ = stream.write_all(&reply).await;
        assert!(timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err());
        req
    });
    (git, server)
}
fn redact(error: &Error) {
    let text = format!("{error} {error:?}");
    for secret in [
        KEY,
        TOKEN,
        REMOTE_USER,
        REMOTE_PASS,
        "prefix-secret",
        "server-secret",
        "source-secret",
        "path-secret",
    ] {
        assert!(!text.contains(secret), "error leaked {secret}");
    }
}

#[tokio::test]
async fn exact_requests_and_options_redaction() {
    let cases = [
        ("", "", GitCloneOptions::default(), br#"{"url":"","path":""}"#.to_vec()),
        ("relative/雪\n", "../\"x", GitCloneOptions { branch: Some("+main".into()), commit_id: Some("abc".into()), username: Some(REMOTE_USER.into()), password: Some(REMOTE_PASS.into()), depth: Some(1) }, format!("{{\"url\":\"relative/雪\\n\",\"path\":\"../\\\"x\",\"branch\":\"+main\",\"commit_id\":\"abc\",\"username\":\"{REMOTE_USER}\",\"password\":\"{REMOTE_PASS}\",\"depth\":1}}").into_bytes()),
        ("source", "dest", GitCloneOptions { branch: Some("".into()), commit_id: Some("".into()), username: Some("".into()), password: None, depth: Some(i32::MAX as u32) }, br#"{"url":"source","path":"dest","branch":"","commit_id":"","username":"","depth":2147483647}"#.to_vec()),
        ("source", "dest", GitCloneOptions { password: Some(REMOTE_PASS.into()), ..Default::default() }, format!("{{\"url\":\"source\",\"path\":\"dest\",\"password\":\"{REMOTE_PASS}\"}}").into_bytes()),
    ];
    let empty_debug = format!("{:?}", GitCloneOptions::default());
    for (url, path, options, expected) in cases {
        assert_eq!(format!("{options:?}"), empty_debug);
        let (git, server) = serve(response(204, "", b"")).await;
        git.clone_repository(url, path, options).await.unwrap();
        let (headers, body) = server.await.unwrap();
        assert_request(&headers, &body, "/prefix-secret", TOKEN);
        assert_eq!(body, expected);
    }
}

#[tokio::test]
async fn depth_and_serialized_size_are_preflighted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = prepare(
        &format!("http://{}/prefix-secret", listener.local_addr().unwrap()),
        TOKEN,
    )
    .await;
    for depth in [0, i32::MAX as u32 + 1] {
        let options = GitCloneOptions {
            depth: Some(depth),
            ..Default::default()
        };
        let oversized = "\n".repeat(70_000);
        let future = git.clone_repository(&oversized, "path-secret", options);
        tokio::pin!(future);
        assert!(matches!(
            future
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop())),
            std::task::Poll::Ready(Err(Error::InvalidConfig))
        ));
        assert!(timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err());
    }
    // Each newline costs two JSON bytes. The fixed envelope includes an escaped quote.
    let prefix = "\"";
    let base = br#"{"url":"\"","path":""}"#.len();
    let url = format!(
        "{prefix}{}{}",
        "\n".repeat((65536 - base) / 2),
        "x".repeat((65536 - base) % 2)
    );
    let expected = format!(
        "{{\"url\":{},\"path\":\"\"}}",
        serde_json::to_string(&url).unwrap()
    );
    assert_eq!(expected.len(), 65536);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (h, body) = request(&mut stream).await;
        assert_request(&h, &body, "/prefix-secret", TOKEN);
        assert_eq!(body, expected.as_bytes());
        stream.write_all(&response(200, "", b"")).await.unwrap();
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
    });
    git.clone_repository(&url, "", GitCloneOptions::default())
        .await
        .unwrap();
    let rejected = format!("{url}x");
    assert!(matches!(
        git.clone_repository(&rejected, "", GitCloneOptions::default())
            .await,
        Err(Error::InvalidConfig)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn independent_grants_and_no_source_fetch() {
    let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source_url = format!("http://{}/source-secret", source.local_addr().unwrap());
    let ga = prepare(&format!("http://{}/one", a.local_addr().unwrap()), TOKEN).await;
    let gb = prepare(
        &format!("http://{}/two", b.local_addr().unwrap()),
        "other-git-token",
    )
    .await;
    let mut tasks = Vec::new();
    for (listener, prefix, token) in [(a, "/one", TOKEN), (b, "/two", "other-git-token")] {
        let source_url = source_url.clone();
        tasks.push(tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (h, body) = request(&mut stream).await;
            assert_request(&h, &body, prefix, token);
            assert_eq!(body, format!("{{\"url\":\"{source_url}\",\"path\":\"path-secret\",\"username\":\"{REMOTE_USER}\",\"password\":\"{REMOTE_PASS}\"}}").as_bytes());
            stream.write_all(&response(200, "", b"")).await.unwrap();
            assert!(timeout(Duration::from_millis(100), listener.accept()).await.is_err());
        }));
    }
    for git in [&ga, &gb] {
        git.clone_repository(
            &source_url,
            "path-secret",
            GitCloneOptions {
                username: Some(REMOTE_USER.into()),
                password: Some(REMOTE_PASS.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert!(timeout(Duration::from_millis(100), source.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn acknowledgement_media_encodings_and_redaction() {
    let cases: Vec<(&str, &[u8], bool)> = vec![
        ("Content-Type: application/json\r\n", b"", true),
        (
            "Content-Type: text/plain\r\n",
            b"not json server-secret",
            true,
        ),
        (
            "Content-Type: application/problem+json; charset=utf-8\r\n",
            br#"{"a":[1,true,null]}"#,
            true,
        ),
        (
            "Content-Type: application/json\r\n",
            br#"{"a":{"x":1,"x":2}}"#,
            false,
        ),
        (
            "Content-Type: application/json\r\n",
            b"{server-secret",
            false,
        ),
        (
            "Content-Type: application/json\r\n",
            b"{} trailing server-secret",
            false,
        ),
        ("Content-Type: application/json\r\n", b"\xff", false),
        (
            "Content-Type: text/plain\r\nContent-Type: application/json\r\n",
            b"not json",
            true,
        ),
        (
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            b"not json",
            false,
        ),
        (
            "Content-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",
            b"",
            true,
        ),
        ("Content-Encoding: identity, identity\r\n", b"", false),
        ("Content-Encoding: br\r\n", b"", false),
    ];
    for (headers, body, ok) in cases {
        let (git, task) = serve(response(200, headers, body)).await;
        let result = git
            .clone_repository("source-secret", "path-secret", GitCloneOptions::default())
            .await;
        if ok {
            result.unwrap();
        } else {
            let err = result.unwrap_err();
            assert!(matches!(err, Error::InvalidResponse));
            redact(&err);
        }
        let (h, body) = task.await.unwrap();
        assert_request(&h, &body, "/prefix-secret", TOKEN);
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(br#"{"server-secret":true}"#).unwrap();
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &encoder.finish().unwrap(),
    ))
    .await;
    let error = git
        .clone_repository("source-secret", "path-secret", GitCloneOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    redact(&error);
    task.await.unwrap();
}

#[tokio::test]
async fn actual_streamed_limits_for_opaque_and_json() {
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
            let mut reply = format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").into_bytes();
            for chunk in body.chunks(4093) {
                reply.extend(format!("{:x}\r\n", chunk.len()).as_bytes());
                reply.extend(chunk);
                reply.extend(b"\r\n");
            }
            reply.extend(b"0\r\n\r\n");
            let (git, task) = serve(reply).await;
            let result = git
                .clone_repository("source-secret", "path-secret", GitCloneOptions::default())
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
async fn status_first_stalled_and_redirect_never_followed() {
    for status in [302, 400, 401, 408, 500] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!("http://{}/server-secret", redirect.local_addr().unwrap());
        let git = prepare(
            &format!("http://{}/prefix-secret", listener.local_addr().unwrap()),
            TOKEN,
        )
        .await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (h, body) = request(&mut stream).await;
            assert_request(&h, &body, "/prefix-secret", TOKEN);
            stream.write_all(format!("HTTP/1.1 {status} X\r\nContent-Encoding: gzip\r\nLocation: {location}\r\nContent-Length: 9999\r\n\r\nserver-secret").as_bytes()).await.unwrap();
            assert!(timeout(Duration::from_millis(150), redirect.accept())
                .await
                .is_err());
            assert!(timeout(Duration::from_millis(80), listener.accept())
                .await
                .is_err());
        });
        let error = timeout(
            Duration::from_millis(100),
            git.clone_repository("source-secret", "path-secret", GitCloneOptions::default()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(error, Error::HttpStatus { status: actual } if actual == status));
        redact(&error);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn timeout_and_cancellation_after_observed_request() {
    for (cancel, headers_first) in [(false, false), (false, true), (true, false), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let git = prepare(
            &format!("http://{}/prefix-secret", listener.local_addr().unwrap()),
            TOKEN,
        )
        .await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (h, body) = request(&mut stream).await;
            assert_request(&h, &body, "/prefix-secret", TOKEN);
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
            assert!(timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err());
        });
        if cancel {
            let future =
                git.clone_repository("source-secret", "path-secret", GitCloneOptions::default());
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("completed before observation"), r = rx => r.unwrap() }
            assert!(matches!(
                future
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(std::task::Waker::noop())),
                std::task::Poll::Pending
            ));
            // The pinned future is dropped at the end of this branch.
        } else {
            let future = git.clone_repository_inner(
                "source-secret",
                "path-secret",
                GitCloneOptions::default(),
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
