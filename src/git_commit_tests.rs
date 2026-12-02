use super::*;
use serde_json::{json, Value};
use std::{future::Future, io::Write};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "platform-secret-049";
const TOKEN: &str = "git-secret-049";
const HEADERS: &str = "Content-Type: application/json\r\n";

fn options(author: &str, email: &str, allow_empty: bool) -> GitCommitOptions {
    GitCommitOptions {
        author: author.into(),
        email: email.into(),
        allow_empty,
    }
}
fn detail(endpoint: &str) -> Value {
    json!({"id":"id /雪","name":"n","status":"future","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
}
fn grant(token: &str) -> Value {
    json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:git"],"ports":[]})
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
fn header<'a>(h: &'a str, name: &str) -> Option<&'a str> {
    h.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(p) = data.windows(4).position(|v| v == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..p]).unwrap();
            let len = header(h, "content-length")
                .map(|v| v.parse().unwrap())
                .unwrap_or(0);
            if data.len() >= p + 4 + len {
                return (h.to_owned(), data[p + 4..p + 4 + len].to_vec());
            }
        }
    }
}
async fn no_more(l: &TcpListener) {
    assert!(timeout(Duration::from_millis(80), l.accept())
        .await
        .is_err());
}
async fn prepare(endpoint: &str) -> PreparedGit {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", platform.local_addr().unwrap());
    let replies = [detail(endpoint), grant(TOKEN)];
    let task = tokio::spawn(async move {
        for value in replies {
            let (mut s, _) = platform.accept().await.unwrap();
            let _ = request(&mut s).await;
            s.write_all(&response(200, HEADERS, value.to_string().as_bytes()))
                .await
                .unwrap();
        }
        no_more(&platform).await;
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(base),
    })
    .unwrap();
    let git = c.prepare_git("id /雪").await.unwrap();
    task.await.unwrap();
    git
}
async fn fixture(reply: Vec<u8>) -> (PreparedGit, tokio::task::JoinHandle<(String, Vec<u8>)>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = prepare(&format!("http://{}/prefix-secret", l.local_addr().unwrap())).await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let req = request(&mut s).await;
        let _ = s.write_all(&reply).await;
        no_more(&l).await;
        req
    });
    (git, task)
}
fn assert_request(h: &str, body: &[u8], token: &str, expected: &[u8], prefix: &str) {
    assert_eq!(
        h.lines().next().unwrap(),
        format!("POST /{prefix}/id%20%2F%E9%9B%AA/git/commit HTTP/1.1")
    );
    let expected_headers = [
        ("authorization", format!("Bearer {token}")),
        ("content-type", "application/json".into()),
        ("accept", "application/json".into()),
        ("accept-encoding", "identity".into()),
        ("x-daytona-source", "sdk-rust".into()),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION").into()),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")).into(),
        ),
        ("content-length", body.len().to_string()),
    ];
    for (name, value) in expected_headers {
        assert_eq!(header(h, name), Some(value.as_str()), "{name}");
    }
    let names: Vec<_> = h
        .lines()
        .skip(1)
        .map(|l| l.split_once(':').unwrap().0.to_ascii_lowercase())
        .collect();
    assert_eq!(names.len(), 9);
    assert!(names.contains(&"host".to_owned()));
    assert_eq!(body, expected);
    assert!(!h.contains(KEY));
}
fn redacted(s: &str) {
    for secret in [
        KEY,
        TOKEN,
        "prefix-secret",
        "path-secret",
        "message-secret",
        "author-secret",
        "email-secret",
        "response-secret",
    ] {
        assert!(!s.contains(secret), "leaked {secret}");
    }
}
async fn result_body(body: &[u8], headers: &str) -> Result<GitCommitResponse, Error> {
    let (git, task) = fixture(response(200, headers, body)).await;
    let result = git
        .commit(
            "path-secret",
            "message-secret",
            options("author-secret", "email-secret", false),
        )
        .await;
    let _ = task.await.unwrap();
    result
}

#[tokio::test]
async fn exact_public_requests_and_server_hash() {
    for (path, message, allow, hash) in [
        ("", "", false, ""),
        ("../雪\0\r\n", " message\n雪\0 ", true, "  not-hex 雪\n "),
    ] {
        let reply =
            json!({"hash":hash,"extra":{"array":[1,true,null,{"nested":"response-secret"}]}})
                .to_string();
        let (git, task) = fixture(response(200, HEADERS, reply.as_bytes())).await;
        let opts = options(
            "\u{1c}\u{2003} author\u{1d}内 \u{1e}",
            "\u{1f}\u{a0} mail\u{1c}内 \u{2003}",
            allow,
        );
        let result = git.commit(path, message, opts).await.unwrap();
        assert_eq!(result.expose_hash(), hash);
        let (h, b) = task.await.unwrap();
        let mut expected = format!(
            "{{\"path\":{},\"message\":{},\"author\":{},\"email\":{}",
            serde_json::to_string(path).unwrap(),
            serde_json::to_string(message).unwrap(),
            serde_json::to_string("author\u{1d}内").unwrap(),
            serde_json::to_string("mail\u{1c}内").unwrap()
        );
        if allow {
            expected.push_str(",\"allow_empty\":true");
        }
        expected.push('}');
        assert_request(&h, &b, TOKEN, expected.as_bytes(), "prefix-secret");
    }
}

#[tokio::test]
async fn preflight_and_encoded_request_boundary() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = prepare(&format!("http://{}/prefix-secret", l.local_addr().unwrap())).await;
    for opts in [
        options("\u{1c}\u{2003}\u{1f}", "email-secret", false),
        options("author-secret", "\u{1d}\u{a0}\u{1e}", false),
    ] {
        let oversized_path = "x".repeat(70000);
        let f = git.commit(&oversized_path, "message-secret", opts);
        tokio::pin!(f);
        let waker = std::task::Waker::noop();
        let err = match f.as_mut().poll(&mut std::task::Context::from_waker(waker)) {
            std::task::Poll::Ready(Err(e)) => e,
            _ => panic!("preflight must resolve on first poll"),
        };
        assert!(matches!(err, Error::InvalidConfig));
        redacted(&format!("{err:?} {err} {git:?}"));
    }
    no_more(&l).await;
    let base = br#"{"path":"","message":"","author":"a","email":"b"}"#.len();
    // One escaped newline contributes two encoded bytes; filler controls the exact encoded size.
    for size in [65536, 65537] {
        let message = format!("\n{}", "x".repeat(size - base - 2));
        let encoded = format!(
            "{{\"path\":\"\",\"message\":{},\"author\":\"a\",\"email\":\"b\"}}",
            serde_json::to_string(&message).unwrap()
        );
        assert_eq!(encoded.len(), size);
        if size == 65536 {
            let (g, task) = fixture(response(200, HEADERS, br#"{"hash":"ok"}"#)).await;
            assert_eq!(
                g.commit("", &message, options("a", "b", false))
                    .await
                    .unwrap()
                    .expose_hash(),
                "ok"
            );
            let (h, b) = task.await.unwrap();
            assert_request(&h, &b, TOKEN, encoded.as_bytes(), "prefix-secret");
        } else {
            assert!(matches!(
                git.commit("", &message, options("a", "b", false)).await,
                Err(Error::InvalidConfig)
            ));
            no_more(&l).await;
        }
    }
}

#[tokio::test]
async fn strict_projection_and_complete_json_validation() {
    let mut cases = vec![
        b"{}".to_vec(),
        br#"{"hash":null}"#.to_vec(),
        br#"{"hash":1}"#.to_vec(),
        br#"{"hash":true}"#.to_vec(),
        br#"{"hash":[]}"#.to_vec(),
        b"[]".to_vec(),
        br#"{"hash":"x","hash":"y"}"#.to_vec(),
        br#"{"hash":"x","extra":{"x":1,"x":2}}"#.to_vec(),
        b"{\"hash\":\"x\",\"extra\":\"\xff\"}".to_vec(),
        br#"{"hash":"x"} true"#.to_vec(),
        br#"{"hash":"x","extra":NaN}"#.to_vec(),
        br#"{"hash":"x","extra":1e9999}"#.to_vec(),
    ];
    cases.push(
        format!(
            "{{\"hash\":\"x\",\"extra\":{}{}}}",
            "[".repeat(130),
            "]".repeat(130)
        )
        .into_bytes(),
    );
    for body in cases {
        assert!(
            matches!(
                result_body(&body, HEADERS).await,
                Err(Error::InvalidResponse)
            ),
            "{:?}",
            String::from_utf8_lossy(&body)
        );
    }
}

#[tokio::test]
async fn media_encoding_and_real_gzip() {
    let good = br#"{"hash":"ok"}"#;
    for h in [
        "Content-Type: Application/JSON; a=\"x\\\"y\"\r\n",
        "Content-Type: application/problem+json\r\nContent-Encoding: IDENTITY\r\n",
    ] {
        assert_eq!(result_body(good, h).await.unwrap().expose_hash(), "ok");
    }
    for h in ["", "Content-Type: text/json\r\n", "Content-Type: application/+json\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n"] {
        assert!(matches!(result_body(good, h).await, Err(Error::InvalidResponse)), "{h}");
    }
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(good).unwrap();
    assert!(matches!(
        result_body(
            &e.finish().unwrap(),
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n"
        )
        .await,
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn streamed_actual_body_limit() {
    for (size, length) in [
        (65536, ""),
        (65537, ""),
        (65536, "Content-Length: 9999999\r\n"),
        (65537, "Content-Length: 1\r\n"),
    ] {
        let prefix = br#"{"hash":"ok","extra":""#;
        let mut body = prefix.to_vec();
        body.extend(vec![b'x'; size - prefix.len() - 2]);
        body.extend(b"\"}");
        assert_eq!(body.len(), size);
        let mut reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").into_bytes();
        for chunk in body.chunks(4093) {
            reply.extend(format!("{:x}\r\n", chunk.len()).bytes());
            reply.extend(chunk);
            reply.extend(b"\r\n");
        }
        reply.extend(b"0\r\n\r\n");
        let (git, task) = fixture(reply).await;
        let result = git.commit("", "", options("a", "b", false)).await;
        if size == 65536 {
            assert_eq!(result.unwrap().expose_hash(), "ok");
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn status_first_stalled_body_and_redirect_refusal() {
    for status in [302, 400, 401, 408, 500] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!("http://{}/response-secret", target.local_addr().unwrap());
        let git = prepare(&format!("http://{}/prefix-secret", l.local_addr().unwrap())).await;
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nContent-Type: response-secret\r\nContent-Encoding: gzip\r\nLocation: {location}\r\nContent-Length: 9999\r\n\r\nresponse-secret").as_bytes()).await.unwrap();
            no_more(&target).await;
            no_more(&l).await;
            drop(s);
        });
        let err = timeout(
            Duration::from_millis(150),
            git.commit(
                "path-secret",
                "message-secret",
                options("author-secret", "email-secret", false),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: actual } if actual == status));
        redacted(&format!("{err:?} {err} {git:?}"));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn actual_timeouts_and_observed_cancellation() {
    for (body_first, cancel) in [(false, false), (true, false), (false, true), (true, true)] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let git = prepare(&format!("http://{}/prefix-secret", l.local_addr().unwrap())).await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = request(&mut s).await;
            if body_first {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            }
            tx.send(()).unwrap();
            let mut b = [0; 1];
            let closed = timeout(Duration::from_secs(2), s.read(&mut b))
                .await
                .unwrap();
            assert!(
                matches!(closed, Ok(0))
                    || matches!(closed, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset)
            );
            no_more(&l).await;
            drop(s);
        });
        {
            let f = git.commit_inner(
                "path-secret",
                "message-secret",
                options("author-secret", "email-secret", false),
                if cancel {
                    Duration::from_secs(5)
                } else {
                    Duration::from_millis(100)
                },
            );
            tokio::pin!(f);
            tokio::select! { _ = &mut f => panic!("completed before request observed"), r = rx => r.unwrap() }
            if cancel {
                let waker = std::task::Waker::noop();
                assert!(matches!(
                    f.as_mut().poll(&mut std::task::Context::from_waker(waker)),
                    std::task::Poll::Pending
                ));
            } else {
                let err = f.await.unwrap_err();
                assert!(matches!(err, Error::Timeout));
                redacted(&format!("{err:?} {err}"));
            }
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn independently_prepared_authorities_never_cross_or_refresh() {
    let platform_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    async fn setup(
        platform: TcpListener,
        endpoint: String,
        key: &'static str,
        token: &'static str,
    ) -> (
        PreparedGit,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let base = format!("http://{}/platform", platform.local_addr().unwrap());
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            for (i, value) in [detail(&endpoint), grant(token)].into_iter().enumerate() {
                let (mut s, _) = platform.accept().await.unwrap();
                let (h, b) = request(&mut s).await;
                assert_eq!(
                    header(&h, "authorization"),
                    Some(format!("Bearer {key}").as_str())
                );
                if i == 0 {
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "GET /platform/sandboxes/id%20%2F%E9%9B%AA HTTP/1.1"
                    );
                    assert!(b.is_empty());
                } else {
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "POST /platform/sandboxes/id%20%2F%E9%9B%AA/access-token HTTP/1.1"
                    );
                    assert_eq!(b, br#"{"operations":["toolbox:git"],"ports":[]}"#);
                }
                s.write_all(&response(200, HEADERS, value.to_string().as_bytes()))
                    .await
                    .unwrap();
            }
            rx.await.unwrap();
            no_more(&platform).await;
        });
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(base),
        })
        .unwrap();
        (client.prepare_git("id /雪").await.unwrap(), tx, task)
    }
    let (a, done_a, pa) = setup(
        platform_a,
        format!("http://{}/one", toolbox_a.local_addr().unwrap()),
        "platform-a-secret",
        "git-a-secret",
    )
    .await;
    let (b, done_b, pb) = setup(
        platform_b,
        format!("http://{}/two", toolbox_b.local_addr().unwrap()),
        "platform-b-secret",
        "git-b-secret",
    )
    .await;
    fn serve_pair(
        l: TcpListener,
        prefix: &'static str,
        own: &'static str,
        other: &'static str,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let (h, body) = request(&mut s).await;
            assert_request(
                &h,
                &body,
                own,
                br#"{"path":"p","message":"m","author":"a","email":"e"}"#,
                prefix,
            );
            assert!(!h.contains(other));
            assert!(!h.contains("platform-a-secret") && !h.contains("platform-b-secret"));
            s.write_all(&response(200, HEADERS, br#"{"hash":"ok"}"#))
                .await
                .unwrap();
            no_more(&l).await;
        })
    }
    let ta = serve_pair(toolbox_a, "one", "git-a-secret", "git-b-secret");
    let tb = serve_pair(toolbox_b, "two", "git-b-secret", "git-a-secret");
    assert_eq!(
        a.commit("p", "m", options("a", "e", false))
            .await
            .unwrap()
            .expose_hash(),
        "ok"
    );
    assert_eq!(
        b.commit("p", "m", options("a", "e", false))
            .await
            .unwrap()
            .expose_hash(),
        "ok"
    );
    done_a.send(()).unwrap();
    done_b.send(()).unwrap();
    ta.await.unwrap();
    tb.await.unwrap();
    pa.await.unwrap();
    pb.await.unwrap();
}

#[tokio::test]
async fn static_debug_and_actual_error_redaction() {
    let a = options("author-secret", "email-secret", false);
    let b = options("different", "x", true);
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    redacted(&format!("{a:?}"));
    let one = result_body(br#"{"hash":"response-secret"}"#, HEADERS)
        .await
        .unwrap();
    let two = result_body(br#"{"hash":""}"#, HEADERS).await.unwrap();
    assert_eq!(format!("{one:?}"), format!("{two:?}"));
    redacted(&format!("{one:?}"));
    let err = result_body(br#"{"hash":null,"extra":"response-secret"}"#, HEADERS)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::InvalidResponse));
    redacted(&format!("{err:?} {err}"));
}
