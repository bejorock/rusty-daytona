use super::*;
use serde_json::{json, Value};
use std::{future::Future, io::Write};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "platform-secret-044";
const TOKEN: &str = "git-token-secret-044";
const EXPIRY: &str = "2030-01-01T00:00:00Z";

fn detail(id: &str, endpoint: &str) -> Value {
    json!({"id":id,"name":"n","status":"future","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint})
}
fn grant(token: &str) -> Value {
    json!({"access_token":token,"token_type":"Bearer","expires_at":EXPIRY,"operations":["toolbox:git"],"ports":[]})
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}
fn json_response(v: &Value) -> Vec<u8> {
    response(
        200,
        "Content-Type: application/json\r\n",
        v.to_string().as_bytes(),
    )
}
async fn read_request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(p) = data.windows(4).position(|v| v == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..p]).unwrap();
            let len = header(h, "content-length")
                .map(|x| x.parse().unwrap())
                .unwrap_or(0);
            if data.len() >= p + 4 + len {
                return (h.to_owned(), data[p + 4..p + 4 + len].to_vec());
            }
        }
    }
}
fn header<'a>(h: &'a str, name: &str) -> Option<&'a str> {
    h.lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
fn sdk_headers(h: &str, token: &str) {
    for (name, value) in [
        ("authorization", format!("Bearer {token}")),
        ("accept", "application/json".into()),
        ("accept-encoding", "identity".into()),
        ("x-daytona-source", "sdk-rust".into()),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION").into()),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")).into(),
        ),
    ] {
        assert_eq!(header(h, name), Some(value.as_str()), "{name}");
    }
}
async fn prepare(endpoint: &str) -> PreparedGit {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", platform.local_addr().unwrap());
    let replies = [
        json_response(&detail("id", endpoint)),
        json_response(&grant(TOKEN)),
    ];
    let server = tokio::spawn(async move {
        for reply in replies {
            let (mut s, _) = platform.accept().await.unwrap();
            let _ = read_request(&mut s).await;
            s.write_all(&reply).await.unwrap();
        }
    });
    let c = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(base),
    })
    .unwrap();
    let prepared = c.prepare_git("id").await.unwrap();
    server.await.unwrap();
    prepared
}
async fn serve(reply: Vec<u8>) -> (PreparedGit, tokio::task::JoinHandle<(String, Vec<u8>)>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prepared = prepare(&format!("http://{}/prefix-secret", l.local_addr().unwrap())).await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let req = read_request(&mut s).await;
        let _ = s.write_all(&reply).await;
        assert!(timeout(Duration::from_millis(40), l.accept())
            .await
            .is_err());
        req
    });
    (prepared, task)
}
fn redact(s: &str) {
    for secret in [
        KEY,
        TOKEN,
        "prefix-secret",
        "path-secret",
        "branch-secret",
        "response-secret",
    ] {
        assert!(!s.contains(secret), "leaked {secret}");
    }
}

#[tokio::test]
async fn exact_wire_paths_and_projection() {
    for (path, encoded) in [
        ("", ""),
        ("relative", "relative"),
        (".", "."),
        ("..", ".."),
        (
            "a/b +&=#%?雪\0\r\n~",
            "a%2Fb+%2B%26%3D%23%25%3F%E9%9B%AA%00%0D%0A~",
        ),
    ] {
        let body = r#"{"branches":["branch-secret","","雪","branch-secret","a\nb"],"next_cursor":{"x":[1,false]},"nextCursor":42,"extra":null}"#.as_bytes();
        let (git, server) = serve(response(200, "Content-Type: application/json\r\n", body)).await;
        let list = git.list_branches(path).await.unwrap();
        assert_eq!(
            list.expose_items(),
            ["branch-secret", "", "雪", "branch-secret", "a\nb"]
        );
        redact(&format!("{git:?} {list:?}"));
        let (h, body) = server.await.unwrap();
        assert_eq!(
            h.lines().next().unwrap(),
            format!("GET /prefix-secret/id/git/branches?path={encoded} HTTP/1.1")
        );
        sdk_headers(&h, TOKEN);
        assert!(!h.contains(KEY));
        assert!(body.is_empty());
        assert_eq!(header(&h, "content-type"), None);
        let url = reqwest::Url::parse(&format!(
            "http://localhost{}",
            h.lines().next().unwrap().split_whitespace().nth(1).unwrap()
        ))
        .unwrap();
        assert_eq!(
            url.query_pairs().collect::<Vec<_>>(),
            vec![("path".into(), path.into())]
        );
    }
    let (git, server) = serve(response(
        200,
        "Content-Type: application/json\r\n",
        br#"{"branches":[]}"#,
    ))
    .await;
    assert!(git
        .list_branches("")
        .await
        .unwrap()
        .expose_items()
        .is_empty());
    server.await.unwrap();
}

#[tokio::test]
async fn strict_json_shape_and_count_precedence() {
    for body in [
        &b"[]"[..],
        b"{}",
        br#"{"branches":null}"#,
        br#"{"branches":{}}"#,
        br#"{"branches":[null]}"#,
        br#"{"branches":[true]}"#,
        br#"{"branches":[1]}"#,
        br#"{"branches":[{}]}"#,
        br#"{"branches":[[]]}"#,
        br#"{"branches":[],"nested":{"x":1,"x":2}}"#,
        br#"{"branches":[],"branches":[]}"#,
        br#"{"branches":[]} true"#,
        br#"{"branches":["unterminated]}"#,
        b"{\"branches\":[\"\xff\"]}",
        b"",
    ] {
        let (git, task) = serve(response(200, "Content-Type: application/json\r\n", body)).await;
        assert!(
            matches!(
                git.list_branches("path-secret").await,
                Err(Error::InvalidResponse)
            ),
            "{body:?}"
        );
        task.await.unwrap();
    }
    for (count, bad, too_large) in [
        (256, false, false),
        (257, false, true),
        (257, true, true),
        (256, true, false),
    ] {
        let mut members = vec![json!("branch-secret"); count];
        if bad {
            members[0] = json!(null);
        }
        let body = json!({"branches":members}).to_string();
        let (git, task) = serve(response(
            200,
            "Content-Type: application/json\r\n",
            body.as_bytes(),
        ))
        .await;
        let result = git.list_branches("path-secret").await;
        if too_large {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        } else if bad {
            assert!(matches!(result, Err(Error::InvalidResponse)));
        } else {
            assert_eq!(result.unwrap().expose_items(), vec!["branch-secret"; 256]);
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn response_headers_and_compression() {
    for headers in [
        "Content-Type: Application/JSON; a=\"x\\\"y\"\r\n",
        "Content-Type: application/problem+json\r\nContent-Encoding: IDENTITY\r\n",
    ] {
        let (git, task) = serve(response(200, headers, br#"{"branches":[]}"#)).await;
        assert!(git
            .list_branches("")
            .await
            .unwrap()
            .expose_items()
            .is_empty());
        task.await.unwrap();
    }
    for headers in [
        "", "Content-Type: application/json; x=\r\n", "Content-Type: application/+json\r\n",
        "Content-Type: text/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
    ] {
        let (git, task) = serve(response(200, headers, br#"{"branches":[]}"#)).await;
        assert!(matches!(git.list_branches("").await, Err(Error::InvalidResponse)), "{headers}");
        task.await.unwrap();
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(br#"{"branches":[]}"#).unwrap();
    let compressed = encoder.finish().unwrap();
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &compressed,
    ))
    .await;
    assert!(matches!(
        git.list_branches("").await,
        Err(Error::InvalidResponse)
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn streamed_actual_body_limits() {
    for (size, length_header) in [
        (65536, ""),
        (65537, ""),
        (65536, "Content-Length: 9999999\r\n"),
        (65537, "Content-Length: 1\r\n"),
    ] {
        let prefix = br#"{"branches":[],"ignored":""#;
        let suffix = b"\"}";
        let mut body = prefix.to_vec();
        body.extend(vec![b'x'; size - prefix.len() - suffix.len()]);
        body.extend(suffix);
        assert_eq!(body.len(), size);
        // Transfer-Encoding governs framing; the deliberately incorrect Content-Length
        // must not decide the cap. Chunk boundaries cross the 65536-byte boundary.
        let mut reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{length_header}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").into_bytes();
        for chunk in body.chunks(4093) {
            reply.extend(format!("{:x}\r\n", chunk.len()).bytes());
            reply.extend(chunk);
            reply.extend(b"\r\n");
        }
        reply.extend(b"0\r\n\r\n");
        let (git, task) = serve(reply).await;
        let result = git.list_branches("").await;
        if size == 65536 {
            assert!(result.unwrap().expose_items().is_empty());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn status_precedes_stalled_body_and_headers_without_redirect() {
    for status in [302, 400, 401, 403, 404, 500] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!("http://{}/target", target.local_addr().unwrap());
        let git = prepare(&format!("http://{}/prefix-secret", l.local_addr().unwrap())).await;
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = read_request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nContent-Type: not-json\r\nContent-Encoding: gzip\r\nLocation: {location}\r\nContent-Length: 9999\r\n\r\n").as_bytes()).await.unwrap();
            assert!(timeout(Duration::from_millis(150), target.accept())
                .await
                .is_err());
            assert!(timeout(Duration::from_millis(40), l.accept())
                .await
                .is_err());
        });
        let result = timeout(Duration::from_millis(100), git.list_branches("path-secret"))
            .await
            .unwrap();
        assert!(matches!(result, Err(Error::HttpStatus { status: s }) if s == status));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn deadlines_and_observed_inflight_cancellation_allow_next_request() {
    for headers_first in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let git = prepare(&format!("http://{}/prefix-secret", l.local_addr().unwrap())).await;
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut first, _) = l.accept().await.unwrap();
            let _ = read_request(&mut first).await;
            if headers_first {
                first.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            }
            ready_tx.send(()).unwrap();
            let (mut second, _) = timeout(Duration::from_secs(2), l.accept())
                .await
                .unwrap()
                .unwrap();
            let (h, _) = read_request(&mut second).await;
            assert!(h.starts_with("GET /prefix-secret/id/git/branches?path=next "));
            second
                .write_all(&response(
                    200,
                    "Content-Type: application/json\r\n",
                    br#"{"branches":["next"]}"#,
                ))
                .await
                .unwrap();
            assert!(timeout(Duration::from_millis(60), l.accept())
                .await
                .is_err());
            drop(first);
        });
        let first = git.list_branches_inner("path-secret", Duration::from_millis(70));
        tokio::pin!(first);
        tokio::select! { _ = &mut first => panic!("completed before ready"), r = ready_rx => r.unwrap() }
        assert!(matches!(first.await, Err(Error::Timeout)));
        assert_eq!(
            git.list_branches("next").await.unwrap().expose_items(),
            ["next"]
        );
        server.await.unwrap();
    }
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = prepare(&format!("http://{}/prefix-secret", l.local_addr().unwrap())).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut first, _) = l.accept().await.unwrap();
        let _ = read_request(&mut first).await;
        first.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
        tx.send(()).unwrap();
        let (mut next, _) = timeout(Duration::from_secs(2), l.accept())
            .await
            .unwrap()
            .unwrap();
        let (h, _) = read_request(&mut next).await;
        assert!(h.starts_with("GET /prefix-secret/id/git/branches?path=next "));
        next.write_all(&response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"branches":["next"]}"#,
        ))
        .await
        .unwrap();
        assert!(timeout(Duration::from_millis(60), l.accept())
            .await
            .is_err());
        drop(first);
    });
    {
        let future = git.list_branches("path-secret");
        tokio::pin!(future);
        tokio::select! { _ = &mut future => panic!("completed before ready"), r = rx => r.unwrap() }
        assert!(matches!(
            futures_poll_once(future.as_mut()),
            std::task::Poll::Pending
        ));
    }
    assert_eq!(
        git.list_branches("next").await.unwrap().expose_items(),
        ["next"]
    );
    server.await.unwrap();
}
fn futures_poll_once<F: Future>(future: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
    let waker = std::task::Waker::noop();
    future.poll(&mut std::task::Context::from_waker(waker))
}

#[tokio::test]
async fn independent_preparations_exact_grants_and_isolation() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let urls = [
        format!("http://{}/one", a.local_addr().unwrap()),
        format!("http://{}/two", b.local_addr().unwrap()),
    ];
    let base = format!("http://{}/platform", platform.local_addr().unwrap());
    let platform_task = tokio::spawn(async move {
        for (i, endpoint) in urls.iter().enumerate() {
            for (index, reply) in [
                json_response(&detail("id /雪", endpoint)),
                json_response(&grant(&format!("git-pair-{i}"))),
            ]
            .into_iter()
            .enumerate()
            {
                let (mut s, _) = platform.accept().await.unwrap();
                let (h, body) = read_request(&mut s).await;
                sdk_headers(&h, KEY);
                if index == 0 {
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "GET /platform/sandboxes/id%20%2F%E9%9B%AA HTTP/1.1"
                    );
                    assert!(body.is_empty());
                } else {
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "POST /platform/sandboxes/id%20%2F%E9%9B%AA/access-token HTTP/1.1"
                    );
                    assert_eq!(header(&h, "content-type"), Some("application/json"));
                    assert_eq!(body, br#"{"operations":["toolbox:git"],"ports":[]}"#);
                }
                s.write_all(&reply).await.unwrap();
            }
        }
        assert!(timeout(Duration::from_millis(80), platform.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(base),
    })
    .unwrap();
    let first = client.prepare_git("id /雪").await.unwrap();
    let second = client.prepare_git("id /雪").await.unwrap();
    assert!(first.endpoint().ends_with("/one/id%20%2F%E9%9B%AA"));
    assert!(second.endpoint().ends_with("/two/id%20%2F%E9%9B%AA"));
    assert_eq!(first.expose_access_token(), "git-pair-0");
    assert_eq!(second.expose_access_token(), "git-pair-1");
    assert_eq!(first.expires_at(), EXPIRY);
    for s in [format!("{first:?}"), format!("{second:?}")] {
        for secret in [KEY, "git-pair", "/one", "/two", EXPIRY, "id%20"] {
            assert!(!s.contains(secret));
        }
    }
    let serve_pair =
        |listener: TcpListener, prefix: &'static str, own: &'static str, other: &'static str| {
            tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let (h, body) = read_request(&mut s).await;
                assert_eq!(
                    h.lines().next().unwrap(),
                    format!("GET /{prefix}/id%20%2F%E9%9B%AA/git/branches?path=relative HTTP/1.1")
                );
                sdk_headers(&h, own);
                assert!(!h.contains(KEY) && !h.contains(other));
                assert!(body.is_empty());
                s.write_all(&response(
                    200,
                    "Content-Type: application/json\r\n",
                    br#"{"branches":["branch-secret"]}"#,
                ))
                .await
                .unwrap();
                assert!(timeout(Duration::from_millis(80), listener.accept())
                    .await
                    .is_err());
            })
        };
    let ta = serve_pair(a, "one", "git-pair-0", "git-pair-1");
    let tb = serve_pair(b, "two", "git-pair-1", "git-pair-0");
    assert_eq!(
        first
            .list_branches("relative")
            .await
            .unwrap()
            .expose_items(),
        ["branch-secret"]
    );
    assert_eq!(
        second
            .list_branches("relative")
            .await
            .unwrap()
            .expose_items(),
        ["branch-secret"]
    );
    ta.await.unwrap();
    tb.await.unwrap();
    platform_task.await.unwrap();
}

#[tokio::test]
async fn reject_each_invalid_grant_without_toolbox_traffic() {
    let mut cases = Vec::new();
    for (key, values) in [
        (
            "operations",
            vec![
                None,
                Some(json!([])),
                Some(json!(["toolbox:exec"])),
                Some(json!(["toolbox:git", "toolbox:exec"])),
                Some(json!(["toolbox:git", "toolbox:git"])),
                Some(json!("toolbox:git")),
                Some(json!([1])),
            ],
        ),
        (
            "ports",
            vec![
                None,
                Some(json!([80])),
                Some(json!([80, 80])),
                Some(json!("")),
                Some(json!(null)),
            ],
        ),
        (
            "access_token",
            vec![
                None,
                Some(json!("")),
                Some(json!("bad\ntoken")),
                Some(json!(1)),
            ],
        ),
        (
            "token_type",
            vec![None, Some(json!("bearer")), Some(json!(1))],
        ),
        (
            "expires_at",
            vec![None, Some(json!("invalid")), Some(json!(1))],
        ),
    ] {
        for value in values {
            let mut v = grant(TOKEN);
            if let Some(value) = value {
                v[key] = value;
            } else {
                v.as_object_mut().unwrap().remove(key);
            }
            cases.push((key, v));
        }
    }
    for (key, bad) in cases {
        let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/prefix-secret", toolbox.local_addr().unwrap());
        let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", platform.local_addr().unwrap());
        let task = tokio::spawn(async move {
            for reply in [json_response(&detail("id", &endpoint)), json_response(&bad)] {
                let (mut s, _) = platform.accept().await.unwrap();
                let _ = read_request(&mut s).await;
                s.write_all(&reply).await.unwrap();
            }
            assert!(timeout(Duration::from_millis(30), platform.accept())
                .await
                .is_err());
            assert!(timeout(Duration::from_millis(30), toolbox.accept())
                .await
                .is_err());
        });
        let c = DaytonaClient::new(DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(base),
        })
        .unwrap();
        let err = c.prepare_git("id").await.unwrap_err();
        assert!(matches!(err, Error::InvalidResponse), "{key}: {err:?}");
        redact(&format!("{err} {err:?}"));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn bad_detail_prevents_mint_and_errors_are_redacted() {
    for (id, endpoint) in [
        ("wrong", "http://localhost/prefix-secret"),
        ("id", "http://user:pass@localhost/prefix-secret"),
    ] {
        let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", platform.local_addr().unwrap());
        let reply = json_response(&detail(id, endpoint));
        let task = tokio::spawn(async move {
            let (mut s, _) = platform.accept().await.unwrap();
            let _ = read_request(&mut s).await;
            s.write_all(&reply).await.unwrap();
            assert!(timeout(Duration::from_millis(60), platform.accept())
                .await
                .is_err());
        });
        let c = DaytonaClient::new(DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(base),
        })
        .unwrap();
        let err = c.prepare_git("id").await.unwrap_err();
        assert!(matches!(err, Error::InvalidResponse));
        redact(&format!("{err} {err:?}"));
        task.await.unwrap();
    }
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\n",
        br#"{"branches":["branch-secret",null],"extra":"response-secret"}"#,
    ))
    .await;
    let err = git.list_branches("path-secret").await.unwrap_err();
    assert!(matches!(err, Error::InvalidResponse));
    redact(&format!("{err} {err:?} {git:?}"));
    task.await.unwrap();
}
