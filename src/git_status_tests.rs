use super::*;
use serde_json::{json, Value};
use std::{future::Future, io::Write};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "platform-secret-045";
const TOKEN: &str = "git-token-secret-045";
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
        "file-secret",
        "response-secret",
    ] {
        assert!(!s.contains(secret), "leaked {secret}");
    }
}

const GOOD: &[u8] =
    br#"{"currentBranch":"HEAD","ahead":0,"behind":0,"branchPublished":false,"fileStatus":[]}"#;

#[tokio::test]
async fn response_headers_and_compression() {
    for headers in [
        "Content-Type: Application/JSON; a=\"x\\\"y\"\r\n",
        "Content-Type: application/problem+json\r\nContent-Encoding: IDENTITY\r\n",
    ] {
        let (git, task) = serve(response(200, headers, GOOD)).await;
        assert!(git
            .status("")
            .await
            .unwrap()
            .expose_file_status()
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
        let (git, task) = serve(response(200, headers, GOOD)).await;
        assert!(matches!(git.status("").await, Err(Error::InvalidResponse)), "{headers}");
        task.await.unwrap();
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(GOOD).unwrap();
    let compressed = encoder.finish().unwrap();
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &compressed,
    ))
    .await;
    assert!(matches!(git.status("").await, Err(Error::InvalidResponse)));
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
        let prefix = br#"{"currentBranch":"HEAD","ahead":0,"behind":0,"branchPublished":false,"fileStatus":[],"ignored":""#;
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
        let result = git.status("").await;
        if size == 65536 {
            assert!(result.unwrap().expose_file_status().is_empty());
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
            let (h, body) = read_request(&mut s).await;
            assert_eq!(
                h.lines().next().unwrap(),
                "GET /prefix-secret/id/git/status?path=path-secret HTTP/1.1"
            );
            sdk_headers(&h, TOKEN);
            assert!(!h.contains(KEY));
            assert!(body.is_empty());
            s.write_all(format!("HTTP/1.1 {status} X\r\nContent-Type: not-json\r\nContent-Encoding: gzip\r\nLocation: {location}\r\nContent-Length: 9999\r\n\r\n").as_bytes()).await.unwrap();
            assert!(timeout(Duration::from_millis(150), target.accept())
                .await
                .is_err());
            assert!(timeout(Duration::from_millis(40), l.accept())
                .await
                .is_err());
        });
        let result = timeout(Duration::from_millis(100), git.status("path-secret"))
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
            let mut closed = [0u8; 1];
            let result = timeout(Duration::from_secs(2), first.read(&mut closed))
                .await
                .unwrap();
            assert!(
                matches!(result, Ok(0))
                    || matches!(result, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset)
            );
            let (mut second, _) = timeout(Duration::from_secs(2), l.accept())
                .await
                .unwrap()
                .unwrap();
            let (h, _) = read_request(&mut second).await;
            assert!(h.starts_with("GET /prefix-secret/id/git/status?path=next "));
            second
                .write_all(&response(200, "Content-Type: application/json\r\n", GOOD))
                .await
                .unwrap();
            assert!(timeout(Duration::from_millis(60), l.accept())
                .await
                .is_err());
            drop(first);
        });
        let first = git.status_inner("path-secret", Duration::from_millis(70));
        tokio::pin!(first);
        tokio::select! { _ = &mut first => panic!("completed before ready"), r = ready_rx => r.unwrap() }
        assert!(matches!(first.await, Err(Error::Timeout)));
        assert_eq!(
            git.status("next").await.unwrap().expose_current_branch(),
            "HEAD"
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
        let mut closed = [0u8; 1];
        let result = timeout(Duration::from_secs(2), first.read(&mut closed))
            .await
            .unwrap();
        assert!(
            matches!(result, Ok(0))
                || matches!(result, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset)
        );
        let (mut next, _) = timeout(Duration::from_secs(2), l.accept())
            .await
            .unwrap()
            .unwrap();
        let (h, _) = read_request(&mut next).await;
        assert!(h.starts_with("GET /prefix-secret/id/git/status?path=next "));
        next.write_all(&response(200, "Content-Type: application/json\r\n", GOOD))
            .await
            .unwrap();
        assert!(timeout(Duration::from_millis(60), l.accept())
            .await
            .is_err());
        drop(first);
    });
    {
        let future = git.status("path-secret");
        tokio::pin!(future);
        tokio::select! { _ = &mut future => panic!("completed before ready"), r = rx => r.unwrap() }
        assert!(matches!(
            futures_poll_once(future.as_mut()),
            std::task::Poll::Pending
        ));
    }
    assert_eq!(
        git.status("next").await.unwrap().expose_current_branch(),
        "HEAD"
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
                    format!("GET /{prefix}/id%20%2F%E9%9B%AA/git/status?path=relative HTTP/1.1")
                );
                sdk_headers(&h, own);
                assert!(!h.contains(KEY) && !h.contains(other));
                assert!(body.is_empty());
                s.write_all(&response(200, "Content-Type: application/json\r\n", GOOD))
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
            .status("relative")
            .await
            .unwrap()
            .expose_current_branch(),
        "HEAD"
    );
    assert_eq!(
        second
            .status("relative")
            .await
            .unwrap()
            .expose_current_branch(),
        "HEAD"
    );
    ta.await.unwrap();
    tb.await.unwrap();
    platform_task.await.unwrap();
}

fn valid_status() -> Value {
    json!({"currentBranch":"branch-secret","ahead":-3,"behind":7,"branchPublished":true,
        "fileStatus":[{"name":"file-secret","staging":"M","worktree":" ","extra":"old → new"}]})
}

async fn status_body(body: &[u8]) -> Result<GitStatus, Error> {
    let (git, task) = serve(response(200, "Content-Type: application/json\r\n", body)).await;
    let result = git.status("path-secret").await;
    let (h, request_body) = task.await.unwrap();
    assert_eq!(
        h.lines().next().unwrap(),
        "GET /prefix-secret/id/git/status?path=path-secret HTTP/1.1"
    );
    assert!(request_body.is_empty());
    result
}

#[tokio::test]
async fn public_wire_and_complete_owned_projection() {
    let body = json!({"currentBranch":"HEAD","ahead":-91,"behind":42,"branchPublished":true,
        "fileStatus":[
            {"name":"file-secret","staging":"M","worktree":" ","extra":"old → new","unknown":{"ahead":-0.0}},
            {"name":"","staging":"","worktree":"","extra":""},
            {"name":"雪\n","staging":"?","worktree":"!","extra":"\0"},
            {"name":"file-secret","staging":"M","worktree":" ","extra":"old → new"}],
        "ignored":{"behind":-0.0,"value":[1,false,null]}});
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
        let (git, task) = serve(json_response(&body)).await;
        let value = git.status(path).await.unwrap();
        assert_eq!(value.expose_current_branch(), "HEAD");
        assert_eq!(
            (value.ahead(), value.behind(), value.branch_published()),
            (-91, 42, true)
        );
        let files = value.expose_file_status();
        assert_eq!(files.len(), 4);
        let values = files
            .iter()
            .map(|f| {
                (
                    f.expose_name(),
                    f.expose_staging(),
                    f.expose_worktree(),
                    f.expose_extra(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            values,
            [
                ("file-secret", "M", " ", "old → new"),
                ("", "", "", ""),
                ("雪\n", "?", "!", "\0"),
                ("file-secret", "M", " ", "old → new")
            ]
        );
        redact(&format!("{git:?} {value:?} {:?}", files[0]));
        let (h, b) = task.await.unwrap();
        assert_eq!(
            h.lines().next().unwrap(),
            format!("GET /prefix-secret/id/git/status?path={encoded} HTTP/1.1")
        );
        sdk_headers(&h, TOKEN);
        assert!(!h.contains(KEY));
        assert!(b.is_empty());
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
    let a = status_body(&body.to_string().into_bytes()).await.unwrap();
    let b = status_body(&valid_status().to_string().into_bytes())
        .await
        .unwrap();
    // Equal Debug for different scalar values, lengths and file values proves more than
    // looking for a single sentinel: counters, flags and item count are redacted too.
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert_eq!(
        format!("{:?}", a.expose_file_status()[1]),
        format!("{:?}", b.expose_file_status()[0])
    );
}

#[tokio::test]
async fn every_required_shape_and_alias_is_strict() {
    let root = valid_status();
    for key in [
        "currentBranch",
        "ahead",
        "behind",
        "branchPublished",
        "fileStatus",
    ] {
        let mut missing = root.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(
            matches!(
                status_body(missing.to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "missing {key}"
        );
        let wrong = match key {
            "currentBranch" => vec![json!(null), json!(1), json!([]), json!({}), json!(false)],
            "ahead" | "behind" => vec![json!(null), json!(true), json!("0"), json!([]), json!({})],
            "branchPublished" => vec![json!(null), json!(0), json!("true"), json!([]), json!({})],
            _ => vec![json!(null), json!(0), json!(""), json!({}), json!(false)],
        };
        for value in wrong {
            let mut bad = root.clone();
            bad[key] = value;
            assert!(
                matches!(
                    status_body(bad.to_string().as_bytes()).await,
                    Err(Error::InvalidResponse)
                ),
                "{key}: {bad}"
            );
        }
    }
    for entry in [json!(null), json!(false), json!(1), json!("x"), json!([])] {
        let mut bad = root.clone();
        bad["fileStatus"][0] = entry;
        assert!(matches!(
            status_body(bad.to_string().as_bytes()).await,
            Err(Error::InvalidResponse)
        ));
    }
    for key in ["name", "staging", "worktree", "extra"] {
        let mut bad = root.clone();
        bad["fileStatus"][0].as_object_mut().unwrap().remove(key);
        assert!(
            matches!(
                status_body(bad.to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "missing {key}"
        );
        for wrong in [json!(null), json!(1), json!(false), json!([]), json!({})] {
            let mut bad = root.clone();
            bad["fileStatus"][0][key] = wrong;
            assert!(
                matches!(
                    status_body(bad.to_string().as_bytes()).await,
                    Err(Error::InvalidResponse)
                ),
                "{key}: {bad}"
            );
        }
    }
    for (camel, snake) in [
        ("currentBranch", "current_branch"),
        ("branchPublished", "branch_published"),
        ("fileStatus", "file_status"),
    ] {
        let mut bad = root.clone();
        let v = bad.as_object_mut().unwrap().remove(camel).unwrap();
        bad[snake] = v;
        assert!(
            matches!(
                status_body(bad.to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "alias {snake}"
        );
    }
    for body in ["null", "[]", "true", "42", "\"x\""] {
        assert!(
            matches!(
                status_body(body.as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "root {body}"
        );
    }
}

#[tokio::test]
async fn counters_exact_lexical_integers_and_bounds() {
    for key in ["ahead", "behind"] {
        for (token, expected) in [
            ("0", 0),
            ("-0", 0),
            ("-1", -1),
            ("71", 71),
            ("-9223372036854775808", i64::MIN),
            ("9223372036854775807", i64::MAX),
        ] {
            let body = format!("{{\"currentBranch\":\"HEAD\",\"ahead\":{},\"behind\":{},\"branchPublished\":false,\"fileStatus\":[]}}", if key == "ahead" {token} else {"11"}, if key == "behind" {token} else {"13"});
            let value = status_body(body.as_bytes()).await.unwrap();
            assert_eq!(
                if key == "ahead" {
                    value.ahead()
                } else {
                    value.behind()
                },
                expected,
                "{key} {token}"
            );
        }
        for token in [
            "9223372036854775808",
            "-9223372036854775809",
            "true",
            "false",
            "null",
            "\"1\"",
            "0.0",
            "-0.0",
            "1e0",
            "-0e0",
            "1E+0",
            "01",
            "-01",
            "+1",
            "NaN",
            "1e9999",
        ] {
            let body = format!("{{\"currentBranch\":\"HEAD\",\"ahead\":{},\"behind\":{},\"branchPublished\":false,\"fileStatus\":[]}}", if key == "ahead" {token} else {"11"}, if key == "behind" {token} else {"13"});
            assert!(
                matches!(
                    status_body(body.as_bytes()).await,
                    Err(Error::InvalidResponse)
                ),
                "{key} {token}"
            );
        }
    }
}

#[tokio::test]
async fn count_precedes_projection_but_not_strict_json() {
    for (count, bad_scalar, bad_file) in [
        (256, false, false),
        (257, false, false),
        (256, true, false),
        (257, true, false),
        (256, false, true),
        (257, false, true),
        (257, true, true),
    ] {
        let mut body = valid_status();
        body["fileStatus"] = Value::Array(vec![
            json!({"name":"f","staging":"M","worktree":" ","extra":""});
            count
        ]);
        if bad_scalar {
            body["ahead"] = json!("wrong");
        }
        if bad_file {
            body["fileStatus"][0]["staging"] = json!(false);
        }
        let result = status_body(body.to_string().as_bytes()).await;
        if count == 257 {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        } else if bad_scalar || bad_file {
            assert!(matches!(result, Err(Error::InvalidResponse)));
        } else {
            assert_eq!(result.unwrap().expose_file_status().len(), 256);
        }
    }
    let entries = std::iter::repeat_n("{}", 257).collect::<Vec<_>>().join(",");
    let malformed = format!("{{\"currentBranch\":\"x\",\"ahead\":0,\"behind\":0,\"branchPublished\":false,\"fileStatus\":[{entries}],\"unknown\":{{\"x\":1,\"x\":2}}}}");
    assert!(matches!(
        status_body(malformed.as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn strict_entire_json_and_ignored_members() {
    let cases: Vec<Vec<u8>> = vec![
        b"".to_vec(), b"{".to_vec(),
        br#"{"currentBranch":"HEAD","ahead":0,"behind":0,"branchPublished":false,"fileStatus":[]} true"#.to_vec(),
        br#"{"currentBranch":"HEAD","ahead":0,"behind":0,"branchPublished":false,"fileStatus":[],"ahead":0}"#.to_vec(),
        br#"{"currentBranch":"HEAD","ahead":0,"behind":0,"branchPublished":false,"fileStatus":[],"extra":{"x":1,"x":2}}"#.to_vec(),
        br#"{"currentBranch":"HEAD","ahead":0,"behind":0,"branchPublished":false,"fileStatus":[{"name":"x","staging":"","worktree":"","extra":"","unknown":{"x":1,"x":2}}]}"#.to_vec(),
        b"{\"currentBranch\":\"HEAD\",\"ahead\":0,\"behind\":0,\"branchPublished\":false,\"fileStatus\":[],\"unknown\":\"\xff\"}".to_vec(),
        br#"{"currentBranch":"HEAD","ahead":0,"behind":0,"branchPublished":false,"fileStatus":[],"unknown":NaN}"#.to_vec(),
        br#"{"currentBranch":"HEAD","ahead":0,"behind":0,"branchPublished":false,"fileStatus":[],"unknown":1e9999}"#.to_vec(),
        br#"{"currentBranch":"HEAD","ahead":0,"behind":0,"branchPublished":false,"fileStatus":[],"unknown":01}"#.to_vec(),
        format!("{{\"currentBranch\":\"HEAD\",\"ahead\":0,\"behind\":0,\"branchPublished\":false,\"fileStatus\":[],\"unknown\":{}{}}}", "[".repeat(130), "]".repeat(130)).into_bytes(),
    ];
    for body in cases {
        assert!(
            matches!(status_body(&body).await, Err(Error::InvalidResponse)),
            "{:?}",
            String::from_utf8_lossy(&body)
        );
    }
    let (git, task) = serve(response(204, "Content-Type: application/json\r\n", b"")).await;
    assert!(matches!(git.status("").await, Err(Error::InvalidResponse)));
    task.await.unwrap();
}

#[test]
fn status_lexical_mode_is_limited_to_top_level_counters() {
    let body = br#"{"currentBranch":"HEAD","ahead":-0,"behind":-0,"branchPublished":false,"fileStatus":[{"name":"n","staging":"","worktree":"","extra":"","nested":{"ahead":-0,"behind":-0,"big":18446744073709551616}}],"nested":{"ahead":-0,"behind":-0,"big":18446744073709551616},"numbers":[-0,1.0,1e0]}"#;
    let normal = JsonParser::parse(body).unwrap();
    let status = JsonParser::parse_git_status(body).unwrap();
    assert_eq!(status["ahead"].as_i64(), Some(0));
    assert_eq!(status["behind"].as_i64(), Some(0));
    assert_eq!(status["nested"], normal["nested"]);
    assert_eq!(status["fileStatus"], normal["fileStatus"]);
    assert_eq!(status["numbers"], normal["numbers"]);
    assert_eq!(status["nested"]["ahead"], normal["nested"]["ahead"]);
}

#[tokio::test]
async fn actual_errors_and_sensitive_values_are_redacted() {
    let body = br#"{"currentBranch":"branch-secret","ahead":0,"behind":0,"branchPublished":false,"fileStatus":[{"name":"file-secret","staging":"x","worktree":"x","extra":null}],"extra":"response-secret"}"#;
    let (git, task) = serve(response(200, "Content-Type: application/json\r\n", body)).await;
    let err = git.status("path-secret").await.unwrap_err();
    assert!(matches!(err, Error::InvalidResponse));
    redact(&format!("{err:?} {err} {git:?}"));
    task.await.unwrap();
    let (git, task) = serve(response(
        403,
        "Content-Type: text/plain\r\n",
        b"response-secret branch-secret file-secret",
    ))
    .await;
    let err = git.status("path-secret").await.unwrap_err();
    assert!(matches!(err, Error::HttpStatus { status: 403 }));
    redact(&format!("{err:?} {err} {git:?}"));
    task.await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix-secret", listener.local_addr().unwrap());
    let git = prepare(&endpoint).await;
    drop(listener);
    let err = git.status("path-secret").await.unwrap_err();
    assert!(matches!(err, Error::Transport | Error::Timeout));
    redact(&format!("{err:?} {err} {git:?}"));
    assert!(!format!("{err:?} {err}").contains(&endpoint));
}
