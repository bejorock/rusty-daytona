use super::*;
use serde_json::{json, Value};
use std::io::Write;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const KEY: &str = "platform-secret-054";
const TOKEN: &str = "git-token-secret-054";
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

async fn config_body(body: &[u8]) -> Result<Option<GitConfigValue>, Error> {
    let (git, task) = serve(response(200, "Content-Type: application/json\r\n", body)).await;
    let result = git
        .get_config("key-secret", GitConfigOptions::default())
        .await;
    let (h, b) = task.await.unwrap();
    assert_eq!(
        h.lines().next().unwrap(),
        "GET /prefix-secret/id/git/config?key=key-secret&scope=global HTTP/1.1"
    );
    sdk_headers(&h, TOKEN);
    assert_eq!(header(&h, "content-type"), None);
    assert!(b.is_empty());
    result
}

#[tokio::test]
async fn wire_options_encoding_projection_and_redaction() {
    let cases = [
        ("", GitConfigScope::Global, None, "key=&scope=global"),
        (" ", GitConfigScope::Global, Some(""), "key=+&scope=global&path="),
        ("relative", GitConfigScope::Local, None, "key=relative&scope=local"),
        ("a/b +&=#%?雪\0\r\n~", GitConfigScope::Local, Some(" p/雪+\0\r\n"), "key=a%2Fb+%2B%26%3D%23%25%3F%E9%9B%AA%00%0D%0A~&scope=local&path=+p%2F%E9%9B%AA%2B%00%0D%0A"),
    ];
    for (key, scope, path, query) in cases {
        let (git, task) = serve(response(
            200,
            "Content-Type: application/json\r\n",
            "{\"value\":\"response-secret 雪\\n\",\"extra\":{\"x\":[1,true,null]}}".as_bytes(),
        ))
        .await;
        let options = GitConfigOptions { path, scope };
        let value = git.get_config(key, options).await.unwrap().unwrap();
        assert_eq!(value.expose_value(), "response-secret 雪\n");
        let text = format!("{git:?} {value:?}");
        for secret in [KEY, TOKEN, "prefix-secret", "response-secret"] {
            assert!(!text.contains(secret));
        }
        let (h, b) = task.await.unwrap();
        assert_eq!(
            h.lines().next().unwrap(),
            format!("GET /prefix-secret/id/git/config?{query} HTTP/1.1")
        );
        sdk_headers(&h, TOKEN);
        assert!(!h.contains(KEY));
        assert_eq!(header(&h, "content-type"), None);
        assert!(b.is_empty());
    }
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\n",
        br#"{"value":""}"#,
    ))
    .await;
    let empty = git
        .get_config("", GitConfigOptions::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(empty.expose_value(), "");
    task.await.unwrap();
    let nonempty = config_body(br#"{"value":"response-secret"}"#)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(format!("{empty:?}"), format!("{nonempty:?}"));
    let a = GitConfigOptions {
        path: Some("path-secret"),
        scope: GitConfigScope::Local,
    };
    let b = GitConfigOptions::default();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert!(!format!("{a:?}").contains("path-secret"));
}

#[tokio::test]
async fn strict_projection_full_document_and_depth() {
    for body in [
        br#"{}"#.as_slice(),
        br#"{"value":null}"#,
        br#"{"unknown":[1,{"ok":false}]}"#,
    ] {
        assert!(config_body(body).await.unwrap().is_none());
    }
    for body in [
        br#"[]"#.as_slice(),
        br#"null"#,
        br#"42"#,
        br#""x""#,
        br#"{"value":true}"#,
        br#"{"value":0}"#,
        br#"{"value":[]}"#,
        br#"{"value":{}}"#,
        br#"{"value":"x","value":"y"}"#,
        br#"{"value":"x","extra":{"a":1,"a":2}}"#,
        br#"{"value":"x","extra":[1,]}"#,
        br#"{"value":"x"} trailing"#,
        b"{\"value\":\"x\",\"extra\":\"\xff\"}",
    ] {
        let err = config_body(body).await.unwrap_err();
        assert!(matches!(err, Error::InvalidResponse), "{body:?}");
        for secret in [KEY, TOKEN, "key-secret", "prefix-secret"] {
            assert!(!format!("{err:?} {err}").contains(secret));
        }
    }
    for (depth, good) in [(127, true), (128, false)] {
        let body = format!("{{\"extra\":{}0{}}}", "[".repeat(depth), "]".repeat(depth));
        let result = config_body(body.as_bytes()).await;
        if good {
            assert!(result.unwrap().is_none());
        } else {
            assert!(matches!(result, Err(Error::InvalidResponse)));
        }
    }
    let err = config_body(br#"{"value":42,"extra":"response-secret"}"#)
        .await
        .unwrap_err();
    assert!(!format!("{err:?} {err}").contains("response-secret"));
}

#[tokio::test]
async fn media_encoding_and_actual_streamed_limits() {
    for headers in [
        "Content-Type: Application/JSON; charset=utf-8\r\n",
        "Content-Type: application/problem+json\r\nContent-Encoding: IDENTITY\r\n",
    ] {
        let (git, task) = serve(response(200, headers, br#"{"value":"ok"}"#)).await;
        assert_eq!(
            git.get_config("", GitConfigOptions::default())
                .await
                .unwrap()
                .unwrap()
                .expose_value(),
            "ok"
        );
        task.await.unwrap();
    }
    for headers in ["", "Content-Type: application/json; x=\r\n", "Content-Type: application/+json\r\n", "Content-Type: text/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n"] {
        let (git, task) = serve(response(200, headers, br#"{}"#)).await;
        assert!(matches!(git.get_config("", GitConfigOptions::default()).await, Err(Error::InvalidResponse)), "{headers}");
        task.await.unwrap();
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(br#"{"value":"secret"}"#).unwrap();
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &encoder.finish().unwrap(),
    ))
    .await;
    assert!(matches!(
        git.get_config("", GitConfigOptions::default()).await,
        Err(Error::InvalidResponse)
    ));
    task.await.unwrap();
    for size in [65536, 65537] {
        let prefix = b"{\"value\":\"";
        let mut body = prefix.to_vec();
        body.extend(vec![b'x'; size - prefix.len() - 2]);
        body.extend(b"\"}");
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in body.chunks(4093) {
            reply.extend(format!("{:x}\r\n", chunk.len()).bytes());
            reply.extend(chunk);
            reply.extend(b"\r\n");
        }
        reply.extend(b"0\r\n\r\n");
        let (git, task) = serve(reply).await;
        let result = git.get_config("", GitConfigOptions::default()).await;
        if size == 65536 {
            assert_eq!(
                result.unwrap().unwrap().expose_value().len(),
                size - prefix.len() - 2
            );
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn independent_prepared_pairs_no_followup() {
    let platform_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let setup = |platform: TcpListener,
                 endpoint: String,
                 key: &'static str,
                 token: &'static str| async move {
        let base = format!("http://{}/platform", platform.local_addr().unwrap());
        let task = tokio::spawn(async move {
            for (i, reply) in [
                json_response(&detail("id", &endpoint)),
                json_response(&grant(token)),
            ]
            .into_iter()
            .enumerate()
            {
                let (mut stream, _) = platform.accept().await.unwrap();
                let (h, b) = read_request(&mut stream).await;
                sdk_headers(&h, key);
                if i == 0 {
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "GET /platform/sandboxes/id HTTP/1.1"
                    );
                    assert!(b.is_empty());
                } else {
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "POST /platform/sandboxes/id/access-token HTTP/1.1"
                    );
                    assert_eq!(b, br#"{"operations":["toolbox:git"],"ports":[]}"#);
                }
                stream.write_all(&reply).await.unwrap();
            }
            platform
        });
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(base),
        })
        .unwrap();
        let git = client.prepare_git("id").await.unwrap();
        (git, task.await.unwrap())
    };
    let (a, platform_a) = setup(
        platform_a,
        format!("http://{}/one", toolbox_a.local_addr().unwrap()),
        "platform-key-a",
        "bearer-a",
    )
    .await;
    let (b, platform_b) = setup(
        platform_b,
        format!("http://{}/two", toolbox_b.local_addr().unwrap()),
        "platform-key-b",
        "bearer-b",
    )
    .await;
    let serve_pair =
        |listener: TcpListener, prefix: &'static str, own: &'static str, other: &'static str| {
            tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let (h, body) = read_request(&mut s).await;
                assert_eq!(
                    h.lines().next().unwrap(),
                    format!("GET /{prefix}/id/git/config?key=relative&scope=global HTTP/1.1")
                );
                sdk_headers(&h, own);
                assert!(!h.contains(other));
                assert!(!h.contains("platform-key"));
                assert!(body.is_empty());
                s.write_all(&json_response(&json!({"value":"pair-value"})))
                    .await
                    .unwrap();
                listener
            })
        };
    let ta = serve_pair(toolbox_a, "one", "bearer-a", "bearer-b");
    let tb = serve_pair(toolbox_b, "two", "bearer-b", "bearer-a");
    assert_eq!(
        a.get_config("relative", GitConfigOptions::default())
            .await
            .unwrap()
            .unwrap()
            .expose_value(),
        "pair-value"
    );
    assert_eq!(
        b.get_config("relative", GitConfigOptions::default())
            .await
            .unwrap()
            .unwrap()
            .expose_value(),
        "pair-value"
    );
    let toolbox_a = ta.await.unwrap();
    let toolbox_b = tb.await.unwrap();
    for listener in [platform_a, platform_b, toolbox_a, toolbox_b] {
        assert!(timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err());
    }
}

#[tokio::test]
async fn status_first_stalled_and_no_redirect() {
    for status in [302, 400, 404] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!(
            "http://{}/destination-secret",
            destination.local_addr().unwrap()
        );
        let git = prepare(&format!(
            "http://{}/prefix-secret",
            listener.local_addr().unwrap()
        ))
        .await;
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (h, b) = read_request(&mut s).await;
            sdk_headers(&h, TOKEN);
            assert!(b.is_empty());
            s.write_all(format!("HTTP/1.1 {status} X\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nLocation: {location}\r\nContent-Length: 9999\r\n\r\n").as_bytes()).await.unwrap();
            assert!(timeout(Duration::from_millis(200), destination.accept())
                .await
                .is_err());
            assert!(timeout(Duration::from_millis(60), listener.accept())
                .await
                .is_err());
        });
        let err = timeout(
            Duration::from_millis(150),
            git.get_config(
                "key-secret",
                GitConfigOptions {
                    path: Some("path-secret"),
                    scope: GitConfigScope::Local,
                },
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: s } if s == status));
        for secret in [
            KEY,
            TOKEN,
            "key-secret",
            "path-secret",
            "prefix-secret",
            "destination-secret",
        ] {
            assert!(!format!("{err:?} {err}").contains(secret));
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn short_deadlines_and_observed_cancellation() {
    for (headers, cancel) in [(false, false), (true, false), (true, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let git = prepare(&format!(
            "http://{}/prefix-secret",
            listener.local_addr().unwrap()
        ))
        .await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (h, b) = read_request(&mut stream).await;
            assert_eq!(
                h.lines().next().unwrap(),
                "GET /prefix-secret/id/git/config?key=key-secret&scope=global HTTP/1.1"
            );
            sdk_headers(&h, TOKEN);
            assert!(b.is_empty());
            if headers {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            }
            tx.send(()).unwrap();
            let mut byte = [0];
            let result = timeout(Duration::from_secs(2), stream.read(&mut byte))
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
            let future = git.get_config("key-secret", GitConfigOptions::default());
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("unexpected completion"), r = rx => r.unwrap() }
        } else {
            let future = git.get_config_inner(
                "key-secret",
                GitConfigOptions::default(),
                Duration::from_millis(150),
            );
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("unexpected completion"), r = rx => r.unwrap() }
            let err = future.await.unwrap_err();
            assert!(matches!(err, Error::Timeout));
            for secret in [KEY, TOKEN, "key-secret", "prefix-secret"] {
                assert!(!format!("{err:?} {err}").contains(secret));
            }
        }
        server.await.unwrap();
    }
}
