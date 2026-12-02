use super::*;
use serde_json::{json, Value};
use std::io::Write;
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
fn item() -> Value {
    json!({"hash":"hash-secret", "message":"message-secret\n", "author":"author-secret", "email":"email-secret", "timestamp":"2024-02-29t23:59:58.123456789012345+23:59", "extra":{"valid":[true,null]}})
}

async fn history_body(body: &[u8]) -> Result<GitHistory, Error> {
    let (git, task) = serve(response(200, "Content-Type: application/json\r\n", body)).await;
    let result = git.history("path-secret").await;
    let (h, b) = task.await.unwrap();
    assert_eq!(
        h.lines().next().unwrap(),
        "GET /prefix-secret/id/git/history?path=path-secret HTTP/1.1"
    );
    sdk_headers(&h, TOKEN);
    assert!(b.is_empty());
    result
}

#[tokio::test]
async fn public_wire_projection_and_redaction() {
    let first = item();
    let second = json!({"hash":"other", "message":"", "author":"雪", "email":"<other>", "timestamp":"2000-02-29T00:00:00z"});
    let body = json!({"items":[first,second,first], "nextCursor":" cursor-secret 雪 ", "ignored":{"valid":true}});
    for (path, encoded) in [
        ("", ""),
        ("relative", "relative"),
        ("../x", "..%2Fx"),
        (
            "a/b +&=#%?雪\0\r\n~",
            "a%2Fb+%2B%26%3D%23%25%3F%E9%9B%AA%00%0D%0A~",
        ),
    ] {
        let (git, task) = serve(json_response(&body)).await;
        let result = git.history(path).await.unwrap();
        assert_eq!(result.expose_next_cursor(), Some(" cursor-secret 雪 "));
        let items = result.expose_items();
        assert_eq!(items.len(), 3);
        let fields: Vec<_> = items
            .iter()
            .map(|x| {
                (
                    x.expose_hash(),
                    x.expose_message(),
                    x.expose_author(),
                    x.expose_email(),
                    x.expose_timestamp(),
                )
            })
            .collect();
        assert_eq!(
            fields,
            [
                (
                    "hash-secret",
                    "message-secret\n",
                    "author-secret",
                    "email-secret",
                    "2024-02-29t23:59:58.123456789012345+23:59"
                ),
                ("other", "", "雪", "<other>", "2000-02-29T00:00:00z"),
                (
                    "hash-secret",
                    "message-secret\n",
                    "author-secret",
                    "email-secret",
                    "2024-02-29t23:59:58.123456789012345+23:59"
                )
            ]
        );
        let debug = format!("{git:?} {result:?} {:?}", items[0]);
        for secret in [
            KEY,
            TOKEN,
            "prefix-secret",
            "cursor-secret",
            "hash-secret",
            "message-secret",
            "author-secret",
            "email-secret",
            "2024-02-29",
        ] {
            assert!(!debug.contains(secret));
        }
        let (h, b) = task.await.unwrap();
        assert_eq!(
            h.lines().next().unwrap(),
            format!("GET /prefix-secret/id/git/history?path={encoded} HTTP/1.1")
        );
        sdk_headers(&h, TOKEN);
        assert!(!h.contains(KEY));
        assert_eq!(header(&h, "content-type"), None);
        assert!(b.is_empty());
    }
    let bare_record = json!({
        "hash": "bare-hash",
        "message": "bare message",
        "author": "bare author",
        "email": "bare@example.test",
        "timestamp": "1999-12-31T23:59:59.987654321-05:30"
    });
    let bare = history_body(json!([bare_record]).to_string().as_bytes())
        .await
        .unwrap();
    assert_eq!(bare.expose_next_cursor(), None);
    assert_eq!(bare.expose_items().len(), 1);
    let commit = &bare.expose_items()[0];
    assert_eq!(commit.expose_hash(), "bare-hash");
    assert_eq!(commit.expose_message(), "bare message");
    assert_eq!(commit.expose_author(), "bare author");
    assert_eq!(commit.expose_email(), "bare@example.test");
    assert_eq!(
        commit.expose_timestamp(),
        "1999-12-31T23:59:59.987654321-05:30"
    );
    let empty = history_body(br#"{"items":[],"nextCursor":""}"#)
        .await
        .unwrap();
    assert_eq!(format!("{bare:?}"), format!("{empty:?}"));
}

#[tokio::test]
async fn shapes_cursors_required_fields_and_timestamps() {
    for body in [
        json!([]),
        json!({"items":[]}),
        json!({"items":[],"nextCursor":null}),
        json!({"items":[],"nextCursor":""}),
        json!({"items":[],"next_cursor":"ignored"}),
    ] {
        let result = history_body(body.to_string().as_bytes()).await.unwrap();
        assert!(result.expose_items().is_empty());
        assert_eq!(result.expose_next_cursor(), None);
    }
    for cursor in [json!(true), json!(1), json!([]), json!({})] {
        assert!(matches!(
            history_body(
                json!({"items":[item()],"nextCursor":cursor})
                    .to_string()
                    .as_bytes()
            )
            .await,
            Err(Error::InvalidResponse)
        ));
    }
    for body in [
        json!(null),
        json!(true),
        json!(1),
        json!("str"),
        json!({}),
        json!({"items":null}),
        json!({"items":{}}),
        json!([null]),
        json!([1]),
        json!({"items":[false],"nextCursor":1}),
    ] {
        assert!(
            matches!(
                history_body(body.to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "{body}"
        );
    }
    for key in ["hash", "message", "author", "email", "timestamp"] {
        let mut missing = item();
        missing.as_object_mut().unwrap().remove(key);
        assert!(
            matches!(
                history_body(json!([missing]).to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "{key}"
        );
        for wrong in [json!(null), json!(1), json!(false), json!([]), json!({})] {
            let mut bad = item();
            bad[key] = wrong;
            assert!(
                matches!(
                    history_body(json!([bad]).to_string().as_bytes()).await,
                    Err(Error::InvalidResponse)
                ),
                "{key}"
            );
        }
    }
    let mut empty = item();
    for key in ["hash", "message", "author", "email"] {
        empty[key] = json!("");
    }
    assert_eq!(
        history_body(json!([empty]).to_string().as_bytes())
            .await
            .unwrap()
            .expose_items()[0]
            .expose_hash(),
        ""
    );
    for stamp in [
        "0001-01-01T00:00:00Z",
        "2400-02-29t12:34:56.12345678901234567890-23:59",
        "2023-12-31T23:59:59+00:00",
    ] {
        let mut v = item();
        v["timestamp"] = json!(stamp);
        assert_eq!(
            history_body(json!([v]).to_string().as_bytes())
                .await
                .unwrap()
                .expose_items()[0]
                .expose_timestamp(),
            stamp
        );
    }
    for stamp in [
        "0000-01-01T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2023-04-31T00:00:00Z",
        "2020-01-01T23:59:60Z",
        "2020-01-01T00:00:00+24:00",
        "2020-01-01T00:00:00+01:60",
        "2020-01-01",
        "",
    ] {
        let mut v = item();
        v["timestamp"] = json!(stamp);
        assert!(
            matches!(
                history_body(json!([v]).to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "{stamp}"
        );
    }
}

#[tokio::test]
async fn limits_projection_precedence_and_strict_json() {
    let good = json!({"items":vec![item();256],"nextCursor":"next"});
    assert_eq!(
        history_body(good.to_string().as_bytes())
            .await
            .unwrap()
            .expose_items()
            .len(),
        256
    );
    let mut entries = vec![item(); 257];
    entries[0]["hash"] = json!(false);
    let oversized = json!({"items":entries,"nextCursor":1});
    assert!(matches!(
        history_body(oversized.to_string().as_bytes()).await,
        Err(Error::ResponseTooLarge)
    ));
    let entries = std::iter::repeat_n("{}", 257).collect::<Vec<_>>().join(",");
    let duplicate = format!("{{\"items\":[{entries}],\"unknown\":{{\"x\":1,\"x\":2}}}}");
    for body in [
        duplicate,
        format!("{{\"items\":[{}],\"unknown\":{{\"bad\":}}}}", item()),
        format!("{{\"items\":[{}],\"items\":[]}}", item()),
    ] {
        assert!(matches!(
            history_body(body.as_bytes()).await,
            Err(Error::InvalidResponse)
        ));
    }
}

#[tokio::test]
async fn streaming_media_and_encoding() {
    for size in [65536, 65537] {
        let prefix = b"{\"items\":[],\"padding\":\"";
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
        let result = git.history("p").await;
        if size == 65536 {
            assert!(result.unwrap().expose_items().is_empty());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        task.await.unwrap();
    }
    for headers in [
        "Content-Type: Application/JSON; charset=utf-8\r\n",
        "Content-Type: application/problem+json\r\nContent-Encoding: IDENTITY\r\n",
    ] {
        let (git, task) = serve(response(200, headers, b"[]")).await;
        assert!(git.history("").await.unwrap().expose_items().is_empty());
        task.await.unwrap();
    }
    for headers in ["", "Content-Type: application/json; x=\r\n", "Content-Type: text/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n"] {
        let (git, task) = serve(response(200,headers,b"[]")).await;
        assert!(matches!(git.history("").await,Err(Error::InvalidResponse))); task.await.unwrap();
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"[]").unwrap();
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &encoder.finish().unwrap(),
    ))
    .await;
    assert!(matches!(git.history("").await, Err(Error::InvalidResponse)));
    task.await.unwrap();
}

#[tokio::test]
async fn status_first_redirect_and_redacted_errors() {
    for status in [302, 400, 401, 403, 404, 408, 500] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let location = format!("http://{}/secret", destination.local_addr().unwrap());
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
            assert!(timeout(Duration::from_millis(150), destination.accept())
                .await
                .is_err());
            assert!(timeout(Duration::from_millis(40), listener.accept())
                .await
                .is_err());
        });
        let err = timeout(Duration::from_millis(100), git.history("path-secret"))
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, Error::HttpStatus { status: s } if s == status));
        let debug = format!("{err:?} {err} {git:?}");
        for secret in [KEY, TOKEN, "path-secret", "prefix-secret"] {
            assert!(!debug.contains(secret));
        }
        task.await.unwrap();
    }
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\n",
        br#"{"items":[{"hash":"response-secret"}],"nextCursor":"cursor-secret"}"#,
    ))
    .await;
    let err = git.history("path-secret").await.unwrap_err();
    assert!(matches!(err, Error::InvalidResponse));
    for secret in [
        KEY,
        TOKEN,
        "path-secret",
        "prefix-secret",
        "response-secret",
        "cursor-secret",
    ] {
        assert!(!format!("{err:?} {err}").contains(secret));
    }
    task.await.unwrap();
}

#[tokio::test]
async fn deadline_and_cancellation_close_inflight_connection() {
    for cancel in [false, true] {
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
            sdk_headers(&h, TOKEN);
            assert!(b.is_empty());
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n[").await.unwrap();
            tx.send(()).unwrap();
            let mut byte = [0];
            let result = timeout(Duration::from_secs(2), stream.read(&mut byte))
                .await
                .unwrap();
            assert!(
                matches!(result, Ok(0))
                    || matches!(result,Err(ref e) if e.kind()==std::io::ErrorKind::ConnectionReset)
            );
            assert!(timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err());
        });
        if cancel {
            let future = git.history("path-secret");
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("unexpected completion"), r = rx => r.unwrap() }
        } else {
            let future = git.history_inner("path-secret", Duration::from_millis(100));
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("unexpected completion"), r = rx => r.unwrap() }
            assert!(matches!(future.await, Err(Error::Timeout)));
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn independent_prepared_pairs_no_fallback_or_pagination() {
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
                    format!("GET /{prefix}/id/git/history?path=relative HTTP/1.1")
                );
                sdk_headers(&h, own);
                assert!(!h.contains(other));
                assert!(!h.contains("platform-key"));
                assert!(body.is_empty());
                s.write_all(&json_response(
                    &json!({"items":[item()],"nextCursor":"cursor-secret"}),
                ))
                .await
                .unwrap();
                listener
            })
        };
    let ta = serve_pair(toolbox_a, "one", "bearer-a", "bearer-b");
    let tb = serve_pair(toolbox_b, "two", "bearer-b", "bearer-a");
    assert_eq!(
        a.history("relative").await.unwrap().expose_next_cursor(),
        Some("cursor-secret")
    );
    assert_eq!(
        b.history("relative").await.unwrap().expose_next_cursor(),
        Some("cursor-secret")
    );
    let toolbox_a = ta.await.unwrap();
    let toolbox_b = tb.await.unwrap();
    for listener in [platform_a, platform_b, toolbox_a, toolbox_b] {
        assert!(timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err());
    }
}
