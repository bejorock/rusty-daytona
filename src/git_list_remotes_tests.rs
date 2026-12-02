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

async fn remote_body(body: &[u8]) -> Result<GitRemoteList, Error> {
    let (git, task) = serve(response(200, "Content-Type: application/json\r\n", body)).await;
    let result = git.list_remotes("path-secret").await;
    let (h, b) = task.await.unwrap();
    assert_eq!(
        h.lines().next().unwrap(),
        "GET /prefix-secret/id/git/remotes?path=path-secret HTTP/1.1"
    );
    sdk_headers(&h, TOKEN);
    assert_eq!(header(&h, "content-type"), None);
    assert!(b.is_empty());
    result
}

#[tokio::test]
async fn public_wire_projection_and_redaction() {
    let body = json!({"remotes":[
        {"name":"name-secret", "url":"ssh://user:password@synthetic.invalid/repo", "pushUrl":"push-secret", "fetchUrl":"fetch-secret", "extra":{"nested":[null,true]}},
        {"name":"", "url":""},
        {"name":"scp", "url":"git@synthetic.invalid:repo"},
        {"name":"name-secret", "url":"ssh://user:password@synthetic.invalid/repo"},
        {"name":"opaque", "url":"not a URL + ?"}
    ],"nextCursor":"cursor-secret"});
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
        let list = git.list_remotes(path).await.unwrap();
        let items = list.expose_items();
        let pairs: Vec<_> = items
            .iter()
            .map(|r| (r.expose_name(), r.expose_url()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("name-secret", "ssh://user:password@synthetic.invalid/repo"),
                ("", ""),
                ("scp", "git@synthetic.invalid:repo"),
                ("name-secret", "ssh://user:password@synthetic.invalid/repo"),
                ("opaque", "not a URL + ?")
            ]
        );
        let debug = format!("{git:?} {list:?} {:?}", items[0]);
        for secret in [
            KEY,
            TOKEN,
            "prefix-secret",
            "name-secret",
            "password",
            "synthetic.invalid",
            "push-secret",
            "fetch-secret",
            "cursor-secret",
            "opaque",
        ] {
            assert!(!debug.contains(secret), "leaked {secret}: {debug}");
        }
        let (h, b) = task.await.unwrap();
        assert_eq!(
            h.lines().next().unwrap(),
            format!("GET /prefix-secret/id/git/remotes?path={encoded} HTTP/1.1")
        );
        sdk_headers(&h, TOKEN);
        assert!(!h.contains(KEY));
        assert_eq!(header(&h, "content-type"), None);
        assert!(b.is_empty());
    }
    let empty = remote_body(br#"{"remotes":[],"nextCursor":{"ignored":true}}"#)
        .await
        .unwrap();
    assert!(empty.expose_items().is_empty());
    let nonempty = remote_body(body.to_string().as_bytes()).await.unwrap();
    assert_eq!(format!("{empty:?}"), format!("{nonempty:?}"));
}

#[tokio::test]
async fn required_shapes_and_strings() {
    for body in [
        json!([]),
        json!({"items":[]}),
        json!(null),
        json!(true),
        json!("x"),
        json!({}),
        json!({"remotes":null}),
        json!({"remotes":{}}),
        json!({"remotes":"x"}),
        json!({"remotes":[null]}),
        json!({"remotes":[1]}),
        json!({"remotes":[[]]}),
    ] {
        assert!(
            matches!(
                remote_body(body.to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "{body}"
        );
    }
    for key in ["name", "url"] {
        let mut item = json!({"name":"good-name", "url":"good-url"});
        item.as_object_mut().unwrap().remove(key);
        assert!(
            matches!(
                remote_body(json!({"remotes":[item]}).to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "missing {key}"
        );
        for wrong in [json!(null), json!(0), json!(false), json!([]), json!({})] {
            let mut bad = json!({"name":"good-name", "url":"good-url"});
            bad[key] = wrong;
            assert!(
                matches!(
                    remote_body(
                        json!({"remotes":[{"name":"valid","url":"valid"},bad]})
                            .to_string()
                            .as_bytes()
                    )
                    .await,
                    Err(Error::InvalidResponse)
                ),
                "bad {key}"
            );
        }
    }
    let result = remote_body(
        br#"{"remotes":[{"name":"","url":"","pushUrl":42,"fetchUrl":null}],"nextCursor":[1]}"#,
    )
    .await
    .unwrap();
    assert_eq!(
        (
            result.expose_items()[0].expose_name(),
            result.expose_items()[0].expose_url()
        ),
        ("", "")
    );
}

#[tokio::test]
async fn limits_and_strict_json_precedence() {
    let item = json!({"name":"n","url":"u"});
    let valid = json!({"remotes":vec![item.clone();256]});
    assert_eq!(
        remote_body(valid.to_string().as_bytes())
            .await
            .unwrap()
            .expose_items()
            .len(),
        256
    );
    let mut entries = vec![item; 257];
    entries[0]["url"] = json!(null);
    assert!(matches!(
        remote_body(json!({"remotes":entries}).to_string().as_bytes()).await,
        Err(Error::ResponseTooLarge)
    ));
    let entries = std::iter::repeat_n("{}", 257).collect::<Vec<_>>().join(",");
    for body in [
        format!("{{\"remotes\":[{entries}],\"unknown\":{{\"x\":1,\"x\":2}}}}"),
        format!("{{\"remotes\":[{entries}],\"unknown\":{{\"bad\":}}}}"),
        "{\"remotes\":[],\"remotes\":[]}".to_owned(),
        "{\"remotes\":[{\"name\":\"n\",\"name\":\"m\",\"url\":\"u\"}]}".to_owned(),
        "{\"remotes\":[],\"extra\": [1,]}".to_owned(),
        "{\"remotes\":[]} trailing".to_owned(),
    ] {
        assert!(
            matches!(
                remote_body(body.as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "{body}"
        );
    }
    assert!(matches!(
        remote_body(b"{\"remotes\":[],\"extra\":\"\xff\"}").await,
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn streaming_media_and_encoding() {
    for size in [65536, 65537] {
        let prefix = b"{\"remotes\":[],\"padding\":\"";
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
        let result = git.list_remotes("p").await;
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
        let (git, task) = serve(response(200, headers, br#"{"remotes":[]}"#)).await;
        assert!(git
            .list_remotes("")
            .await
            .unwrap()
            .expose_items()
            .is_empty());
        task.await.unwrap();
    }
    for headers in ["", "Content-Type: application/json; x=\r\n", "Content-Type: text/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n"] {
        let (git, task) = serve(response(200,headers,br#"{"remotes":[]}"#)).await;
        assert!(matches!(git.list_remotes("").await,Err(Error::InvalidResponse))); task.await.unwrap();
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(br#"{"remotes":[]}"#).unwrap();
    let (git, task) = serve(response(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &encoder.finish().unwrap(),
    ))
    .await;
    assert!(matches!(
        git.list_remotes("").await,
        Err(Error::InvalidResponse)
    ));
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
        let err = timeout(Duration::from_millis(100), git.list_remotes("path-secret"))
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
        br#"{"remotes":[{"name":"response-secret"}],"nextCursor":"cursor-secret"}"#,
    ))
    .await;
    let err = git.list_remotes("path-secret").await.unwrap_err();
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
            let future = git.list_remotes("path-secret");
            tokio::pin!(future);
            tokio::select! { _ = &mut future => panic!("unexpected completion"), r = rx => r.unwrap() }
        } else {
            let future = git.list_remotes_inner("path-secret", Duration::from_millis(100));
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
    let serve_pair = |listener: TcpListener,
                      prefix: &'static str,
                      own: &'static str,
                      other: &'static str| {
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (h, body) = read_request(&mut s).await;
            assert_eq!(
                h.lines().next().unwrap(),
                format!("GET /{prefix}/id/git/remotes?path=relative HTTP/1.1")
            );
            sdk_headers(&h, own);
            assert!(!h.contains(other));
            assert!(!h.contains("platform-key"));
            assert!(body.is_empty());
            s.write_all(&json_response(
                    &json!({"remotes":[{"name":"pair-name", "url":"pair-url"}],"nextCursor":"cursor-secret"}),
                ))
                .await
                .unwrap();
            listener
        })
    };
    let ta = serve_pair(toolbox_a, "one", "bearer-a", "bearer-b");
    let tb = serve_pair(toolbox_b, "two", "bearer-b", "bearer-a");
    assert_eq!(
        a.list_remotes("relative").await.unwrap().expose_items()[0].expose_url(),
        "pair-url"
    );
    assert_eq!(
        b.list_remotes("relative").await.unwrap().expose_items()[0].expose_url(),
        "pair-url"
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
async fn request_deadline_before_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let git = prepare(&format!(
        "http://{}/prefix-secret",
        listener.local_addr().unwrap()
    ))
    .await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (h, body) = read_request(&mut stream).await;
        sdk_headers(&h, TOKEN);
        assert_eq!(
            h.lines().next().unwrap(),
            "GET /prefix-secret/id/git/remotes?path=path-secret HTTP/1.1"
        );
        assert!(body.is_empty());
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
    let future = git.list_remotes_inner("path-secret", Duration::from_millis(150));
    tokio::pin!(future);
    tokio::select! { _ = &mut future => panic!("unexpected completion"), r = rx => r.unwrap() }
    let err = future.await.unwrap_err();
    assert!(matches!(err, Error::Timeout));
    for secret in [KEY, TOKEN, "path-secret", "prefix-secret"] {
        assert!(!format!("{err:?} {err}").contains(secret));
    }
    server.await.unwrap();
}
