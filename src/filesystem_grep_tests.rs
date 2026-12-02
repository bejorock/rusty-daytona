use super::*;
use crate::filesystem::parse_file_grep;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "fs-secret".into(),
        expires_at: "expiry".into(),
    }
}
fn response(headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
async fn serve(reply: Vec<u8>) -> (PreparedFilesystem, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        timeout(WATCHDOG, async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0; 2048];
            loop {
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0);
                req.extend_from_slice(&buf[..n]);
                if req.windows(4).any(|s| s == b"\r\n\r\n") {
                    break;
                }
            }
            socket.write_all(&reply).await.unwrap();
            assert!(timeout(Duration::from_millis(40), listener.accept())
                .await
                .is_err());
            String::from_utf8(req).unwrap()
        })
        .await
        .expect("server handshake timed out")
    });
    (fs(endpoint), task)
}
#[tokio::test]
async fn request_wire_and_invalid_paths() {
    let (prepared, task) = serve(response(
        "Content-Type: application/json\r\n",
        b"{\"items\":[]}",
    ))
    .await;
    let path = "//a/../ +%?#é\0\r\n";
    assert!(prepared
        .grep(path, "*")
        .await
        .unwrap()
        .expose_items()
        .is_empty());
    let req = task.await.unwrap();
    let lower = req.to_ascii_lowercase();
    assert!(
        req.starts_with(
            "GET /prefix/files/find?path=%2F%2Fa%2F..%2F%20%2B%25%3F%23%C3%A9%00%0D%0A&pattern=%2A HTTP/1.1\r\n"
        ),
        "{req}"
    );
    for h in [
        "authorization: bearer fs-secret\r\n",
        "accept: application/json\r\n",
        "accept-encoding: identity\r\n",
        "x-daytona-source: sdk-rust\r\n",
        concat!("x-daytona-sdk-version: ", env!("CARGO_PKG_VERSION"), "\r\n"),
        concat!("user-agent: sdk-rust/", env!("CARGO_PKG_VERSION"), "\r\n"),
    ] {
        assert!(lower.contains(h), "{h}");
    }
    assert!(req.ends_with("\r\n\r\n"));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    for path in ["", "relative"] {
        assert!(matches!(f.grep(path, "*").await, Err(Error::InvalidConfig)));
    }
    assert!(timeout(Duration::from_millis(40), listener.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn media_and_encoding() {
    for (headers,ok) in [("Content-Type: Application/JSON; a=\"a\\\"b\"\r\n",true),("Content-Type: application/x+json\r\nContent-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",true),("",false),("Content-Type: application/json; a=\r\n",false),("Content-Type: application/json\r\nContent-Type: application/json\r\n",false),("Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n",false),("Content-Type: application/json\r\nContent-Encoding: gzip\r\n",false)] {
        let (f,t)=serve(response(headers,b"{\"items\":[]}")).await; assert_eq!(f.grep("/", "*").await.is_ok(),ok,"{headers}"); t.await.unwrap();
    }
}
#[tokio::test]
async fn body_bounds_status_and_timeout() {
    for size in [65536, 65537] {
        let prefix = b"{\"items\":[],\"extra\":\"";
        let suffix = b"\"}";
        let mut body = prefix.to_vec();
        body.extend(vec![b'x'; size - prefix.len() - suffix.len()]);
        body.extend(suffix);
        let mut reply=b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in body.chunks(5000) {
            reply.extend(format!("{:x}\r\n", chunk.len()).bytes());
            reply.extend(chunk);
            reply.extend(b"\r\n");
        }
        reply.extend(b"0\r\n\r\n");
        let (f, t) = serve(reply).await;
        let r = timeout(WATCHDOG, f.grep("/", "*")).await.unwrap();
        if size == 65536 {
            assert!(r.is_ok());
        } else {
            assert!(matches!(r, Err(Error::ResponseTooLarge)));
        }
        timeout(WATCHDOG, t).await.unwrap().unwrap();
    }
    for status in [302, 400, 401, 403, 404, 500] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let f = fs(format!("http://{}", listener.local_addr().unwrap()));
        let request = tokio::spawn(async move { f.grep("/", "*").await });
        let mut socket = observed_request(&listener).await;
        timeout(
            WATCHDOG,
            socket.write_all(
                format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: 999999\r\nLocation: /other\r\n\r\n"
                )
                .as_bytes(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        // The body is never sent and the socket stays open through the result.
        let result = timeout(WATCHDOG, request).await.unwrap().unwrap();
        assert!(matches!(result, Err(Error::HttpStatus {status:s}) if s==status));
        no_follow_up(&listener).await;
        drop(socket);
    }
    stalled_deadline(true).await;
}

// Real-time watchdogs bound every synchronization point. The longer request
// deadline leaves time to observe the request before testing the stalled phase.
const WATCHDOG: Duration = Duration::from_secs(10);
const REQUEST_DEADLINE: Duration = Duration::from_secs(2);

async fn observed_request(listener: &TcpListener) -> tokio::net::TcpStream {
    let (mut socket, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
    let mut buf = [0; 2048];
    assert!(
        timeout(WATCHDOG, socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap()
            > 0
    );
    socket
}

async fn no_follow_up(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(150), listener.accept())
        .await
        .is_err());
}

async fn stalled_deadline(body: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let (request, chunk_observed) = if body {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let request = tokio::spawn(
            crate::filesystem::SEARCH_CHUNK_OBSERVER
                .scope(std::cell::RefCell::new(Some(sender)), async move {
                    f.grep_inner("/", "*", REQUEST_DEADLINE).await
                }),
        );
        (request, Some(receiver))
    } else {
        (
            tokio::spawn(async move { f.grep_inner("/", "*", REQUEST_DEADLINE).await }),
            None,
        )
    };
    let mut socket = observed_request(&listener).await;
    if body {
        timeout(
            WATCHDOG,
            socket.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n[",
            ),
        )
        .await
        .unwrap()
        .unwrap();
        timeout(WATCHDOG, chunk_observed.unwrap())
            .await
            .expect("SDK did not consume a body chunk before the watchdog")
            .expect("SDK request ended without consuming a body chunk");
    }
    // Keep the incomplete body, or the entirely missing headers, open until
    // after the deadline result. An early deadline before accept fails here.
    assert!(
        !request.is_finished(),
        "deadline fired before stalled phase"
    );
    assert!(matches!(
        timeout(WATCHDOG, request).await.unwrap().unwrap(),
        Err(Error::Timeout)
    ));
    no_follow_up(&listener).await;
    drop(socket);
}

#[tokio::test]
async fn observed_cancellation_and_header_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let request = tokio::spawn(async move { f.grep("/secret-path", "*").await });
    let socket = observed_request(&listener).await;
    assert!(!request.is_finished());
    request.abort();
    assert!(timeout(WATCHDOG, request)
        .await
        .unwrap()
        .unwrap_err()
        .is_cancelled());
    no_follow_up(&listener).await;
    drop(socket);
    stalled_deadline(false).await;
}
#[tokio::test]
async fn separate_endpoints_and_redacted_errors() {
    let (a, at) = serve(response(
        "Content-Type: application/json\r\n",
        b"{\"items\":[]}",
    ))
    .await;
    let (mut b, bt) = serve(response(
        "Content-Type: application/json\r\n",
        b"{\"items\":[]}",
    ))
    .await;
    b.token = "other-token".into();
    a.grep("/a", "*").await.unwrap();
    b.grep("/b", "*").await.unwrap();
    let ar = at.await.unwrap();
    let br = bt.await.unwrap();
    assert!(ar.contains("Bearer fs-secret") && !ar.contains("other-token"));
    assert!(br.contains("Bearer other-token") && !br.contains("fs-secret"));
    let (f, t) = serve(response(
        "Content-Type: text/secret-header\r\n",
        b"secret-body",
    ))
    .await;
    let e = f.grep("/secret-path", "*").await.unwrap_err();
    let text = format!("{e:?} {e}");
    for marker in [
        "secret-path",
        "secret-header",
        "secret-body",
        "fs-secret",
        "127.0.0.1",
    ] {
        assert!(!text.contains(marker));
    }
    t.await.unwrap();
}
#[tokio::test]
async fn broken_body_is_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let t = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut b = [0; 2048];
        assert!(s.read(&mut b).await.unwrap() > 0);
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\n\r\n[]",
        )
        .await
        .unwrap();
    });
    assert!(matches!(f.grep("/", "*").await, Err(Error::Transport)));
    t.await.unwrap();
}

#[tokio::test]
async fn prepared_grep_sends_only_fs_credential_and_no_body() {
    use tokio::net::TcpStream;
    async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        let mut buf = [0; 2048];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
            if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = std::str::from_utf8(&data[..end]).unwrap();
                let len = header
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map(|(_, v)| v.trim().parse::<usize>().unwrap())
                    .unwrap_or(0);
                if data.len() >= end + 4 + len {
                    return data;
                }
            }
        }
    }
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox_url = format!("http://{}/prefix", toolbox.local_addr().unwrap());
    let platform_task = tokio::spawn(async move {
        let detail = serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":toolbox_url});
        let token = |secret: &str, operation: &str| serde_json::json!({"access_token":secret,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":[operation],"ports":[]});
        let replies = [
            detail.clone(),
            token("exec-marker-secret", "toolbox:exec"),
            detail,
            token("fs-marker-secret", "toolbox:fs"),
        ];
        for reply in replies {
            let (mut s, _) = platform.accept().await.unwrap();
            let req = read_request(&mut s).await;
            assert!(String::from_utf8_lossy(&req).contains("Bearer platform-marker-secret"));
            s.write_all(&response(
                "Content-Type: application/json\r\n",
                reply.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        assert!(timeout(Duration::from_millis(250), platform.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-marker-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let exec = client.prepare_toolbox("id").await.unwrap();
    assert_eq!(exec.expose_access_token(), "exec-marker-secret");
    let prepared = client.prepare_filesystem("id").await.unwrap();
    let toolbox_task = tokio::spawn(async move {
        let (mut socket, _) = toolbox.accept().await.unwrap();
        let mut req = read_request(&mut socket).await;
        let end = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let headers = String::from_utf8_lossy(&req[..end]).to_ascii_lowercase();
        assert!(!headers.contains("transfer-encoding:"));
        let mut extra = [0; 2048];
        if let Ok(Ok(n)) = timeout(Duration::from_millis(50), socket.read(&mut extra)).await {
            req.extend_from_slice(&extra[..n]);
            assert!(n > 0, "connection closed before response");
        }
        socket
            .write_all(&response(
                "Content-Type: application/json\r\n",
                b"{\"items\":[]}",
            ))
            .await
            .unwrap();
        if let Ok(Ok(n)) = timeout(Duration::from_millis(100), socket.read(&mut extra)).await {
            req.extend_from_slice(&extra[..n]);
        }
        assert_eq!(req.len(), end, "unexpected GET body");
        assert!(timeout(Duration::from_millis(100), toolbox.accept())
            .await
            .is_err());
        req
    });
    prepared.grep("/secret-path", "*?pattern").await.unwrap();
    let request = String::from_utf8(toolbox_task.await.unwrap()).unwrap();
    assert!(request.starts_with(
        "GET /prefix/id/files/find?path=%2Fsecret-path&pattern=%2A%3Fpattern HTTP/1.1\r\n"
    ));
    assert!(request.contains("authorization: Bearer fs-marker-secret\r\n"));
    assert!(!request.contains("platform-marker-secret"));
    assert!(!request.contains("exec-marker-secret"));
    platform_task.await.unwrap();
}

#[tokio::test]
async fn pattern_wire_and_empty_pattern() {
    for (path, pattern, target) in [
        ("/", "", "/prefix/files/find?path=%2F&pattern="),
        (
            "/",
            "//../ *+%?#é\0\r\n",
            "/prefix/files/find?path=%2F&pattern=%2F%2F..%2F%20%2A%2B%25%3F%23%C3%A9%00%0D%0A",
        ),
    ] {
        let (f, t) = serve(response(
            "Content-Type: application/json\r\n",
            b"{\"items\":[]}",
        ))
        .await;
        f.grep(path, pattern).await.unwrap();
        let req = t.await.unwrap();
        assert!(
            req.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
            "{req}"
        );
    }
}

#[tokio::test]
async fn compressed_valid_response_refused() {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(b"{\"items\":[{\"file\":\"secret\",\"line\":1,\"content\":\"secret\"}]}")
        .unwrap();
    let (f, t) = serve(response(
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &encoder.finish().unwrap(),
    ))
    .await;
    assert!(matches!(
        f.grep("/", "*").await,
        Err(Error::InvalidResponse)
    ));
    t.await.unwrap();
}

#[tokio::test]
async fn redaction_of_pattern_path_body_and_token() {
    let (f, t) = serve(response(
        "Content-Type: application/json\r\n",
        b"{\"items\":[\"response-marker\",3]}",
    ))
    .await;
    let e = f.grep("/path-marker", "pattern-marker").await.unwrap_err();
    for marker in [
        "path-marker",
        "pattern-marker",
        "response-marker",
        "fs-secret",
        "127.0.0.1",
        "platform-marker-secret",
    ] {
        assert!(!format!("{e:?} {e}").contains(marker));
    }
    t.await.unwrap();
}

#[tokio::test]
async fn independently_prepared_filesystems_are_isolated() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", platform.local_addr().unwrap());
    let urls = [
        format!("http://{}/one", a.local_addr().unwrap()),
        format!("http://{}/two", b.local_addr().unwrap()),
    ];
    let task = tokio::spawn(async move {
        for (index, endpoint) in urls.iter().enumerate() {
            for reply in [
                serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint}),
                serde_json::json!({"access_token":format!("fs-token-{index}"),"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:fs"],"ports":[]}),
            ] {
                let (mut s, _) = platform.accept().await.unwrap();
                let mut buf = [0; 4096];
                assert!(s.read(&mut buf).await.unwrap() > 0);
                s.write_all(&response(
                    "Content-Type: application/json\r\n",
                    reply.to_string().as_bytes(),
                ))
                .await
                .unwrap();
            }
        }
        assert!(timeout(Duration::from_millis(150), platform.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-private".into()),
        api_url: Some(url),
    })
    .unwrap();
    let first = client.prepare_filesystem("id").await.unwrap();
    let second = client.prepare_filesystem("id").await.unwrap();
    let serve_one =
        |listener: TcpListener, token: &'static str, other: &'static str, prefix: &'static str| {
            tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0; 4096];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.starts_with(&format!(
                    "GET /{prefix}/id/files/find?path=%2F&pattern= HTTP/1.1\r\n"
                )));
                assert!(req.contains(&format!("authorization: Bearer {token}\r\n")));
                assert!(!req.contains(other) && !req.contains("platform-private"));
                s.write_all(&response(
                    "Content-Type: application/json\r\n",
                    b"{\"items\":[]}",
                ))
                .await
                .unwrap();
                assert!(timeout(Duration::from_millis(150), listener.accept())
                    .await
                    .is_err());
            })
        };
    let ta = serve_one(a, "fs-token-0", "fs-token-1", "one");
    let tb = serve_one(b, "fs-token-1", "fs-token-0", "two");
    first.grep("/", "").await.unwrap();
    second.grep("/", "").await.unwrap();
    ta.await.unwrap();
    tb.await.unwrap();
    task.await.unwrap();
}

#[test]
fn projection_and_integers() {
    for s in [
        "[]",
        r#"{"items":[]}"#,
        r#"{"items":[],"skipped":null}"#,
        r#"{"items":[],"skipped":[]}"#,
    ] {
        let r = parse_file_grep(s.as_bytes()).unwrap();
        assert!(r.expose_items().is_empty() && r.expose_skipped().is_empty());
    }
    let r = parse_file_grep(r#"{"items":[{"file":"relative","line":-0,"content":"🐉","extra":{"line":0.0}},{"file":"relative","line":9223372036854775807,"content":""}],"skipped":["..",".."],"cursor":true}"#.as_bytes()).unwrap();
    assert_eq!(r.expose_items()[0].expose_file(), "relative");
    assert_eq!(r.expose_items()[0].expose_line(), 0);
    assert_eq!(r.expose_items()[0].expose_content(), "🐉");
    assert_eq!(r.expose_items()[1].expose_line(), i64::MAX);
    assert_eq!(r.expose_skipped(), ["..", ".."]);
    assert_eq!(format!("{r:?}"), "FileGrepResult([REDACTED])");
    assert_eq!(
        format!("{:?}", r.expose_items()[0]),
        "FileMatch([REDACTED])"
    );
    for line in ["0", "1", "-0", "9223372036854775807"] {
        for body in [
            format!(r#"[{{"file":"f","line":{line},"content":"c"}}]"#),
            format!(r#"{{"items":[{{"file":"f","line":{line},"content":"c"}}]}}"#),
        ] {
            assert!(parse_file_grep(body.as_bytes()).is_ok(), "{body}");
        }
    }
    for line in [
        "9223372036854775808",
        "-1",
        "true",
        "null",
        "\"1\"",
        "0.0",
        "1e0",
        "-0.0",
    ] {
        for body in [
            format!(r#"[{{"file":"f","line":{line},"content":"c"}}]"#),
            format!(r#"{{"items":[{{"file":"f","line":{line},"content":"c"}}]}}"#),
        ] {
            assert!(
                matches!(
                    parse_file_grep(body.as_bytes()),
                    Err(Error::InvalidResponse)
                ),
                "{body}"
            );
        }
    }
    for s in [
        "null",
        "1",
        "{}",
        r#"{"items":null}"#,
        r#"{"items":{}}"#,
        r#"{"items":[],"skipped":{}}"#,
        r#"[null]"#,
        r#"[{}]"#,
        r#"[{"file":null,"line":1,"content":"c"}]"#,
        r#"[{"file":"f","line":null,"content":"c"}]"#,
        r#"[{"file":"f","line":1,"content":null}]"#,
        r#"[{"file":"f","line":1}]"#,
        r#"[{"file":"f","content":"c"}]"#,
        r#"[{"line":1,"content":"c"}]"#,
        r#"{"items":[],"skipped":[1]}"#,
        r#"[{"file":"f","line":1,"content":"c"},{}]"#,
    ] {
        assert!(
            matches!(parse_file_grep(s.as_bytes()), Err(Error::InvalidResponse)),
            "{s}"
        );
    }
}
#[test]
fn limits_and_strict_json() {
    let item = r#"{"file":"f","line":1,"content":"c"}"#;
    for (a, b) in [
        (256, 0),
        (0, 256),
        (128, 128),
        (257, 0),
        (0, 257),
        (128, 129),
    ] {
        let body = format!(
            "{{\"items\":[{}],\"skipped\":[{}]}}",
            vec![item; a].join(","),
            vec!["\"s\""; b].join(",")
        );
        let r = parse_file_grep(body.as_bytes());
        assert_eq!(r.is_ok(), a + b == 256);
        if a + b > 256 {
            assert!(matches!(r, Err(Error::ResponseTooLarge)));
        }
    }
    for n in [256, 257] {
        let body = format!("[{}]", vec![item; n].join(","));
        assert_eq!(parse_file_grep(body.as_bytes()).is_ok(), n == 256);
    }
    for body in [
        format!("{{\"items\":[null,{}]}}", vec![item; 256].join(",")),
        format!(
            "{{\"items\":[{}],\"skipped\":[null]}}",
            vec![item; 256].join(",")
        ),
    ] {
        assert!(matches!(
            parse_file_grep(body.as_bytes()),
            Err(Error::ResponseTooLarge)
        ));
    }
    let body = format!(
        "{{\"items\":[{}],\"skipped\":false}}",
        vec![item; 257].join(",")
    );
    assert!(matches!(
        parse_file_grep(body.as_bytes()),
        Err(Error::InvalidResponse)
    ));
    let body = format!("{{\"items\":[{}],\"x\":NaN}}", vec![item; 257].join(","));
    assert!(matches!(
        parse_file_grep(body.as_bytes()),
        Err(Error::InvalidResponse)
    ));
    for s in [
        r#"{"items":[],"items":[]}"#.to_owned(),
        r#"{"items":[],"x":{"a":1,"a":2}}"#.to_owned(),
        r#"{"items":[]} true"#.to_owned(),
        r#"{"items":[],"x":1e9999}"#.to_owned(),
        r#"{"items":[],"x":NaN}"#.to_owned(),
        format!(
            "{{\"items\":[],\"x\":{}0{}}}",
            "[".repeat(128),
            "]".repeat(128)
        ),
    ] {
        assert!(
            matches!(parse_file_grep(s.as_bytes()), Err(Error::InvalidResponse)),
            "{s}"
        );
    }
    assert!(matches!(
        parse_file_grep(b"{\"items\":[],\"x\":\"\xff\"}"),
        Err(Error::InvalidResponse)
    ));
}

#[test]
fn ignored_numbers_retain_existing_parser_semantics() {
    let body = br#"{"items":[{"file":"x","line":-0,"content":"y","extra":{"line":-0}}],"extra":{"line":-0,"big":18446744073709551616}}"#;
    let normal = JsonParser::parse(body).unwrap();
    let grep = JsonParser::parse_file_grep(body).unwrap();
    assert_eq!(grep["extra"], normal["extra"]);
    assert_eq!(grep["items"][0]["extra"], normal["items"][0]["extra"]);
    assert_eq!(grep["items"][0]["line"].as_i64(), Some(0));
    let bare = br#"[{"file":"x","line":-0,"content":"y","extra":{"line":-0}}]"#;
    assert_eq!(
        JsonParser::parse_file_grep(bare).unwrap()[0]["extra"],
        JsonParser::parse(bare).unwrap()[0]["extra"]
    );
}

#[test]
fn match_wrong_types_and_nested_line_scope() {
    for s in [
        r#"[{"file":42,"line":1,"content":"c"}]"#,
        r#"[{"file":"f","line":[],"content":"c"}]"#,
        r#"[{"file":"f","line":1,"content":false}]"#,
        r#"{"items":[{"file":"f","line":1,"content":"c"}],"skipped":["ok",null]}"#,
    ] {
        assert!(matches!(
            parse_file_grep(s.as_bytes()),
            Err(Error::InvalidResponse)
        ));
    }
    let body = br#"{"items":[{"file":"f","content":"c","line":0,"nested":{"line":0.0},"nested_array":[{"line":1e0}]}],"line":1e0}"#;
    let ordinary = JsonParser::parse(body).unwrap();
    let grep = JsonParser::parse_file_grep(body).unwrap();
    assert_eq!(ordinary, grep);
    assert!(parse_file_grep(body).is_ok());
}

#[tokio::test]
async fn chunked_actual_byte_cap_ignores_inflated_content_length() {
    for size in [65_536, 65_537] {
        let prefix = b"{\"items\":[],\"extra\":\"";
        let suffix = b"\"}";
        let mut body = prefix.to_vec();
        body.extend(vec![b'x'; size - prefix.len() - suffix.len()]);
        body.extend_from_slice(suffix);
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 9999999\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in body.chunks(5000) {
            reply.extend(format!("{:x}\r\n", chunk.len()).bytes());
            reply.extend_from_slice(chunk);
            reply.extend_from_slice(b"\r\n");
        }
        reply.extend_from_slice(b"0\r\n\r\n");
        let (filesystem, server) = serve(reply).await;
        let result = timeout(WATCHDOG, filesystem.grep("/", "*")).await.unwrap();
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        timeout(WATCHDOG, server).await.unwrap().unwrap();
    }
}
