use super::*;
use crate::filesystem::parse_file_glob;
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
        b"{\"files\":[]}",
    ))
    .await;
    let path = "//a/../ +%?#é\0\r\n";
    assert!(prepared
        .glob(path, "*")
        .await
        .unwrap()
        .expose_items()
        .is_empty());
    let req = task.await.unwrap();
    let lower = req.to_ascii_lowercase();
    assert!(
        req.starts_with(
            "GET /prefix/files/search?path=%2F%2Fa%2F..%2F%20%2B%25%3F%23%C3%A9%00%0D%0A&pattern=%2A HTTP/1.1\r\n"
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
        assert!(matches!(f.glob(path, "*").await, Err(Error::InvalidConfig)));
    }
    assert!(timeout(Duration::from_millis(40), listener.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn media_and_encoding() {
    for (headers,ok) in [("Content-Type: Application/JSON; a=\"a\\\"b\"\r\n",true),("Content-Type: application/x+json\r\nContent-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",true),("",false),("Content-Type: application/json; a=\r\n",false),("Content-Type: application/json\r\nContent-Type: application/json\r\n",false),("Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n",false),("Content-Type: application/json\r\nContent-Encoding: gzip\r\n",false)] {
        let (f,t)=serve(response(headers,b"{\"files\":[]}")).await; assert_eq!(f.glob("/", "*").await.is_ok(),ok,"{headers}"); t.await.unwrap();
    }
}
#[tokio::test]
async fn body_bounds_status_and_timeout() {
    for size in [65536, 65537] {
        let prefix = b"{\"files\":[],\"extra\":\"";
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
        let r = timeout(WATCHDOG, f.glob("/", "*")).await.unwrap();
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
        let request = tokio::spawn(async move { f.glob("/", "*").await });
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
                    f.glob_inner("/", "*", REQUEST_DEADLINE).await
                }),
        );
        (request, Some(receiver))
    } else {
        (
            tokio::spawn(async move { f.glob_inner("/", "*", REQUEST_DEADLINE).await }),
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
    let request = tokio::spawn(async move { f.glob("/secret-path", "*").await });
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
        b"{\"files\":[]}",
    ))
    .await;
    let (mut b, bt) = serve(response(
        "Content-Type: application/json\r\n",
        b"{\"files\":[]}",
    ))
    .await;
    b.token = "other-token".into();
    a.glob("/a", "*").await.unwrap();
    b.glob("/b", "*").await.unwrap();
    let ar = at.await.unwrap();
    let br = bt.await.unwrap();
    assert!(ar.contains("Bearer fs-secret") && !ar.contains("other-token"));
    assert!(br.contains("Bearer other-token") && !br.contains("fs-secret"));
    let (f, t) = serve(response(
        "Content-Type: text/secret-header\r\n",
        b"secret-body",
    ))
    .await;
    let e = f.glob("/secret-path", "*").await.unwrap_err();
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
    assert!(matches!(f.glob("/", "*").await, Err(Error::Transport)));
    t.await.unwrap();
}

#[tokio::test]
async fn prepared_glob_sends_only_fs_credential_and_no_body() {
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
                b"{\"files\":[]}",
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
    prepared.glob("/secret-path", "*?pattern").await.unwrap();
    let request = String::from_utf8(toolbox_task.await.unwrap()).unwrap();
    assert!(request.starts_with(
        "GET /prefix/id/files/search?path=%2Fsecret-path&pattern=%2A%3Fpattern HTTP/1.1\r\n"
    ));
    assert!(request.contains("authorization: Bearer fs-marker-secret\r\n"));
    assert!(!request.contains("platform-marker-secret"));
    assert!(!request.contains("exec-marker-secret"));
    platform_task.await.unwrap();
}

#[test]
fn result_shapes_strictness_and_projection() {
    for s in [
        r#"{"files":[]}"#,
        r#"{"files":[],"skipped":null}"#,
        r#"{"files":[],"skipped":[]}"#,
    ] {
        let r = parse_file_glob(s.as_bytes()).unwrap();
        assert!(r.expose_items().is_empty() && r.expose_skipped().is_empty());
    }
    let r = parse_file_glob(r#"{"files":["", "relative", "🐉", "relative"],"skipped":["", "🐉", "..", "🐉"],"items":false,"nextCursor":{},"truncated":[],"complete":null}"#.as_bytes()).unwrap();
    assert_eq!(r.expose_items(), ["", "relative", "🐉", "relative"]);
    assert_eq!(r.expose_skipped(), ["", "🐉", "..", "🐉"]);
    let debug = format!("{r:?}");
    assert!(!debug.contains("relative") && !debug.contains('4') && !debug.contains('🐉'));
    for s in [
        "[]",
        "null",
        "42",
        "{}",
        r#"{"files":null}"#,
        r#"{"files":{}}"#,
        r#"{"items":[]}"#,
        r#"{"files":[],"skipped":{}}"#,
        r#"{"files":["ok",null]}"#,
        r#"{"files":["ok"],"skipped":["ok",1]}"#,
    ] {
        assert!(
            matches!(parse_file_glob(s.as_bytes()), Err(Error::InvalidResponse)),
            "{s}"
        );
    }
    for s in [
        r#"{"files":[],"files":[]}"#.to_owned(),
        r#"{"files":[],"extra":{"a":1,"a":2}}"#.to_owned(),
        r#"{"files":[]} true"#.to_owned(),
        r#"{"files":[],"x":1e9999}"#.to_owned(),
        r#"{"files":[],"x":NaN}"#.to_owned(),
        format!(
            "{{\"files\":[],\"x\":{}0{}}}",
            "[".repeat(128),
            "]".repeat(128)
        ),
    ] {
        assert!(
            matches!(parse_file_glob(s.as_bytes()), Err(Error::InvalidResponse)),
            "{s}"
        );
    }
    assert!(matches!(
        parse_file_glob(b"{\"files\":[],\"x\":\"\xff\"}"),
        Err(Error::InvalidResponse)
    ));
    for n in [
        "18446744073709551615",
        "-9223372036854775808",
        "1.7976931348623157e308",
        "18446744073709551616",
        "-9223372036854775809",
    ] {
        assert!(
            parse_file_glob(format!("{{\"files\":[],\"x\":{n}}}").as_bytes()).is_ok(),
            "{n}"
        );
    }
    for n in ["1.7976931348623159e308", "-1e9999"] {
        assert!(
            matches!(
                parse_file_glob(format!("{{\"files\":[],\"x\":{n}}}").as_bytes()),
                Err(Error::InvalidResponse)
            ),
            "{n}"
        );
    }
}

#[test]
fn combined_cap_and_shape_precede_projection() {
    for (a, b) in [
        (256, 0),
        (0, 256),
        (128, 128),
        (257, 0),
        (0, 257),
        (128, 129),
    ] {
        let body = format!(
            "{{\"files\":[{}],\"skipped\":[{}]}}",
            vec!["\"a\""; a].join(","),
            vec!["\"b\""; b].join(",")
        );
        let result = parse_file_glob(body.as_bytes());
        if a + b == 256 {
            let r = result.unwrap();
            assert_eq!(r.expose_items().len(), a);
            assert_eq!(r.expose_skipped().len(), b);
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
    let body = format!(
        "{{\"files\":[null,{}],\"skipped\":[]}}",
        vec!["\"valid\""; 256].join(",")
    );
    assert!(matches!(
        parse_file_glob(body.as_bytes()),
        Err(Error::ResponseTooLarge)
    ));
    let body = format!(
        "{{\"files\":[{}],\"skipped\":false}}",
        vec!["\"valid\""; 257].join(",")
    );
    assert!(matches!(
        parse_file_glob(body.as_bytes()),
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn pattern_wire_and_empty_pattern() {
    for (path, pattern, target) in [
        ("/", "", "/prefix/files/search?path=%2F&pattern="),
        (
            "/",
            "//../ *+%?#é\0\r\n",
            "/prefix/files/search?path=%2F&pattern=%2F%2F..%2F%20%2A%2B%25%3F%23%C3%A9%00%0D%0A",
        ),
    ] {
        let (f, t) = serve(response(
            "Content-Type: application/json\r\n",
            b"{\"files\":[]}",
        ))
        .await;
        f.glob(path, pattern).await.unwrap();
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
    encoder.write_all(b"{\"files\":[\"secret\"]}").unwrap();
    let (f, t) = serve(response(
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &encoder.finish().unwrap(),
    ))
    .await;
    assert!(matches!(
        f.glob("/", "*").await,
        Err(Error::InvalidResponse)
    ));
    t.await.unwrap();
}

#[tokio::test]
async fn entry_cap_on_wire_and_unusual_invalid_path() {
    let body = format!("{{\"files\":[{}]}}", vec!["\"valid\""; 257].join(","));
    let (f, t) = serve(response(
        "Content-Type: application/json\r\n",
        body.as_bytes(),
    ))
    .await;
    assert!(matches!(
        f.glob("/", "pattern").await,
        Err(Error::ResponseTooLarge)
    ));
    t.await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    for path in ["", "relative"] {
        assert!(matches!(
            f.glob(path, "\0\r\n🐉").await,
            Err(Error::InvalidConfig)
        ));
    }
    assert!(timeout(Duration::from_millis(60), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn redaction_of_pattern_path_body_and_token() {
    let (f, t) = serve(response(
        "Content-Type: application/json\r\n",
        b"{\"files\":[\"response-marker\",3]}",
    ))
    .await;
    let e = f.glob("/path-marker", "pattern-marker").await.unwrap_err();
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
                    "GET /{prefix}/id/files/search?path=%2F&pattern= HTTP/1.1\r\n"
                )));
                assert!(req.contains(&format!("authorization: Bearer {token}\r\n")));
                assert!(!req.contains(other) && !req.contains("platform-private"));
                s.write_all(&response(
                    "Content-Type: application/json\r\n",
                    b"{\"files\":[]}",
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
    first.glob("/", "").await.unwrap();
    second.glob("/", "").await.unwrap();
    ta.await.unwrap();
    tb.await.unwrap();
    task.await.unwrap();
}
