use super::*;
use crate::filesystem::parse_file_replace;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "secret-token".into(),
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
async fn read_request(s: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut req = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        req.extend_from_slice(&buf[..n]);
        if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = String::from_utf8_lossy(&req[..pos]);
            let len = h
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .and_then(|s| s.parse::<usize>().ok())
                })
                .unwrap_or(0);
            if req.len() >= pos + 4 + len {
                break;
            }
        }
    }
    req
}
async fn serve(reply: Vec<u8>) -> (PreparedFilesystem, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}/prefix", listener.local_addr().unwrap()));
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let req = read_request(&mut s).await;
        let _ = s.write_all(&reply).await;
        assert!(timeout(Duration::from_millis(40), listener.accept())
            .await
            .is_err());
        req
    });
    (f, task)
}
#[tokio::test]
async fn wire_and_limits() {
    let files = vec!["/".into(), "//a/../é\0\r\n?x=\"\\".into(), "/".into()];
    let pattern = "\r\nX-Injected: evil\0é";
    let replacement = "\\\"\n";
    let (f, t) = serve(response("Content-Type: application/json\r\n", b"[]")).await;
    f.replace(&files, pattern, replacement).await.unwrap();
    let req = t.await.unwrap();
    let pos = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = String::from_utf8_lossy(&req[..pos]).to_ascii_lowercase();
    assert!(headers.starts_with("post /prefix/files/replace http/1.1\r\n"));
    for h in [
        "authorization: bearer secret-token",
        "content-type: application/json",
        "accept: application/json",
        "accept-encoding: identity",
        "x-daytona-source: sdk-rust",
        concat!("x-daytona-sdk-version: ", env!("CARGO_PKG_VERSION")),
        concat!("user-agent: sdk-rust/", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(headers.contains(h), "{h}");
    }
    assert!(!headers.contains("x-injected"));
    let body = &req[pos + 4..];
    let expected = format!(
        "{{\"files\":{},\"pattern\":{},\"newValue\":{}}}",
        serde_json::to_string(&files).unwrap(),
        serde_json::to_string(pattern).unwrap(),
        serde_json::to_string(replacement).unwrap()
    );
    assert_eq!(body, expected.as_bytes());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let mut invalid = vec!["/".to_string(); 257];
    invalid[256] = "relative".into();
    assert!(matches!(
        f.replace(&invalid, &"x".repeat(70000), "").await,
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        f.replace(&vec!["/".into(); 257], "", "").await,
        Err(Error::InvalidConfig)
    ));
    let base = b"{\"files\":[],\"pattern\":\"\",\"newValue\":\"\"}".len();
    assert!(matches!(
        f.replace(&[], &"x".repeat(65537 - base), "").await,
        Err(Error::InvalidConfig)
    ));
    assert!(timeout(Duration::from_millis(40), listener.accept())
        .await
        .is_err());
    for (files, pattern) in [
        (vec![], "x".repeat(65536 - base)),
        (vec!["/".to_owned(); 256], String::new()),
    ] {
        let (f, t) = serve(response("Content-Type: application/json\r\n", b"[]")).await;
        f.replace(&files, &pattern, "").await.unwrap();
        let req = t.await.unwrap();
        if files.is_empty() {
            let pos = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            assert_eq!(req.len() - pos - 4, 65536);
        }
    }
}
#[test]
fn shapes_and_projection() {
    for cursor in ["", ",\"nextCursor\":null", ",\"nextCursor\":\"\""] {
        let b = format!("{{\"items\":[],\"extra\":{{\"n\":-0}}{cursor}}}");
        assert!(parse_file_replace(b.as_bytes())
            .unwrap()
            .expose_next_cursor()
            .is_none());
    }
    let r=parse_file_replace(r#"{"items":[{"file":"relative","success":false},{"file":"","success":true,"error":null},{"file":"é","success":false,"error":""},{"file":"relative","success":true,"error":"sensitive"},{"file":"é","success":false,"error":"failed"}],"nextCursor":"cursor-secret","complete":false}"#.as_bytes()).unwrap();
    assert_eq!(r.expose_next_cursor(), Some("cursor-secret"));
    let projected: Vec<_> = r
        .expose_items()
        .iter()
        .map(|item| {
            (
                item.expose_file(),
                item.expose_success(),
                item.expose_error(),
            )
        })
        .collect();
    assert_eq!(
        projected,
        [
            ("relative", false, None),
            ("", true, None),
            ("é", false, Some("")),
            ("relative", true, Some("sensitive")),
            ("é", false, Some("failed")),
        ]
    );
    assert_eq!(format!("{r:?}"), "FileReplaceResults([REDACTED])");
    assert_eq!(
        format!("{:?}", r.expose_items()[0]),
        "FileReplaceResult([REDACTED])"
    );
    for body in [
        "null",
        "{}",
        "{\"items\":null}",
        "{\"items\":{}}",
        "[null]",
        "[{}]",
        "[{\"file\":null,\"success\":true}]",
        "[{\"file\":1,\"success\":true}]",
        "[{\"file\":\"x\"}]",
        "[{\"file\":\"x\",\"success\":null}]",
        "[{\"file\":\"x\",\"success\":1}]",
        "[{\"file\":\"x\",\"success\":true,\"error\":false}]",
        "{\"items\":[],\"nextCursor\":1}",
        "[{\"file\":\"x\",\"success\":true},null]",
    ] {
        assert!(
            matches!(
                parse_file_replace(body.as_bytes()),
                Err(Error::InvalidResponse)
            ),
            "{body}"
        );
    }
    for count in [256, 257] {
        let items = vec!["{\"file\":\"x\",\"success\":true}"; count].join(",");
        for b in [
            format!("[{items}]"),
            format!("{{\"items\":[{items}],\"nextCursor\":null}}"),
        ] {
            let r = parse_file_replace(b.as_bytes());
            assert_eq!(r.is_ok(), count == 256);
            if count == 257 {
                assert!(matches!(r, Err(Error::ResponseTooLarge)));
            }
        }
    }
    let items = vec!["null"; 257].join(",");
    assert!(matches!(
        parse_file_replace(format!("{{\"items\":[{items}],\"nextCursor\":1}}").as_bytes()),
        Err(Error::ResponseTooLarge)
    ));
    let bad = format!("{{\"items\":[{items}],\"x\":1,\"x\":2}}");
    assert!(matches!(
        parse_file_replace(bad.as_bytes()),
        Err(Error::InvalidResponse)
    ));
}
#[test]
fn strict_json() {
    for b in [
        "{\"items\":[],\"a\":{\"x\":1,\"x\":2}}",
        "{\"items\":[],\"x\":1e999}",
        "{\"items\":[],\"x\":NaN}",
        "[] true",
        "{\"items\":[],\"items\":[]}",
    ] {
        assert!(
            matches!(
                parse_file_replace(b.as_bytes()),
                Err(Error::InvalidResponse)
            ),
            "{b}"
        );
    }
    assert!(matches!(
        parse_file_replace(b"[\xff]"),
        Err(Error::InvalidResponse)
    ));
    let deep = format!(
        "{{\"items\":[],\"x\":{}0{}}}",
        "[".repeat(129),
        "]".repeat(129)
    );
    assert!(matches!(
        parse_file_replace(deep.as_bytes()),
        Err(Error::InvalidResponse)
    ));
    assert!(parse_file_replace(br#"{"items":[],"extra":[-0,1,2.5,1e2]}"#).is_ok());
}
#[tokio::test]
async fn media_stream_and_status() {
    for (h,ok) in [("Content-Type: Application/JSON; a=\"a\\\"b\"\r\n",true),("Content-Type: application/custom+json\r\nContent-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",true),("",false),("Content-Type: application/json; a=\r\n",false),("Content-Type: application/json\r\nContent-Type: application/json\r\n",false),("Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n",false),("Content-Type: application/json\r\nContent-Encoding: gzip\r\n",false)] {
        let (f,t)=serve(response(h,b"[]")).await; assert_eq!(f.replace(&[],"","").await.is_ok(),ok,"{h}"); t.await.unwrap();
    }
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(b"[]").unwrap();
    let compressed = gzip.finish().unwrap();
    let (f, t) = serve(response(
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &compressed,
    ))
    .await;
    assert!(matches!(
        f.replace(&[], "", "").await,
        Err(Error::InvalidResponse)
    ));
    t.await.unwrap();
    for size in [65536, 65537] {
        let mut body = b"{\"items\":[],\"padding\":\"".to_vec();
        body.extend(vec![b'x'; size - body.len() - 2]);
        body.extend(b"\"}");
        let mut reply=b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for c in body.chunks(4000) {
            reply.extend(format!("{:x}\r\n", c.len()).bytes());
            reply.extend(c);
            reply.extend(b"\r\n");
        }
        reply.extend(b"0\r\n\r\n");
        let (f, t) = serve(reply).await;
        let r = f.replace(&[], "", "").await;
        if size == 65536 {
            assert!(r.is_ok());
        } else {
            assert!(matches!(r, Err(Error::ResponseTooLarge)));
        }
        t.await.unwrap();
    }
    for status in [302, 400, 401, 403, 404, 409, 500] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let f = fs(format!("http://{}", listener.local_addr().unwrap()));
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_request(&mut s).await;
            s.write_all(
                format!("HTTP/1.1 {status} X\r\nContent-Length: 99999\r\nLocation: /other\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            assert!(timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err());
        });
        assert!(
            matches!(timeout(Duration::from_millis(80),f.replace(&[],"","")).await.unwrap(),Err(Error::HttpStatus {status:s}) if s==status)
        );
        task.await.unwrap();
    }
    let (f, t) = serve(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\n\r\n[]"
            .to_vec(),
    )
    .await;
    assert!(matches!(
        f.replace(&[], "", "").await,
        Err(Error::Transport)
    ));
    t.await.unwrap();
}
#[tokio::test]
async fn timeout_cancel_and_redaction() {
    for headers in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let f = fs(format!(
            "http://{}/endpoint-secret",
            listener.local_addr().unwrap()
        ));
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            read_request(&mut s).await;
            if headers {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n[").await.unwrap();
            }
            assert!(timeout(Duration::from_millis(120), listener.accept())
                .await
                .is_err());
        });
        let e = f
            .replace_inner(
                &["/path-secret".into()],
                "pattern-secret",
                "value-secret",
                Duration::from_millis(30),
            )
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Timeout));
        let text = format!("{e:?} {e} {f:?}");
        for m in [
            "path-secret",
            "pattern-secret",
            "value-secret",
            "endpoint-secret",
            "secret-token",
        ] {
            assert!(!text.contains(m));
        }
        task.await.unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        read_request(&mut s).await;
        tx.send(()).unwrap();
        assert!(timeout(Duration::from_millis(120), listener.accept())
            .await
            .is_err());
    });
    let call = tokio::spawn(async move { f.replace(&["/path".into()], "a", "b").await });
    rx.await.unwrap();
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    server.await.unwrap();
}
#[tokio::test]
async fn actual_preparation_isolates_credentials() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let toolbox_one = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox_two = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox_one_url = format!("http://{}/first", toolbox_one.local_addr().unwrap());
    let toolbox_two_url = format!("http://{}/second", toolbox_two.local_addr().unwrap());
    let p = tokio::spawn(async move {
        let detail = |url: &str| serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url});
        let token = |secret: &str, op: &str| serde_json::json!({"access_token":secret,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":[op],"ports":[]});
        for reply in [
            detail(&toolbox_one_url),
            token("exec-secret", "toolbox:exec"),
            detail(&toolbox_one_url),
            token("fs-one", "toolbox:fs"),
            detail(&toolbox_two_url),
            token("fs-two", "toolbox:fs"),
        ] {
            let (mut s, _) = platform.accept().await.unwrap();
            let req = read_request(&mut s).await;
            assert!(String::from_utf8_lossy(&req).contains("Bearer platform-secret"));
            s.write_all(&response(
                "Content-Type: application/json\r\n",
                reply.to_string().as_bytes(),
            ))
            .await
            .unwrap();
        }
        assert!(timeout(Duration::from_millis(200), platform.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let _exec = client.prepare_toolbox("id").await.unwrap();
    let a = client.prepare_filesystem("id").await.unwrap();
    let b = client.prepare_filesystem("id").await.unwrap();
    let server =
        |toolbox: TcpListener, prefix: &'static str, secret: &'static str, other: &'static str| {
            tokio::spawn(async move {
                let (mut s, _) = toolbox.accept().await.unwrap();
                let req = String::from_utf8(read_request(&mut s).await).unwrap();
                assert!(req.starts_with(&format!("POST /{prefix}/id/files/replace HTTP/1.1\r\n")));
                assert!(req.contains(&format!("Bearer {secret}")));
                for forbidden in [other, "platform-secret", "exec-secret"] {
                    assert!(!req.contains(forbidden));
                }
                s.write_all(&response("Content-Type: application/json\r\n", b"[]"))
                    .await
                    .unwrap();
                assert!(timeout(Duration::from_millis(200), toolbox.accept())
                    .await
                    .is_err());
            })
        };
    let first = server(toolbox_one, "first", "fs-one", "fs-two");
    let second = server(toolbox_two, "second", "fs-two", "fs-one");
    a.replace(&[], "", "").await.unwrap();
    b.replace(&[], "", "").await.unwrap();
    first.await.unwrap();
    second.await.unwrap();
    p.await.unwrap();
}
#[tokio::test]
async fn unpolled_and_escaped_request_limits() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let fut = f.replace(&[], "x", "");
    drop(fut);
    assert!(timeout(Duration::from_millis(40), listener.accept())
        .await
        .is_err());
    let base = b"{\"files\":[],\"pattern\":\"\",\"newValue\":\"\"}".len();
    let pattern = format!("{}\0", "x".repeat(65536 - base - 6));
    let (f, t) = serve(response("Content-Type: application/json\r\n", b"[]")).await;
    f.replace(&[], &pattern, "").await.unwrap();
    let req = t.await.unwrap();
    let pos = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert_eq!(req.len() - pos - 4, 65536);
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    assert!(matches!(
        f.replace(&[], &format!("{pattern}x"), "").await,
        Err(Error::InvalidConfig)
    ));
    assert!(timeout(Duration::from_millis(40), listener.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn status_and_error_redaction_and_independent_endpoints() {
    let (a, at) = serve(response(
        "Content-Type: application/json\r\n",
        br#"[{"file":"result-secret","success":false,"error":"body-secret"}]"#,
    ))
    .await;
    let (mut b, bt) = serve(response("Content-Type: application/json\r\n", b"[]")).await;
    b.token = "other-token".into();
    let result = a
        .replace(&["/file-secret".into()], "pattern-secret", "value-secret")
        .await
        .unwrap();
    b.replace(&[], "", "").await.unwrap();
    let ar = String::from_utf8(at.await.unwrap()).unwrap();
    let br = String::from_utf8(bt.await.unwrap()).unwrap();
    assert!(ar.contains("Bearer secret-token") && !ar.contains("other-token"));
    assert!(br.contains("Bearer other-token") && !br.contains("secret-token"));
    assert!(!format!("{result:?} {:?}", result.expose_items()[0]).contains("secret"));
    let (f, t) = serve(response(
        "Content-Type: text/body-secret\r\n",
        b"body-secret",
    ))
    .await;
    let e = f
        .replace(&["/file-secret".into()], "pattern-secret", "value-secret")
        .await
        .unwrap_err();
    let printed = format!("{e:?} {e} {f:?}");
    for marker in [
        "file-secret",
        "pattern-secret",
        "value-secret",
        "body-secret",
        "secret-token",
        "127.0.0.1",
    ] {
        assert!(!printed.contains(marker));
    }
    t.await.unwrap();
}

#[test]
fn exhaustive_shape_cursor_and_numeric_regressions() {
    // Competing errors must still fail the whole result without projection.
    for body in [
        r#"{"items":[{},null],"nextCursor":5}"#,
        r#"{"items":[{}],"nextCursor":5}"#,
        r#"{"items":[{"file":"ok","success":true},{}],"nextCursor":"ok"}"#,
        r#"[{"file":"x","success":true},{"file":false,"success":true}]"#,
        r#"[{"file":[],"success":true}]"#,
        r#"[{"file":"x","success":"true"}]"#,
        r#"[{"file":"x","success":true,"error":[]}]"#,
        r#"{"items":[],"nextCursor":false}"#,
        r#"{"items":[],"nextCursor":[]}"#,
        r#"{"items":[],"nextCursor":{}}"#,
        r#"{"items":false}"#,
        r#"{"items":"no"}"#,
    ] {
        assert!(
            matches!(
                parse_file_replace(body.as_bytes()),
                Err(Error::InvalidResponse)
            ),
            "{body}"
        );
    }
    let bare = parse_file_replace(
        br#"[{"file":"","success":false,"error":"","extra":{"nested":[1,-0,1.25,1e4]}}]"#,
    )
    .unwrap();
    assert_eq!(bare.expose_next_cursor(), None);
    assert_eq!(bare.expose_items()[0].expose_file(), "");
    assert_eq!(bare.expose_items()[0].expose_error(), Some(""));
    for body in [
        r#"{"items":[],"ignored":18446744073709551615}"#,
        r#"{"items":[],"ignored":-9223372036854775808}"#,
        r#"{"items":[],"ignored":18446744073709551616}"#,
        r#"{"items":[],"ignored":-9223372036854775809}"#,
        r#"{"items":[],"ignored":1.7976931348623157e308}"#,
    ] {
        assert!(parse_file_replace(body.as_bytes()).is_ok(), "{body}");
    }
    for body in [
        r#"{"items":[],"ignored":-1e999}"#,
        r#"{"items":[{"file":"x","success":true,"ignored":{"a":1,"a":2}}]}"#,
        r#"{"items":[],"ignored":Infinity}"#,
    ] {
        assert!(
            matches!(
                parse_file_replace(body.as_bytes()),
                Err(Error::InvalidResponse)
            ),
            "{body}"
        );
    }
}

#[tokio::test]
async fn chunked_with_misleading_content_length_is_rejected_or_bounded() {
    // Transfer-Encoding has framing precedence if accepted; a server cannot make
    // Content-Length determine the body limit when chunk framing is in force.
    for size in [65536, 65537] {
        let mut body = b"{\"items\":[],\"padding\":\"".to_vec();
        body.extend(vec![b'x'; size - body.len() - 2]);
        body.extend(b"\"}");
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for c in body.chunks(4096) {
            reply.extend(format!("{:x}\r\n", c.len()).bytes());
            reply.extend(c);
            reply.extend(b"\r\n");
        }
        reply.extend(b"0\r\n\r\n");
        let (f, t) = serve(reply).await;
        let result = f.replace(&[], "", "").await;
        if size == 65536 {
            assert!(
                result.is_ok(),
                "misleading CL with valid chunk framing: {result:?}"
            );
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        t.await.unwrap();
    }
}

#[tokio::test]
async fn preflight_first_poll_competing_errors_no_io() {
    use std::{future::Future, task::Poll};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let mut invalid = vec!["/".to_string(); 257];
    invalid[0] = "relative-first".into();
    invalid[256] = "relative-last".into();
    let huge = "x".repeat(70_000);
    let mut first = Box::pin(f.replace(&invalid, &huge, ""));
    assert!(matches!(
        std::future::poll_fn(|cx| match first.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => panic!("invalid request reached asynchronous I/O"),
        })
        .await,
        Err(Error::InvalidConfig)
    ));
    let valid_but_excess = vec!["/".to_string(); 257];
    let mut second = Box::pin(f.replace(&valid_but_excess, &huge, ""));
    assert!(matches!(
        std::future::poll_fn(|cx| match second.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => panic!("invalid request reached asynchronous I/O"),
        })
        .await,
        Err(Error::InvalidConfig)
    ));
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
}
