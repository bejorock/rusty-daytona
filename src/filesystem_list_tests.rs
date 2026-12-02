use super::*;
use crate::filesystem::parse_file_list;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

fn item() -> String {
    r#"{"name":"secret-name","path":"secret-path","size":1,"isDir":false,"mode":"m","permissions":"p","owner":"o","group":"g","modifiedAt":"2024-02-29t23:59:59.123456789+23:59","modTime":"t"}"#.into()
}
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
    });
    (fs(endpoint), task)
}
#[test]
fn shapes_projection_and_redaction() {
    let i = item();
    for s in [
        "[]",
        r#"{"items":[]}"#,
        r#"{"items":[],"nextCursor":null}"#,
        r#"{"items":[],"nextCursor":""}"#,
    ] {
        let list = parse_file_list(s.as_bytes()).unwrap();
        assert!(list.expose_items().is_empty());
        assert_eq!(list.expose_next_cursor(), None);
    }
    let body =
        format!(r#"{{"items":[{i},{i}],"nextCursor":" secret-cursor ","extra":{{"size":-1}}}}"#);
    let list = parse_file_list(body.as_bytes()).unwrap();
    assert_eq!(list.expose_next_cursor(), Some(" secret-cursor "));
    assert_eq!(list.expose_items().len(), 2);
    let v = &list.expose_items()[0];
    assert_eq!(v.expose_name(), "secret-name");
    assert_eq!(v.expose_path(), "secret-path");
    assert_eq!(v.size(), 1);
    assert!(!v.is_dir());
    assert_eq!(
        v.expose_modified_at(),
        "2024-02-29t23:59:59.123456789+23:59"
    );
    assert!(!format!("{list:?}").contains("secret"));
    assert!(!format!("{list:?}").contains('2'));
    for s in [
        "null",
        "{}",
        r#"{"items":null}"#,
        r#"{"items":{}}"#,
        r#"{"items":[],"nextCursor":2}"#,
        "[1]",
    ] {
        assert!(
            matches!(parse_file_list(s.as_bytes()), Err(Error::InvalidResponse)),
            "{s}"
        );
    }
    assert!(matches!(
        parse_file_list(format!("[{i},{{}}]").as_bytes()),
        Err(Error::InvalidResponse)
    ));
    let original: Value = serde_json::from_str(&i).unwrap();
    for key in [
        "name",
        "path",
        "size",
        "isDir",
        "mode",
        "permissions",
        "owner",
        "group",
        "modifiedAt",
        "modTime",
    ] {
        for val in [
            None,
            Some(Value::Null),
            Some(if key == "size" || key == "isDir" {
                serde_json::json!("wrong")
            } else {
                serde_json::json!(42)
            }),
        ] {
            let mut v = original.clone();
            if let Some(val) = val {
                v[key] = val;
            } else {
                v.as_object_mut().unwrap().remove(key);
            }
            assert!(
                matches!(
                    parse_file_list(format!("[{i},{v}]").as_bytes()),
                    Err(Error::InvalidResponse)
                ),
                "{key}"
            );
        }
    }
}
#[test]
fn lexical_sizes_timestamps_and_strict_json() {
    for (s, n) in [
        ("0", 0),
        ("-0", 0),
        ("1", 1),
        ("9223372036854775807", i64::MAX as u64),
    ] {
        let i = item().replace("\"size\":1", &format!("\"size\":{s}"));
        for body in [format!("[{i}]"), format!(r#"{{"items":[{i}]}}"#)] {
            assert_eq!(
                parse_file_list(body.as_bytes()).unwrap().expose_items()[0].size(),
                n
            );
        }
    }
    for s in [
        "-1",
        "9223372036854775808",
        "18446744073709551615",
        "184467440737095516150",
        "true",
        "\"1\"",
        "1.0",
        "1e0",
    ] {
        let i = item().replace("\"size\":1", &format!("\"size\":{s}"));
        assert!(
            matches!(
                parse_file_list(format!("[{i}]").as_bytes()),
                Err(Error::InvalidResponse)
            ),
            "{s}"
        );
    }
    for date in [
        "2023-02-29T00:00:00Z",
        "0000-01-01T00:00:00Z",
        "2020-01-01T00:00:60Z",
        "2020-01-01T00:00:00+24:00",
        "2020-01-01T00:00:00",
    ] {
        let i = item().replace("2024-02-29t23:59:59.123456789+23:59", date);
        assert!(
            matches!(
                parse_file_list(format!("[{i}]").as_bytes()),
                Err(Error::InvalidResponse)
            ),
            "{date}"
        );
    }
    let i = item();
    for body in [
        format!(r#"{{"items":[{i}],"items":[]}}"#),
        format!(
            "[{}]",
            i.replace(
                "\"name\":\"secret-name\"",
                "\"name\":\"secret-name\",\"name\":\"secret-name\""
            )
        ),
        format!(r#"{{"items":[{i}],"extra":{{"a":1,"a":2}}}}"#),
        format!(r#"{{"items":[{i}],"extra":1e9999}}"#),
        format!("[{i}] true"),
        format!(
            "{{\"items\":[{i}],\"extra\":{}0{}}}",
            "[".repeat(129),
            "]".repeat(129)
        ),
    ] {
        assert!(
            matches!(
                parse_file_list(body.as_bytes()),
                Err(Error::InvalidResponse)
            ),
            "{body}"
        );
    }
    assert!(matches!(
        parse_file_list(b"[\xff]"),
        Err(Error::InvalidResponse)
    ));
}
#[test]
fn count_before_projection() {
    let i = item();
    let exactly = format!("[{}]", vec![i.clone(); 256].join(","));
    assert_eq!(
        parse_file_list(exactly.as_bytes())
            .unwrap()
            .expose_items()
            .len(),
        256
    );
    let all_valid = format!("[{}]", vec![i.clone(); 257].join(","));
    assert!(matches!(
        parse_file_list(all_valid.as_bytes()),
        Err(Error::ResponseTooLarge)
    ));
    let too_many = format!("[{{}},{}]", vec![i; 256].join(","));
    assert!(matches!(
        parse_file_list(too_many.as_bytes()),
        Err(Error::ResponseTooLarge)
    ));
}
#[tokio::test]
async fn request_wire_and_invalid_paths() {
    let (prepared, task) = serve(response("Content-Type: application/json\r\n", b"[]")).await;
    let path = "//a/../ +%?#é\0\r\n";
    assert!(prepared.list(path).await.unwrap().expose_items().is_empty());
    let req = task.await.unwrap();
    let lower = req.to_ascii_lowercase();
    assert!(
        req.starts_with(
            "GET /prefix/files?path=%2F%2Fa%2F..%2F%20%2B%25%3F%23%C3%A9%00%0D%0A HTTP/1.1\r\n"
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
        assert!(matches!(f.list(path).await, Err(Error::InvalidConfig)));
    }
    assert!(timeout(Duration::from_millis(40), listener.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn media_and_encoding() {
    for (headers,ok) in [("Content-Type: Application/JSON; a=\"a\\\"b\"\r\n",true),("Content-Type: application/x+json\r\nContent-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",true),("",false),("Content-Type: application/json; a=\r\n",false),("Content-Type: application/json\r\nContent-Type: application/json\r\n",false),("Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n",false),("Content-Type: application/json\r\nContent-Encoding: gzip\r\n",false)] {
        let (f,t)=serve(response(headers,b"[]")).await; assert_eq!(f.list("/").await.is_ok(),ok,"{headers}"); t.await.unwrap();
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
        let r = f.list("/").await;
        if size == 65536 {
            assert!(r.is_ok());
        } else {
            assert!(matches!(r, Err(Error::ResponseTooLarge)));
        }
        t.await.unwrap();
    }
    for status in [302, 400, 401, 403, 404, 500] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let f = fs(format!("http://{}", listener.local_addr().unwrap()));
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = [0; 2048];
            assert!(s.read(&mut b).await.unwrap() > 0);
            s.write_all(
                format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: 999999\r\nLocation: /other\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            assert!(timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err());
        });
        assert!(
            matches!(timeout(Duration::from_millis(80),f.list("/")).await.unwrap(),Err(Error::HttpStatus {status:s}) if s==status)
        );
        task.await.unwrap();
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut b = [0; 2048];
        assert!(s.read(&mut b).await.unwrap() > 0);
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n[",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    });
    assert!(matches!(
        f.list_inner("/", Duration::from_millis(40)).await,
        Err(Error::Timeout)
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn observed_cancellation_and_header_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0; 2048];
        assert!(socket.read(&mut buf).await.unwrap() > 0);
        tx.send(()).unwrap();
        assert!(timeout(Duration::from_millis(150), listener.accept())
            .await
            .is_err());
    });
    let request = tokio::spawn(async move { f.list("/secret-path").await });
    rx.await.unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    server.await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!("http://{}", listener.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0; 2048];
        assert!(s.read(&mut buf).await.unwrap() > 0);
        tokio::time::sleep(Duration::from_millis(100)).await;
    });
    assert!(matches!(
        f.list_inner("/", Duration::from_millis(30)).await,
        Err(Error::Timeout)
    ));
    server.await.unwrap();
}
#[tokio::test]
async fn separate_endpoints_and_redacted_errors() {
    let (a, at) = serve(response("Content-Type: application/json\r\n", b"[]")).await;
    let (mut b, bt) = serve(response("Content-Type: application/json\r\n", b"[]")).await;
    b.token = "other-token".into();
    a.list("/a").await.unwrap();
    b.list("/b").await.unwrap();
    let ar = at.await.unwrap();
    let br = bt.await.unwrap();
    assert!(ar.contains("Bearer fs-secret") && !ar.contains("other-token"));
    assert!(br.contains("Bearer other-token") && !br.contains("fs-secret"));
    let (f, t) = serve(response(
        "Content-Type: text/secret-header\r\n",
        b"secret-body",
    ))
    .await;
    let e = f.list("/secret-path").await.unwrap_err();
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
    assert!(matches!(f.list("/").await, Err(Error::Transport)));
    t.await.unwrap();
}

#[test]
fn different_entries_ignored_sizes_and_permissive_strings() {
    let first = item().replace("\"size\":1", "\"size\":-0,\"extra\":{\"size\":-3.5}");
    let second = item()
        .replace("secret-name", "second-name")
        .replace("\"isDir\":false", "\"isDir\":true")
        .replace("\"mode\":\"m\"", "\"mode\":\"\"");
    for body in [
        format!("[{first},{second},{first}]"),
        format!(r#"{{"items":[{first},{second},{first}],"extra":{{"size":-2.5}}}}"#),
    ] {
        let list = parse_file_list(body.as_bytes()).unwrap();
        let items = list.expose_items();
        assert_eq!(
            items
                .iter()
                .map(FileMetadata::expose_name)
                .collect::<Vec<_>>(),
            ["secret-name", "second-name", "secret-name"]
        );
        assert_eq!(items[0].size(), 0);
        assert!(items[1].is_dir());
        assert_eq!(items[1].expose_mode(), "");
    }
}

#[tokio::test]
async fn valid_257_entry_response_rejected() {
    let body = format!("[{}]", vec![item(); 257].join(","));
    assert!(body.len() < 65_536);
    let (f, task) = serve(response(
        "Content-Type: application/json\r\n",
        body.as_bytes(),
    ))
    .await;
    assert!(matches!(f.list("/").await, Err(Error::ResponseTooLarge)));
    task.await.unwrap();
}

#[tokio::test]
async fn compressed_valid_list_is_rejected() {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(format!("[{}]", item()).as_bytes())
        .unwrap();
    let body = encoder.finish().unwrap();
    let (f, task) = serve(response(
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &body,
    ))
    .await;
    assert!(matches!(f.list("/").await, Err(Error::InvalidResponse)));
    task.await.unwrap();
}

#[tokio::test]
async fn prepared_list_sends_only_fs_credential_and_no_body() {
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
            .write_all(&response("Content-Type: application/json\r\n", b"[]"))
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
    prepared.list("/secret-path").await.unwrap();
    let request = String::from_utf8(toolbox_task.await.unwrap()).unwrap();
    assert!(request.starts_with("GET /prefix/id/files?path=%2Fsecret-path HTTP/1.1\r\n"));
    assert!(request.contains("authorization: Bearer fs-marker-secret\r\n"));
    assert!(!request.contains("platform-marker-secret"));
    assert!(!request.contains("exec-marker-secret"));
    platform_task.await.unwrap();
}
