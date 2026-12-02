use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn prepared(endpoint: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: "token-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
fn page() -> Value {
    json!({"frames":[],"nextCursor":"", "truncatedHead":false,"eof":false})
}
fn frame() -> Value {
    json!({"cursor":"cursor-secret","channel":"channel-secret","timestamp":0,"data":"AP8="})
}
async fn server(reply: Vec<u8>) -> (PreparedToolbox, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix/box%2Fid", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buf = [0; 1024];
        while !request.windows(4).any(|b| b == b"\r\n\r\n") {
            let n = socket.read(&mut buf).await.unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buf[..n]);
        }
        socket.write_all(&reply).await.unwrap();
        String::from_utf8(request).unwrap()
    });
    (prepared(endpoint), task)
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut reply = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    reply.extend_from_slice(body);
    reply
}
async fn get(body: &[u8]) -> Result<ProcessLogPage, Error> {
    let (p, t) = server(response(200, "Content-Type: application/json\r\n", body)).await;
    let result = p.get_process_logs("id", ProcessLogOptions::default()).await;
    t.await.unwrap();
    result
}
#[tokio::test]
async fn route_options_and_redaction() {
    let mut v = page();
    v["frames"] = json!([frame()]);
    v["firstAvailableCursor"] = json!("first-secret");
    v["nextCursor"] = json!("next-secret");
    v["truncatedHead"] = json!(true);
    v["eof"] = json!(true);
    let (p, t) = server(response(
        200,
        "Content-Type: application/json\r\n",
        v.to_string().as_bytes(),
    ))
    .await;
    let opt = ProcessLogOptions {
        cursor: Some(" cursor-secret/☃%2F?#".into()),
        limit: 256,
    };
    assert!(!format!("{opt:?}").contains("cursor-secret"));
    let result = p.get_process_logs(" ☃/%2F?# ", opt).await.unwrap();
    assert_eq!(result.next_cursor(), "next-secret");
    assert_eq!(result.first_available_cursor(), Some("first-secret"));
    assert!(result.eof() && result.truncated_head());
    let f = &result.frames()[0];
    assert_eq!(f.data(), &[0, 255]);
    assert_eq!(f.cursor(), "cursor-secret");
    assert_eq!(f.channel(), "channel-secret");
    for text in [format!("{result:?}"), format!("{f:?}")] {
        for secret in [
            "cursor-secret",
            "channel-secret",
            "next-secret",
            "first-secret",
            "AP8=",
        ] {
            assert!(!text.contains(secret));
        }
    }
    let req = t.await.unwrap();
    assert!(req.starts_with("GET /prefix/box%2Fid/processes/%20%E2%98%83%2F%252F%3F%23%20/logs?encoding=base64&limit=256&cursor=%20cursor-secret%2F%E2%98%83%252F%3F%23 HTTP/1.1\r\n"));
    let lower = req.to_lowercase();
    for h in [
        "authorization: bearer token-secret",
        "accept: application/json",
        "accept-encoding: identity",
        "x-daytona-source: sdk-rust",
        "x-daytona-sdk-version:",
        "user-agent: sdk-rust/",
    ] {
        assert!(lower.contains(h));
    }
    for absent in ["last-event-id", "follow", "content-length:", "platform-key"] {
        assert!(!lower.contains(absent));
    }
}
#[tokio::test]
async fn validation_and_empty_cursor() {
    let p = prepared("http://127.0.0.1:1".into());
    for id in ["", ".", "..", "\u{1c}"] {
        assert!(matches!(
            p.get_process_logs(
                id,
                ProcessLogOptions {
                    cursor: Some("x".repeat(4097)),
                    limit: 0
                }
            )
            .await,
            Err(Error::InvalidProcessId)
        ));
    }
    for o in [
        ProcessLogOptions {
            cursor: None,
            limit: 0,
        },
        ProcessLogOptions {
            cursor: None,
            limit: 257,
        },
        ProcessLogOptions {
            cursor: Some("☃".repeat(1366)),
            limit: 1,
        },
    ] {
        assert!(matches!(
            p.get_process_logs("id", o).await,
            Err(Error::InvalidLogOptions)
        ));
    }
    for cursor in [None, Some(String::new()), Some("x".repeat(4096))] {
        let (p, t) = server(response(
            200,
            "Content-Type: application/json\r\n",
            page().to_string().as_bytes(),
        ))
        .await;
        p.get_process_logs(
            "id",
            ProcessLogOptions {
                cursor: cursor.clone(),
                limit: 1,
            },
        )
        .await
        .unwrap();
        let req = t.await.unwrap();
        let expected = match cursor {
            None => "?encoding=base64&limit=1".into(),
            Some(s) => format!("?encoding=base64&limit=1&cursor={s}"),
        };
        assert!(req.contains(&expected));
    }
}
#[tokio::test]
async fn shapes_base64_numbers_and_strict_json() {
    let mut valid = page();
    valid["frames"] = json!([frame()]);
    for key in ["frames", "nextCursor", "truncatedHead", "eof"] {
        for value in [None, Some(Value::Null), Some(json!(42))] {
            let mut v = valid.clone();
            match value {
                None => {
                    v.as_object_mut().unwrap().remove(key);
                }
                Some(x) => {
                    v[key] = x;
                }
            }
            assert!(
                matches!(
                    get(v.to_string().as_bytes()).await,
                    Err(Error::InvalidResponse)
                ),
                "{key}"
            );
        }
    }
    for key in ["cursor", "channel", "data", "timestamp"] {
        for value in [None, Some(Value::Null), Some(json!({}))] {
            let mut v = valid.clone();
            match value {
                None => {
                    v["frames"][0].as_object_mut().unwrap().remove(key);
                }
                Some(x) => {
                    v["frames"][0][key] = x;
                }
            }
            assert!(
                matches!(
                    get(v.to_string().as_bytes()).await,
                    Err(Error::InvalidResponse)
                ),
                "{key}"
            );
        }
    }
    for bad in [
        "A", "AA", "AAA", "A===", "AB==", "AAB=", "AA-_", "AA= ", "AA==AA==", "AAAA====",
    ] {
        let mut v = valid.clone();
        v["frames"][0]["data"] = json!(bad);
        assert!(
            matches!(
                get(v.to_string().as_bytes()).await,
                Err(Error::InvalidResponse)
            ),
            "{bad}"
        );
    }
    for (data, bytes) in [
        ("", vec![]),
        ("+/8=", vec![251, 255]),
        ("4g==", vec![226]),
        ("gqw=", vec![130, 172]),
    ] {
        let mut v = valid.clone();
        v["frames"][0]["data"] = json!(data);
        assert_eq!(
            get(v.to_string().as_bytes()).await.unwrap().frames()[0].data(),
            bytes
        );
    }
    for timestamp in ["-9223372036854775808", "9223372036854775807", "-0"] {
        let s = valid
            .to_string()
            .replace("\"timestamp\":0", &format!("\"timestamp\":{timestamp}"));
        assert!(get(s.as_bytes()).await.is_ok(), "{timestamp}");
    }
    for timestamp in [
        "1.0",
        "1e0",
        "9223372036854775808",
        "-9223372036854775809",
        "true",
    ] {
        let s = valid
            .to_string()
            .replace("\"timestamp\":0", &format!("\"timestamp\":{timestamp}"));
        assert!(
            matches!(get(s.as_bytes()).await, Err(Error::InvalidResponse)),
            "{timestamp}"
        );
    }
    for extra in [
        ",\"eof\":true",
        ",\"unknown\":{\"x\":1,\"x\":2}",
        ",\"unknown\":1e9999",
    ] {
        let mut s = valid.to_string();
        s.pop();
        s.push_str(extra);
        s.push('}');
        assert!(matches!(
            get(s.as_bytes()).await,
            Err(Error::InvalidResponse)
        ));
    }
    let mut v = valid.clone();
    v["firstAvailableCursor"] = json!(false);
    assert!(matches!(
        get(v.to_string().as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
    for body in ["null", "[]", "{", "{\"frames\":[]}"] {
        assert!(matches!(
            get(body.as_bytes()).await,
            Err(Error::InvalidResponse)
        ));
    }
}
#[tokio::test]
async fn limits_status_and_content() {
    for count in [256, 257] {
        let mut v = page();
        v["frames"] = Value::Array(vec![frame(); count]);
        let result = get(v.to_string().as_bytes()).await;
        if count == 256 {
            assert_eq!(result.unwrap().frames().len(), 256);
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
    let mut body = page().to_string().into_bytes();
    body.resize(65_536, b' ');
    assert!(get(&body).await.is_ok());
    body.push(b' ');
    assert!(matches!(get(&body).await, Err(Error::ResponseTooLarge)));
    for status in [301, 401, 403, 404, 409, 500] {
        let (p, t) = server(response(status, "", b"secret-response")).await;
        let e = p
            .get_process_logs("id-secret", ProcessLogOptions::default())
            .await
            .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        assert!(!format!("{e:?} {e}").contains("secret"));
        t.await.unwrap();
    }
    for header in [
        "",
        "Content-Type: text/event-stream\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
    ] {
        let (p, t) = server(response(200, header, page().to_string().as_bytes())).await;
        assert!(matches!(
            p.get_process_logs("id", ProcessLogOptions::default()).await,
            Err(Error::InvalidResponse)
        ));
        t.await.unwrap();
    }
}

#[tokio::test]
async fn timeout_disconnect_and_actual_cancellation() {
    for body_started in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(format!("http://{}", l.local_addr().unwrap()));
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0; 2048];
            assert!(s.read(&mut b).await.unwrap() > 0);
            if body_started {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{").await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        assert!(matches!(
            p.get_process_logs_inner(
                "id",
                ProcessLogOptions::default(),
                Duration::from_millis(40)
            )
            .await,
            Err(Error::Timeout)
        ));
        task.await.unwrap();
    }
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!("http://{}", l.local_addr().unwrap()));
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut b = [0; 2048];
        assert!(s.read(&mut b).await.unwrap() > 0);
        seen_tx.send(()).unwrap();
        s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
        )
        .await
        .unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(1), s.read(&mut b))
            .await
            .unwrap();
        assert!(
            matches!(closed, Ok(0))
                || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
        );
        assert!(tokio::time::timeout(Duration::from_millis(100), l.accept())
            .await
            .is_err());
    });
    let handle =
        tokio::spawn(async move { p.get_process_logs("id", ProcessLogOptions::default()).await });
    seen_rx.await.unwrap();
    handle.abort();
    assert!(handle.await.unwrap_err().is_cancelled());
    task.await.unwrap();
    let (p, t) = server(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"
            .to_vec(),
    )
    .await;
    assert!(matches!(
        p.get_process_logs("id", ProcessLogOptions::default()).await,
        Err(Error::Transport)
    ));
    t.await.unwrap();
}
#[tokio::test]
async fn streaming_cap_and_json_regressions() {
    for extra in [0, 1] {
        let mut body = page().to_string().into_bytes();
        body.resize(65_536 + extra, b' ');
        let mut reply=b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in body.chunks(17000) {
            reply.extend_from_slice(format!("{:X}\r\n", chunk.len()).as_bytes());
            reply.extend_from_slice(chunk);
            reply.extend_from_slice(b"\r\n");
        }
        reply.extend_from_slice(b"0\r\n\r\n");
        let (p, t) = server(reply).await;
        let result = p.get_process_logs("id", ProcessLogOptions::default()).await;
        if extra == 0 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        t.await.unwrap();
    }
    let mut v = page();
    v["frames"] = json!([frame()]);
    let valid = v.to_string();
    let duplicate = valid.replace(
        "\"channel\":\"channel-secret\"",
        "\"channel\":\"channel-secret\",\"channel\":\"other\"",
    );
    assert!(matches!(
        get(duplicate.as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
    let mut deep = valid.clone();
    deep.pop();
    deep.push_str(",\"unknown\":");
    deep.push_str(&"[".repeat(130));
    deep.push_str("null");
    deep.push_str(&"]".repeat(130));
    deep.push('}');
    assert!(matches!(
        get(deep.as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
    let mut invalid = valid.into_bytes();
    invalid.insert(1, 255);
    assert!(matches!(get(&invalid).await, Err(Error::InvalidResponse)));
}

async fn request_full(s: &mut tokio::net::TcpStream) -> String {
    let mut buf = [0; 2048];
    let mut data = Vec::new();
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|x| x == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..i]).unwrap();
            let len = h
                .lines()
                .find_map(|x| {
                    let (k, v) = x.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= i + 4 + len {
                return String::from_utf8(data).unwrap();
            }
        }
    }
}
fn json_wire(v: &Value) -> Vec<u8> {
    response(
        200,
        "Content-Type: application/json\r\n",
        v.to_string().as_bytes(),
    )
}
#[tokio::test]
async fn full_preparation_start_wait_then_log_no_implicit_calls() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let platform_url = format!("http://{}", platform.local_addr().unwrap());
    let toolbox_url = format!("http://{}/private", toolbox.local_addr().unwrap());
    let detail = json!({"id":"sandbox","name":"name","status":"running","class":"class","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":toolbox_url});
    let token = json!({"access_token":"bearer-secret","token_type":"Bearer","expires_at":"2030-02-28T12:34:56Z","operations":["toolbox:exec"],"ports":[]});
    let platform_task = tokio::spawn(async move {
        let mut reqs = Vec::new();
        for body in [detail, token] {
            let (mut s, _) = platform.accept().await.unwrap();
            reqs.push(request_full(&mut s).await);
            s.write_all(&json_wire(&body)).await.unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(150), platform.accept())
                .await
                .is_err()
        );
        reqs
    });
    let toolbox_task = tokio::spawn(async move {
        let dto = json!({"id":"process","kind":"exec","cwd":"secret-cwd","stdin":"closed","keepLogs":"on_exit_ttl","state":"terminal","createdAt":"2030-02-28T12:34:56Z","truncatedHead":false,"exitCode":0});
        let mut reqs = Vec::new();
        for body in [dto.clone(), dto, page()] {
            let (mut s, _) = toolbox.accept().await.unwrap();
            reqs.push(request_full(&mut s).await);
            s.write_all(&json_wire(&body)).await.unwrap();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(150), toolbox.accept())
                .await
                .is_err()
        );
        reqs
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let p = client.prepare_toolbox("sandbox").await.unwrap();
    let started = p
        .request_process_start(ProcessCommand::Shell("secret-command".into()))
        .await
        .unwrap();
    let status = p
        .wait_process_completion(started.process_id(), WaitProcessOptions::default())
        .await
        .unwrap();
    assert_eq!(status.state(), ProcessStartState::Terminal);
    let logs = p
        .get_process_logs(started.process_id(), ProcessLogOptions::default())
        .await
        .unwrap();
    assert!(logs.frames().is_empty());
    let a = platform_task.await.unwrap();
    let b = toolbox_task.await.unwrap();
    assert!(a[0].starts_with("GET /sandboxes/sandbox "));
    assert!(a[1].starts_with("POST /sandboxes/sandbox/access-token "));
    for r in &a {
        assert!(r
            .to_ascii_lowercase()
            .contains("authorization: bearer platform-secret"));
        assert!(!r.contains("bearer-secret"));
    }
    assert!(b[0].starts_with("POST /private/sandbox/processes "));
    assert!(b[1].starts_with("GET /private/sandbox/processes/process "));
    assert!(
        b[2].starts_with("GET /private/sandbox/processes/process/logs?encoding=base64&limit=128 ")
    );
    for r in &b {
        assert!(r
            .to_ascii_lowercase()
            .contains("authorization: bearer bearer-secret"));
        assert!(!r.contains("platform-secret"));
    }
}
#[tokio::test]
async fn redirect_never_followed_and_distinct_bearers_isolated() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("http://{}/stolen", target.local_addr().unwrap());
    let (p, t) = server(response(
        302,
        &format!("Location: {location}\r\n"),
        b"secret",
    ))
    .await;
    assert!(matches!(
        p.get_process_logs("id", ProcessLogOptions::default()).await,
        Err(Error::HttpStatus { status: 302 })
    ));
    t.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), target.accept())
            .await
            .is_err()
    );
    let (mut a, ta) = server(json_wire(&page())).await;
    let (mut b, tb) = server(json_wire(&page())).await;
    a.token = "first-token".into();
    b.token = "second-token".into();
    a.get_process_logs("first", ProcessLogOptions::default())
        .await
        .unwrap();
    b.get_process_logs("second", ProcessLogOptions::default())
        .await
        .unwrap();
    let ra = ta.await.unwrap();
    let rb = tb.await.unwrap();
    assert!(ra.contains("Bearer first-token") && !ra.contains("second-token"));
    assert!(rb.contains("Bearer second-token") && !rb.contains("first-token"));
}
#[tokio::test]
async fn status_errors_do_not_read_body_or_retry() {
    for status in [301, 401, 403, 404, 409, 500] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(format!("http://{}", l.local_addr().unwrap()));
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let r = request_full(&mut s).await;
            assert!(r.starts_with("GET /processes/"));
            s.write_all(
                format!("HTTP/1.1 {status} X\r\nContent-Length: 99999999\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(150), l.accept())
                .await
                .is_err());
        });
        let result = tokio::time::timeout(
            Duration::from_millis(100),
            p.get_process_logs(
                "id-secret",
                ProcessLogOptions {
                    cursor: Some("cursor-secret".into()),
                    limit: 1,
                },
            ),
        )
        .await
        .unwrap();
        let err = result.unwrap_err();
        assert_eq!(err, Error::HttpStatus { status });
        assert!(!format!("{err:?} {err}").contains("secret"));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn projection_combinations_unknowns_and_redaction() {
    for trunc in [false, true] {
        for eof in [false, true] {
            for first in [
                None,
                Some(Value::Null),
                Some(json!("")),
                Some(json!("secret-first")),
            ] {
                let mut v = page();
                v["truncatedHead"] = json!(trunc);
                v["eof"] = json!(eof);
                v["id"] = json!("different-id-is-ignored");
                v["unknown"] = json!({"escaped":"payload-secret\n\"quote"});
                v["frames"] = json!([
                    {"cursor":"","channel":"stdout","timestamp":0,"data":"AA==","ignored":true},
                    {"cursor":"second-secret","channel":"stderr","timestamp":1,"data":"/w=="},
                    {"cursor":"third-secret","channel":"pty","timestamp":-1,"data":"4g=="},
                    {"cursor":"fourth-secret","channel":"channel-secret","timestamp":0,"data":"gqw="}
                ]);
                if let Some(x) = first.clone() {
                    v["firstAvailableCursor"] = x;
                }
                let r = get(v.to_string().as_bytes()).await.unwrap();
                assert_eq!(r.truncated_head(), trunc);
                assert_eq!(r.eof(), eof);
                let expected = match first {
                    Some(Value::String(s)) => Some(s),
                    _ => None,
                };
                assert_eq!(r.first_available_cursor(), expected.as_deref());
                assert_eq!(
                    r.frames().iter().map(|f| f.data()).collect::<Vec<_>>(),
                    vec![&[0][..], &[255][..], &[226][..], &[130, 172][..]]
                );
                assert_eq!(r.frames()[0].cursor(), "");
                assert_eq!(r.frames()[2].channel(), "pty");
                for d in [format!("{r:?}"), format!("{:?}", r.frames())] {
                    for secret in [
                        "different-id-is-ignored",
                        "payload-secret",
                        "channel-secret",
                        "second-secret",
                        "secret-first",
                    ] {
                        assert!(!d.contains(secret));
                    }
                }
            }
        }
    }
    for value in [json!(0), json!(true), json!([]), json!({})] {
        let mut v = page();
        v["firstAvailableCursor"] = value;
        assert!(matches!(
            get(v.to_string().as_bytes()).await,
            Err(Error::InvalidResponse)
        ));
    }
    let mut v = page();
    v["frames"] = json!([null]);
    assert!(matches!(
        get(v.to_string().as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
    let mut raw = page().to_string().into_bytes();
    raw.insert(1, 0xff);
    assert!(matches!(get(&raw).await, Err(Error::InvalidResponse)));
    let malformed=br#"{"frames":[],"nextCursor":"", "truncatedHead":false,"eof":false,"unknown":"secret\n\"oops"#;
    let e = get(malformed).await.unwrap_err();
    assert!(!format!("{e:?} {e}").contains("secret"));
}
#[tokio::test]
async fn aggregate_limit_misleading_length_and_huge_declared_length() {
    for extra in [0, 1] {
        let mut body = page().to_string().into_bytes();
        body.resize(65_536 + extra, b' ');
        let mut wire=b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 7\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in body.chunks(16000) {
            wire.extend_from_slice(format!("{:X}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let (p, t) = server(wire).await;
        let r = p.get_process_logs("id", ProcessLogOptions::default()).await;
        if extra == 0 {
            assert!(r.is_ok(), "{r:?}");
        } else {
            assert!(matches!(r, Err(Error::ResponseTooLarge)), "{r:?}");
        }
        t.await.unwrap();
    }
    let (p,t)=server(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n{".to_vec()).await;
    assert!(matches!(
        p.get_process_logs("id", ProcessLogOptions::default()).await,
        Err(Error::Transport)
    ));
    t.await.unwrap();
}
#[tokio::test]
async fn invalid_options_cause_no_socket_activity() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!("http://{}", l.local_addr().unwrap()));
    assert!(matches!(
        p.get_process_logs(
            ".",
            ProcessLogOptions {
                cursor: Some("x".repeat(4097)),
                limit: 0
            }
        )
        .await,
        Err(Error::InvalidProcessId)
    ));
    assert!(matches!(
        p.get_process_logs(
            "id",
            ProcessLogOptions {
                cursor: Some("x".repeat(4097)),
                limit: 1
            }
        )
        .await,
        Err(Error::InvalidLogOptions)
    ));
    assert!(tokio::time::timeout(Duration::from_millis(100), l.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn otherwise_valid_strict_nested_and_content_encoding_cases() {
    let mut v = page();
    v["frames"] = json!([frame()]);
    let s = v.to_string();
    for extra in [
        ",\"unknown\":{\"nested\":{\"x\":1,\"x\":2}}",
        ",\"unknown\":-1e9999",
        ",\"unknown\":01",
    ] {
        let mut wire = s.clone();
        wire.pop();
        wire.push_str(extra);
        wire.push('}');
        assert!(matches!(
            get(wire.as_bytes()).await,
            Err(Error::InvalidResponse)
        ));
    }
    for typ in ["text/event-stream", "text/json", "application/jsonp"] {
        let (p, t) = server(response(
            200,
            &format!("Content-Type: {typ}\r\n"),
            s.as_bytes(),
        ))
        .await;
        assert!(matches!(
            p.get_process_logs("id", ProcessLogOptions::default()).await,
            Err(Error::InvalidResponse)
        ));
        t.await.unwrap();
    }
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(s.as_bytes()).unwrap();
    let compressed = encoder.finish().unwrap();
    let (p, t) = server(response(
        200,
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        &compressed,
    ))
    .await;
    assert!(matches!(
        p.get_process_logs("id", ProcessLogOptions::default()).await,
        Err(Error::InvalidResponse)
    ));
    t.await.unwrap();
}
