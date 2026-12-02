use crate::{DaytonaClient, DaytonaConfig, Error, PreviewEndpointListOptions, PreviewEndpointPage};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Duration},
};

const KEY: &str = "synthetic-platform-key";
const ID: &str = "id-secret /?#雪";
const CURSOR: &str = "cursor-secret /?雪";
const URL: &str = "http://127.0.0.1:1/secret-preview-url";
const DATE: &str = "2024-02-29T12:34:56.123+05:30";

fn config(url: &str, key: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some(key.into()),
        api_url: Some(url.into()),
    }
}
async fn make_listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}
async fn read_request(socket: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = timeout(Duration::from_secs(2), socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if data.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(data).unwrap()
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}
async fn no_extra(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(40), listener.accept())
        .await
        .is_err());
}
async fn call(wire: Vec<u8>, cap: usize) -> Result<PreviewEndpointPage, Error> {
    let (listener, base) = make_listener().await;
    let server = tokio::spawn(async move {
        let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let request = read_request(&mut socket).await;
        assert!(request.starts_with("GET /sandboxes/id/ports HTTP/1.1\r\n"));
        socket.write_all(&wire).await.unwrap();
        no_extra(&listener).await;
    });
    let client = DaytonaClient::build(config(&base, KEY), Duration::from_secs(2), cap).unwrap();
    let result = timeout(
        Duration::from_secs(3),
        client.list_preview_endpoints("id", Default::default()),
    )
    .await
    .unwrap();
    server.await.unwrap();
    result
}
async fn body(body: &str) -> Result<PreviewEndpointPage, Error> {
    call(
        reply(200, "Content-Type: application/json\r\n", body.as_bytes()),
        1_000_000,
    )
    .await
}
fn item(port: i32) -> Value {
    json!({"port":port,"public":true,"url":URL,"created_at":DATE})
}

#[tokio::test]
async fn wire_validation_and_client_isolation() {
    let (listener, base) = make_listener().await;
    let (other, base2) = make_listener().await;
    let client = DaytonaClient::new(config(&format!("{base}/prefix///"), KEY)).unwrap();
    let second = DaytonaClient::new(config(&format!("{base2}/other"), "second-key")).unwrap();
    for n in [0, 201, u16::MAX] {
        assert_eq!(
            client
                .list_preview_endpoints(
                    ".",
                    PreviewEndpointListOptions {
                        cursor: Some(CURSOR.into()),
                        limit: Some(n)
                    }
                )
                .await
                .unwrap_err(),
            Error::InvalidListLimit
        );
    }
    for id in ["", " ", ".", ".."] {
        assert_eq!(
            client
                .list_preview_endpoints(id, Default::default())
                .await
                .unwrap_err(),
            Error::InvalidSandboxId
        );
    }
    no_extra(&listener).await;
    no_extra(&other).await;
    let server = tokio::spawn(async move {
        let mut captured = Vec::new();
        for _ in 0..4 {
            let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
            captured.push(read_request(&mut socket).await);
            socket
                .write_all(&reply(
                    200,
                    "Content-Type: application/json\r\n",
                    br#"{"ports":[]}"#,
                ))
                .await
                .unwrap();
        }
        no_extra(&listener).await;
        captured
    });
    for options in [
        PreviewEndpointListOptions::default(),
        PreviewEndpointListOptions {
            cursor: Some(String::new()),
            limit: None,
        },
        PreviewEndpointListOptions {
            cursor: Some(CURSOR.into()),
            limit: Some(1),
        },
        PreviewEndpointListOptions {
            cursor: None,
            limit: Some(200),
        },
    ] {
        client.list_preview_endpoints(ID, options).await.unwrap();
    }
    let reqs = server.await.unwrap();
    let prefix = "/prefix/sandboxes/id-secret%20%2F%3F%23%E9%9B%AA/ports";
    for (req, suffix) in reqs.iter().zip([
        "",
        "?cursor=",
        "?cursor=cursor-secret+%2F%3F%E9%9B%AA&limit=1",
        "?limit=200",
    ]) {
        assert!(
            req.starts_with(&format!("GET {prefix}{suffix} HTTP/1.1\r\n")),
            "{req}"
        );
        let lower = req.to_ascii_lowercase();
        for header in [
            format!("authorization: bearer {KEY}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(
                lower.contains(&header.to_ascii_lowercase()),
                "missing {header}"
            );
        }
        assert!(req.ends_with("\r\n\r\n"));
    }
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(Duration::from_secs(2), other.accept())
            .await
            .unwrap()
            .unwrap();
        let req = read_request(&mut s).await;
        assert!(req.starts_with("GET /other/sandboxes/x/ports HTTP/1.1\r\n"));
        assert!(req
            .to_ascii_lowercase()
            .contains("authorization: bearer second-key"));
        assert!(!req.contains(KEY));
        s.write_all(&reply(
            200,
            "Content-Type: application/json\r\n",
            br#"{"ports":[]}"#,
        ))
        .await
        .unwrap();
        no_extra(&other).await;
    });
    second
        .list_preview_endpoints("x", Default::default())
        .await
        .unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn projection_order_values_cursor_and_redaction() {
    let raw = format!(
        r#"{{"ports":[{{"port":-2147483648,"public":true,"url":"{URL}","created_at":"{DATE}","ignored":{{"port":-0}}}},{{"port":2147483647,"public":false,"url":"","created_at":"{DATE}"}},{{"port":-0,"public":true,"url":"{URL}","created_at":"{DATE}"}},{{"port":-0,"public":true,"url":"{URL}","created_at":"{DATE}"}}],"next_cursor":"","extra":true}}"#
    );
    let page = body(&raw).await.unwrap();
    let values = page.expose_items();
    assert_eq!(values.len(), 4);
    assert_eq!(
        values
            .iter()
            .map(|v| (v.port(), v.public()))
            .collect::<Vec<_>>(),
        vec![(i32::MIN, true), (i32::MAX, false), (0, true), (0, true)]
    );
    assert_eq!(values[0].expose_url(), URL);
    assert_eq!(values[1].expose_url(), "");
    assert_eq!(values[0].expose_created_at(), DATE);
    assert_eq!(page.expose_next_cursor(), Some(""));
    for text in [
        format!("{page:?}"),
        format!("{:?}", values[0]),
        format!(
            "{:?}",
            PreviewEndpointListOptions {
                cursor: Some(CURSOR.into()),
                limit: Some(200)
            }
        ),
    ] {
        for secret in [URL, DATE, CURSOR, "200", "2147483648"] {
            assert!(!text.contains(secret));
        }
    }
    let (items, cursor) = page.into_parts();
    assert_eq!(items.len(), 4);
    assert_eq!(cursor.as_deref(), Some(""));
    for raw in [
        r#"{"ports":[]}"#,
        r#"{"ports":[],"next_cursor":null}"#,
        r#"{"ports":[],"nextCursor":"ignored"}"#,
    ] {
        assert_eq!(body(raw).await.unwrap().expose_next_cursor(), None);
    }
}

#[tokio::test]
async fn strict_shapes_and_lexical_ports() {
    for raw in [
        "null",
        "[]",
        "{}",
        r#"{"ports":null}"#,
        r#"{"ports":{}}"#,
        r#"{"ports":[null]}"#,
        r#"{"ports":[],"next_cursor":1}"#,
        r#"{"ports":[],"ports":[]}"#,
        r#"{"ports":[]} trailing"#,
        r#"{"ports":[{"port":-0.0,"public":true,"url":"","created_at":"2024-01-01T00:00:00Z"}]}"#,
        r#"{"ports":[{"port":1e0,"public":true,"url":"","created_at":"2024-01-01T00:00:00Z"}]}"#,
        r#"{"ports":[{"port":1.0,"public":true,"url":"","created_at":"2024-01-01T00:00:00Z"}]}"#,
    ] {
        assert_eq!(
            body(raw).await.unwrap_err(),
            Error::InvalidResponse,
            "{raw}"
        );
    }
    for key in ["port", "public", "url", "created_at"] {
        let mut v = item(42);
        v.as_object_mut().unwrap().remove(key);
        assert_eq!(
            body(&json!({"ports":[v]}).to_string()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    for (key, value) in [
        ("port", json!(2147483648i64)),
        ("port", json!(-2147483649i64)),
        ("port", json!(true)),
        ("port", json!("1")),
        ("public", json!(1)),
        ("url", json!(null)),
        ("created_at", json!(1)),
        ("created_at", json!("2023-02-29T00:00:00Z")),
    ] {
        let mut v = item(42);
        v[key] = value;
        assert_eq!(
            body(&json!({"ports":[v]}).to_string()).await.unwrap_err(),
            Error::InvalidResponse,
            "{key}"
        );
    }
    let valid = vec![item(1); 200];
    assert_eq!(
        body(&json!({"ports":valid}).to_string())
            .await
            .unwrap()
            .expose_items()
            .len(),
        200
    );
    let mut invalid = vec![item(1); 200];
    invalid[0] = Value::Null;
    assert_eq!(
        body(&json!({"ports":invalid,"next_cursor":7}).to_string())
            .await
            .unwrap_err(),
        Error::InvalidResponse
    );
    let mut oversized = vec![item(1); 201];
    oversized[0] = Value::Null;
    assert_eq!(
        body(&json!({"ports":oversized,"next_cursor":7}).to_string())
            .await
            .unwrap_err(),
        Error::ResponseTooLarge
    );
}

#[tokio::test]
async fn actual_byte_caps_headers_and_status() {
    for (size, cap, expected) in [
        (65536, 100000, None),
        (65537, 100000, Some(Error::ResponseTooLarge)),
        (101, 100, Some(Error::ResponseTooLarge)),
        (100, 100, None),
    ] {
        let prefix = "{\"ports\":[],\"pad\":\"";
        let suffix = "\"}";
        let value = format!(
            "{prefix}{}{suffix}",
            "x".repeat(size - prefix.len() - suffix.len())
        );
        let result = body_with_cap(&value, cap).await;
        match expected {
            Some(e) => assert_eq!(result.unwrap_err(), e),
            None => assert!(result.is_ok()),
        }
    }
    for headers in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
    ] {
        assert_eq!(
            call(reply(200, headers, br#"{"ports":[]}"#), 100000)
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    assert_eq!(
        call(
            reply(
                302,
                "Location: http://127.0.0.1:1/never\r\n",
                b"secret-body"
            ),
            100000
        )
        .await
        .unwrap_err(),
        Error::HttpStatus { status: 302 }
    );
}
async fn body_with_cap(body: &str, cap: usize) -> Result<PreviewEndpointPage, Error> {
    call(
        reply(200, "Content-Type: application/json\r\n", body.as_bytes()),
        cap,
    )
    .await
}

#[tokio::test]
async fn status_first_stalled_body_and_cancellation_after_accept() {
    let (listener, base) = make_listener().await;
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 9999\r\n\r\n").await.unwrap();
        let _ = accepted_tx.send(());
        let mut byte = [0];
        let r = timeout(Duration::from_secs(2), s.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(r, Ok(0) | Err(_)));
        no_extra(&listener).await;
    });
    let client = DaytonaClient::new(config(&base, KEY)).unwrap();
    let err = timeout(
        Duration::from_secs(1),
        client.list_preview_endpoints(
            ID,
            PreviewEndpointListOptions {
                cursor: Some(CURSOR.into()),
                limit: None,
            },
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    accepted_rx.await.unwrap();
    assert_eq!(err, Error::HttpStatus { status: 409 });
    for secret in [ID, CURSOR, KEY, URL, DATE] {
        assert!(!format!("{err:?} {err}").contains(secret));
    }
    server.await.unwrap();

    let (listener, base) = make_listener().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        read_request(&mut s).await;
        tx.send(()).unwrap();
        let mut byte = [0];
        let r = timeout(Duration::from_secs(2), s.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(r, Ok(0) | Err(_)));
        no_extra(&listener).await;
    });
    let client = DaytonaClient::new(config(&base, KEY)).unwrap();
    let mut future = Box::pin(client.list_preview_endpoints(ID, Default::default()));
    timeout(Duration::from_secs(2), async {
        tokio::select! { _ = &mut future => panic!("unexpected completion"), r = rx => r.unwrap() }
    })
    .await
    .unwrap();
    drop(future);
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_after_observed_body_chunk() {
    let (listener, base) = make_listener().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(tx));
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        read_request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"por\r\n").await.unwrap();
        let mut byte = [0];
        let r = timeout(Duration::from_secs(2), s.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(r, Ok(0) | Err(_)));
        no_extra(&listener).await;
    });
    let client = DaytonaClient::new(config(&base, KEY)).unwrap();
    let mut future = Box::pin(client.list_preview_endpoints(ID, Default::default()));
    timeout(Duration::from_secs(2), async {
        tokio::select! { _ = &mut future => panic!("unexpected completion"), r = rx => r.unwrap() }
    })
    .await
    .unwrap();
    drop(future);
    server.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn streamed_cap_and_body_timeout_are_observed_and_private() {
    for (length, cap, expected) in [
        (65_536, 100_000, None),
        (65_537, 100_000, Some(Error::ResponseTooLarge)),
        (101, 100, Some(Error::ResponseTooLarge)),
    ] {
        let (listener, base) = make_listener().await;
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| *slot.borrow_mut() = Some(seen_tx));
        let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
            read_request(&mut socket).await;
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\n{\"por\r\n").await.unwrap();
            timeout(Duration::from_secs(2), continue_rx)
                .await
                .unwrap()
                .unwrap();
            let rest = format!("ts\":[],\"pad\":\"{}\"}}", "x".repeat(length - 5 - 16));
            assert_eq!(rest.len() + 5, length);
            let chunk = format!("{:x}\r\n{}\r\n0\r\n\r\n", rest.len(), rest);
            let _ = socket.write_all(chunk.as_bytes()).await;
            no_extra(&listener).await;
        });
        let client = DaytonaClient::build(config(&base, KEY), Duration::from_secs(2), cap).unwrap();
        let mut future = Box::pin(client.list_preview_endpoints(
            ID,
            PreviewEndpointListOptions {
                cursor: Some(CURSOR.into()),
                limit: None,
            },
        ));
        timeout(Duration::from_secs(2), async { tokio::select! { _ = &mut future => panic!("completed before first observed chunk"), r = seen_rx => r.unwrap() } }).await.unwrap();
        continue_tx.send(()).unwrap();
        let result = timeout(Duration::from_secs(2), &mut future).await.unwrap();
        match expected {
            None => assert!(result.is_ok()),
            Some(expected) => {
                let error = result.unwrap_err();
                assert_eq!(error, expected);
                for secret in [ID, CURSOR, KEY, URL, DATE, "pad"] {
                    assert!(!format!("{error:?} {error}").contains(secret));
                }
            }
        }
        server.await.unwrap();
    }
    let (listener, base) = make_listener().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(tx));
    let server = tokio::spawn(async move {
        let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        read_request(&mut socket).await;
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"por\r\n").await.unwrap();
        let mut b = [0];
        let result = timeout(Duration::from_secs(2), socket.read(&mut b))
            .await
            .unwrap();
        assert!(matches!(result, Ok(0) | Err(_)));
        no_extra(&listener).await;
    });
    let client =
        DaytonaClient::build(config(&base, KEY), Duration::from_millis(250), 100_000).unwrap();
    let mut future = Box::pin(client.list_preview_endpoints(ID, Default::default()));
    timeout(Duration::from_secs(2), async { tokio::select! { _ = &mut future => panic!("timed out before observing a chunk"), r = rx => r.unwrap() } }).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), future)
            .await
            .unwrap()
            .unwrap_err(),
        Error::Timeout
    );
    server.await.unwrap();
}

#[tokio::test]
async fn actual_errors_do_not_expose_sentinels() {
    let sentinels = [ID, CURSOR, KEY, URL, DATE, "private-body-sentinel"];
    let check = |error: &Error| {
        let rendered = format!("{error:?} {error}");
        for secret in sentinels {
            assert!(!rendered.contains(secret));
        }
    };
    let (listener, base) = make_listener().await;
    let client = DaytonaClient::new(config(&base, KEY)).unwrap();
    let error = client
        .list_preview_endpoints(
            ".",
            PreviewEndpointListOptions {
                cursor: Some(CURSOR.into()),
                limit: Some(0),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidListLimit);
    check(&error);
    no_extra(&listener).await;
    let task = tokio::spawn(async move {
        let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        read_request(&mut socket).await;
        socket
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                br#"{"ports":[{"url":"private-body-sentinel"}]}"#,
            ))
            .await
            .unwrap();
        no_extra(&listener).await;
    });
    let error = client
        .list_preview_endpoints(
            ID,
            PreviewEndpointListOptions {
                cursor: Some(CURSOR.into()),
                limit: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidResponse);
    check(&error);
    task.await.unwrap();

    let (listener, base) = make_listener().await;
    let task = tokio::spawn(async move {
        let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        read_request(&mut socket).await;
        drop(socket);
        no_extra(&listener).await;
    });
    let client = DaytonaClient::new(config(&base, KEY)).unwrap();
    let error = client
        .list_preview_endpoints(
            ID,
            PreviewEndpointListOptions {
                cursor: Some(CURSOR.into()),
                limit: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error, Error::Transport);
    check(&error);
    task.await.unwrap();
}

#[tokio::test]
async fn returned_url_is_opaque_and_never_contacted() {
    let (target, target_base) = make_listener().await;
    let (platform, base) = make_listener().await;
    let returned = format!("{target_base}/private-token");
    let response =
        json!({"ports":[{"port":-1,"public":false,"url":returned,"created_at":DATE}]}).to_string();
    let task = tokio::spawn(async move {
        let (mut socket, _) = timeout(Duration::from_secs(2), platform.accept())
            .await
            .unwrap()
            .unwrap();
        read_request(&mut socket).await;
        socket
            .write_all(&reply(
                200,
                "Content-Type: application/json\r\n",
                response.as_bytes(),
            ))
            .await
            .unwrap();
        no_extra(&platform).await;
    });
    let client = DaytonaClient::new(config(&base, KEY)).unwrap();
    let page = client
        .list_preview_endpoints(ID, Default::default())
        .await
        .unwrap();
    assert_eq!(page.expose_items()[0].expose_url(), returned);
    no_extra(&target).await;
    task.await.unwrap();
}
