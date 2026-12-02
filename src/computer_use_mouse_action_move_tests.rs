use super::*;
use crate::{DaytonaClient, DaytonaConfig, PreparedToolbox};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(75);
const TOKEN: &str = "move-desktop-token-secret";
const PREFIX: &str = "move-endpoint-secret";
const BODY_SECRET: &str = "move-response-secret";
const KEY1: &str = "move-platform-key-one";
const KEY2: &str = "move-platform-key-two";
const TOKEN1: &str = "move-desktop-token-one";
const TOKEN2: &str = "move-desktop-token-two";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "synthetic-expiry".into(),
        },
    }
}

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&chunk[..n]);
        assert!(data.len() < 65_536);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..end]).unwrap();
            let len = header(headers, "content-length").map_or(0, |s| s.parse::<usize>().unwrap());
            if data.len() >= end + 4 + len {
                assert_eq!(data.len(), end + 4 + len);
                return data;
            }
        }
    }
}

fn assert_request(data: &[u8], path: &str, token: &str, x: i64, y: i64, forbidden: &[&str]) {
    let text = std::str::from_utf8(data).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        head.lines().next(),
        Some(format!("POST {path} HTTP/1.1").as_str())
    );
    assert_eq!(body, format!("{{\"x\":{x},\"y\":{y}}}"));
    assert_eq!(
        header(head, "authorization"),
        Some(format!("Bearer {token}").as_str())
    );
    assert_eq!(header(head, "content-type"), Some("application/json"));
    assert_eq!(header(head, "accept"), Some("application/json"));
    assert_eq!(header(head, "accept-encoding"), Some("identity"));
    assert_eq!(header(head, "x-daytona-source"), Some("sdk-rust"));
    assert_eq!(
        header(head, "x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        header(head, "user-agent"),
        Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(
        header(head, "content-length"),
        Some(body.len().to_string().as_str())
    );
    assert_eq!(header(head, "transfer-encoding"), None);
    for secret in forbidden {
        assert!(!text.contains(secret));
    }
}

fn response(body: &[u8]) -> Vec<u8> {
    let mut wire = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    wire.extend_from_slice(body);
    wire
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected follow-up"
    );
}

fn redacted(error: &Error, endpoint: &str) {
    for rendered in [format!("{error:?}"), error.to_string()] {
        for secret in [
            TOKEN,
            TOKEN1,
            TOKEN2,
            KEY1,
            KEY2,
            endpoint,
            PREFIX,
            BODY_SECRET,
            "1876543210",
            "1765432109",
        ] {
            assert!(!rendered.contains(secret), "sensitive diagnostic");
        }
    }
}

async fn exchange_wire(wire: Vec<u8>) -> Result<ComputerUseMousePosition, Error> {
    let (listener, base) = listener().await;
    let endpoint = format!("{base}/{PREFIX}");
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let data = request(&mut stream).await;
        assert_request(
            &data,
            &format!("/{PREFIX}/computeruse/mouse/move"),
            TOKEN,
            1876543210,
            -1765432109,
            &[KEY1, KEY2, TOKEN1, TOKEN2],
        );
        let _ = stream.write_all(&wire).await;
        drop(stream);
        quiet(&listener).await;
    });
    let result = timeout(
        WATCH,
        prepared(endpoint.clone()).move_mouse(1876543210, -1765432109),
    )
    .await
    .unwrap();
    if let Err(error) = &result {
        redacted(error, &endpoint);
    }
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

async fn exchange(body: &str) -> Result<ComputerUseMousePosition, Error> {
    exchange_wire(response(body.as_bytes())).await
}

#[tokio::test]
async fn independent_preparations_send_only_their_desktop_tokens_and_exact_requests() {
    let (platform, platform_url) = listener().await;
    let (one, url1) = listener().await;
    let (two, url2) = listener().await;
    let urls = [format!("{url1}/one"), format!("{url2}/two")];
    let (release, mut released) = watch::channel(false);
    let platform_task = tokio::spawn(async move {
        for (index, url) in urls.iter().enumerate() {
            let (id, key, token) = if index == 0 {
                ("id-one", KEY1, TOKEN1)
            } else {
                ("id-two", KEY2, TOKEN2)
            };
            for step in 0..2 {
                let (mut stream, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                let data = request(&mut stream).await;
                let text = std::str::from_utf8(&data).unwrap();
                assert_eq!(
                    header(text, "authorization"),
                    Some(format!("Bearer {key}").as_str())
                );
                let value = if step == 0 {
                    assert!(text.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                    serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                } else {
                    assert!(text
                        .starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1\r\n")));
                    assert!(text.ends_with(r#"{"operations":["desktop"],"ports":[]}"#));
                    serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                };
                stream
                    .write_all(&response(value.to_string().as_bytes()))
                    .await
                    .unwrap();
            }
        }
        if !*released.borrow() {
            timeout(WATCH, released.changed()).await.unwrap().unwrap();
        }
        quiet(&platform).await;
    });
    let client = |key: &str| {
        DaytonaClient::new(DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(platform_url.clone()),
        })
        .unwrap()
    };
    let a = timeout(WATCH, client(KEY1).prepare_computer_use("id-one"))
        .await
        .unwrap()
        .unwrap();
    let b = timeout(WATCH, client(KEY2).prepare_computer_use("id-two"))
        .await
        .unwrap()
        .unwrap();
    let serve = |listener: TcpListener,
                 path: &'static str,
                 token: &'static str,
                 other: &'static str,
                 x: i64,
                 y: i64| {
        tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let data = request(&mut stream).await;
            assert_request(&data, path, token, x, y, &[KEY1, KEY2, other]);
            stream
                .write_all(&response(br#"{"x":-12,"y":34}"#))
                .await
                .unwrap();
            quiet(&listener).await;
        })
    };
    let one_task = serve(
        one,
        "/one/id-one/computeruse/mouse/move",
        TOKEN1,
        TOKEN2,
        i64::MIN,
        i64::MAX,
    );
    let two_task = serve(
        two,
        "/two/id-two/computeruse/mouse/move",
        TOKEN2,
        TOKEN1,
        0,
        -42,
    );
    let point = timeout(WATCH, a.move_mouse(i64::MIN, i64::MAX))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((point.x(), point.y()), (-12, 34));
    let point = timeout(WATCH, b.move_mouse(0, -42)).await.unwrap().unwrap();
    assert_eq!((point.x(), point.y()), (-12, 34));
    release.send(true).unwrap();
    timeout(WATCH, one_task).await.unwrap().unwrap();
    timeout(WATCH, two_task).await.unwrap().unwrap();
    timeout(WATCH, platform_task).await.unwrap().unwrap();
}

#[tokio::test]
async fn position_projection_strictly_validates_complete_json() {
    for (body, x, y) in [
        (r#"{"x":-2147483648,"y":2147483647}"#, i32::MIN, i32::MAX),
        (r#"{"x":2147483647,"y":-2147483648}"#, i32::MAX, i32::MIN),
        (r#"{"x":-0,"y":0}"#, 0, 0),
        (r#"{"x":0,"y":-0}"#, 0, 0),
        (
            r#"{"x":1876543210,"y":1765432109,"extra":{"nested":[-0,"move-response-secret"]}}"#,
            1876543210,
            1765432109,
        ),
    ] {
        let point = exchange(body).await.unwrap();
        assert_eq!((point.x(), point.y()), (x, y));
        let debug = format!("{point:?}");
        for secret in ["1876543210", "1765432109", BODY_SECRET, TOKEN, PREFIX] {
            assert!(!debug.contains(secret));
        }
    }
    for wire in [
        "null",
        "true",
        "false",
        "\"1\"",
        "[]",
        "{}",
        "1.0",
        "-0.0",
        "0e0",
        "1E+0",
        "2147483648",
        "-2147483649",
        "9223372036854775808",
    ] {
        for body in [
            format!(r#"{{"x":{wire},"y":0}}"#),
            format!(r#"{{"x":0,"y":{wire}}}"#),
        ] {
            assert_eq!(
                exchange(&body).await.unwrap_err(),
                Error::InvalidResponse,
                "{body}"
            );
        }
    }
    for body in [
        "null",
        "[]",
        "{}",
        r#"{"x":1}"#,
        r#"{"y":1}"#,
        r#"{"x":1,"x":2,"y":3}"#,
        r#"{"x":1,"y":2,"extra":{"a":1,"a":2}}"#,
        r#"{"x":1,"y":2,"extra":[1,]}"#,
        r#"{"x":1,"y":2} trailing"#,
        r#"{"x":1,"y":2} {}"#,
        r#"{"x":1,"y":2"#,
    ] {
        assert_eq!(
            exchange(body).await.unwrap_err(),
            Error::InvalidResponse,
            "{body}"
        );
    }
    let deep = format!(
        r#"{{"x":1,"y":2,"extra":{}{}}}"#,
        "[".repeat(150),
        "]".repeat(150)
    );
    assert_eq!(exchange(&deep).await.unwrap_err(), Error::InvalidResponse);
}

#[tokio::test]
async fn strict_content_type_and_encoding() {
    let body = br#"{"x":-12,"y":34}"#;
    for headers in [
        "Content-Type: application/json\r\n",
        "Content-Type: Application/vnd.example+JSON; p=\"a\\\"b\"\r\n",
        "Content-Type: application/json\r\nContent-Encoding: \tIdEnTiTy \t\r\n",
    ] {
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(body);
        let point = exchange_wire(wire).await.unwrap();
        assert_eq!((point.x(), point.y()), (-12, 34));
    }
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/+json\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: \r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        let mut wire = format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
        wire.extend_from_slice(body);
        assert_eq!(exchange_wire(wire).await.unwrap_err(), Error::InvalidResponse, "{headers:?}");
    }
}

#[tokio::test]
async fn status_first_including_401_and_redirect_without_replay() {
    for status in [401, 403, 404, 503] {
        let (listener, base) = listener().await;
        let endpoint = format!("{base}/{PREFIX}");
        let (release, held) = oneshot::channel::<bool>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let data = request(&mut stream).await;
            assert_request(
                &data,
                &format!("/{PREFIX}/computeruse/mouse/move"),
                TOKEN,
                1,
                -1,
                &[KEY1, KEY2],
            );
            stream.write_all(format!("HTTP/1.1 {status} Error\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 999999\r\n\r\n{BODY_SECRET}").as_bytes()).await.unwrap();
            assert!(timeout(WATCH, held).await.unwrap().unwrap());
            quiet(&listener).await;
        });
        let error = timeout(WATCH, prepared(endpoint.clone()).move_mouse(1, -1))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        redacted(&error, &endpoint);
        release.send(true).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
    let (source, base) = listener().await;
    let (target, target_url) = listener().await;
    let endpoint = format!("{base}/{PREFIX}");
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, source.accept()).await.unwrap().unwrap();
        let data = request(&mut stream).await;
        assert_request(
            &data,
            &format!("/{PREFIX}/computeruse/mouse/move"),
            TOKEN,
            1,
            -1,
            &[KEY1, KEY2],
        );
        stream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {target_url}/target\r\nContent-Type: invalid\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
        quiet(&source).await;
    });
    let error = timeout(WATCH, prepared(endpoint.clone()).move_mouse(1, -1))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 302 });
    redacted(&error, &endpoint);
    timeout(WATCH, server).await.unwrap().unwrap();
    quiet(&target).await;
}

#[tokio::test(flavor = "current_thread")]
async fn streamed_actual_body_limit_ignores_absent_and_misleading_lengths() {
    const BODY: &[u8] = br#"{"x":-12,"y":34}"#;
    for length in [65_536, 65_537] {
        for framing in [0, 1, 2] {
            let (listener, base) = listener().await;
            let endpoint = format!("{base}/{PREFIX}");
            let (seen_tx, seen_rx) = oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
            let (continue_tx, continue_rx) = oneshot::channel::<bool>();
            let server = tokio::spawn(async move {
                let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
                let data = request(&mut stream).await;
                assert_request(
                    &data,
                    &format!("/{PREFIX}/computeruse/mouse/move"),
                    TOKEN,
                    1,
                    -1,
                    &[KEY1, KEY2],
                );
                let framing_header = match framing {
                    0 => "",
                    1 => "Transfer-Encoding: chunked\r\n",
                    _ => "Transfer-Encoding: chunked\r\nContent-Length: 1\r\n",
                };
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{framing_header}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
                if framing != 0 {
                    stream
                        .write_all(format!("{:x}\r\n", BODY.len()).as_bytes())
                        .await
                        .unwrap();
                }
                stream.write_all(BODY).await.unwrap();
                if framing != 0 {
                    stream.write_all(b"\r\n").await.unwrap();
                }
                assert!(timeout(WATCH, continue_rx).await.unwrap().unwrap());
                let spaces = [b' '; 8192];
                let mut left = length - BODY.len();
                while left > 0 {
                    let count = left.min(spaces.len());
                    let mut chunk = Vec::new();
                    if framing != 0 {
                        chunk.extend_from_slice(format!("{count:x}\r\n").as_bytes());
                    }
                    chunk.extend_from_slice(&spaces[..count]);
                    if framing != 0 {
                        chunk.extend_from_slice(b"\r\n");
                    }
                    left -= count;
                    if framing != 0 && left == 0 {
                        chunk.extend_from_slice(b"0\r\n\r\n");
                    }
                    stream.write_all(&chunk).await.unwrap();
                }
                let _ = stream.shutdown().await;
                quiet(&listener).await;
            });
            let client = prepared(endpoint.clone());
            let mut call = Box::pin(client.move_mouse(1, -1));
            tokio::select! {
                result = &mut call => panic!("completed before first body chunk: {result:?}"),
                observed = timeout(WATCH, seen_rx) => observed.unwrap().unwrap(),
            }
            continue_tx.send(true).unwrap();
            let result = timeout(WATCH, &mut call).await.unwrap();
            if length == 65_536 {
                let point = result.unwrap();
                assert_eq!((point.x(), point.y()), (-12, 34));
            } else {
                let error = result.unwrap_err();
                assert_eq!(error, Error::ResponseTooLarge);
                redacted(&error, &endpoint);
            }
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn observed_chunk_then_timeout_or_drop_closes_peer_without_followup() {
    for cancel in [true, false] {
        let (listener, base) = listener().await;
        let endpoint = format!("{base}/{PREFIX}");
        let (seen_tx, seen_rx) = oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
        let (release, released) = oneshot::channel::<bool>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let data = request(&mut stream).await;
            assert_request(
                &data,
                &format!("/{PREFIX}/computeruse/mouse/move"),
                TOKEN,
                1,
                -1,
                &[KEY1, KEY2],
            );
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{BODY_SECRET}").as_bytes()).await.unwrap();
            let mut byte = [0; 1];
            tokio::select! {
                biased;
                accepted = listener.accept() => panic!("unexpected follow-up: {:?}", accepted.map(|(_, addr)| addr)),
                read = timeout(WATCH, stream.read(&mut byte)) => match read.unwrap() {
                    Ok(0) => {},
                    Err(error) if matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe) => {},
                    other => panic!("expected peer closure: {other:?}"),
                }
            }
            tokio::select! {
                biased;
                accepted = listener.accept() => panic!("unexpected follow-up: {:?}", accepted.map(|(_, addr)| addr)),
                done = timeout(WATCH, released) => assert!(done.unwrap().unwrap()),
            }
            quiet(&listener).await;
        });
        let client = prepared(endpoint.clone());
        let mut call = Box::pin(async {
            if cancel {
                client.move_mouse(1, -1).await
            } else {
                client
                    .move_mouse_with_timeout(1, -1, Duration::from_secs(2))
                    .await
            }
        });
        tokio::select! {
            result = &mut call => panic!("completed before observed body chunk: {result:?}"),
            observed = timeout(WATCH, seen_rx) => observed.unwrap().unwrap(),
        }
        if cancel {
            drop(call);
        } else {
            let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
            assert_eq!(error, Error::Timeout);
            redacted(&error, &endpoint);
            drop(call);
        }
        release.send(true).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn truncated_body_and_unreachable_endpoint_are_transport_errors() {
    let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{BODY_SECRET}").into_bytes();
    assert_eq!(exchange_wire(wire).await.unwrap_err(), Error::Transport);
    let (listener, base) = listener().await;
    let endpoint = format!("{base}/{PREFIX}");
    drop(listener);
    let error = timeout(WATCH, prepared(endpoint.clone()).move_mouse(1, -1))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::Transport);
    redacted(&error, &endpoint);
}

#[test]
fn position_negative_zero_does_not_change_other_parser_modes() {
    let input = br#"{"x":-0,"y":-0,"nested":{"x":-0,"y":-0},"other":-0}"#;
    let ordinary = JsonParser::parse(input).unwrap();
    let position = JsonParser::parse_computer_use_mouse_position(input).unwrap();
    assert_eq!(position["x"].as_i64(), Some(0));
    assert_eq!(position["y"].as_i64(), Some(0));
    assert_eq!(position["nested"], ordinary["nested"]);
    assert_eq!(position["other"], ordinary["other"]);
    assert_eq!(
        JsonParser::parse_computer_use_screenshot(input).unwrap(),
        ordinary
    );
    for number in ["-0.0", "-0e0"] {
        let input = format!(r#"{{"x":{number},"y":0}}"#);
        let value = JsonParser::parse_computer_use_mouse_position(input.as_bytes()).unwrap();
        assert!(value["x"].as_i64().is_none());
    }
}
