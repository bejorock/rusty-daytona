use super::*;
use crate::PreparedToolbox;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const ENTRY: &str = r#"{"Running":true,"Priority":-2147483648,"AutoRestart":false,"Pid":2147483647,"Failed":false,"RestartAttempts":2147483647,"RestartBackoffMs":9007199254740991,"Status":"future-secret","extra":"discard"}"#;

fn decode(body: &str) -> Result<DesktopLifecycleResult, Error> {
    project_lifecycle(JsonParser::parse_computer_use_desktop_lifecycle(
        body.as_bytes(),
    )?)
}
fn envelope(status: &str) -> String {
    format!(r#"{{"message":"message-secret","status":{status}}}"#)
}

#[test]
fn exact_resolution_bodies() {
    assert_eq!(resolution_body(None), None);
    for (value, expected) in [
        (
            DesktopResolution::R1024x768,
            r#"{"resolution":{"width":1024,"height":768}}"#,
        ),
        (
            DesktopResolution::R1280x720,
            r#"{"resolution":{"width":1280,"height":720}}"#,
        ),
        (
            DesktopResolution::R1920x1080,
            r#"{"resolution":{"width":1920,"height":1080}}"#,
        ),
    ] {
        assert_eq!(resolution_body(Some(value)).unwrap(), expected.as_bytes());
    }
}

#[test]
fn projection_is_exact_sorted_and_redacted() {
    let body = format!(
        r#"{{"extra":{{"Pid":1.5}},"message":"message-secret","status":{{"z":{ENTRY},"a":{ENTRY}}}}}"#
    );
    let result = decode(&body).unwrap();
    assert_eq!(result.expose_message(), "message-secret");
    let map = result.status().expose_items();
    assert_eq!(
        map.keys().map(String::as_str).collect::<Vec<_>>(),
        ["a", "z"]
    );
    let item = &map["a"];
    assert!(item.running());
    assert_eq!(item.priority(), i32::MIN);
    assert!(!item.auto_restart());
    assert_eq!(item.pid(), Some(i32::MAX));
    assert!(!item.failed());
    assert_eq!(item.restart_attempts(), i32::MAX as u32);
    assert_eq!(item.restart_backoff_ms(), 9_007_199_254_740_991);
    assert_eq!(item.expose_status(), "future-secret");
    let debug = format!("{result:?}");
    for secret in ["message-secret", "future-secret", "discard", "status", " a"] {
        assert!(!debug.contains(secret));
    }
    assert!(decode(&envelope("{}"))
        .unwrap()
        .status()
        .expose_items()
        .is_empty());
}

#[test]
fn envelope_and_numeric_path_are_strict() {
    for input in [
        "[]",
        "{}",
        r#"{"message":null,"status":{}}"#,
        r#"{"message":"x","status":null}"#,
        r#"{"message":"x","status":[]}"#,
        r#"{"message":"x","status":{"x":null}}"#,
        r#"{"message":"x","status":{},"status":{}}"#,
        r#"{"message":"x","status":{}} trailing"#,
    ] {
        assert_eq!(decode(input).unwrap_err(), Error::InvalidResponse);
    }
    for (key, original) in [
        ("Priority", "-2147483648"),
        ("Pid", "2147483647"),
        ("RestartAttempts", "2147483647"),
        ("RestartBackoffMs", "9007199254740991"),
    ] {
        let old = format!("\"{key}\":{original}");
        let replace = |token: &str| {
            envelope(&format!(
                "{{\"entry\":{}}}",
                ENTRY.replace(&old, &format!("\"{key}\":{token}"))
            ))
        };
        assert!(decode(&replace("-0")).is_ok());
        for token in ["1.0", "1e0", "1e400", "9223372036854775808"] {
            assert_eq!(
                decode(&replace(token)).unwrap_err(),
                Error::InvalidResponse,
                "{key}: {token}"
            );
        }
    }
    // The same tokens in unrelated fields must retain normal JSON semantics.
    for extra in [
        r#""extra":{"Priority":1.5}"#,
        r#""extra":{"status":{"x":{"Pid":1.5}}}"#,
    ] {
        let input = format!(r#"{{"message":"x","status":{{"x":{ENTRY}}},{extra}}}"#);
        assert!(decode(&input).is_ok());
    }
    let nested = ENTRY.replace(
        r#""extra":"discard""#,
        r#""extra":{"Pid":1.5,"Priority":1e0}"#,
    );
    assert!(decode(&envelope(&format!("{{\"x\":{nested}}}"))).is_ok());
    // Out-of-range numbers in unrelated values are still rejected by strict parser.
    assert_eq!(
        decode(r#"{"message":"x","status":{},"extra":{"Pid":1e400}}"#).unwrap_err(),
        Error::InvalidResponse
    );
}

#[test]
fn entry_fields_and_bounds() {
    for (key, value) in [
        ("Running", "true"),
        ("Priority", "-2147483648"),
        ("AutoRestart", "false"),
        ("Failed", "false"),
        ("RestartAttempts", "2147483647"),
        ("RestartBackoffMs", "9007199254740991"),
        ("Status", "\"future-secret\""),
    ] {
        let field = format!("\"{key}\":{value}");
        for replacement in [
            format!("\"wrong{key}\":{value}"),
            format!("\"{key}\":null"),
            format!("\"{key}\":[]"),
        ] {
            let entry = ENTRY.replace(&field, &replacement);
            assert_eq!(
                decode(&envelope(&format!("{{\"x\":{entry}}}"))).unwrap_err(),
                Error::InvalidResponse
            );
        }
    }
    for (key, original, bad) in [
        ("Priority", "-2147483648", "-2147483649"),
        ("Priority", "-2147483648", "2147483648"),
        ("Pid", "2147483647", "2147483648"),
        ("RestartAttempts", "2147483647", "-1"),
        ("RestartAttempts", "2147483647", "2147483648"),
        ("RestartBackoffMs", "9007199254740991", "-1"),
        ("RestartBackoffMs", "9007199254740991", "9007199254740992"),
    ] {
        let entry = ENTRY.replace(
            &format!("\"{key}\":{original}"),
            &format!("\"{key}\":{bad}"),
        );
        assert_eq!(
            decode(&envelope(&format!("{{\"x\":{entry}}}"))).unwrap_err(),
            Error::InvalidResponse
        );
    }
    for entry in [
        ENTRY.replace(r#""Pid":2147483647,"#, ""),
        ENTRY.replace(r#""Pid":2147483647"#, r#""Pid":null"#),
    ] {
        let result = decode(&envelope(&format!("{{\"x\":{entry}}}"))).unwrap();
        assert_eq!(result.status().expose_items()["x"].pid(), None);
    }
    // Array-contained lookalikes are not status entries and are parsed normally.
    assert_eq!(
        decode(&envelope(r#"{"x":[{"Pid":1e400}]}"#)).unwrap_err(),
        Error::InvalidResponse
    );
}

#[test]
fn count_precedes_entry_validation_but_not_json_grammar() {
    let map = |n: usize, first: &str| {
        format!(
            "{{{}}}",
            (0..n)
                .map(|i| format!("\"{i}\":{}", if i == 0 { first } else { ENTRY }))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    assert_eq!(
        decode(&envelope(&map(256, ENTRY)))
            .unwrap()
            .status()
            .expose_items()
            .len(),
        256
    );
    assert_eq!(
        decode(&envelope(&map(257, "null"))).unwrap_err(),
        Error::ResponseTooLarge
    );
    let bad = ENTRY.replace("2147483647", "1e400");
    assert_eq!(
        decode(&envelope(&map(257, &bad))).unwrap_err(),
        Error::ResponseTooLarge
    );
    assert_eq!(
        decode(&envelope(&map(256, &bad))).unwrap_err(),
        Error::InvalidResponse
    );
    assert_eq!(
        decode(&envelope(&map(257, r#"{"Pid":01}"#))).unwrap_err(),
        Error::InvalidResponse
    );
}

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: "desktop-secret".into(),
            expires_at: "expiry".into(),
        },
    }
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, endpoint)
}
async fn request(s: &mut TcpStream) {
    let mut bytes = Vec::new();
    loop {
        let mut buf = [0; 1024];
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.ends_with(b"\r\n\r\n") {
            break;
        }
        assert!(bytes.len() < 16384);
    }
    let request = String::from_utf8(bytes).unwrap();
    assert!(request.starts_with("POST /prefix/computeruse/stop HTTP/1.1\r\n"));
    let lower = request.to_ascii_lowercase();
    for header in [
        "authorization: bearer desktop-secret",
        "accept: application/json",
        "accept-encoding: identity",
        "x-daytona-source: sdk-rust",
    ] {
        assert!(lower.lines().any(|line| line == header));
    }
    assert!(!lower.contains("content-type:"));
}
async fn quiet(l: &TcpListener) {
    assert!(timeout(Duration::from_millis(50), l.accept())
        .await
        .is_err());
}
async fn exchange(response: Vec<u8>) -> Result<DesktopLifecycleResult, Error> {
    let (l, endpoint) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        let _ = s.write_all(&response).await;
        quiet(&l).await;
    });
    let result = timeout(WATCH, prepared(endpoint).stop_desktop())
        .await
        .unwrap();
    timeout(WATCH, task).await.unwrap().unwrap();
    result
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}

#[tokio::test]
async fn transport_status_headers_and_malformed_responses() {
    let good = br#"{"message":"ok","status":{}}"#;
    for status in [302, 401, 403, 409] {
        assert_eq!(
            exchange(response(status, "Content-Type: invalid\r\n", b"sensitive"))
                .await
                .unwrap_err(),
            Error::HttpStatus { status }
        );
    }
    for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: text/plain\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
        assert_eq!(exchange(response(200, headers, good)).await.unwrap_err(), Error::InvalidResponse);
    }
    for body in [
        b"\xff".as_slice(),
        br#"{"message":"x","message":"y","status":{}}"#.as_slice(),
        b"{".as_slice(),
    ] {
        let error = exchange(response(200, "Content-Type: application/json\r\n", body))
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidResponse);
        assert!(!format!("{error:?} {error}").contains("desktop-secret"));
    }
    assert!(exchange(response(
        200,
        "Content-Type: application/json\r\nContent-Encoding: identity\r\n",
        good
    ))
    .await
    .is_ok());
}

#[tokio::test]
async fn actual_chunked_body_limit_and_bad_framing_are_distinct() {
    let base = br#"{"message":"ok","status":{}}"#;
    for size in [65_536, 65_537] {
        let mut body = base.to_vec();
        body.resize(size, b' ');
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for chunk in body.chunks(4096) {
            response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            response.extend_from_slice(chunk);
            response.extend_from_slice(b"\r\n");
        }
        response.extend_from_slice(b"0\r\n\r\n");
        let result = exchange(response).await;
        if size == 65_536 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
    let mut mismatch = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n".to_vec();
    mismatch.extend_from_slice(base);
    assert_eq!(exchange(mismatch).await.unwrap_err(), Error::Transport);
}

#[tokio::test(flavor = "current_thread")]
async fn deadline_and_public_cancellation_after_body_progress() {
    for cancel in [true, false] {
        let (l, endpoint) = listener().await;
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            let mut byte = [0];
            assert!(matches!(
                timeout(WATCH, s.read(&mut byte)).await.unwrap(),
                Ok(0) | Err(_)
            ));
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let desktop = prepared(endpoint);
        let mut call = Box::pin(async {
            if cancel {
                desktop.stop_desktop().await
            } else {
                request_lifecycle(
                    &desktop,
                    "/computeruse/stop",
                    None,
                    Duration::from_millis(250),
                )
                .await
            }
        });
        tokio::select! {
            result = &mut call => panic!("completed before body observed: {result:?}"),
            seen = timeout(WATCH, seen_rx) => seen.unwrap().unwrap(),
        }
        if cancel {
            drop(call);
        } else {
            assert_eq!(
                timeout(WATCH, &mut call).await.unwrap().unwrap_err(),
                Error::Timeout
            );
            drop(call);
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
