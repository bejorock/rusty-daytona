use super::*;
use crate::PreparedToolbox;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(30);
const ENTRY: &str = r#"{"Running":true,"Priority":-2147483648,"AutoRestart":false,"Pid":2147483647,"Failed":true,"RestartAttempts":2147483647,"RestartBackoffMs":9007199254740991,"Status":"status-secret","extra":{"Priority":1.5}}"#;

fn prepared(url: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint: url,
            token: "token-secret".into(),
            expires_at: "expiry".into(),
        },
    }
}

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn request(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    loop {
        let mut chunk = [0; 4096];
        let n = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&chunk[..n]);
        if data.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let request = String::from_utf8(data).unwrap();
    assert_eq!(
        request.lines().next(),
        Some("POST /prefix/computeruse/stop HTTP/1.1")
    );
    assert!(request.ends_with("\r\n\r\n"));
    let header = |name: &str| {
        request
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
    };
    assert_eq!(header("authorization"), Some("Bearer token-secret"));
    assert_eq!(header("accept"), Some("application/json"));
    assert_eq!(header("accept-encoding"), Some("identity"));
    assert_eq!(header("x-daytona-source"), Some("sdk-rust"));
    assert_eq!(
        header("x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        header("user-agent"),
        Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(header("content-type"), None);
    assert_eq!(header("transfer-encoding"), None);
    assert!(matches!(header("content-length"), None | Some("0")));
    request
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected follow-up"
    );
}

fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}

async fn exchange(wire: Vec<u8>) -> Result<DesktopLifecycleResult, Error> {
    let (listener, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut stream).await;
        stream.write_all(&wire).await.unwrap();
        quiet(&listener).await;
    });
    let result = timeout(WATCH, prepared(format!("{url}/prefix")).stop_desktop())
        .await
        .unwrap();
    if let Err(error) = &result {
        for text in [format!("{error:?}"), error.to_string()] {
            for secret in [
                "token-secret",
                "message-secret",
                "status-secret",
                "body-secret",
                &url,
            ] {
                assert!(!text.contains(secret));
            }
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

async fn json(body: &str) -> Result<DesktopLifecycleResult, Error> {
    exchange(response(
        200,
        "Content-Type: application/json\r\n",
        body.as_bytes(),
    ))
    .await
}

fn envelope(entry: &str) -> String {
    format!(r#"{{"message":"message-secret","status":{{"name-secret":{entry}}}}}"#)
}

#[tokio::test]
async fn public_empty_and_populated_projection() {
    let empty = json(r#"{"message":"message-secret","status":{},"extra":{"Priority":1.5}}"#)
        .await
        .unwrap();
    assert_eq!(empty.expose_message(), "message-secret");
    assert!(empty.status().expose_items().is_empty());
    let no_pid = ENTRY.replace(",\"Pid\":2147483647", "");
    let null_pid = ENTRY.replace("\"Pid\":2147483647", "\"Pid\":null");
    let body = format!(
        r#"{{"message":"message-secret","status":{{"z-secret":{ENTRY},"a":{no_pid},"b":{null_pid}}},"extra":{{"Priority":1.5}}}}"#
    );
    let result = json(&body).await.unwrap();
    let items = result.status().expose_items();
    assert_eq!(
        items.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["a", "b", "z-secret"]
    );
    assert_eq!(items["a"].pid(), None);
    assert_eq!(items["b"].pid(), None);
    let item = &items["z-secret"];
    assert!(item.running());
    assert_eq!(item.priority(), i32::MIN);
    assert!(!item.auto_restart());
    assert_eq!(item.pid(), Some(i32::MAX));
    assert!(item.failed());
    assert_eq!(item.restart_attempts(), i32::MAX as u32);
    assert_eq!(item.restart_backoff_ms(), 9_007_199_254_740_991);
    assert_eq!(item.expose_status(), "status-secret");
    let debug = format!("{result:?}");
    for secret in ["message-secret", "z-secret", "status-secret", "Priority"] {
        assert!(!debug.contains(secret));
    }
}

#[tokio::test]
async fn public_raw_integer_boundaries_and_lookalikes() {
    for (key, original, good, bad) in [
        (
            "Priority",
            "-2147483648",
            vec!["-2147483648", "2147483647", "-0", "0"],
            vec!["-2147483649", "2147483648"],
        ),
        (
            "Pid",
            "2147483647",
            vec!["-2147483648", "2147483647", "-0", "null"],
            vec!["-2147483649", "2147483648"],
        ),
        (
            "RestartAttempts",
            "2147483647",
            vec!["0", "-0", "2147483647"],
            vec!["-1", "2147483648"],
        ),
        (
            "RestartBackoffMs",
            "9007199254740991",
            vec!["0", "-0", "9007199254740991"],
            vec!["-1", "9007199254740992"],
        ),
    ] {
        let old = format!("\"{key}\":{original}");
        for token in good {
            let body = envelope(&ENTRY.replace(&old, &format!("\"{key}\":{token}")));
            assert!(json(&body).await.is_ok(), "{key}: {token}");
        }
        for token in bad.into_iter().chain([
            "1.0",
            "1e0",
            "1e400",
            "9223372036854775808",
            "true",
            "\"1\"",
        ]) {
            let body = envelope(&ENTRY.replace(&old, &format!("\"{key}\":{token}")));
            assert_eq!(
                json(&body).await.unwrap_err(),
                Error::InvalidResponse,
                "{key}: {token}"
            );
        }
    }
}

#[tokio::test]
async fn public_required_fields_strict_json_and_count_precedence() {
    for (key, original) in [
        ("Running", "true"),
        ("Priority", "-2147483648"),
        ("AutoRestart", "false"),
        ("Failed", "true"),
        ("RestartAttempts", "2147483647"),
        ("RestartBackoffMs", "9007199254740991"),
        ("Status", "\"status-secret\""),
    ] {
        let field = format!("\"{key}\":{original}");
        for replacement in [
            format!("\"wrong{key}\":{original}"),
            format!("\"{key}\":null"),
            format!("\"{key}\":[]"),
        ] {
            assert_eq!(
                json(&envelope(&ENTRY.replace(&field, &replacement)))
                    .await
                    .unwrap_err(),
                Error::InvalidResponse
            );
        }
    }
    for body in [
        "{}",
        r#"{"message":null,"status":{}}"#,
        r#"{"message":[],"status":{}}"#,
        r#"{"message":"x"}"#,
        r#"{"message":"x","status":null}"#,
        r#"{"message":"x","status":[]}"#,
        r#"{"message":"x","status":{"a":null}}"#,
        r#"{"message":"x","status":{},"status":{}}"#,
        r#"{"message":"x","status":{}} trailing"#,
    ] {
        assert_eq!(json(body).await.unwrap_err(), Error::InvalidResponse);
    }
    let map = |count: usize, first: &str| {
        let entries = (0..count)
            .map(|i| format!("\"{i:03}\":{}", if i == 0 { first } else { ENTRY }))
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"message":"x","status":{{{entries}}}}}"#)
    };
    assert_eq!(
        json(&map(256, ENTRY))
            .await
            .unwrap()
            .status()
            .expose_items()
            .len(),
        256
    );
    assert_eq!(
        json(&map(256, "null")).await.unwrap_err(),
        Error::InvalidResponse
    );
    assert_eq!(
        json(&map(257, "null")).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    assert_eq!(
        json(&map(257, r#"{"x":1,"x":2}"#)).await.unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn status_first_and_no_redirect_or_retry() {
    for status in [302, 401, 403, 409] {
        let (target, target_url) = listener().await;
        let (listener, url) = listener().await;
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            stream.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {target_url}/redirect\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 100\r\n\r\n").as_bytes()).await.unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&listener).await;
            quiet(&target).await;
        });
        let error = timeout(
            Duration::from_secs(1),
            prepared(format!("{url}/prefix")).stop_desktop(),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn timeout_and_cancellation_after_request_do_not_replay() {
    for cancel in [false, true] {
        let (listener, url) = listener().await;
        let (sent, seen) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            sent.send(()).unwrap();
            let mut byte = [0];
            assert!(matches!(
                timeout(WATCH, stream.read(&mut byte)).await.unwrap(),
                Ok(0) | Err(_)
            ));
            quiet(&listener).await;
        });
        let desktop = prepared(format!("{url}/prefix"));
        let mut call = Box::pin(desktop.stop_desktop_with_timeout(if cancel {
            WATCH
        } else {
            Duration::from_millis(200)
        }));
        tokio::select! { _ = seen => {}, r = &mut call => panic!("early response: {r:?}") }
        if cancel {
            drop(call);
        } else {
            assert_eq!(
                timeout(WATCH, &mut call).await.unwrap().unwrap_err(),
                Error::Timeout
            );
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
