use super::*;
use crate::PreparedToolbox;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(50);
const RECORDING: &str = r#"{"id":"different-secret","fileName":"name-secret","filePath":"path-secret","startTime":"2024-02-29T12:34:56Z","status":"recording"}"#;

fn prepared(url: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint: url,
            token: "token-secret".into(),
            expires_at: "expiry".into(),
        },
    }
}

async fn bind_listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let end = loop {
        let mut chunk = [0; 4096];
        let n = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
    let length: usize = headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| {
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    while bytes.len() - end < length {
        let mut chunk = [0; 4096];
        let n = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(bytes.len() - end, length);
    (headers, bytes[end..].to_vec())
}

fn check_headers(headers: &str) {
    assert_eq!(
        headers.lines().next(),
        Some("POST /prefix/computeruse/recordings/stop HTTP/1.1")
    );
    let header = |name: &str| {
        headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
    };
    assert_eq!(header("authorization"), Some("Bearer token-secret"));
    assert_eq!(header("content-type"), Some("application/json"));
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
}

async fn assert_quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected follow-up"
    );
}

async fn successful_stop(id: &str, expected: Vec<u8>) {
    let (listener, url) = bind_listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let (headers, body) = read_request(&mut stream).await;
        check_headers(&headers);
        assert_eq!(body, expected);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{RECORDING}",
            RECORDING.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        assert_quiet(&listener).await;
    });
    let result = timeout(WATCH, prepared(format!("{url}/prefix")).stop_recording(id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.expose_id(), "different-secret");
    assert_eq!(result.expose_status(), "recording");
    let debug = format!("{result:?}");
    for secret in [
        "different-secret",
        "name-secret",
        "path-secret",
        "recording",
    ] {
        assert!(!debug.contains(secret));
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn literal_ids_preserve_wire_and_accept_different_nonterminal_report() {
    for (id, body) in [
        ("", r#"{"id":""}"#),
        (" \t ", r#"{"id":" \t "}"#),
        (".", r#"{"id":"."}"#),
        ("..", r#"{"id":".."}"#),
        ("雪/ø", r#"{"id":"雪/ø"}"#),
        ("a\"\\\n\u{0}\r", r#"{"id":"a\"\\\n\u0000\r"}"#),
    ] {
        successful_stop(id, body.as_bytes().to_vec()).await;
    }
}

#[tokio::test]
async fn encoded_size_limit_includes_json_escapes_and_rejects_before_io() {
    let id = "x".repeat(65_527);
    let body = format!("{{\"id\":\"{id}\"}}").into_bytes();
    assert_eq!(body.len(), 65_536);
    successful_stop(&id, body).await;

    // Each NUL expands to six encoded bytes; the last literal byte reaches the cap.
    let escaped = format!("{}x", "\0".repeat(10_921));
    let body = serde_json::to_vec(&StopBody { id: &escaped }).unwrap();
    assert_eq!(body.len(), 65_536);
    successful_stop(&escaped, body).await;

    let (listener, url) = bind_listener().await;
    let desktop = prepared(format!("{url}/prefix"));
    for overflow in [format!("{id}x"), format!("{escaped}x")] {
        let error = timeout(WATCH, desktop.stop_recording(&overflow))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, Error::ResponseTooLarge);
        for text in [format!("{error:?}"), error.to_string()] {
            assert!(!text.contains("token-secret"));
            assert!(!text.contains(&url));
            assert!(!text.contains(&overflow));
        }
        assert_quiet(&listener).await;
    }
}
