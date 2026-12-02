use crate::{
    DaytonaClient, DaytonaConfig, Error, MacosSandboxCreateOptions, SandboxCreateAccepted,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
pub(crate) struct Captured {
    pub(crate) headers: String,
    pub(crate) body: Vec<u8>,
}

pub(crate) async fn idle_client() -> (DaytonaClient, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("macos-mock-token".into()),
            api_url: Some(format!(
                "http://{}/macos-create",
                listener.local_addr().unwrap()
            )),
        },
        Duration::from_secs(5),
        65_536,
    )
    .unwrap();
    (client, listener)
}

pub(crate) async fn assert_idle(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "unexpected connection"
    );
}

pub(crate) async fn capture(
    image: &str,
    options: MacosSandboxCreateOptions<'_>,
    key: &str,
    status: u16,
) -> (Result<SandboxCreateAccepted, Error>, Captured) {
    let body = if (200..300).contains(&status) {
        r#"{"id":"macos-mock-id","name":"macos-mock-name","status":"running","access_token":"discard-mock-token","reservation_metadata":"discard-mock-metadata"}"#
    } else {
        r#"{"id":"deceptive-id","access_token":"discard-mock-token"}"#
    };
    let response = format!("HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    capture_raw(image, options, key, response.as_bytes()).await
}

pub(crate) async fn capture_raw(
    image: &str,
    options: MacosSandboxCreateOptions<'_>,
    key: &str,
    response: &[u8],
) -> (Result<SandboxCreateAccepted, Error>, Captured) {
    timeout(WATCH, async {
        let (client, listener) = idle_client().await;
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 4096];
            let end = loop {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&chunk[..n]);
                assert!(bytes.len() <= 80_000);
                if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
            let length: usize = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse().unwrap())
                })
                .unwrap();
            assert!(length <= 65_536);
            while bytes.len() < end + length {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&chunk[..n]);
                assert!(bytes.len() <= 80_000);
            }
            assert_eq!(bytes.len(), end + length);
            let body = bytes[end..].to_vec();
            stream.write_all(response).await.unwrap();
            Captured { headers, body }
        };
        let request = client.request_macos_sandbox_create(image, options, key);
        let (captured, result) = tokio::join!(server, request);
        assert_idle(&listener).await;
        (result, captured)
    })
    .await
    .expect("bounded macOS fixture")
}
