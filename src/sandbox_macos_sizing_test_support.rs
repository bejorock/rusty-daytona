use crate::{
    sandbox_macos_create::MacosSandboxSizingOptions, Error, MacosSandboxCreateOptions,
    SandboxCreateAccepted,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
pub(crate) struct Captured {
    pub(crate) headers: String,
    pub(crate) body: Vec<u8>,
}

pub(crate) use crate::sandbox_macos_create_test_support::{assert_idle, idle_client};

pub(crate) async fn capture(
    image: &str,
    options: MacosSandboxCreateOptions<'_>,
    sizing: MacosSandboxSizingOptions<'_>,
    key: &str,
) -> (Result<SandboxCreateAccepted, Error>, Captured) {
    capture_status(image, options, sizing, key, 202).await
}

pub(crate) async fn capture_status(
    image: &str,
    options: MacosSandboxCreateOptions<'_>,
    sizing: MacosSandboxSizingOptions<'_>,
    key: &str,
    status: u16,
) -> (Result<SandboxCreateAccepted, Error>, Captured) {
    let body = r#"{"id":"macos-mock-id","status":"running"}"#;
    let response = format!("HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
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
            stream.write_all(response.as_bytes()).await.unwrap();
            Captured { headers, body }
        };
        let request = client.request_macos_sandbox_create_with_sizing(image, options, sizing, key);
        let (captured, result) = tokio::join!(server, request);
        assert_idle(&listener).await;
        (result, captured)
    })
    .await
    .expect("bounded macOS fixture")
}
