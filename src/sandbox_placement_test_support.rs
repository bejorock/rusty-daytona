use crate::{
    DaytonaClient, DaytonaConfig, Error, LinuxSandboxCreateOptions, LinuxSandboxPlacementOptions,
    SandboxCreateAccepted,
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
            api_key: Some("placement-mock-token".into()),
            api_url: Some(format!(
                "http://{}/placement",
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
        "unexpected follow-up connection"
    );
}

pub(crate) async fn capture(
    image: Option<&str>,
    options: LinuxSandboxCreateOptions<'_>,
    placement: LinuxSandboxPlacementOptions<'_>,
    reply_status: u16,
) -> (Result<SandboxCreateAccepted, Error>, Captured) {
    capture_inner(image, options, placement, reply_status, false).await
}

pub(crate) async fn capture_inner(
    image: Option<&str>,
    options: LinuxSandboxCreateOptions<'_>,
    placement: LinuxSandboxPlacementOptions<'_>,
    reply_status: u16,
    legacy: bool,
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
                assert!(bytes.len() < 100_000);
                if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; }
            };
            let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
            let length: usize = headers.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("content-length").then(|| value.trim().parse().unwrap())
            }).unwrap();
            while bytes.len() < end + length {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&chunk[..n]);
                assert!(bytes.len() < 100_000);
            }
            let body = bytes[end..end+length].to_vec();
            let response = if (200..300).contains(&reply_status) { r#"{"id":"ack","name":"mock-name","status":"queued"}"# } else { "not json sensitive response" };
            let reply = format!("HTTP/1.1 {reply_status} Mock\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", if (200..300).contains(&reply_status) { "application/json" } else { "text/plain" }, response.len());
            stream.write_all(reply.as_bytes()).await.unwrap();
            Captured { headers, body }
        };
        let request = async {
            if legacy { client.request_linux_sandbox_create_with_options(image, options, "placement mock key").await }
            else { client.request_linux_sandbox_create_with_placement(image, options, placement, "placement mock key").await }
        };
        let (captured, result) = tokio::join!(server, request);
        assert_idle(&listener).await;
        (result, captured)
    }).await.expect("bounded placement fixture")
}

pub(crate) async fn capture_equivalent_pair(
    image: Option<&str>,
    options: LinuxSandboxCreateOptions<'_>,
) -> (Captured, Captured) {
    timeout(WATCH, async {
        let (client, listener) = idle_client().await;
        let server = async {
            let mut captures = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut chunk = [0; 4096];
                let end = loop {
                    let n = stream.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&chunk[..n]);
                    assert!(bytes.len() < 100_000);
                    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; }
                };
                let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
                let length: usize = headers.lines().find_map(|line| { let (key, value) = line.split_once(':')?; key.eq_ignore_ascii_case("content-length").then(|| value.trim().parse().unwrap()) }).unwrap();
                while bytes.len() < end + length {
                    let n = stream.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    bytes.extend_from_slice(&chunk[..n]);
                    assert!(bytes.len() < 100_000);
                }
                captures.push(Captured { headers, body: bytes[end..end + length].to_vec() });
                let body = r#"{"id":"ack","status":"queued"}"#;
                let reply = format!("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
            captures
        };
        let requests = async {
            client.request_linux_sandbox_create_with_options(image, options.clone(), "placement mock key").await.unwrap();
            client.request_linux_sandbox_create_with_placement(image, options, Default::default(), "placement mock key").await.unwrap();
        };
        let (mut captures, _) = tokio::join!(server, requests);
        assert_idle(&listener).await;
        let second = captures.pop().unwrap();
        (captures.pop().unwrap(), second)
    }).await.expect("bounded equivalence fixture")
}
