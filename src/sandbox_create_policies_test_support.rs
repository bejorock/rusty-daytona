use crate::sandbox_placement_test_support::assert_idle;
use crate::{
    DaytonaClient, DaytonaConfig, Error, LinuxSandboxCreateOptions, LinuxSandboxCreatePolicies,
    LinuxSandboxPlacementOptions, SandboxCreateAccepted,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

pub(crate) struct Captured {
    pub(crate) headers: String,
    pub(crate) body: Vec<u8>,
}

pub(crate) async fn capture(
    image: Option<&str>,
    options: LinuxSandboxCreateOptions<'_>,
    placement: LinuxSandboxPlacementOptions<'_>,
    policies: LinuxSandboxCreatePolicies<'_>,
    reply_status: u16,
) -> (Result<SandboxCreateAccepted, Error>, Captured) {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = DaytonaClient::build(DaytonaConfig {
            api_key: Some("policy-mock-token".into()),
            api_url: Some(format!("http://{}/create-policies", listener.local_addr().unwrap())),
        }, Duration::from_secs(5), 65_536).unwrap();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0u8; 4096];
            let end = loop {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                assert!(bytes.len() < 100_000);
                if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; }
            };
            let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
            let len: usize = headers.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("content-length").then(|| value.trim().parse().unwrap())
            }).unwrap();
            while bytes.len() < end + len {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                assert!(bytes.len() < 100_000);
            }
            let body = bytes[end..end + len].to_vec();
            let response = if (200..300).contains(&reply_status) { r#"{"id":"policy-mock-id","status":"running"}"# } else { "deceptive sensitive response" };
            let reply = format!("HTTP/1.1 {reply_status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len());
            stream.write_all(reply.as_bytes()).await.unwrap();
            Captured { headers, body }
        };
        let request = client.request_linux_sandbox_create_with_policies(image, options, placement, policies, "policy mock key");
        let (captured, result) = tokio::join!(server, request);
        assert_idle(&listener).await;
        (result, captured)
    }).await.expect("bounded policy fixture")
}
