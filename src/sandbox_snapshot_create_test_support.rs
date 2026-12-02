use crate::{
    DaytonaClient, DaytonaConfig, Error, LinuxSnapshotCreateOptions, SandboxCreateAccepted,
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

pub(crate) async fn idle_client() -> (DaytonaClient, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("snapshot-mock-token".into()),
            api_url: Some(format!(
                "http://{}/snapshot-create",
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
    snapshot: &str,
    options: LinuxSnapshotCreateOptions<'_>,
    key: &str,
    status: u16,
) -> (Result<SandboxCreateAccepted, Error>, Captured) {
    timeout(Duration::from_secs(10), async {
        let (client, listener) = idle_client().await;
        let server = async {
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
            let len: usize = headers.lines().find_map(|line| {
                let (k,v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().unwrap())
            }).unwrap();
            while bytes.len() < end + len {
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&chunk[..n]);
                assert!(bytes.len() < 100_000);
            }
            let body = bytes[end..end + len].to_vec();
            let response = if (200..300).contains(&status) { r#"{"id":"snapshot-mock-id","status":"running"}"# } else { r#"{"id":"deceptive-secret","status":"running"}"# };
            let reply = format!("HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len());
            stream.write_all(reply.as_bytes()).await.unwrap();
            Captured { headers, body }
        };
        let request = client.request_linux_sandbox_create_from_snapshot_with_options(snapshot, options, key);
        let (captured, result) = tokio::join!(server, request);
        assert_idle(&listener).await;
        (result, captured)
    }).await.expect("bounded snapshot fixture")
}
