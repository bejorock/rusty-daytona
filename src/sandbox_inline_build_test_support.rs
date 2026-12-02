//! Synthetic loopback peers shared by staged inline-build test lanes.

use crate::{DaytonaClient, DaytonaConfig};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);

pub(crate) async fn server() -> (DaytonaClient, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("sandbox-build-test-token".into()),
            api_url: Some(format!(
                "http://{}/inline-build",
                listener.local_addr().unwrap()
            )),
        },
        Duration::from_secs(5),
        65_536,
    )
    .unwrap();
    (client, listener)
}

pub(crate) async fn read_request(listener: &TcpListener) -> (String, Vec<u8>, TcpStream) {
    timeout(WATCH, async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        let end = loop {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "peer closed before headers");
            bytes.extend_from_slice(&chunk[..n]);
            assert!(bytes.len() <= 200_000, "fixture request too large");
            if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
        let length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        assert!(length <= 65_536);
        while bytes.len() < end + length {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "peer closed before body");
            bytes.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(bytes.len(), end + length);
        (headers, bytes[end..].to_vec(), stream)
    })
    .await
    .expect("request watchdog elapsed")
}

pub(crate) async fn reply(mut stream: TcpStream, status: u16, headers: &str, body: &[u8]) {
    timeout(WATCH, async {
        let head = format!(
            "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        stream.shutdown().await.unwrap();
    })
    .await
    .expect("reply watchdog elapsed");
}

pub(crate) async fn idle(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "unexpected connection"
    );
}

pub(crate) fn image_json(id: &str, status: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "id": id, "status": status, "region_id": "region", "origin": "build",
        "class": "small", "retention": "idle", "region_ids": ["region"],
        "created_at": "2024-02-29T23:59:59Z", "updated_at": "2024-02-29T23:59:59Z",
        "format_version": 1, "anonymous": true, "format_outdated": false,
        "platform": false, "default": false, "deprecated": false
    }))
    .unwrap()
}
