//! Failure and cancellation behavior against synthetic loopback listeners only.
use super::*;
use crate::{DaytonaConfig, ImageBuilder};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);
const KEY: &str = "synthetic-platform-key";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    (listener, origin)
}

fn client(origin: &str) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(KEY.into()),
            api_url: Some(format!("{origin}/prefix")),
        },
        Duration::from_secs(60),
        65_536,
    )
    .unwrap()
}

fn builder(source: &std::path::Path) -> ImageBuilder {
    std::fs::write(source, b"synthetic local payload").unwrap();
    ImageBuilder::from_registry("alpine")
        .unwrap()
        .add_local_file(source, "/app/input")
        .unwrap()
}

async fn request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut buf = [0_u8; 4096];
    let split = loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
        assert!(all.len() <= 70_000);
        if let Some(pos) = all.windows(4).position(|b| b == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8(all[..split].to_vec()).unwrap();
    let len: usize = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    assert!(len <= 65_536);
    while all.len() - split < len {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0);
        all.extend_from_slice(&buf[..n]);
    }
    assert_eq!(all.len() - split, len);
    (head, all[split..].to_vec())
}

async fn json_response(stream: &mut TcpStream, body: &str) {
    let wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(wire.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
}

async fn no_more(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected subsequent connection"
    );
}

#[tokio::test]
async fn untrusted_returned_storage_origin_is_rejected_before_any_transfer_or_completion() {
    timeout(WATCH, async {
        let temp = tempfile::tempdir().unwrap();
        let builder = builder(&temp.path().join("source"));
        let (platform, base) = listener().await;
        let (trusted, trusted_origin) = listener().await;
        let (untrusted, untrusted_origin) = listener().await;
        let client = client(&base);
        let (done, finished) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = platform.accept().await.unwrap();
            let (head, body) = request(&mut stream).await;
            assert!(head.starts_with("POST /prefix/build-contexts HTTP/1.1\r\n"));
            let declaration: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(declaration["dockerfile"], "Dockerfile");
            let size = declaration["bytes"].as_u64().unwrap();
            assert!(size > 0);
            let response = serde_json::json!({
                "id": "upload-secret", "region_id": "region-secret", "state": "uploading",
                "parts": [{"part_number": 1, "bytes": size,
                    "url": format!("{untrusted_origin}/object?sig=signed-secret")}]
            });
            json_response(&mut stream, &response.to_string()).await;
            finished.await.unwrap();
            // Keep both possible storage targets and the platform alive while checking.
            no_more(&untrusted).await;
            no_more(&trusted).await;
            no_more(&platform).await;
        });
        let error = client
            .request_image_build_from_builder_context(
                &builder,
                &trusted_origin,
                ImageBuildOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error, Error::InvalidResponse);
        for text in [format!("{error:?}"), error.to_string()] {
            for secret in [KEY, "upload-secret", "region-secret", "signed-secret"] {
                assert!(!text.contains(secret));
            }
        }
        done.send(()).unwrap();
        server.await.unwrap();
    })
    .await
    .expect("outer watchdog expired");
}

#[tokio::test]
async fn cancellation_after_observed_declaration_has_no_followup() {
    timeout(WATCH, async {
        let temp = tempfile::tempdir().unwrap();
        let builder = builder(&temp.path().join("source"));
        let (platform, base) = listener().await;
        let (storage, origin) = listener().await;
        let client = client(&base);
        let (observed, seen) = oneshot::channel();
        let (cancelled, wait_cancelled) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = platform.accept().await.unwrap();
            let (head, body) = request(&mut stream).await;
            assert!(head.starts_with("POST /prefix/build-contexts HTTP/1.1\r\n"));
            let declaration: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(declaration["dockerfile"], "Dockerfile");
            assert!(declaration["bytes"].as_u64().unwrap() > 0);
            observed.send(()).unwrap();
            // Withhold the platform response until after cancellation and quiet checks.
            wait_cancelled.await.unwrap();
            no_more(&platform).await;
            no_more(&storage).await;
            drop(stream);
        });
        let call = tokio::spawn(async move {
            client
                .request_image_build_from_builder_context(
                    &builder,
                    &origin,
                    ImageBuildOptions::default(),
                )
                .await
        });
        seen.await.unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        cancelled.send(()).unwrap();
        server.await.unwrap();
        // This observes only local requests; it says nothing about remote rollback or cost.
    })
    .await
    .expect("outer watchdog expired");
}

#[tokio::test]
async fn legacy_inline_nonlocal_still_posts_source_without_context_declaration() {
    timeout(WATCH, async {
        let (platform, base) = listener().await;
        let client = client(&base);
        let (done, finished) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = platform.accept().await.unwrap();
            let (head, body) = request(&mut stream).await;
            assert!(head.starts_with("POST /prefix/images HTTP/1.1\r\n"));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({"source":{"type":"registry","ref":"alpine"}})
            );
            json_response(&mut stream, r#"{"id":"accepted"}"#).await;
            finished.await.unwrap();
            no_more(&platform).await;
        });
        let builder = ImageBuilder::from_registry("alpine").unwrap();
        let accepted = client
            .request_image_build(&builder, ImageBuildOptions::default())
            .await
            .unwrap();
        assert_eq!(accepted.expose_image_id(), "accepted");
        done.send(()).unwrap();
        server.await.unwrap();
    })
    .await
    .expect("outer watchdog expired");
}
