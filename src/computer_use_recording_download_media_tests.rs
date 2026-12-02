use super::*;
use crate::PreparedToolbox;
use std::{io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, endpoint)
}

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: "synthetic-desktop-token".into(),
            expires_at: "synthetic-expiry".into(),
        },
    }
}

async fn read_request(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0; 1024];
    loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if data.windows(4).any(|p| p == b"\r\n\r\n") {
            break;
        }
        assert!(data.len() < 16_384);
    }
    String::from_utf8(data).unwrap()
}

async fn exchange(headers: &str, body: &[u8]) -> Result<ComputerUseRecordingBytes, Error> {
    let (listener, endpoint) = listener().await;
    let response = format!(
        "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let body = body.to_vec();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        read_request(&mut stream).await;
        stream.write_all(response.as_bytes()).await.unwrap();
        // Rejected headers may cause the client to close before the body write.
        let _ = stream.write_all(&body).await;
    });
    let result = timeout(WATCH, prepared(endpoint).download_recording("id", 1024))
        .await
        .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn error_status_and_partial_content_return_before_reading_withheld_body() {
    for status in [404, 503, 206] {
        let (listener, endpoint) = listener().await;
        let (release, hold) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let request = read_request(&mut stream).await;
            assert!(request
                .lines()
                .all(|line| !line.to_ascii_lowercase().starts_with("range:")));
            let headers = if status == 206 {
                "Content-Type: video/mp4\r\n"
            } else {
                "Content-Type: not-a-mime\r\nContent-Encoding: gzip\r\n"
            };
            let response =
                format!("HTTP/1.1 {status} Test\r\n{headers}Content-Length: 100\r\n\r\n");
            stream.write_all(response.as_bytes()).await.unwrap();
            // Keep the advertised body unavailable until the client has returned.
            timeout(WATCH, hold).await.unwrap().unwrap();
        });
        let result = timeout(WATCH, prepared(endpoint).download_recording("id", 1024))
            .await
            .expect("status must be handled without waiting for the body");
        let error = result.unwrap_err();
        if status == 206 {
            assert_eq!(error, Error::InvalidResponse);
        } else {
            assert_eq!(error, Error::HttpStatus { status });
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn redirect_is_returned_as_status_and_never_followed() {
    let (target, target_url) = listener().await;
    let (source, endpoint) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, source.accept()).await.unwrap().unwrap();
        read_request(&mut stream).await;
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: {target_url}/destination\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    let result = timeout(WATCH, prepared(endpoint).download_recording("id", 1024))
        .await
        .unwrap();
    assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 302 });
    timeout(WATCH, server).await.unwrap().unwrap();
    assert!(
        timeout(QUIET, target.accept()).await.is_err(),
        "redirect target must not receive a request"
    );
}

#[tokio::test]
async fn content_type_must_be_single_valid_unsuffixed_video_mp4() {
    for headers in [
        "",
        "Content-Type: application/octet-stream\r\n",
        "Content-Type: video/mp4+json\r\n",
        "Content-Type: not-a-mime\r\n",
        "Content-Type: video/mp4\r\nContent-Type: video/mp4\r\n",
        "Content-Type: video/mp4, video/mp4\r\n",
    ] {
        assert_eq!(
            exchange(headers, b"synthetic").await.unwrap_err(),
            Error::InvalidResponse,
            "{headers:?}"
        );
    }
    for headers in [
        "Content-Type: video/mp4\r\n",
        "Content-Type: VIDEO/MP4\r\n",
        "Content-Type: video/mp4; charset=utf-8\r\n",
        "Content-Type: video/mp4; codecs=avc1\r\n",
    ] {
        let result = exchange(headers, b"opaque synthetic bytes").await.unwrap();
        assert_eq!(
            result.expose_bytes(),
            b"opaque synthetic bytes",
            "{headers:?}"
        );
    }
}

#[tokio::test]
async fn content_encoding_only_allows_one_identity_value() {
    for encoding in [
        "gzip",
        "br",
        "",
        "identity, gzip",
        "identity, identity",
        "identity\r\nContent-Encoding: identity",
        "identity\r\nContent-Encoding: gzip",
    ] {
        let headers = format!("Content-Type: video/mp4\r\nContent-Encoding: {encoding}\r\n");
        assert_eq!(
            exchange(&headers, b"synthetic").await.unwrap_err(),
            Error::InvalidResponse,
            "{encoding:?}"
        );
    }
    for encoding in ["identity", "IdEnTiTy", "\t identity \t"] {
        let headers = format!("Content-Type: video/mp4\r\nContent-Encoding: {encoding}\r\n");
        let result = exchange(&headers, b"synthetic").await.unwrap();
        assert_eq!(result.expose_bytes(), b"synthetic");
    }
}

#[tokio::test]
async fn genuinely_gzipped_mp4_header_is_refused_even_with_reqwest_dev_features() {
    // Synthetic ftyp box signature only: this is not a real recording or valid MP4.
    let synthetic = b"\0\0\0\x18ftypmp42synthetic";
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(synthetic).unwrap();
    let compressed = encoder.finish().unwrap();
    assert_eq!(&compressed[..2], &[0x1f, 0x8b]);
    assert_eq!(
        exchange(
            "Content-Type: video/mp4\r\nContent-Encoding: gzip\r\n",
            &compressed
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
}
