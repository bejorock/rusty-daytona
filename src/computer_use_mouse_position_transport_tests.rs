use super::*;
use crate::PreparedToolbox;
use std::{io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(60);
const LIMIT: usize = 65_536;
const BODY: &[u8] = br#"{"x":-12,"y":34}"#;
const TOKEN: &str = "synthetic-desktop-token-secret";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    (listener, endpoint)
}

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "synthetic-expiry".into(),
        },
    }
}

async fn read_request(stream: &mut TcpStream) {
    let mut request = Vec::new();
    let mut buf = [0; 1024];
    while !request.ends_with(b"\r\n\r\n") {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        request.extend_from_slice(&buf[..n]);
        assert!(request.len() < 16_384);
    }
    assert!(request.starts_with(b"GET /prefix/computeruse/mouse/position HTTP/1.1\r\n"));
}

fn assert_redacted(error: &Error, endpoint: &str) {
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [TOKEN, endpoint, "body-secret"] {
            assert!(!text.contains(secret), "error exposed sensitive data");
        }
    }
}

async fn exchange(headers: &str, body: &[u8]) -> Result<ComputerUseMousePosition, Error> {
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
        // The client may close after rejecting headers before the body is written.
        let _ = stream.write_all(&body).await;
    });
    let result = timeout(WATCH, prepared(endpoint.clone()).get_mouse_position())
        .await
        .unwrap();
    if let Err(error) = &result {
        assert_redacted(error, &endpoint);
    }
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn media_type_requires_one_valid_json_header() {
    for headers in [
        "Content-Type: application/json\r\n",
        "Content-Type: application/vnd.example+JSON; p=\"a\\\"b\"\r\n",
    ] {
        let point = exchange(headers, BODY).await.unwrap();
        assert_eq!((point.x(), point.y()), (-12, 34));
    }
    for headers in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json, application/json\r\n",
        "Content-Type: application/+json\r\n",
        "Content-Type: application/json; x=\r\n",
    ] {
        assert_eq!(
            exchange(headers, BODY).await.unwrap_err(),
            Error::InvalidResponse,
            "{headers:?}"
        );
    }
    assert_eq!(
        exchange("Content-Type: application/json\r\n", b"")
            .await
            .unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn only_absent_or_single_identity_content_encoding_is_accepted() {
    for encoding in ["identity", "IdEnTiTy", "\t identity \t"] {
        let headers = format!("Content-Type: application/json\r\nContent-Encoding: {encoding}\r\n");
        let point = exchange(&headers, BODY).await.unwrap();
        assert_eq!((point.x(), point.y()), (-12, 34));
    }
    for encoding in [
        "",
        "gzip",
        "identity, gzip",
        "identity, identity",
        "identity\r\nContent-Encoding: identity",
        "identity\r\nContent-Encoding: gzip",
    ] {
        let headers = format!("Content-Type: application/json\r\nContent-Encoding: {encoding}\r\n");
        assert_eq!(
            exchange(&headers, BODY).await.unwrap_err(),
            Error::InvalidResponse,
            "{encoding:?}"
        );
    }
    // The reqwest dev dependency unifies decompression features: a genuine gzip
    // stream must still be rejected rather than silently decompressed.
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(BODY).unwrap();
    let compressed = encoder.finish().unwrap();
    assert_eq!(&compressed[..2], &[0x1f, 0x8b]);
    assert_eq!(
        exchange(
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &compressed
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn error_status_precedes_invalid_headers_and_unavailable_body() {
    for status in [403, 404, 503] {
        let (listener, endpoint) = listener().await;
        let (release, held) = tokio::sync::oneshot::channel::<bool>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            read_request(&mut stream).await;
            let response = format!("HTTP/1.1 {status} Error\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 1000\r\n\r\nbody-secret");
            stream.write_all(response.as_bytes()).await.unwrap();
            // The incomplete body remains unavailable until status is returned.
            assert!(timeout(WATCH, held).await.unwrap().unwrap());
            assert!(timeout(QUIET, listener.accept()).await.is_err());
        });
        let error = timeout(WATCH, prepared(endpoint.clone()).get_mouse_position())
            .await
            .expect("status handling must not wait for the body")
            .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        assert_redacted(&error, &endpoint);
        release.send(true).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn redirect_target_is_retained_and_never_contacted() {
    let (source, endpoint) = listener().await;
    let (target, target_url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, source.accept()).await.unwrap().unwrap();
        read_request(&mut stream).await;
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: {target_url}/destination\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    let error = timeout(WATCH, prepared(endpoint.clone()).get_mouse_position())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 302 });
    assert_redacted(&error, &endpoint);
    timeout(WATCH, server).await.unwrap().unwrap();
    assert!(timeout(QUIET, target.accept()).await.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn chunked_body_actual_aggregate_limit_is_inclusive() {
    for length in [LIMIT, LIMIT + 1] {
        let (listener, endpoint) = listener().await;
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(observed_tx).is_none()));
        let (continue_tx, continue_rx) = tokio::sync::oneshot::channel::<bool>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            read_request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            stream
                .write_all(format!("{:x}\r\n", BODY.len()).as_bytes())
                .await
                .unwrap();
            stream.write_all(BODY).await.unwrap();
            stream.write_all(b"\r\n").await.unwrap();
            assert!(timeout(WATCH, continue_rx).await.unwrap().unwrap());
            let spaces = [b' '; 8192];
            let mut left = length - BODY.len();
            while left > 0 {
                let count = left.min(spaces.len());
                let mut chunk = format!("{count:x}\r\n").into_bytes();
                chunk.extend_from_slice(&spaces[..count]);
                chunk.extend_from_slice(b"\r\n");
                left -= count;
                if left == 0 {
                    chunk.extend_from_slice(b"0\r\n\r\n");
                }
                stream.write_all(&chunk).await.unwrap();
            }
            assert!(timeout(QUIET, listener.accept()).await.is_err());
        });
        let p = prepared(endpoint.clone());
        let mut call = Box::pin(p.get_mouse_position());
        tokio::select! {
            _ = &mut call => panic!("request completed before first chunk was observed"),
            observed = timeout(WATCH, observed_rx) => observed.unwrap().unwrap(),
        }
        continue_tx.send(true).unwrap();
        let result = timeout(WATCH, &mut call).await.unwrap();
        if length == LIMIT {
            let point = result.unwrap();
            assert_eq!((point.x(), point.y()), (-12, 34));
        } else {
            let error = result.unwrap_err();
            assert_eq!(error, Error::ResponseTooLarge);
            assert_redacted(&error, &endpoint);
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
