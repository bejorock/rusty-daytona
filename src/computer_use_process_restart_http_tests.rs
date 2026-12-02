use crate::{Error, PreparedComputerUse, PreparedToolbox};
use std::{io::Write, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(75);
const TOKEN: &str = "http-restart-token-secret";
const NAME: &str = "http-restart-input-secret";
const BODY: &[u8] =
    br#"{"message":"http-restart-message-secret","processName":"http-restart-response-secret"}"#;

async fn bind_listener() -> (TcpListener, String) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", socket.local_addr().unwrap());
    (socket, address)
}

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "expiry".into(),
        },
    }
}

async fn read_request(stream: &mut TcpStream) {
    let mut data = Vec::new();
    let mut buf = [0; 1024];
    loop {
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if data.windows(4).any(|window| window == b"\r\n\r\n") {
            assert!(data.starts_with(
                b"POST /prefix/computeruse/process/http-restart-input-secret/restart HTTP/1.1\r\n"
            ));
            assert!(data.ends_with(b"\r\n\r\n"));
            return;
        }
    }
}

async fn assert_quiet(socket: &TcpListener) {
    assert!(timeout(QUIET, socket.accept()).await.is_err());
}

fn assert_redacted(error: &Error, endpoint: &str) {
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [
            TOKEN,
            NAME,
            endpoint,
            "http-restart-message-secret",
            "http-restart-response-secret",
        ] {
            assert!(!text.contains(secret));
        }
    }
}

fn response(headers: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}

async fn exchange(wire: Vec<u8>) -> Result<crate::ComputerUseProcessRestartResult, Error> {
    let (socket, endpoint) = bind_listener().await;
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, socket.accept()).await.unwrap().unwrap();
        read_request(&mut stream).await;
        // A rejected response may cause the client to close while a large body is sent.
        let _ = timeout(WATCH, stream.write_all(&wire)).await.unwrap();
        drop(stream);
        timeout(WATCH, released).await.unwrap().unwrap();
        assert_quiet(&socket).await;
    });
    let p = prepared(format!("{endpoint}/prefix"));
    let result = timeout(WATCH, p.restart_addon_process(NAME)).await.unwrap();
    if let Err(error) = &result {
        assert_redacted(error, &endpoint);
    }
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn public_call_returns_status_before_stalled_error_body_and_never_replays_or_redirects() {
    for status in [302, 400, 401, 403, 404, 409, 503] {
        let (destination, dest_url) = bind_listener().await;
        let (socket, endpoint) = bind_listener().await;
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, socket.accept()).await.unwrap().unwrap();
            read_request(&mut stream).await;
            let headers = format!("HTTP/1.1 {status} Error\r\nLocation: {dest_url}/redirect-secret\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 999\r\n\r\n");
            timeout(WATCH, stream.write_all(headers.as_bytes()))
                .await
                .unwrap()
                .unwrap();
            // Hold the advertised body open until the public call has returned.
            timeout(WATCH, released).await.unwrap().unwrap();
            assert_quiet(&socket).await;
            assert_quiet(&destination).await;
            drop(stream);
        });
        let p = prepared(format!("{endpoint}/prefix"));
        let error = timeout(WATCH, p.restart_addon_process(NAME))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        assert_redacted(&error, &endpoint);
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn successful_responses_require_one_valid_json_media_type_and_identity_encoding() {
    for headers in [
        "Content-Type: application/json\r\n",
        "Content-Type: application/vnd.test+JSON; p=\"a\\\"b\"\r\nContent-Encoding: Identity\r\n",
    ] {
        let value = exchange(response(headers, BODY)).await.unwrap();
        assert_eq!(value.expose_message(), "http-restart-message-secret");
        assert_eq!(value.expose_process_name(), "http-restart-response-secret");
    }
    for headers in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json; x=\r\n",
        "Content-Type: application/json, application/json\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity, identity\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
        "Content-Type: application/json\r\nContent-Encoding: \r\n",
    ] {
        assert_eq!(
            exchange(response(headers, BODY)).await.unwrap_err(),
            Error::InvalidResponse,
            "headers: {headers:?}"
        );
    }
    let mut created = response("Content-Type: application/json\r\n", BODY);
    created.splice(..15, b"HTTP/1.1 201 OK".iter().copied());
    assert!(exchange(created).await.is_ok());
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(BODY).unwrap();
    let gzip_body = encoder.finish().unwrap();
    assert_eq!(
        exchange(response(
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &gzip_body
        ))
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn successful_status_still_requires_strict_json() {
    for body in [
        br#"{"message":"a","processName":"b","message":"duplicate"}"#.as_slice(),
        br#"{"message":"a","processName":"b","extra":{"x":1,"x":2}}"#,
        br#"{"message":"a","processName":"b",}"#,
        b"{\"message\":\"\xff\",\"processName\":\"b\"}".as_slice(),
    ] {
        assert_eq!(
            exchange(response("Content-Type: application/json\r\n", body))
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
}

fn chunked_response(body: &[u8]) -> Vec<u8> {
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for chunk in body.chunks(16_384) {
        wire.extend_from_slice(format!("{:X}\r\n", chunk.len()).as_bytes());
        wire.extend_from_slice(chunk);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\n\r\n");
    wire
}

#[tokio::test]
async fn streamed_body_limit_is_inclusive_and_counts_actual_chunk_data() {
    for size in [65_536, 65_537] {
        let mut body = BODY.to_vec();
        body.resize(size, b' ');
        let result = exchange(chunked_response(&body)).await;
        if size == 65_536 {
            assert_eq!(
                result.unwrap().expose_message(),
                "http-restart-message-secret"
            );
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
}

#[tokio::test]
async fn premature_content_length_is_transport_error_not_body_cap_evidence() {
    let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n".to_vec();
    wire.extend_from_slice(BODY);
    assert_eq!(exchange(wire).await.unwrap_err(), Error::Transport);
}
