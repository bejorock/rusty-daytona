use super::*;
use crate::PreparedToolbox;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(60);
const TOKEN: &str = "desktop-bearer-secret";
const ID: &str = "recording-id-secret";
const MAX: usize = 16_777_216;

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
            expires_at: "expiry".into(),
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
}

async fn no_followup(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

fn assert_error_redacted(error: &Error, endpoint: &str) {
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [TOKEN, ID, endpoint, "body-secret"] {
            assert!(!text.contains(secret), "error leaked a secret");
        }
    }
}

// Headers intentionally omit Content-Length: EOF terminates these responses.
async fn close_delimited(body: Vec<u8>, cap: usize) -> ComputerUseRecordingBytes {
    let (listener, endpoint) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        read_request(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.write_all(&body).await.unwrap();
        stream.shutdown().await.unwrap();
        no_followup(&listener).await;
    });
    let result = timeout(WATCH, prepared(endpoint).download_recording(ID, cap))
        .await
        .unwrap()
        .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

#[tokio::test(flavor = "current_thread")]
async fn chunked_aggregate_cap_is_inclusive_and_overflow_returns_no_bytes() {
    const CAP: usize = 7;
    for length in [CAP, CAP + 1] {
        let (listener, endpoint) = listener().await;
        let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(observed_tx).is_none()));
        let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            read_request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n").await.unwrap();
            timeout(WATCH, continue_rx).await.unwrap().unwrap();
            let rest = &b"defgh"[..length - 3];
            let mut tail = format!("{:x}\r\n", rest.len()).into_bytes();
            tail.extend_from_slice(rest);
            tail.extend_from_slice(b"\r\n0\r\n\r\n");
            stream.write_all(&tail).await.unwrap();
            no_followup(&listener).await;
        });
        let p = prepared(endpoint.clone());
        let mut call = Box::pin(p.download_recording(ID, CAP));
        tokio::select! {
            _ = &mut call => panic!("download finished before first accepted chunk"),
            observed = timeout(WATCH, observed_rx) => observed.unwrap().unwrap(),
        }
        continue_tx.send(()).unwrap();
        let result = timeout(WATCH, &mut call).await.unwrap();
        if length == CAP {
            assert_eq!(result.unwrap().expose_bytes(), b"abcdefg");
        } else {
            let error = result.unwrap_err();
            assert_eq!(error, Error::ResponseTooLarge);
            assert_error_redacted(&error, &endpoint);
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn missing_length_empty_and_opaque_bytes_are_preserved_with_inert_redacted_debug() {
    let empty = close_delimited(Vec::new(), 1).await;
    assert_eq!(empty.expose_bytes(), b"");
    let bytes = b"\0\xff\x80body-secret\r\nnot-an-mp4\0".to_vec();
    let arbitrary = close_delimited(bytes.clone(), bytes.len()).await;
    assert_eq!(arbitrary.expose_bytes(), bytes);
    let empty_debug = format!("{empty:?}");
    let binary_debug = format!("{arbitrary:?}");
    assert_eq!(
        empty_debug, binary_debug,
        "Debug must not reveal length or structure"
    );
    assert!(!binary_debug.contains("body-secret"));
    assert!(!binary_debug.contains("not-an-mp4"));
}

#[tokio::test]
async fn min_and_max_limits_accept_small_bodies_and_max_plus_one_fails_before_io() {
    assert_eq!(close_delimited(vec![0xff], 1).await.expose_bytes(), &[0xff]);
    assert_eq!(
        close_delimited(vec![0xfe], MAX).await.expose_bytes(),
        &[0xfe]
    );

    let (listener, endpoint) = listener().await;
    let error = prepared(endpoint.clone())
        .download_recording(ID, MAX + 1)
        .await
        .unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    assert_error_redacted(&error, &endpoint);
    no_followup(&listener).await;
}

#[tokio::test]
async fn truncated_declared_length_is_transport_error_not_partial_success() {
    let (listener, endpoint) = listener().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        read_request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 100\r\nConnection: close\r\n\r\nbody-secret").await.unwrap();
        stream.shutdown().await.unwrap();
        no_followup(&listener).await;
    });
    let error = timeout(
        WATCH,
        prepared(endpoint.clone()).download_recording(ID, 100),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(error, Error::Transport);
    assert_error_redacted(&error, &endpoint);
    timeout(WATCH, server).await.unwrap().unwrap();
}
