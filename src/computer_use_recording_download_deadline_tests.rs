use super::*;
use crate::PreparedToolbox;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(15);
const SHORT_BUDGET: Duration = Duration::from_secs(2);
const TOKEN: &str = "desktop-token-secret";
const ID: &str = "recording-id-secret";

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

async fn receive_request(stream: &mut TcpStream) {
    let mut request = Vec::new();
    let mut bytes = [0; 1024];
    loop {
        let n = timeout(WATCH, stream.read(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        request.extend_from_slice(&bytes[..n]);
        assert!(request.len() < 16_384);
        if request.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    assert!(request.starts_with(
        b"GET /prefix/computeruse/recordings/recording-id-secret/download HTTP/1.1\r\n"
    ));
}

// Monitor the listener until peer closure, then retain it until the call's owner
// confirms completion/drop and inspect its accept queue without a timing sleep.
async fn closed_without_followup(
    listener: TcpListener,
    mut stream: TcpStream,
    released: oneshot::Receiver<()>,
) {
    let mut byte = [0; 1];
    tokio::select! {
        biased;
        accepted = listener.accept() => panic!("unexpected follow-up: {:?}", accepted.map(|(_, addr)| addr)),
        read = timeout(WATCH, stream.read(&mut byte)) => match read.unwrap() {
            Ok(0) => {},
            Err(error) if matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe) => {},
            other => panic!("expected peer closure, got {other:?}"),
        }
    }
    tokio::select! {
        biased;
        accepted = listener.accept() => panic!("unexpected follow-up: {:?}", accepted.map(|(_, addr)| addr)),
        done = timeout(WATCH, released) => done.unwrap().unwrap(),
    }
    let listener = listener.into_std().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn assert_redacted(error: &Error, endpoint: &str) {
    for diagnostic in [format!("{error:?}"), error.to_string()] {
        for sensitive in [ID, TOKEN, endpoint, "synthetic-body-secret"] {
            assert!(!diagnostic.contains(sensitive));
        }
    }
}

#[derive(Clone, Copy)]
enum Call {
    Default,
    Explicit,
}

impl Call {
    async fn run(self, client: &PreparedComputerUse) -> Result<ComputerUseRecordingBytes, Error> {
        match self {
            Self::Default => client.download_recording(ID, 1024).await,
            Self::Explicit => {
                client
                    .download_recording_with_timeout(ID, 1024, Duration::from_secs(10))
                    .await
            }
        }
    }
}

#[tokio::test]
async fn default_and_explicit_status_and_error_semantics() {
    for call in [Call::Default, Call::Explicit] {
        for status in [200, 206, 404, 503] {
            let (listener, endpoint) = listener().await;
            let (release, released) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
                receive_request(&mut stream).await;
                if status == 200 {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\0x\xffz").await.unwrap();
                    timeout(WATCH, released).await.unwrap().unwrap();
                    let listener = listener.into_std().unwrap();
                    assert_eq!(
                        listener.accept().unwrap_err().kind(),
                        std::io::ErrorKind::WouldBlock
                    );
                } else {
                    // An unfinished body and invalid media must not be read to classify status.
                    stream.write_all(format!("HTTP/1.1 {status} X\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 999\r\n\r\nsynthetic-body-secret").as_bytes()).await.unwrap();
                    closed_without_followup(listener, stream, released).await;
                }
            });
            let client = prepared(endpoint.clone());
            let result = timeout(WATCH, call.run(&client)).await.unwrap();
            if status == 200 {
                assert_eq!(result.unwrap().expose_bytes(), b"\0x\xffz");
            } else {
                let error = result.unwrap_err();
                let expected = if status == 206 {
                    Error::InvalidResponse
                } else {
                    Error::HttpStatus { status }
                };
                assert_eq!(error, expected);
                assert_redacted(&error, &endpoint);
            }
            release.send(()).unwrap();
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_and_timeout_after_observed_body_progress_close_the_connection() {
    for cancel in [true, false] {
        let (listener, endpoint) = listener().await;
        let (seen_tx, seen_rx) = oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            receive_request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 100\r\n\r\nsynthetic-body-secret").await.unwrap();
            closed_without_followup(listener, stream, released).await;
        });
        let client = prepared(endpoint.clone());
        let mut call = Box::pin(async {
            if cancel {
                client.download_recording(ID, 1024).await
            } else {
                client
                    .download_recording_with_timeout(ID, 1024, SHORT_BUDGET)
                    .await
            }
        });
        tokio::select! {
            result = &mut call => panic!("completed before accepted body progress: {result:?}"),
            observed = timeout(WATCH, seen_rx) => observed.unwrap().unwrap(),
        }
        if cancel {
            drop(call);
        } else {
            let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
            assert_eq!(error, Error::Timeout);
            assert_redacted(&error, &endpoint);
            drop(call);
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_and_timeout_while_awaiting_headers_close_the_connection() {
    for cancel in [true, false] {
        let (listener, endpoint) = listener().await;
        let (arrived, arrival) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            receive_request(&mut stream).await;
            arrived.send(()).unwrap();
            closed_without_followup(listener, stream, released).await;
        });
        let client = prepared(endpoint.clone());
        let mut call = Box::pin(async {
            if cancel {
                client.download_recording(ID, 1024).await
            } else {
                client
                    .download_recording_with_timeout(ID, 1024, SHORT_BUDGET)
                    .await
            }
        });
        tokio::select! {
            result = &mut call => panic!("completed before observed request: {result:?}"),
            observed = timeout(WATCH, arrival) => observed.unwrap().unwrap(),
        }
        if cancel {
            drop(call);
        } else {
            let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
            assert_eq!(error, Error::Timeout);
            assert_redacted(&error, &endpoint);
            drop(call);
        }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
