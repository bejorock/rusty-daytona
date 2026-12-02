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
const TOKEN: &str = "desktop-token-sentinel";
const BODY: &str = "synthetic-body-sentinel";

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
    assert!(request.starts_with(b"GET /prefix/computeruse/mouse/position HTTP/1.1\r\n"));
}

// Keep the listener open through closure and until the caller has completed or
// dropped the future. Accepting any follow-up connection is a test failure.
async fn closed_without_followup(
    listener: TcpListener,
    mut stream: TcpStream,
    released: oneshot::Receiver<bool>,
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
        done = timeout(WATCH, released) => assert!(done.unwrap().unwrap()),
    }
    let listener = listener.into_std().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

fn assert_redacted(error: &Error, endpoint: &str) {
    for diagnostic in [format!("{error:?}"), error.to_string()] {
        for sensitive in [TOKEN, endpoint, BODY] {
            assert!(!diagnostic.contains(sensitive));
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn timeout_and_public_cancellation_while_waiting_for_headers() {
    for cancel in [true, false] {
        let (listener, endpoint) = listener().await;
        let (arrived, arrival) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            receive_request(&mut stream).await;
            arrived.send(true).unwrap();
            closed_without_followup(listener, stream, released).await;
        });
        let client = prepared(endpoint.clone());
        let mut call = Box::pin(async {
            if cancel {
                client.get_mouse_position().await
            } else {
                client.get_mouse_position_with_timeout(SHORT_BUDGET).await
            }
        });
        tokio::select! {
            result = &mut call => panic!("completed before observed request: {result:?}"),
            observed = timeout(WATCH, arrival) => assert!(observed.unwrap().unwrap()),
        }
        if cancel {
            drop(call);
        } else {
            let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
            assert_eq!(error, Error::Timeout);
            assert_redacted(&error, &endpoint);
            drop(call);
        }
        release.send(true).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn timeout_and_public_cancellation_after_observed_body_chunk() {
    for cancel in [true, false] {
        let (listener, endpoint) = listener().await;
        let (seen_tx, seen_rx) = oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            receive_request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\nsynthetic-body-sentinel").await.unwrap();
            closed_without_followup(listener, stream, released).await;
        });
        let client = prepared(endpoint.clone());
        let mut call = Box::pin(async {
            if cancel {
                client.get_mouse_position().await
            } else {
                client.get_mouse_position_with_timeout(SHORT_BUDGET).await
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
        release.send(true).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
