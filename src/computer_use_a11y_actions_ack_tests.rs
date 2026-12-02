use crate::{Error, PreparedComputerUse, PreparedToolbox};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(40);
const TOKEN: &str = "a11y-bearer-sentinel";
const ID: &str = "a11y-id-sentinel";
const PREFIX: &str = "a11y-endpoint-sentinel";
const BODY_SECRET: &str = "a11y-response-sentinel";

async fn bind() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/{PREFIX}/%2F", listener.local_addr().unwrap());
    (listener, endpoint)
}

fn prepared(endpoint: String, token: &str) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: token.into(),
            expires_at: "a11y-expiry-sentinel".into(),
        },
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn request(stream: &mut TcpStream, token: &str) {
    let mut bytes = Vec::new();
    loop {
        let mut buf = [0; 1024];
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        assert!(bytes.len() < 16384);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..end]).unwrap();
            let length: usize = header(head, "content-length").unwrap().parse().unwrap();
            if bytes.len() < end + 4 + length {
                continue;
            }
            assert_eq!(bytes.len(), end + 4 + length);
            assert_eq!(
                head.lines().next().unwrap(),
                format!("POST /{PREFIX}/%2F/computeruse/a11y/node/focus HTTP/1.1")
            );
            assert_eq!(
                header(head, "authorization"),
                Some(format!("Bearer {token}").as_str())
            );
            assert_eq!(header(head, "content-type"), Some("application/json"));
            assert_eq!(header(head, "accept"), Some("application/json"));
            assert_eq!(header(head, "accept-encoding"), Some("identity"));
            assert_eq!(header(head, "x-daytona-source"), Some("sdk-rust"));
            assert_eq!(
                header(head, "x-daytona-sdk-version"),
                Some(env!("CARGO_PKG_VERSION"))
            );
            assert_eq!(
                header(head, "user-agent"),
                Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
            );
            assert_eq!(header(head, "x-api-key"), None);
            assert_eq!(header(head, "transfer-encoding"), None);
            assert_eq!(&bytes[end + 4..], br#"{"id":"a11y-id-sentinel"}"#);
            break;
        }
    }
}

async fn no_followup(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(body);
    result
}

async fn exchange(response: Vec<u8>) -> Result<(), Error> {
    let (listener, endpoint) = bind().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut stream, TOKEN).await;
        // A status or encoding rejection can close before the complete response is sent.
        let _ = stream.write_all(&response).await;
        drop(stream);
        no_followup(&listener).await;
    });
    let client = prepared(endpoint.clone(), TOKEN);
    let debug = format!("{client:?}");
    for secret in [TOKEN, PREFIX, &endpoint, "a11y-expiry-sentinel"] {
        assert!(!debug.contains(secret));
    }
    let result = timeout(WATCH, client.accessibility_focus(ID))
        .await
        .unwrap();
    if let Err(error) = &result {
        for text in [format!("{error:?}"), error.to_string()] {
            for secret in [TOKEN, ID, PREFIX, &endpoint, BODY_SECRET] {
                assert!(!text.contains(secret));
            }
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn json_selection_strictness_and_opaque_successes() {
    let nested128 = format!("{}0{}", "[".repeat(128), "]".repeat(128));
    let nested129 = format!("{}0{}", "[".repeat(129), "]".repeat(129));
    for (headers, body, valid) in [
        ("Content-Type: application/json\r\n", &b""[..], true),
        ("Content-Type: application/json\r\n", &b"   "[..], false),
        ("Content-Type: application/json\r\n", &b"{"[..], false),
        (
            "Content-Type: application/json\r\n",
            BODY_SECRET.as_bytes(),
            false,
        ),
        ("Content-Type: application/json\r\n", &b"\xff"[..], false),
        (
            "Content-Type: application/json\r\n",
            &b"{\"x\":1,\"x\":2}"[..],
            false,
        ),
        (
            "Content-Type: APPLICATION/JSON; charset=utf-8\r\n",
            &b"{\"x\":[1,null]}"[..],
            true,
        ),
        (
            "Content-Type: application/problem+json; charset=UTF-8\r\n",
            &b"{"[..],
            false,
        ),
        (
            "Content-Type: application/problem+json\r\n",
            &b"[]"[..],
            true,
        ),
        (
            "Content-Type: application/json\r\n",
            nested128.as_bytes(),
            true,
        ),
        (
            "Content-Type: application/json\r\n",
            nested129.as_bytes(),
            false,
        ),
        ("", &b"{\xff"[..], true),
        ("Content-Type: text/plain\r\n", &b"{"[..], true),
        ("Content-Type: not-a-media-type\r\n", &b"{"[..], true),
        (
            "Content-Type: text/plain\r\nContent-Type: application/json\r\n",
            &b"{"[..],
            true,
        ),
        (
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            &b"{"[..],
            false,
        ),
    ] {
        let result = exchange(response(200, headers, body)).await;
        if valid {
            result.unwrap();
        } else {
            assert!(
                matches!(result, Err(Error::InvalidResponse)),
                "{headers:?} {result:?}"
            );
        }
    }
    let mut invalid_media = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Type: ".to_vec();
    invalid_media.extend_from_slice(b"\xff\r\nConnection: close\r\n\r\n{");
    exchange(invalid_media).await.unwrap();
}

#[tokio::test]
async fn content_encoding_values_are_checked_before_body() {
    for (headers, valid) in [
        ("", true),
        ("Content-Encoding: identity\r\n", true),
        (
            "Content-Encoding: IDENTITY\r\nContent-Encoding: identity\r\n",
            true,
        ),
        ("Content-Encoding: identity, identity\r\n", false),
        ("Content-Encoding: gzip\r\n", false),
        (
            "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
            false,
        ),
    ] {
        let result = exchange(response(200, headers, b"opaque")).await;
        if valid {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(Error::InvalidResponse)));
        }
    }
    let mut invalid = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Encoding: ".to_vec();
    invalid.extend_from_slice(b"\xff\r\nConnection: close\r\n\r\n");
    assert!(matches!(
        exchange(invalid).await,
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn status_precedes_bad_headers_and_unread_body_without_redirect_or_retry() {
    let redirect = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for status in [301, 302, 401, 403] {
        let (listener, endpoint) = bind().await;
        let location = format!("http://{}/redirect", redirect.local_addr().unwrap());
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream, TOKEN).await;
            let head = format!("HTTP/1.1 {status} X\r\nLocation: {location}\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\nContent-Length: 1000000\r\n\r\n{{{BODY_SECRET}");
            stream.write_all(head.as_bytes()).await.unwrap();
            let _ = stream.write_all(&[b'x'; 65_537]).await;
            timeout(WATCH, release_rx).await.unwrap().unwrap();
            no_followup(&listener).await;
        });
        let client = prepared(endpoint.clone(), TOKEN);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let error = timeout(WATCH, client.accessibility_focus_impl(ID, WATCH, Some(&tx)))
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(error, Error::HttpStatus { status: s } if s == status));
        assert!(rx.try_recv().is_err());
        for diagnostic in [format!("{error:?}"), error.to_string()] {
            for secret in [TOKEN, ID, PREFIX, &endpoint, BODY_SECRET] {
                assert!(!diagnostic.contains(secret));
            }
        }
        release_tx.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
    no_followup(&redirect).await;
}

#[tokio::test]
async fn streamed_actual_byte_cap_for_json_and_opaque_with_untrusted_lengths() {
    for json in [false, true] {
        for length in [65536, 65537] {
            for misleading in [false, true] {
                let (listener, endpoint) = bind().await;
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
                let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
                let (finish_tx, finish_rx) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
                    request(&mut stream, TOKEN).await;
                    let media = if json {
                        "application/json"
                    } else {
                        "text/plain"
                    };
                    let length_header = if misleading {
                        "Content-Length: 999999\r\n"
                    } else {
                        ""
                    };
                    let head = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n{length_header}Content-Type: {media}\r\nConnection: close\r\n\r\n1\r\n{}\r\n", if json { '"' } else { 'x' });
                    stream.write_all(head.as_bytes()).await.unwrap();
                    timeout(WATCH, continue_rx).await.unwrap().unwrap();
                    stream.write_all(b"1\r\nx\r\n").await.unwrap();
                    timeout(WATCH, finish_rx).await.unwrap().unwrap();
                    let mut rest = vec![b'x'; length - 2];
                    if json {
                        *rest.last_mut().unwrap() = b'"';
                    }
                    let mut wire = format!("{:x}\r\n", rest.len()).into_bytes();
                    wire.extend_from_slice(&rest);
                    wire.extend_from_slice(b"\r\n0\r\n\r\n");
                    let _ = stream.write_all(&wire).await;
                    drop(stream);
                    no_followup(&listener).await;
                });
                let client = prepared(endpoint, TOKEN);
                let call = client.accessibility_focus_impl(ID, WATCH, Some(&tx));
                tokio::pin!(call);
                tokio::select! {
                    count = rx.recv() => assert_eq!(count, Some(1)),
                    result = &mut call => panic!("finished before body observation: {result:?}"),
                    _ = tokio::time::sleep(WATCH) => panic!("body observation timed out"),
                }
                continue_tx.send(()).unwrap();
                tokio::select! {
                    count = rx.recv() => assert_eq!(count, Some(2)),
                    result = &mut call => panic!("finished before second body observation: {result:?}"),
                    _ = tokio::time::sleep(WATCH) => panic!("second body observation timed out"),
                }
                finish_tx.send(()).unwrap();
                let result = timeout(WATCH, &mut call).await.unwrap();
                if length == 65536 {
                    result.unwrap();
                } else {
                    assert!(matches!(result, Err(Error::ResponseTooLarge)));
                }
                timeout(WATCH, server).await.unwrap().unwrap();
            }
        }
    }
}

#[tokio::test]
async fn cancellation_and_body_deadline_close_peer_after_observed_progress() {
    for cancel in [true, false] {
        let (listener, endpoint) = bind().await;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream, TOKEN).await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n1\r\n[\r\n").await.unwrap();
            let mut byte = [0; 1];
            assert_eq!(
                timeout(WATCH, stream.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            no_followup(&listener).await;
        });
        {
            let client = prepared(endpoint, TOKEN);
            let call = client.accessibility_focus_impl(
                ID,
                if cancel {
                    WATCH
                } else {
                    Duration::from_millis(500)
                },
                Some(&tx),
            );
            tokio::pin!(call);
            tokio::select! {
                count = rx.recv() => assert_eq!(count, Some(1)),
                result = &mut call => panic!("finished before observation: {result:?}"),
                _ = tokio::time::sleep(WATCH) => panic!("observation timed out"),
            }
            if !cancel {
                assert!(matches!(
                    timeout(WATCH, &mut call).await.unwrap(),
                    Err(Error::Timeout)
                ));
            }
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn truncated_body_is_sanitized_transport_error() {
    let (listener, endpoint) = bind().await;
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut stream, TOKEN).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 999\r\nConnection: close\r\n\r\na11y-response-sentinel").await.unwrap();
        stream.shutdown().await.unwrap();
        no_followup(&listener).await;
    });
    let error = timeout(
        WATCH,
        prepared(endpoint.clone(), TOKEN).accessibility_focus(ID),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(matches!(error, Error::Transport));
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [TOKEN, ID, PREFIX, &endpoint, BODY_SECRET] {
            assert!(!text.contains(secret));
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn separate_prepared_pairs_never_cross_endpoints_or_tokens() {
    let (listener_a, endpoint_a) = bind().await;
    let (listener_b, endpoint_b) = bind().await;
    let server = |listener: TcpListener, token: &'static str| {
        tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream, token).await;
            stream.write_all(&response(200, "", b"")).await.unwrap();
            drop(stream);
            no_followup(&listener).await;
        })
    };
    let a = server(listener_a, "first-isolated-bearer");
    let b = server(listener_b, "second-isolated-bearer");
    let client_a = prepared(endpoint_a, "first-isolated-bearer");
    let client_b = prepared(endpoint_b, "second-isolated-bearer");
    let (result_a, result_b) = tokio::join!(
        client_a.accessibility_focus(ID),
        client_b.accessibility_focus(ID)
    );
    result_a.unwrap();
    result_b.unwrap();
    timeout(WATCH, a).await.unwrap().unwrap();
    timeout(WATCH, b).await.unwrap().unwrap();
}

#[tokio::test]
async fn header_deadline_closes_peer_and_does_not_retry() {
    let (listener, endpoint) = bind().await;
    let (received_tx, received_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut stream, TOKEN).await;
        received_tx.send(()).unwrap();
        let mut byte = [0; 1];
        assert_eq!(
            timeout(WATCH, stream.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        no_followup(&listener).await;
    });
    let client = prepared(endpoint.clone(), TOKEN);
    let call = client.accessibility_focus_impl(ID, Duration::from_millis(500), None);
    tokio::pin!(call);
    tokio::select! {
        result = received_rx => result.unwrap(),
        result = &mut call => panic!("finished before request observed: {result:?}"),
        _ = tokio::time::sleep(WATCH) => panic!("request observation timed out"),
    }
    let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
    assert!(matches!(error, Error::Timeout));
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [TOKEN, ID, PREFIX, &endpoint, BODY_SECRET] {
            assert!(!text.contains(secret));
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[test]
fn serialization_failure_is_sanitized() {
    use serde::{ser::Error as _, Serialize, Serializer};

    struct Failing;
    impl Serialize for Failing {
        fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(S::Error::custom("a11y-serialization-sentinel"))
        }
    }
    let error = crate::sandbox_capture_support::encode_capture_json(&Failing).unwrap_err();
    assert!(matches!(error, Error::InvalidConfig));
    for text in [format!("{error:?}"), error.to_string()] {
        assert!(!text.contains("a11y-serialization-sentinel"));
    }
}
