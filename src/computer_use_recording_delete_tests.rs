use super::*;
use crate::PreparedToolbox;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(50);
const TOKEN: &str = "synthetic-delete-bearer";

async fn bind() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix/%2F/雪", listener.local_addr().unwrap());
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

async fn request(stream: &mut TcpStream, segment: &str) {
    let mut bytes = Vec::new();
    loop {
        let mut buf = [0; 4096];
        let n = timeout(WATCH, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        assert!(bytes.len() < 16384);
        if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    assert!(bytes.ends_with(b"\r\n\r\n"));
    let text = std::str::from_utf8(&bytes).unwrap();
    assert_eq!(
        text.lines().next().unwrap(),
        format!("DELETE /prefix/%2F/%E9%9B%AA/computeruse/recordings/{segment} HTTP/1.1")
    );
    let header = |name: &str| {
        text.lines()
            .filter_map(|l| l.split_once(':'))
            .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
    };
    assert_eq!(
        header("authorization"),
        Some("Bearer synthetic-delete-bearer")
    );
    assert_eq!(header("accept"), Some("application/json"));
    assert_eq!(header("accept-encoding"), Some("identity"));
    assert_eq!(header("x-daytona-source"), Some("sdk-rust"));
    assert_eq!(
        header("x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        header("user-agent"),
        Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
    );
    assert_eq!(header("content-type"), None);
    assert_eq!(header("transfer-encoding"), None);
    assert!(matches!(header("content-length"), None | Some("0")));
    let mut extra = [0; 1];
    assert!(timeout(QUIET, stream.read(&mut extra)).await.is_err());
}

async fn no_followup(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

async fn exchange(id: &str, segment: &str, response: Vec<u8>) -> Result<(), Error> {
    let (listener, endpoint) = bind().await;
    let segment = segment.to_owned();
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut stream, &segment).await;
        stream.write_all(&response).await.unwrap();
        drop(stream);
        no_followup(&listener).await;
    });
    let result = timeout(WATCH, prepared(endpoint).delete_recording(id))
        .await
        .unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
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

fn chunked(content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut result = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n").into_bytes();
    for chunk in body.chunks(8192) {
        result.extend_from_slice(format!("{:X}\r\n", chunk.len()).as_bytes());
        result.extend_from_slice(chunk);
        result.extend_from_slice(b"\r\n");
    }
    result.extend_from_slice(b"0\r\n\r\n");
    result
}

#[tokio::test]
async fn segment_wire_and_guards() {
    for (id, segment) in [
        (" 雪/a%?#+&=~ ", "%20%E9%9B%AA%2Fa%25%3F%23%2B%26%3D~%20"),
        (" . ", "%20.%20"),
        (" .. ", "%20..%20"),
        ("\u{1c}a\u{2003}", "%1Ca%E2%80%83"),
    ] {
        exchange(id, segment, response(204, "", b"")).await.unwrap();
    }
    let (listener, endpoint) = bind().await;
    let client = prepared(endpoint);
    for id in [
        "",
        " ",
        "\t\n\r",
        "\u{a0}\u{2003}\u{3000}",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        ".",
        "..",
    ] {
        assert!(matches!(
            client.delete_recording(id).await,
            Err(Error::InvalidConfig)
        ));
    }
    no_followup(&listener).await;
}

#[tokio::test]
async fn acknowledgements_and_status_precedence() {
    for (status, headers, body) in [
        (200, "", &b""[..]),
        (201, "Content-Type: text/plain\r\n", &b"opaque"[..]),
        (
            202,
            "Content-Type: application/json; charset=utf-8\r\n",
            &b"{\"ok\":true}"[..],
        ),
        (204, "Content-Encoding: identity\r\n", &b""[..]),
        (
            299,
            "Content-Type: application/problem+json\r\n",
            &b"[1,null]"[..],
        ),
    ] {
        exchange("id", "id", response(status, headers, body))
            .await
            .unwrap();
    }
    for (headers, body) in [
        ("Content-Type: application/json\r\n", &b"{"[..]),
        (
            "Content-Type: application/problem+json\r\n",
            &b"{\"x\":1,\"x\":2}"[..],
        ),
        ("Content-Encoding: gzip\r\n", &b"opaque"[..]),
    ] {
        assert!(matches!(
            exchange("id", "id", response(200, headers, body)).await,
            Err(Error::InvalidResponse)
        ));
    }
    let redirect = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!(
        "Location: http://{}/leak\r\nContent-Encoding: gzip\r\n",
        redirect.local_addr().unwrap()
    );
    for status in [302, 404] {
        let error = exchange(
            "secret-id",
            "secret-id",
            response(status, &location, b"secret-server-body"),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, Error::HttpStatus { status: s } if s == status));
        let text = format!("{error:?} {error}");
        for secret in [TOKEN, "secret-id", "secret-server-body"] {
            assert!(!text.contains(secret));
        }
    }
    no_followup(&redirect).await;
}

#[tokio::test]
async fn actual_chunked_byte_limits_for_opaque_and_json() {
    for json in [false, true] {
        for size in [65536, 65537] {
            let body = if json {
                format!("\"{}\"", "x".repeat(size - 2)).into_bytes()
            } else {
                vec![b'x'; size]
            };
            let result = exchange(
                "id",
                "id",
                chunked(
                    if json {
                        "application/json"
                    } else {
                        "application/octet-stream"
                    },
                    &body,
                ),
            )
            .await;
            if size == 65536 {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(Error::ResponseTooLarge)));
            }
        }
    }
}

#[tokio::test]
async fn cancellation_and_timeout_close_peer_without_followup() {
    for cancel in [true, false] {
        let (listener, endpoint) = bind().await;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            request(&mut stream, "id").await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n1\r\n[\r\n").await.unwrap();
            let mut buf = [0; 1];
            assert_eq!(
                timeout(WATCH, stream.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            no_followup(&listener).await;
        });
        {
            let client = prepared(endpoint);
            let future = client.delete_recording_observed(
                "id",
                if cancel {
                    WATCH
                } else {
                    Duration::from_millis(400)
                },
                &tx,
            );
            tokio::pin!(future);
            tokio::select! {
                count = rx.recv() => assert_eq!(count, Some(1)),
                result = &mut future => panic!("request ended before observation: {result:?}"),
                _ = tokio::time::sleep(WATCH) => panic!("observation timed out"),
            }
            if !cancel {
                assert!(matches!(
                    timeout(WATCH, &mut future).await.unwrap(),
                    Err(Error::Timeout)
                ));
            }
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
