use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Duration},
};

fn prepared(listener: &TcpListener, token: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!(
            "http://{}/origin-secret/prefix%2Fpart",
            listener.local_addr().unwrap()
        ),
        token: token.into(),
        expires_at: "expiry".into(),
    }
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn header<'a>(headers: &'a str, key: &str) -> Option<&'a str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(name, value)| name.eq_ignore_ascii_case(key).then_some(value.trim()))
}

async fn read_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut buf = [0; 4096];
    let (end, len) = loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        all.extend_from_slice(&buf[..n]);
        if let Some(i) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&all[..i]).unwrap();
            let len = header(h, "content-length")
                .unwrap()
                .parse::<usize>()
                .unwrap();
            assert!(header(h, "transfer-encoding").is_none());
            break (i + 4, len);
        }
    };
    while all.len() < end + len {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        all.extend_from_slice(&buf[..n]);
    }
    assert_eq!(all.len(), end + len);
    (
        String::from_utf8(all[..end].to_vec()).unwrap(),
        all[end..].to_vec(),
    )
}

async fn serve(
    token: &str,
    status: u16,
    response_body: &'static [u8],
) -> (PreparedToolbox, tokio::task::JoinHandle<(String, Vec<u8>)>) {
    let listener = listener().await;
    let toolbox = prepared(&listener, token);
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;
        let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response_body.len());
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.write_all(response_body).await;
        assert!(timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err());
        request
    });
    (toolbox, task)
}

fn assert_safe(error: &Error) {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = source {
        for rendered in [format!("{err:?}"), err.to_string()] {
            for secret in [
                "input-secret",
                "id-secret",
                "token-secret",
                "origin-secret",
                "body-secret",
            ] {
                assert!(!rendered.contains(secret), "leaked {secret}");
            }
        }
        source = err.source();
    }
}

#[tokio::test]
async fn text_binary_empty_and_wire_isolation() {
    let text = "雪😀e\u{301}\0\"\\\r\n";
    let binary = [0xfb, 0xff, 0x00, 0xff];
    let (a, ta) = serve("token-secret", 204, b"").await;
    let (b, tb) = serve("other-token", 200, b"").await;
    a.request_process_stdin_write(" 雪😀/%2F% ?# ", ProcessStdin::Text(text))
        .await
        .unwrap();
    b.request_process_stdin_write("other", ProcessStdin::Bytes(&binary))
        .await
        .unwrap();
    let (ha, ba) = ta.await.unwrap();
    let (hb, bb) = tb.await.unwrap();
    assert_eq!(ha.lines().next().unwrap(), "POST /origin-secret/prefix%2Fpart/processes/%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20/stdin HTTP/1.1");
    assert_eq!(
        hb.lines().next().unwrap(),
        "POST /origin-secret/prefix%2Fpart/processes/other/stdin HTTP/1.1"
    );
    for (name, value) in [
        ("authorization", "Bearer token-secret"),
        ("accept", "application/json"),
        ("accept-encoding", "identity"),
        ("content-type", "application/json"),
        ("x-daytona-source", "sdk-rust"),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION")),
        (
            "user-agent",
            concat!("sdk-rust/", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(header(&ha, name), Some(value));
    }
    assert_eq!(header(&hb, "authorization"), Some("Bearer other-token"));
    assert!(!hb.contains("token-secret"));
    assert!(!ha.contains("api-secret"));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&ba).unwrap(),
        serde_json::json!({"eof":false,"data":text})
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bb).unwrap(),
        serde_json::json!({"eof":false,"data":"+/8A/w==","encoding":"base64"})
    );
    for binary in [false, true] {
        let (p, task) = serve("token-secret", 204, b"").await;
        let input = if binary {
            ProcessStdin::Bytes(b"")
        } else {
            ProcessStdin::Text("")
        };
        p.request_process_stdin_write("empty", input).await.unwrap();
        let (_, body) = task.await.unwrap();
        let expected = if binary {
            serde_json::json!({"eof":false,"data":"","encoding":"base64"})
        } else {
            serde_json::json!({"eof":false,"data":""})
        };
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            expected
        );
    }
}

#[tokio::test]
async fn size_boundaries_and_invalid_id_are_preflighted() {
    let listener = listener().await;
    let p = prepared(&listener, "token-secret");
    let oversized = "a".repeat(65_537);
    for id in ["", " ", "\u{1c}\u{85}\u{a0}", ".", ".."] {
        let e = p
            .request_process_stdin_write(id, ProcessStdin::Text(&oversized))
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidProcessId);
        assert_safe(&e);
    }
    let e = p
        .request_process_stdin_write("id-secret", ProcessStdin::Text(&oversized))
        .await
        .unwrap_err();
    assert_eq!(e, Error::InvalidConfig);
    let escaped = "\0".repeat(12_000);
    let escaped_body = serde_json::to_vec(&WriteBody {
        eof: false,
        data: &escaped,
        encoding: None,
    })
    .unwrap();
    assert!(escaped.len() < 65_536 && escaped_body.len() > 65_536);
    assert_eq!(
        p.request_process_stdin_write("id-secret", ProcessStdin::Text(&escaped))
            .await,
        Err(Error::InvalidConfig)
    );
    assert_eq!(
        p.request_process_stdin_write("id-secret", ProcessStdin::Bytes(&vec![0; 65_537]))
            .await,
        Err(Error::InvalidConfig)
    );
    drop(p.request_process_stdin_write("valid", ProcessStdin::Text("unpolled")));
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());

    let overhead = serde_json::to_vec(&WriteBody {
        eof: false,
        data: "",
        encoding: None,
    })
    .unwrap()
    .len();
    for target in [65_536, 65_537] {
        let text = "a".repeat(target - overhead);
        let measured = serde_json::to_vec(&WriteBody {
            eof: false,
            data: &text,
            encoding: None,
        })
        .unwrap();
        assert_eq!(measured.len(), target);
        if target == 65_536 {
            let (p, task) = serve("token-secret", 204, b"").await;
            p.request_process_stdin_write("id-secret", ProcessStdin::Text(&text))
                .await
                .unwrap();
            assert_eq!(task.await.unwrap().1, measured);
        } else {
            assert_eq!(
                p.request_process_stdin_write("id-secret", ProcessStdin::Text(&text))
                    .await,
                Err(Error::InvalidConfig)
            );
        }
    }
    for target in [65_536, 65_537] {
        // NUL expands to six JSON bytes, so the remainder controls the exact size.
        let text = format!("\0{}", "a".repeat(target - overhead - 6));
        let measured = serde_json::to_vec(&WriteBody {
            eof: false,
            data: &text,
            encoding: None,
        })
        .unwrap();
        assert_eq!(measured.len(), target);
        assert!(measured.len() > text.len() + overhead);
        if target == 65_536 {
            let (toolbox, task) = serve("token-secret", 204, b"").await;
            toolbox
                .request_process_stdin_write("id-secret", ProcessStdin::Text(&text))
                .await
                .unwrap();
            assert_eq!(task.await.unwrap().1, measured);
        } else {
            assert_eq!(
                p.request_process_stdin_write("id-secret", ProcessStdin::Text(&text))
                    .await,
                Err(Error::InvalidConfig)
            );
        }
    }
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn binary_padding_and_compact_body_cap() {
    for (input, expected) in [
        (b"".as_slice(), ""),
        (b"f".as_slice(), "Zg=="),
        (b"fo".as_slice(), "Zm8="),
        (b"foo".as_slice(), "Zm9v"),
        (b"\xfb\xff".as_slice(), "+/8="),
    ] {
        assert_eq!(base64(input), expected);
    }
    let overhead = serde_json::to_vec(&WriteBody {
        eof: false,
        data: "",
        encoding: Some("base64"),
    })
    .unwrap()
    .len();
    // Base64 length increases in multiples of four; depending on the fixed
    // JSON overhead, the exact cap or cap+1 may be unattainable for bytes.
    let max_encoded = (65_536 - overhead) / 4 * 4;
    let max_input = max_encoded / 4 * 3;
    for n in [max_input - 2, max_input - 1, max_input, max_input + 1] {
        let input = vec![0xff; n];
        let encoded = base64(&input);
        let measured = serde_json::to_vec(&WriteBody {
            eof: false,
            data: &encoded,
            encoding: Some("base64"),
        })
        .unwrap();
        if measured.len() <= 65_536 {
            let (p, task) = serve("token-secret", 204, b"").await;
            p.request_process_stdin_write("id-secret", ProcessStdin::Bytes(&input))
                .await
                .unwrap();
            assert_eq!(task.await.unwrap().1, measured);
        } else {
            let listener = listener().await;
            let p = prepared(&listener, "token-secret");
            assert_eq!(
                p.request_process_stdin_write("id-secret", ProcessStdin::Bytes(&input))
                    .await,
                Err(Error::InvalidConfig)
            );
            assert!(timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err());
        }
    }
}

#[tokio::test]
async fn debug_errors_and_cancellation_are_redacted_and_no_replay() {
    for debug in [
        format!("{:?}", ProcessStdin::Text("input-secret")),
        format!("{:?}", ProcessStdin::Bytes(b"input-secret")),
    ] {
        assert_eq!(debug, "ProcessStdin([REDACTED])");
    }
    let (p, task) = serve("token-secret", 409, b"body-secret").await;
    let e = p
        .request_process_stdin_write("id-secret", ProcessStdin::Text("input-secret"))
        .await
        .unwrap_err();
    assert_eq!(e, Error::HttpStatus { status: 409 });
    assert_safe(&e);
    task.await.unwrap();

    let listener = listener().await;
    let p = prepared(&listener, "token-secret");
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_request(&mut stream).await;
        tx.send(request).unwrap();
        let mut byte = [0; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), stream.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err());
    });
    let call = tokio::spawn(async move {
        p.request_process_stdin_write("id-secret", ProcessStdin::Text("input-secret"))
            .await
    });
    let (headers, body) = rx.await.unwrap();
    assert_eq!(
        headers.lines().next(),
        Some("POST /origin-secret/prefix%2Fpart/processes/id-secret/stdin HTTP/1.1")
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"eof":false,"data":"input-secret"})
    );
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    task.await.unwrap();
}
