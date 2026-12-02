use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

fn prepared(endpoint: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: "token-secret".into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn read_request(s: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|x| x == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..i]).unwrap();
            let len = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= i + 4 + len {
                return data;
            }
        }
    }
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}
async fn serve(response: Vec<u8>) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!(
        "http://{}/url-secret/prefix%2Fpart",
        l.local_addr().unwrap()
    ));
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let req = read_request(&mut s).await;
        let _ = s.write_all(&response).await;
        assert!(timeout(Duration::from_millis(40), l.accept())
            .await
            .is_err());
        req
    });
    (p, t)
}
fn assert_safe(e: &Error) {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        for s in [format!("{err:?}"), err.to_string()] {
            for marker in [
                "id-secret",
                "url-secret",
                "token-secret",
                "api-secret",
                "body-secret",
            ] {
                assert!(!s.contains(marker), "leaked {marker}");
            }
        }
        source = err.source();
    }
}
async fn request(response: Vec<u8>) -> Result<(), Error> {
    let (p, t) = serve(response.clone()).await;
    let legacy = p
        .request_process_signal_inner("id-secret", ProcessSignal::Term, Duration::from_secs(2))
        .await;
    t.await.unwrap();
    if let Err(e) = &legacy {
        assert_safe(e);
    }
    let (p, t) = serve(response).await;
    let extended = p
        .request_process_signal_options_inner(
            "id-secret",
            ExtendedProcessSignal::Term,
            Some(ProcessSignalEscalation {
                after: Duration::ZERO,
                target: None,
            }),
            Duration::from_secs(2),
        )
        .await;
    t.await.unwrap();
    if let Err(e) = &extended {
        assert_safe(e);
    }
    assert_eq!(legacy, extended);
    legacy
}
#[tokio::test]
async fn wire_variants_and_validation() {
    for (signal, expected) in [
        (ProcessSignal::Term, "SIGTERM"),
        (ProcessSignal::Kill, "SIGKILL"),
        (ProcessSignal::Int, "SIGINT"),
    ] {
        let (p, t) = serve(reply(204, "", b"")).await;
        p.request_process_signal(" 雪😀/%2F% ?# ", signal)
            .await
            .unwrap();
        let req = String::from_utf8(t.await.unwrap()).unwrap();
        let (h, b) = req.split_once("\r\n\r\n").unwrap();
        assert!(h.starts_with("POST /url-secret/prefix%2Fpart/processes/%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20/signals HTTP/1.1\r\n"));
        let lower = h.to_ascii_lowercase();
        for header in [
            "authorization: bearer token-secret".to_string(),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "content-type: application/json".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(lower.lines().any(|l| l == header));
        }
        assert!(!lower.contains("api-secret"));
        assert_eq!(b, format!(r#"{{"signal":"{expected}"}}"#));
    }
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!("http://{}", l.local_addr().unwrap()));
    drop(p.request_process_signal("valid", ProcessSignal::Int));
    for id in ["", " \u{1c}\u{85}", ".", ".."] {
        let err = p
            .request_process_signal(id, ProcessSignal::Kill)
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidProcessId);
        assert_safe(&err);
    }
    assert!(timeout(Duration::from_millis(80), l.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn response_projection_and_strict_validation() {
    for (h, b) in [
        ("", &b"\xffbody-secret"[..]),
        ("Content-Type: application/json\r\n", b""),
        ("Content-Type: APPLICATION/JSON; charset=utf-8\r\n", b"null"),
        ("Content-Type: application/problem+json\r\n", b"3"),
        ("Content-Type: application/json\r\n", b"[]"),
        (
            "Content-Type: application/json\r\n",
            br#"{"missing":null,"unknown":true}"#,
        ),
    ] {
        assert!(request(reply(200, h, b)).await.is_ok());
    }
    let depth = format!("{}0{}", "[".repeat(130), "]".repeat(130));
    for b in [
        &b"\xff"[..],
        b"{",
        br#"{"x":{"a":1,"a":2}}"#,
        b"1e9999",
        depth.as_bytes(),
    ] {
        assert_eq!(
            request(reply(200, "Content-Type: application/json\r\n", b)).await,
            Err(Error::InvalidResponse)
        );
    }
    assert!(request(reply(200, "Content-Encoding: Identity\r\n", b"ok"))
        .await
        .is_ok());
    for h in [
        "Content-Encoding: gzip\r\n",
        "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
    ] {
        assert_eq!(
            request(reply(200, h, b"body-secret")).await,
            Err(Error::InvalidResponse)
        );
    }
}
#[tokio::test]
async fn statuses_and_limits() {
    for status in [
        301, 302, 303, 307, 308, 400, 401, 403, 404, 409, 422, 429, 500, 503,
    ] {
        let r = request(reply(
            status,
            "Content-Encoding: gzip\r\nLocation: http://127.0.0.1:1/\r\n",
            b"body-secret",
        ))
        .await;
        assert_eq!(r, Err(Error::HttpStatus { status }));
    }
    assert!(request(reply(200, "", &vec![b'x'; 65536])).await.is_ok());
    assert_eq!(
        request(reply(200, "", &vec![b'x'; 65537])).await,
        Err(Error::ResponseTooLarge)
    );
    let mut r =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for size in [32768, 32768, 1] {
        r.extend_from_slice(format!("{size:X}\r\n").as_bytes());
        r.extend(vec![b'x'; size]);
        r.extend_from_slice(b"\r\n");
    }
    r.extend_from_slice(b"0\r\n\r\n");
    assert_eq!(request(r).await, Err(Error::ResponseTooLarge));
}
#[tokio::test]
async fn cancellation_and_network_failures() {
    for mode in 0..6 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(format!("http://{}/url-secret", l.local_addr().unwrap()));
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            read_request(&mut s).await;
            if mode == 2 {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\na")
                    .await
                    .unwrap();
            }
            if mode == 3 || mode == 5 {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\na")
                    .await
                    .unwrap();
            }
            tx.send(()).unwrap();
            if mode == 0 || mode == 2 || mode == 3 || mode == 4 {
                tokio::time::sleep(Duration::from_millis(180)).await;
            }
            drop(s);
            assert!(timeout(Duration::from_millis(80), l.accept())
                .await
                .is_err());
        });
        let task = tokio::spawn(async move {
            if mode == 0 {
                p.request_process_signal("id-secret", ProcessSignal::Term)
                    .await
            } else {
                p.request_process_signal_inner(
                    "id-secret",
                    ProcessSignal::Term,
                    Duration::from_millis(80),
                )
                .await
            }
        });
        rx.await.unwrap();
        if mode == 0 {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let e = task.await.unwrap().unwrap_err();
            assert_safe(&e);
            if mode == 1 || mode == 5 {
                assert!(matches!(e, Error::Transport));
            } else {
                assert!(matches!(e, Error::Timeout));
            }
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn streamed_boundary_and_status_without_body_wait() {
    for (sizes, expected) in [
        (vec![20000, 20000, 25536], Ok(())),
        (vec![20000, 20000, 25536, 1], Err(Error::ResponseTooLarge)),
    ] {
        let mut r =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for size in sizes {
            r.extend_from_slice(format!("{size:X}\r\n").as_bytes());
            r.extend(vec![b'x'; size]);
            r.extend_from_slice(b"\r\n");
        }
        r.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(request(r).await, expected);
    }
    // An advertised length larger than the stream cannot defeat the actual cap.
    let mut r = b"HTTP/1.1 200 OK\r\nContent-Length: 90000\r\nConnection: close\r\n\r\n".to_vec();
    r.extend(vec![b'x'; 65537]);
    assert_eq!(request(r).await, Err(Error::ResponseTooLarge));

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!("http://{}/url-secret", l.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        read_request(&mut s).await;
        s.write_all(
            b"HTTP/1.1 409 Conflict\r\nContent-Length: 999999\r\nContent-Encoding: gzip\r\n\r\n",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(timeout(Duration::from_millis(50), l.accept())
            .await
            .is_err());
    });
    let result = timeout(
        Duration::from_millis(100),
        p.request_process_signal("id-secret", ProcessSignal::Term),
    )
    .await
    .unwrap();
    assert_eq!(result, Err(Error::HttpStatus { status: 409 }));
    server.await.unwrap();
}

#[tokio::test]
async fn extended_wire_mapping_and_legacy_conversion() {
    fn exhaustive(s: ProcessSignal) -> ExtendedProcessSignal {
        match s {
            ProcessSignal::Term => ExtendedProcessSignal::Term,
            ProcessSignal::Kill => ExtendedProcessSignal::Kill,
            ProcessSignal::Int => ExtendedProcessSignal::Int,
        }
    }
    for s in [ProcessSignal::Term, ProcessSignal::Kill, ProcessSignal::Int] {
        assert_eq!(ExtendedProcessSignal::from(s), exhaustive(s));
    }
    for (signal, name) in [
        (ExtendedProcessSignal::Term, "SIGTERM"),
        (ExtendedProcessSignal::Kill, "SIGKILL"),
        (ExtendedProcessSignal::Int, "SIGINT"),
        (ExtendedProcessSignal::Hup, "SIGHUP"),
        (ExtendedProcessSignal::Quit, "SIGQUIT"),
        (ExtendedProcessSignal::Usr1, "SIGUSR1"),
        (ExtendedProcessSignal::Usr2, "SIGUSR2"),
    ] {
        for scheduled in [false, true] {
            let (p, t) = serve(reply(204, "", b"")).await;
            let options = scheduled.then_some(ProcessSignalEscalation {
                after: Duration::from_millis(2),
                target: Some(signal),
            });
            p.request_process_signal_with_options(" 雪😀/%2F% ?# ", signal, options)
                .await
                .unwrap();
            let req = String::from_utf8(t.await.unwrap()).unwrap();
            let (headers, body) = req.split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("POST /url-secret/prefix%2Fpart/processes/%20%E9%9B%AA%F0%9F%98%80%2F%252F%25%20%3F%23%20/signals HTTP/1.1\r\n"));
            let headers = headers.to_ascii_lowercase();
            for h in [
                "authorization: bearer token-secret".to_string(),
                "accept: application/json".into(),
                "accept-encoding: identity".into(),
                "content-type: application/json".into(),
                "x-daytona-source: sdk-rust".into(),
                format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
                format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
            ] {
                assert!(headers.lines().any(|line| line == h));
            }
            assert!(!headers.contains("api-secret"));
            let expected = if scheduled {
                format!(r#"{{"signal":"{name}","escalateAfterMs":2,"escalateTo":"{name}"}}"#)
            } else {
                format!(r#"{{"signal":"{name}"}}"#)
            };
            assert_eq!(body, expected);
        }
    }
}

#[tokio::test]
async fn escalation_rounding_validation_and_laziness() {
    for (after, ms) in [
        (Duration::ZERO, 0),
        (Duration::from_nanos(1), 1),
        (Duration::from_micros(1001), 2),
        (Duration::from_millis(2), 2),
        (Duration::from_secs(600), 600000),
    ] {
        let (p, t) = serve(reply(204, "", b"")).await;
        p.request_process_signal_with_options(
            "id-secret",
            ExtendedProcessSignal::Hup,
            Some(ProcessSignalEscalation {
                after,
                target: None,
            }),
        )
        .await
        .unwrap();
        let req = String::from_utf8(t.await.unwrap()).unwrap();
        assert_eq!(
            req.split_once("\r\n\r\n").unwrap().1,
            format!(r#"{{"signal":"SIGHUP","escalateAfterMs":{ms},"escalateTo":"SIGKILL"}}"#)
        );
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = prepared(format!(
        "http://{}/url-secret",
        listener.local_addr().unwrap()
    ));
    let invalid = ProcessSignalEscalation {
        after: Duration::MAX,
        target: None,
    };
    drop(p.request_process_signal_with_options(
        "id-secret",
        ExtendedProcessSignal::Term,
        Some(invalid),
    ));
    for id in ["", " \u{1c}\u{85}", ".", ".."] {
        let err = p
            .request_process_signal_with_options(id, ExtendedProcessSignal::Term, Some(invalid))
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidProcessId);
        assert_safe(&err);
    }
    for after in [
        Duration::from_secs(600) + Duration::from_nanos(1),
        Duration::MAX,
    ] {
        let err = p
            .request_process_signal_with_options(
                "id-secret",
                ExtendedProcessSignal::Term,
                Some(ProcessSignalEscalation {
                    after,
                    target: None,
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err, Error::InvalidProcessSignalEscalation);
        assert_safe(&err);
    }
    assert!(timeout(Duration::from_millis(80), listener.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn escalation_no_local_timer_after_success_or_cancellation() {
    for cancel in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = prepared(format!(
            "http://{}/url-secret",
            listener.local_addr().unwrap()
        ));
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req = read_request(&mut stream).await;
            assert!(String::from_utf8(req)
                .unwrap()
                .ends_with(r#"{"signal":"SIGTERM","escalateAfterMs":20,"escalateTo":"SIGKILL"}"#));
            if !cancel {
                stream.write_all(&reply(204, "", b"")).await.unwrap();
            }
            tx.send(()).unwrap();
            assert!(timeout(Duration::from_millis(180), listener.accept())
                .await
                .is_err());
        });
        let task = tokio::spawn(async move {
            p.request_process_signal_with_options(
                "id-secret",
                ExtendedProcessSignal::Term,
                Some(ProcessSignalEscalation {
                    after: Duration::from_millis(20),
                    target: None,
                }),
            )
            .await
        });
        rx.await.unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            task.await.unwrap().unwrap();
        }
        server.await.unwrap();
    }
}
