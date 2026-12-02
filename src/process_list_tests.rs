use super::*;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(80);
const TOKEN: &str = "token-secret-sentinel";
const PLATFORM: &str = "platform-secret-sentinel";
const ID: &str = "id-secret-sentinel";
const KIND: &str = "kind-secret-sentinel";
const SENTINEL: &str = "response-secret-sentinel";

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, url)
}
fn prepared(endpoint: String, token: &str) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: token.into(),
        expires_at: "expiry".into(),
    }
}
async fn request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    loop {
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(bytes.len(), end);
    String::from_utf8(bytes).unwrap()
}
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut wire = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    wire.extend_from_slice(body);
    wire
}
async fn quiet(l: &TcpListener) {
    assert!(timeout(QUIET, l.accept()).await.is_err());
}
fn private(error: &Error, endpoint: &str) {
    for rendered in [format!("{error:?}"), error.to_string()] {
        for s in [TOKEN, PLATFORM, ID, KIND, SENTINEL, endpoint] {
            assert!(!rendered.contains(s));
        }
    }
}
async fn exchange(body: &[u8]) -> Result<ProcessList, Error> {
    let (l, endpoint) = listener().await;
    let wire = reply(200, "Content-Type: application/json\r\n", body);
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(&wire).await.unwrap();
    });
    let result = prepared(endpoint.clone(), TOKEN).list_processes().await;
    if let Err(e) = &result {
        private(e, &endpoint);
    }
    timeout(WATCH, task).await.unwrap().unwrap();
    result
}
#[tokio::test]
async fn wire_isolation_and_redacted_projection() {
    let (a, ua) = listener().await;
    let (b, ub) = listener().await;
    let ta = prepared(ua.clone(), TOKEN);
    let tb = prepared(ub.clone(), "second-token-sentinel");
    let server = |l: TcpListener, token: &'static str, other: &'static str| {
        tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let head = request(&mut s).await;
            assert_eq!(
                head.lines().next().unwrap(),
                "GET /prefix/processes HTTP/1.1"
            );
            assert_eq!(
                header(&head, "authorization"),
                Some(format!("Bearer {token}").as_str())
            );
            assert_eq!(header(&head, "accept"), Some("application/json"));
            assert_eq!(header(&head, "accept-encoding"), Some("identity"));
            assert_eq!(header(&head, "x-daytona-source"), Some("sdk-rust"));
            assert_eq!(
                header(&head, "x-daytona-sdk-version"),
                Some(env!("CARGO_PKG_VERSION"))
            );
            assert_eq!(
                header(&head, "user-agent"),
                Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
            );
            assert!(header(&head, "content-type").is_none());
            assert!(!head.contains(other) && !head.contains(PLATFORM));
            let body = format!(
                r#"{{"items":[{{"id":"{ID}","kind":"{KIND}","state":"starting"}},{{"id":"{ID}","kind":"{KIND}","state":"provisioning"}},{{"id":"x","kind":"exec","state":"running"}},{{"id":"y","kind":"pty","state":"terminal"}},{{"id":"z","kind":"","state":""}},{{"id":"q","kind":"future","state":"future"}}],"next_cursor":"{SENTINEL}","extra":{{"value":true}}}}"#
            );
            s.write_all(&reply(200, "Content-Type: application/vnd.test+json; charset=\"utf-8\"\r\nContent-Encoding: identity\r\nContent-Encoding: Identity\r\n", body.as_bytes())).await.unwrap();
            quiet(&l).await;
        })
    };
    let sa = server(a, TOKEN, "second-token-sentinel");
    let sb = server(b, "second-token-sentinel", TOKEN);
    for (list, endpoint) in [
        (ta.list_processes().await.unwrap(), ua),
        (tb.list_processes().await.unwrap(), ub),
    ] {
        let items = list.expose_items();
        assert_eq!(
            items
                .iter()
                .map(|item| (item.expose_id(), item.expose_kind(), item.state()))
                .collect::<Vec<_>>(),
            vec![
                (ID, KIND, ProcessStartState::Starting),
                (ID, KIND, ProcessStartState::Provisioning),
                ("x", "exec", ProcessStartState::Running),
                ("y", "pty", ProcessStartState::Terminal),
                ("z", "", ProcessStartState::Unknown),
                ("q", "future", ProcessStartState::Unknown),
            ]
        );
        for debug in [format!("{list:?}"), format!("{:?}", items[0])] {
            for secret in [ID, KIND, TOKEN, PLATFORM, SENTINEL, endpoint.as_str()] {
                assert!(!debug.contains(secret));
            }
        }
    }
    timeout(WATCH, sa).await.unwrap().unwrap();
    timeout(WATCH, sb).await.unwrap().unwrap();
    assert!(exchange(br#"{"items":[]}"#)
        .await
        .unwrap()
        .expose_items()
        .is_empty());
}
#[tokio::test]
async fn strict_projection_and_limits() {
    for body in [
        "[]",
        "null",
        "{}",
        r#"{"items":null}"#,
        r#"{"items":{}}"#,
        r#"{"items":"bad"}"#,
        r#"{"items":[null]}"#,
        r#"{"items":[{}]}"#,
        r#"{"items":[{"id":null,"kind":"x","state":"x"}]}"#,
        r#"{"items":[{"id":1,"kind":"x","state":"x"}]}"#,
        r#"{"items":[{"id":"","kind":"x","state":"x"}]}"#,
        r#"{"items":[{"id":"x","state":"x"}]}"#,
        r#"{"items":[{"id":"x","kind":null,"state":"x"}]}"#,
        r#"{"items":[{"id":"x","kind":1,"state":"x"}]}"#,
        r#"{"items":[{"id":"x","kind":"x"}]}"#,
        r#"{"items":[{"id":"x","kind":"x","state":null}]}"#,
        r#"{"items":[{"id":"x","kind":"x","state":1}]}"#,
        r#"{"items":[{"id":"x","kind":"x","state":"x"},{}]}"#,
        r#"{"items":[],"extra":{"x":1,"x":2}}"#,
        r#"{"items":[]} trailing"#,
        r#"{"items":[],"extra":1e9999}"#,
        r#"{"items":[],"extra":[}"#,
    ] {
        assert!(
            matches!(exchange(body.as_bytes()).await, Err(Error::InvalidResponse)),
            "{body}"
        );
    }
    assert!(matches!(
        exchange(b"{\"items\":[],\"extra\":\"\xff\"}").await,
        Err(Error::InvalidResponse)
    ));
    let item = r#"{"id":"x","kind":"x","state":"x"}"#;
    let a = vec![item; 256].join(",");
    let b = vec![item; 257].join(",");
    assert_eq!(
        exchange(format!("{{\"items\":[{a}]}}").as_bytes())
            .await
            .unwrap()
            .expose_items()
            .len(),
        256
    );
    for body in [
        format!("{{\"items\":[{b}]}}"),
        format!("{{\"items\":[{{}},{a}]}}"),
    ] {
        assert!(matches!(
            exchange(body.as_bytes()).await,
            Err(Error::ResponseTooLarge)
        ));
    }
    let invalid = format!("{{\"items\":[{b}],\"extra\":{{\"a\":1,\"a\":2}}}}");
    assert!(matches!(
        exchange(invalid.as_bytes()).await,
        Err(Error::InvalidResponse)
    ));
}

#[tokio::test]
async fn status_first_redirect_and_header_validation() {
    for status in [302, 400, 403, 404, 500] {
        let (l, endpoint) = listener().await;
        let (redirect, dest) = listener().await;
        let (done, wait) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: bad\r\nContent-Encoding: gzip\r\nLocation: {dest}/leak\r\nContent-Length: 999\r\n\r\n").as_bytes()).await.unwrap();
            timeout(WATCH, wait).await.unwrap().unwrap();
            quiet(&l).await;
            quiet(&redirect).await;
        });
        let e = timeout(WATCH, prepared(endpoint.clone(), TOKEN).list_processes())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        private(&e, &endpoint);
        done.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
    }
    for headers in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json, application/json\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json; =bad\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
    ] {
        let (l, endpoint) = listener().await;
        let (done, wait) = tokio::sync::oneshot::channel();
        let wire = format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 999\r\n\r\n");
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(wire.as_bytes()).await.unwrap();
            timeout(WATCH, wait).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let e = timeout(WATCH, prepared(endpoint.clone(), TOKEN).list_processes())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(e, Error::InvalidResponse, "{headers}");
        private(&e, &endpoint);
        done.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
    }
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(br#"{"items":[]}"#).unwrap();
    let compressed = encoder.finish().unwrap();
    let (l, endpoint) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(&reply(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &compressed,
        ))
        .await
        .unwrap();
    });
    assert!(matches!(
        prepared(endpoint, TOKEN).list_processes().await,
        Err(Error::InvalidResponse)
    ));
    timeout(WATCH, task).await.unwrap().unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn split_chunk_actual_byte_limit() {
    for size in [65_536, 65_537] {
        let (l, endpoint) = listener().await;
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
        let (go_tx, go_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"items\":[]}").await.unwrap();
            timeout(WATCH, go_rx).await.unwrap().unwrap();
            s.write_all(&vec![b' '; size - br#"{"items":[]}"#.len()])
                .await
                .unwrap();
            s.shutdown().await.unwrap();
            quiet(&l).await;
        });
        let op = tokio::spawn(async move { prepared(endpoint, TOKEN).list_processes().await });
        timeout(WATCH, seen_rx).await.unwrap().unwrap();
        go_tx.send(()).unwrap();
        let result = timeout(WATCH, op).await.unwrap().unwrap();
        if size == 65_536 {
            assert!(result.unwrap().expose_items().is_empty());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}
#[tokio::test(flavor = "current_thread")]
async fn request_and_body_timeouts_and_observed_cancellation() {
    for body_phase in [false, true] {
        let (l, endpoint) = listener().await;
        let (sent, received) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            if body_phase {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"items\":[").await.unwrap();
            }
            sent.send(()).unwrap();
            let mut buf = [0; 8];
            match timeout(WATCH, s.read(&mut buf)).await.unwrap() {
                Ok(0) => (),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ) => {}
                other => panic!("expected closure: {other:?}"),
            }
            quiet(&l).await;
        });
        let t = prepared(endpoint.clone(), TOKEN);
        let op =
            tokio::spawn(async move { t.list_processes_inner(Duration::from_millis(150)).await });
        timeout(WATCH, received).await.unwrap().unwrap();
        let e = timeout(WATCH, op).await.unwrap().unwrap().unwrap_err();
        assert_eq!(e, Error::Timeout);
        private(&e, &endpoint);
        timeout(WATCH, task).await.unwrap().unwrap();
    }
    let (l, endpoint) = listener().await;
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER
        .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"items\":[").await.unwrap();
        let mut b = [0; 8];
        match timeout(WATCH, s.read(&mut b)).await.unwrap() {
            Ok(0) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ) => {}
            other => panic!("expected closure: {other:?}"),
        }
        quiet(&l).await;
    });
    let op = tokio::spawn(async move { prepared(endpoint, TOKEN).list_processes().await });
    timeout(WATCH, seen_rx).await.unwrap().unwrap();
    op.abort();
    assert!(timeout(WATCH, op)
        .await
        .unwrap()
        .unwrap_err()
        .is_cancelled());
    timeout(WATCH, task).await.unwrap().unwrap();
}
