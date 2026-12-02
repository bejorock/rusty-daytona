use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "secret-token".into(),
        expires_at: "expiry".into(),
    }
}
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = [0; 8192];
    let mut data = Vec::new();
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..p]).unwrap();
            let len = h
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find_map(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= p + 4 + len {
                return (h.into(), data[p + 4..p + 4 + len].to_vec());
            }
        }
    }
}
fn head<'a>(h: &'a str, key: &str) -> Option<&'a str> {
    h.lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(key).then_some(v.trim()))
}
fn response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}
async fn exchange(
    files: &[(&str, &[u8])],
    atomic: bool,
    reply: Vec<u8>,
) -> (Result<BulkWriteResult, Error>, String, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    let t = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let req = request(&mut s).await;
        let _ = s.write_all(&reply).await;
        assert!(timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err());
        req
    });
    let result = fs(endpoint).write_many(files, atomic).await;
    let (h, b) = t.await.unwrap();
    (result, h, b)
}
fn parts<'a>(h: &str, body: &'a [u8]) -> Vec<(String, &'a [u8])> {
    let boundary = head(h, "content-type")
        .unwrap()
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap();
    let start = format!("--{boundary}\r\n");
    let delim = format!("\r\n--{boundary}");
    let mut rest = body.strip_prefix(start.as_bytes()).unwrap();
    let mut out = Vec::new();
    loop {
        let p = rest.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = std::str::from_utf8(&rest[..p]).unwrap().to_owned();
        rest = &rest[p + 4..];
        let p = rest
            .windows(delim.len())
            .position(|w| w == delim.as_bytes())
            .unwrap();
        out.push((headers, &rest[..p]));
        rest = &rest[p + delim.len()..];
        if let Some(tail) = rest.strip_prefix(b"--\r\n") {
            assert!(tail.is_empty());
            break;
        }
        rest = rest.strip_prefix(b"\r\n").unwrap();
    }
    out
}
#[tokio::test]
async fn multipart_full_wire() {
    let files: Vec<(&str, &[u8])> = vec![
        ("/é+%?#/a.txt", b"\0\xffdata"),
        ("/", b""),
        ("/\"\\\0\r\n.json", b"{}"),
        ("/x.unknown", b"x"),
    ];
    for atomic in [false, true] {
        let (r, h, b) = exchange(
            &files,
            atomic,
            response(
                200,
                "Content-Type: application/json\r\n",
                br#"{"files":[{"path":"server","bytes":3}],"errors":["failed"]}"#,
            ),
        )
        .await;
        let r = r.unwrap();
        assert_eq!(r.files()[0].path(), "server");
        assert_eq!(r.files()[0].bytes(), 3);
        assert_eq!(r.errors(), &["failed"]);
        assert!(h.starts_with(&format!(
            "POST /prefix/files/bulk-upload{} HTTP/1.1",
            if atomic { "?atomic=true" } else { "" }
        )));
        assert_eq!(head(&h, "authorization"), Some("Bearer secret-token"));
        assert_eq!(head(&h, "accept"), Some("application/json"));
        assert_eq!(head(&h, "accept-encoding"), Some("identity"));
        assert_eq!(head(&h, "x-daytona-source"), Some("sdk-rust"));
        assert_eq!(
            head(&h, "content-length")
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            b.len()
        );
        let p = parts(&h, &b);
        assert_eq!(p.len(), files.len() * 2);
        let names = ["a.txt", "file", "%22\\\\%00%0D%0A.json", "x.unknown"];
        let mimes = [
            "text/plain",
            "application/octet-stream",
            "application/json",
            "application/octet-stream",
        ];
        for i in 0..files.len() {
            assert_eq!(
                p[2 * i].0,
                format!("Content-Disposition: form-data; name=\"files[{i}].path\"")
            );
            assert_eq!(p[2 * i].1, files[i].0.as_bytes());
            assert_eq!(p[2*i+1].0,format!("Content-Disposition: form-data; name=\"files[{i}].file\"; filename=\"{}\"\r\nContent-Type: {}",names[i],mimes[i]));
            assert_eq!(p[2 * i + 1].1, files[i].1);
        }
    }
}
#[tokio::test]
async fn collision_and_empty_status() {
    let markers = (0..12000)
        .map(|n| format!("daytona-boundary-{n},"))
        .collect::<String>();
    let path = format!("/{}", markers);
    let content = b"daytona-boundary-12000";
    let (r, h, b) = exchange(
        &[(&path, content)],
        false,
        response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"files":[],"errors":[]}"#,
        ),
    )
    .await;
    r.unwrap();
    assert!(head(&h, "content-type")
        .unwrap()
        .ends_with("daytona-boundary-12001"));
    let p = parts(&h, &b);
    assert_eq!(p[0].1, path.as_bytes());
    assert_eq!(p[1].1, content);
    for atomic in [false, true] {
        let (r, h, b) = exchange(&[], atomic, response(400, "", b"bad")).await;
        assert!(matches!(r, Err(Error::HttpStatus { status: 400 })));
        assert!(b.is_empty());
        assert!(head(&h, "content-type").is_none());
    }
}

#[tokio::test]
async fn preflight_count_path_duplicate_content_and_trace() {
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    let f = fs("http://127.0.0.1:1/private".into());
    let big = vec![7; 1_048_577];
    type Case<'a> = (Vec<(&'a str, &'a [u8])>, Vec<&'a str>);
    let cases: Vec<Case<'_>> = vec![
        (vec![("relative", &big); 257], vec!["bulk count"]),
        (
            vec![("/same", &big), ("relative", &big), ("/same", &big)],
            vec!["bulk count", "bulk paths"],
        ),
        (
            vec![("/same", &big), ("/same", &big)],
            vec!["bulk count", "bulk paths", "bulk duplicates"],
        ),
        (
            vec![("/ok", &big)],
            vec!["bulk count", "bulk paths", "bulk duplicates", "bulk sizes"],
        ),
    ];
    for (files, expected) in cases {
        VALIDATION_TRACE.with(|t| *t.borrow_mut() = Some(Vec::new()));
        let mut future = Box::pin(f.write_many(&files, false));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            future.as_mut().poll(&mut cx),
            Poll::Ready(Err(Error::InvalidConfig))
        ));
        let trace = VALIDATION_TRACE.with(|t| t.borrow_mut().take().unwrap());
        assert_eq!(trace, expected);
    }
    let enormous_path = format!("/{}", "a".repeat(MAX_BODY));
    VALIDATION_TRACE.with(|t| *t.borrow_mut() = Some(Vec::new()));
    let conflicting = [(enormous_path.as_str(), big.as_slice())];
    let mut future = Box::pin(f.write_many(&conflicting, false));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        future.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::InvalidConfig))
    ));
    assert_eq!(
        VALIDATION_TRACE.with(|t| t.borrow_mut().take().unwrap()),
        ["bulk count", "bulk paths", "bulk duplicates", "bulk sizes"]
    );
    let a = vec![0; 1_048_576];
    let one = [0];
    assert!(matches!(
        f.write_many(
            &[("/a", a.as_slice()), ("/b", a.as_slice()), ("/c", &one)],
            false
        )
        .await,
        Err(Error::InvalidConfig)
    ));
    let paths = (0..256)
        .map(|n| (format!("/{n}"), Vec::<u8>::new()))
        .collect::<Vec<_>>();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let t = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = request(&mut s).await;
        s.write_all(&response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"files":[],"errors":[]}"#,
        ))
        .await
        .unwrap();
    });
    fs(endpoint).write_many(&paths, false).await.unwrap();
    t.await.unwrap();
    let mut overflow = usize::MAX;
    assert!(matches!(add(&mut overflow, 1), Err(Error::InvalidConfig)));
}
#[tokio::test]
async fn aggregate_and_serialized_boundaries() {
    let a = vec![0; 1_048_576];
    let files = vec![("/a", a.as_slice()), ("/b", a.as_slice())];
    let (r, _, _) = exchange(
        &files,
        false,
        response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"files":[],"errors":[]}"#,
        ),
    )
    .await;
    r.unwrap();
    // A long parent component is present once on the wire. Probe actual body,
    // then adjust to the inclusive boundary without assuming header sizes.
    let p = format!("/{}{}", "a".repeat(2_150_000), "/file");
    let (r, _, b) = exchange(
        &[(&p, b"")],
        false,
        response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"files":[],"errors":[]}"#,
        ),
    )
    .await;
    r.unwrap();
    let exact = format!("/{}{}", "a".repeat(2_150_000 + MAX_BODY - b.len()), "/file");
    let (r, _, b) = exchange(
        &[(&exact, b"")],
        true,
        response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"files":[],"errors":[]}"#,
        ),
    )
    .await;
    r.unwrap();
    assert_eq!(b.len(), MAX_BODY);
    // Grow the actual at-cap input by one, preserving basename and boundary.
    let over = format!("/a{}", &exact[1..]);
    let f = fs("http://127.0.0.1:1".into());
    assert!(matches!(
        f.write_many(&[(&over, b"")], false).await,
        Err(Error::InvalidConfig)
    ));
}

#[tokio::test]
async fn status_media_encoding_and_redaction() {
    let files = [("/sensitive-path", b"sensitive-content".as_slice())];
    for status in [301, 401, 403, 404, 409] {
        let (r, _, _) = exchange(
            &files,
            false,
            response(
                status,
                "Location: http://127.0.0.1:1/secret\r\n",
                b"sensitive-body",
            ),
        )
        .await;
        let err = r.unwrap_err();
        assert!(matches!(err,Error::HttpStatus{status:s} if s==status));
        let text = format!("{err:?} {err}");
        for secret in [
            "sensitive-path",
            "sensitive-content",
            "sensitive-body",
            "secret-token",
        ] {
            assert!(!text.contains(secret));
        }
    }
    let valid = br#"{"files":[],"errors":["sensitive-error"]}"#;
    for headers in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        "Content-Type: application/json; =\r\n",
    ] {
        let (r, _, _) = exchange(&files, false, response(200, headers, valid)).await;
        assert!(matches!(r, Err(Error::InvalidResponse)), "{headers}");
    }
    for headers in [
        "Content-Type: application/json\r\n",
        "Content-Type: application/problem+json; charset=utf-8\r\nContent-Encoding: Identity\r\n",
    ] {
        let (r, _, _) = exchange(&files, false, response(200, headers, valid)).await;
        let result = r.unwrap();
        assert_eq!(result.errors(), &["sensitive-error"]);
        assert!(!format!("{result:?}").contains("sensitive-error"));
    }
}
#[tokio::test]
async fn chunked_actual_wire_cap() {
    for len in [65_536usize, 65_537] {
        for misleading in [false, true] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", l.local_addr().unwrap());
            let t = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let _ = request(&mut s).await;
                let json = format!(
                    "{{\"files\":[],\"errors\":[],\"extra\":\"{}\"}}",
                    "a".repeat(len - 35)
                );
                assert_eq!(json.len(), len);
                let head=format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n{}Connection: close\r\n\r\n", if misleading {"Content-Length: 999999999\r\n"} else {""});
                let _ = s.write_all(head.as_bytes()).await;
                for chunk in json.as_bytes().chunks(4096) {
                    let _ = s
                        .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                        .await;
                    let _ = s.write_all(chunk).await;
                    let _ = s.write_all(b"\r\n").await;
                }
                let _ = s.write_all(b"0\r\n\r\n").await;
            });
            let r = fs(endpoint).write_many(&[("/a", b"x")], false).await;
            if len == 65_536 {
                assert!(r.is_ok(), "{r:?}");
            } else {
                assert!(matches!(r, Err(Error::ResponseTooLarge)), "{r:?}");
            }
            t.await.unwrap();
        }
    }
}

#[tokio::test]
async fn observed_effect_timeout_cancel_disconnect_and_bad_response() {
    for mode in 0..4 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = tokio::sync::oneshot::channel();
        let t = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = request(&mut s).await;
            tx.send(()).unwrap();
            match mode {
                0 => {
                    let _ = s
                        .write_all(&response(
                            200,
                            "Content-Type: application/json\r\n",
                            b"invalid secret-body",
                        ))
                        .await;
                }
                1 => {
                    let _ = s
                        .write_all(&response(
                            200,
                            "Content-Type: application/json\r\n",
                            &vec![b'x'; 65_537],
                        ))
                        .await;
                }
                2 => drop(s),
                _ => {
                    tokio::time::sleep(Duration::from_millis(180)).await;
                }
            }
            assert!(timeout(Duration::from_millis(50), l.accept())
                .await
                .is_err());
        });
        let f = fs(endpoint);
        let op = tokio::spawn(async move {
            f.write_many_inner(
                &[("/sensitive", b"secret".as_slice())],
                false,
                Duration::from_millis(40),
            )
            .await
        });
        rx.await.unwrap();
        let err = op.await.unwrap().unwrap_err();
        match mode {
            0 => assert!(matches!(err, Error::InvalidResponse)),
            1 => assert!(matches!(err, Error::ResponseTooLarge)),
            2 => assert!(matches!(err, Error::Transport)),
            _ => assert!(matches!(err, Error::Timeout)),
        };
        assert!(!format!("{err:?} {err}").contains("secret"));
        t.await.unwrap();
    }
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", l.local_addr().unwrap());
    let (tx, rx) = tokio::sync::oneshot::channel();
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = request(&mut s).await;
        tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(timeout(Duration::from_millis(50), l.accept())
            .await
            .is_err());
    });
    let f = fs(endpoint);
    let op = tokio::spawn(async move { f.write_many(&[("/a", b"x")], true).await });
    rx.await.unwrap();
    op.abort();
    assert!(op.await.unwrap_err().is_cancelled());
    t.await.unwrap();
}
#[tokio::test]
async fn strict_wire_shape_numeric_and_result_cap() {
    for body in [
        r#"{"files":null,"errors":[]}"#,
        r#"{"files":[],"errors":{}}"#,
        r#"{"files":[{"path":"x","bytes":1},{"path":4,"bytes":1}],"errors":[]}"#,
        r#"{"files":[{"path":"x","bytes":1}],"errors":["ok",null]}"#,
        r#"{"files":[{"path":"x","bytes":1e0}],"errors":[]}"#,
        r#"{"files":[],"errors":[],"x":{"a":1,"a":2}}"#,
    ] {
        let (r, _, _) = exchange(
            &[("/a", b"x")],
            false,
            response(200, "Content-Type: application/json\r\n", body.as_bytes()),
        )
        .await;
        assert!(matches!(r, Err(Error::InvalidResponse)), "{body}");
    }
    for n in [256, 257] {
        let body = format!(
            "{{\"files\":[{}],\"errors\":[\"partial\"]}}",
            std::iter::repeat_n(r#"{"path":"reported","bytes":0}"#, n - 1)
                .collect::<Vec<_>>()
                .join(",")
        );
        let (r, _, _) = exchange(
            &[],
            false,
            response(200, "Content-Type: application/json\r\n", body.as_bytes()),
        )
        .await;
        if n == 256 {
            let r = r.unwrap();
            assert_eq!(r.files().len(), 255);
            assert_eq!(r.errors(), &["partial"]);
        } else {
            assert!(matches!(r, Err(Error::ResponseTooLarge)));
        }
    }
}

#[tokio::test]
async fn actual_prepared_pairs_are_isolated() {
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let one = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let two = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/base", platform.local_addr().unwrap());
    let urls = [
        format!("http://{}/base", one.local_addr().unwrap()),
        format!("http://{}/base", two.local_addr().unwrap()),
    ];
    let p = tokio::spawn(async move {
        for (url, token) in urls.iter().zip(["fs-one", "fs-two"]) {
            let detail = serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url});
            let grant = serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:fs"],"ports":[]});
            for value in [detail, grant] {
                let (mut s, _) = platform.accept().await.unwrap();
                let (h, _) = request(&mut s).await;
                assert_eq!(head(&h, "authorization"), Some("Bearer platform-secret"));
                s.write_all(&response(
                    200,
                    "Content-Type: application/json\r\n",
                    value.to_string().as_bytes(),
                ))
                .await
                .unwrap();
            }
        }
        assert!(timeout(Duration::from_millis(300), platform.accept())
            .await
            .is_err());
    });
    let client = crate::DaytonaClient::new(crate::DaytonaConfig {
        api_key: Some("platform-secret".into()),
        api_url: Some(base),
    })
    .unwrap();
    let a = client.prepare_filesystem("id").await.unwrap();
    let b = client.prepare_filesystem("id").await.unwrap();
    let serve = |listener: TcpListener, token: &'static str, other: &'static str| {
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (h, body) = request(&mut s).await;
            assert!(h.starts_with("POST /base/id/files/bulk-upload HTTP/1.1"));
            assert_eq!(head(&h, "authorization"), Some(token));
            for secret in [other, "platform-secret", "exec-secret"] {
                assert!(!h.contains(secret));
            }
            assert_eq!(parts(&h, &body)[0].1, b"/actual");
            s.write_all(&response(
                200,
                "Content-Type: application/json\r\n",
                br#"{"files":[],"errors":[]}"#,
            ))
            .await
            .unwrap();
            assert!(timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err());
        })
    };
    let t1 = serve(one, "Bearer fs-one", "fs-two");
    let t2 = serve(two, "Bearer fs-two", "fs-one");
    a.write_many(&[("/actual", b"a")], false).await.unwrap();
    b.write_many(&[("/actual", b"b")], false).await.unwrap();
    t1.await.unwrap();
    t2.await.unwrap();
    p.await.unwrap();
}

#[tokio::test]
async fn actual_compression_and_status_first_stalled_bodies() {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(br#"{"files":[],"errors":[]}"#).unwrap();
    let compressed = encoder.finish().unwrap();
    let (r, _, _) = exchange(
        &[("/a", b"x")],
        false,
        response(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &compressed,
        ),
    )
    .await;
    assert!(matches!(r, Err(Error::InvalidResponse)), "{r:?}");
    for status in [301, 401, 403, 404, 409] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", l.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nContent-Length: 999999999\r\nLocation: http://127.0.0.1:1/secret\r\n\r\n").as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(timeout(Duration::from_millis(40), l.accept())
                .await
                .is_err());
        });
        let r = timeout(
            Duration::from_millis(100),
            fs(endpoint).write_many(&[("/a", b"x")], true),
        )
        .await
        .unwrap();
        assert!(matches!(r, Err(Error::HttpStatus {status: s}) if s == status));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn observed_short_body_timeout() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", l.local_addr().unwrap());
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"files\":").await.unwrap();
        tx.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(timeout(Duration::from_millis(40), l.accept())
            .await
            .is_err());
    });
    let op = tokio::spawn(async move {
        fs(endpoint)
            .write_many_inner(&[("/a", b"x")], false, Duration::from_millis(75))
            .await
    });
    rx.await.unwrap();
    assert!(matches!(op.await.unwrap(), Err(Error::Timeout)));
    task.await.unwrap();
}

#[tokio::test]
async fn public_strict_json_lexical_and_redaction() {
    let prefix = r#"{"files":[{"path":"reported-secret","bytes":"#;
    let suffix = r#"}],"errors":["failure-secret"]}"#;
    for value in [
        "-1",
        "9223372036854775808",
        "999999999999999999999999999999",
        "1.0",
        "1e0",
        "true",
        "\"1\"",
        "null",
    ] {
        let body = format!("{prefix}{value}{suffix}");
        let (r, _, _) = exchange(
            &[("/input-secret", b"content-secret")],
            false,
            response(
                200,
                "Content-Type: application/json\r\nX-Secret: header-secret\r\n",
                body.as_bytes(),
            ),
        )
        .await;
        let err = r.unwrap_err();
        assert!(matches!(err, Error::InvalidResponse), "{value}: {err:?}");
        let text = format!("{err:?} {err}");
        for marker in [
            "input-secret",
            "content-secret",
            "reported-secret",
            "failure-secret",
            "header-secret",
            "secret-token",
            "127.0.0.1",
        ] {
            assert!(!text.contains(marker));
        }
    }
    for value in ["-0", "0", "9223372036854775807"] {
        let body = format!("{prefix}{value}{suffix}");
        let (r, _, _) = exchange(
            &[],
            false,
            response(200, "Content-Type: application/json\r\n", body.as_bytes()),
        )
        .await;
        let result = r.unwrap();
        assert_eq!(result.files()[0].path(), "reported-secret");
        assert_eq!(
            result.files()[0].bytes(),
            if value == "9223372036854775807" {
                i64::MAX as u64
            } else {
                0
            }
        );
        assert_eq!(result.errors(), &["failure-secret"]);
        for text in [format!("{result:?}"), format!("{:?}", result.files()[0])] {
            assert!(
                !text.contains("reported-secret")
                    && !text.contains("failure-secret")
                    && !text.contains("9223372036854775807")
            );
        }
    }
    let f = fs("http://127.0.0.1:1/endpoint-secret".into());
    let err = f
        .write_many(&[("input-secret", b"content-secret")], false)
        .await
        .unwrap_err();
    let text = format!("{err:?} {err}");
    for marker in [
        "input-secret",
        "content-secret",
        "endpoint-secret",
        "secret-token",
    ] {
        assert!(!text.contains(marker));
    }
}

#[tokio::test]
async fn boundary_sources_and_serialized_precedence() {
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };
    // Candidate 0 occurs only in a parent path, 1 in the filename and 2 in content.
    let path = "/daytona-boundary-0/daytona-boundary-1";
    let (r, h, b) = exchange(
        &[(path, b"daytona-boundary-2")],
        false,
        response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"files":[],"errors":[]}"#,
        ),
    )
    .await;
    r.unwrap();
    assert!(head(&h, "content-type")
        .unwrap()
        .ends_with("daytona-boundary-3"));
    let p = parts(&h, &b);
    assert_eq!(p[0].1, path.as_bytes());
    assert_eq!(p[1].1, b"daytona-boundary-2");
    assert!(p[1].0.contains("filename=\"daytona-boundary-1\""));

    // Nine collisions give a one-digit boundary; ten give a two-digit one.
    // Change an otherwise fixed-size content byte to activate candidate 9.
    let markers = (0..9)
        .map(|n| format!("daytona-boundary-{n},"))
        .collect::<String>();
    let tail = "daytona-boundary-x";
    let content = format!("{markers}{tail}");
    let short = format!("/{}{}", "a".repeat(2_150_000), "/file");
    let (r, _, body) = exchange(
        &[(&short, content.as_bytes())],
        false,
        response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"files":[],"errors":[]}"#,
        ),
    )
    .await;
    r.unwrap();
    let exact = format!(
        "/{}{}",
        "a".repeat(2_150_000 + MAX_BODY - body.len()),
        "/file"
    );
    let (r, h, body) = exchange(
        &[(&exact, content.as_bytes())],
        false,
        response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"files":[],"errors":[]}"#,
        ),
    )
    .await;
    r.unwrap();
    assert_eq!(body.len(), MAX_BODY);
    assert!(head(&h, "content-type")
        .unwrap()
        .ends_with("daytona-boundary-9"));
    let longer = content.replace(tail, "daytona-boundary-9");
    let f = fs("http://127.0.0.1:1".into());
    VALIDATION_TRACE.with(|t| *t.borrow_mut() = Some(Vec::new()));
    let files = [(&exact, longer.as_bytes())];
    let mut future = Box::pin(f.write_many(&files, false));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        future.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::InvalidConfig))
    ));
    assert_eq!(
        VALIDATION_TRACE.with(|t| t.borrow_mut().take().unwrap()),
        [
            "bulk count",
            "bulk paths",
            "bulk duplicates",
            "bulk sizes",
            "bulk serialized"
        ]
    );
}

#[tokio::test]
async fn additional_strict_json_and_result_limits_over_wire() {
    let mut cases: Vec<Vec<u8>> = vec![
        br#"{"errors":[]}"#.to_vec(),
        br#"{"files":[]}"#.to_vec(),
        br#"{"files":[],"errors":null}"#.to_vec(),
        br#"{"files":{},"errors":[]}"#.to_vec(),
        br#"{"files":[{"path":null,"bytes":0}],"errors":[]}"#.to_vec(),
        br#"{"files":[{"path":"x"}],"errors":[]}"#.to_vec(),
        br#"{"files":[],"errors":[]} {}"#.to_vec(),
        br#"{"files":[],"errors":[],"unknown":1e9999}"#.to_vec(),
        [
            br#"{"files":[],"errors":["#.as_slice(),
            &[0xff],
            br#"]}"#.as_slice(),
        ]
        .concat(),
        // Replacing 0xff with an ASCII character makes this a valid result document.
        [
            br#"{"files":[{"path":""#.as_slice(),
            &[0xff],
            br#"","bytes":0}],"errors":[]}"#.as_slice(),
        ]
        .concat(),
        format!(
            "{{\"files\":[],\"errors\":[],\"extra\":{}{}}}",
            "[".repeat(140),
            "]".repeat(140)
        )
        .into_bytes(),
    ];
    for body in cases.drain(..) {
        let (r, _, _) = exchange(
            &[],
            false,
            response(200, "Content-Type: application/json\r\n", &body),
        )
        .await;
        assert!(matches!(r, Err(Error::InvalidResponse)), "{body:?}: {r:?}");
    }
    let body = format!(
        "{{\"files\":[null],\"errors\":[{}]}}",
        vec!["\"\""; 256].join(",")
    );
    let (r, _, _) = exchange(
        &[],
        false,
        response(200, "Content-Type: application/json\r\n", body.as_bytes()),
    )
    .await;
    assert!(matches!(r, Err(Error::ResponseTooLarge)));
    let body = br#"{"files":[{"path":"relative","bytes":1},{"path":"relative","bytes":1}],"errors":["","repeat","repeat"],"ignored":{"v":1}}"#;
    let (r, _, _) = exchange(
        &[],
        true,
        response(200, "Content-Type: application/json\r\n", body),
    )
    .await;
    let r = r.unwrap();
    assert_eq!(
        r.files()
            .iter()
            .map(|f| (f.path(), f.bytes()))
            .collect::<Vec<_>>(),
        [("relative", 1), ("relative", 1)]
    );
    assert_eq!(r.errors(), &["", "repeat", "repeat"]);
}

#[tokio::test]
async fn response_media_precedes_stalled_body_and_identity_variants() {
    for headers in [
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
    ] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", l.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(
                format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 999999\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(timeout(Duration::from_millis(40), l.accept())
                .await
                .is_err());
        });
        let r = timeout(
            Duration::from_millis(100),
            fs(endpoint).write_many(&[("/a", b"x")], false),
        )
        .await
        .unwrap();
        assert!(matches!(r, Err(Error::InvalidResponse)));
        task.await.unwrap();
    }
    for headers in ["Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n", "Content-Type: application/vnd.example+json; charset=utf-8\r\n"] {
        let (r, _, _) = exchange(&[], false, response(200, headers, br#"{"files":[],"errors":[]}"#)).await;
        r.unwrap();
    }
}

#[tokio::test]
async fn distinct_unnormalized_paths_and_escape_marker() {
    let files: Vec<(&str, &[u8])> = vec![
        ("/a/b", b""),
        ("/a//b", b"1"),
        ("/a/../b", b"2"),
        ("/\u{1b}\r\nInjected: yes", b"3"),
    ];
    let (r, h, body) = exchange(
        &files,
        false,
        response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"files":[],"errors":[]}"#,
        ),
    )
    .await;
    r.unwrap();
    assert_eq!(
        head(&h, "x-daytona-sdk-version"),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        head(&h, "user-agent"),
        Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
    );
    let p = parts(&h, &body);
    for (i, (path, content)) in files.iter().enumerate() {
        assert_eq!(p[i * 2].1, path.as_bytes());
        assert_eq!(p[i * 2 + 1].1, *content);
    }
    assert!(p[7].0.contains("filename=\"%1B%0D%0AInjected: yes\""));
}

// AsRef is a public trait, not a promise that repeated calls return the same slice.
struct SwitchingBytes {
    calls: std::cell::Cell<usize>,
    first: Vec<u8>,
    later: Vec<u8>,
}
impl AsRef<[u8]> for SwitchingBytes {
    fn as_ref(&self) -> &[u8] {
        let n = self.calls.get();
        self.calls.set(n + 1);
        if n == 0 {
            &self.first
        } else {
            &self.later
        }
    }
}
struct SwitchingPath {
    calls: std::cell::Cell<usize>,
    first: &'static str,
    later: &'static str,
}
impl AsRef<str> for SwitchingPath {
    fn as_ref(&self) -> &str {
        let n = self.calls.get();
        self.calls.set(n + 1);
        if n == 0 {
            self.first
        } else {
            self.later
        }
    }
}
#[tokio::test]
async fn stateful_inputs_are_snapshotted_for_validation_and_wire() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&response(
            200,
            "Content-Type: application/json\r\n",
            br#"{"files":[],"errors":[]}"#,
        ))
        .await
        .unwrap();
        req
    });
    let files = [(
        SwitchingPath {
            calls: 0.into(),
            first: "/safe.txt",
            later: "invalid",
        },
        SwitchingBytes {
            calls: 0.into(),
            first: b"x".to_vec(),
            later: vec![b'z'; 1_048_577],
        },
    )];
    let result = fs(endpoint).write_many(&files, false).await;
    let (headers, body) = server.await.unwrap();
    assert!(result.is_ok(), "{result:?}");
    let fields = parts(&headers, &body);
    assert_eq!(fields[0].1, b"/safe.txt");
    assert_eq!(fields[1].1, b"x");
    assert_eq!(files[0].0.calls.get(), 1);
    assert_eq!(files[0].1.calls.get(), 1);
}
#[tokio::test]
async fn stateful_initial_invalid_or_duplicate_inputs_never_send() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = fs(format!("http://{}", listener.local_addr().unwrap()));
    let path = |first, later| SwitchingPath {
        calls: 0.into(),
        first,
        later,
    };
    let bytes = |first: Vec<u8>, later: Vec<u8>| SwitchingBytes {
        calls: 0.into(),
        first,
        later,
    };
    let invalid = [(path("/ok", "/ok"), bytes(vec![0; 1_048_577], vec![]))];
    assert!(matches!(
        client.write_many(&invalid, false).await,
        Err(Error::InvalidConfig)
    ));
    let duplicate = [
        (path("/same", "/one"), bytes(vec![], vec![])),
        (path("/same", "/two"), bytes(vec![], vec![])),
    ];
    assert!(matches!(
        client.write_many(&duplicate, false).await,
        Err(Error::InvalidConfig)
    ));
    let bad_path = [(path("invalid", "/valid"), bytes(vec![], vec![]))];
    assert!(matches!(
        client.write_many(&bad_path, false).await,
        Err(Error::InvalidConfig)
    ));
    assert!(timeout(Duration::from_millis(50), listener.accept())
        .await
        .is_err());
}
