use super::*;
use crate::filesystem_presigned::{server_seconds, CLOCK, TRACE};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

fn client(url: String, deadline: Duration) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some("platform-secret".into()),
            api_url: Some(url),
        },
        deadline,
        MAX_BODY,
    )
    .unwrap()
}
async fn call(
    c: &DaytonaClient,
    upload: bool,
    id: &str,
    base: &str,
    path: &str,
    ttl: u32,
) -> Result<PresignedFileUrl, Error> {
    let opts = if ttl == 3600 {
        PresignedUrlOptions::default()
    } else {
        PresignedUrlOptions {
            expires_in_seconds: ttl,
        }
    };
    if upload {
        c.presigned_upload_url(id, base, path, opts).await
    } else {
        c.presigned_download_url(id, base, path, opts).await
    }
}
async fn exchange(
    upload: bool,
    ttl: u32,
    base: &str,
    path: &str,
    status: u16,
    headers: &str,
    body: Vec<u8>,
) -> (Result<PresignedFileUrl, Error>, String, Vec<u8>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = client(
        format!("http://{}/prefix", l.local_addr().unwrap()),
        Duration::from_secs(2),
    );
    let headers = headers.to_owned();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut data = Vec::new();
        let mut buf = [0; 8192];
        let (head, sent) = loop {
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0);
            data.extend_from_slice(&buf[..n]);
            if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let h = String::from_utf8(data[..p].to_vec()).unwrap();
                let len = h
                    .lines()
                    .filter_map(|x| x.split_once(':'))
                    .find_map(|(k, v)| {
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap();
                if data.len() >= p + 4 + len {
                    break (h, data[p + 4..p + 4 + len].to_vec());
                }
            }
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(response.as_bytes()).await.unwrap();
        s.write_all(&body).await.unwrap();
        assert!(timeout(Duration::from_millis(20), l.accept())
            .await
            .is_err());
        (head, sent)
    });
    CLOCK.with(|c| *c.borrow_mut() = Some(Ok(Duration::new(1_704_153_599, 999_000_000))));
    let result = call(&c, upload, "id /?#", base, path, ttl).await;
    let (head, sent) = task.await.unwrap();
    (result, head, sent)
}
#[tokio::test]
async fn wire_and_opaque_composition() {
    assert_eq!(PresignedUrlOptions::default().expires_in_seconds, 3600);
    for upload in [false, true] {
        for ttl in [1, 3600, 604800] {
            let body = br##"{"signature":"raw& #?","expires_at":"1969-12-31T23:59:59.5Z","url":null,"path":42,"method":{},"cursor":[1]}"##.to_vec();
            let (r, h, b) = exchange(
                upload,
                ttl,
                "odd?base///",
                "/雪//../ ?#%&\n",
                200,
                "Content-Type: application/json\r\n",
                body,
            )
            .await;
            assert!(h.starts_with("POST /prefix/sandboxes/id%20%2F%3F%23/files/sign HTTP/1.1\r\n"));
            let lower = h.to_ascii_lowercase();
            for header in [
                "authorization: bearer platform-secret",
                "accept: application/json",
                "accept-encoding: identity",
                "content-type: application/json",
                "x-daytona-source: sdk-rust",
                "x-daytona-sdk-version: 0.1.0",
                "user-agent: sdk-rust/0.1.0",
            ] {
                assert!(lower.contains(header), "{h}");
            }
            let v: Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(
                v,
                serde_json::json!({"method": if upload {"POST"} else {"GET"}, "path":"/雪//../ ?#%&\n", "expires_at": match ttl {1 => "2024-01-02T00:00:00Z", 3600 => "2024-01-02T00:59:59Z", _ => "2024-01-08T23:59:59Z"}})
            );
            let u = r.unwrap();
            assert_eq!(u.expose_url(), format!("odd?base/files/{}?path=%2F%E9%9B%AA%2F%2F..%2F%20%3F%23%25%26%0A&expires=0&signature=raw& #?", if upload {"upload"} else {"download"}));
            assert_eq!(format!("{u:?}"), "PresignedFileUrl([REDACTED])");
        }
    }
}
#[tokio::test]
async fn validation_and_clock_before_network() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = client(
        format!("http://{}", l.local_addr().unwrap()),
        Duration::from_secs(1),
    );
    for upload in [false, true] {
        for (id, path, ttl, expected, trace) in [
            ("", "bad", 0, Error::InvalidSandboxId, vec!["id"]),
            ("ok", "bad", 0, Error::InvalidConfig, vec!["id", "path"]),
            (
                "ok",
                "/",
                0,
                Error::InvalidConfig,
                vec!["id", "path", "ttl"],
            ),
            (
                "ok",
                "/",
                604801,
                Error::InvalidConfig,
                vec!["id", "path", "ttl"],
            ),
        ] {
            TRACE.with(|t| *t.borrow_mut() = Some(Vec::new()));
            assert_eq!(
                call(&c, upload, id, "base", path, ttl).await.unwrap_err(),
                expected
            );
            assert_eq!(TRACE.with(|t| t.borrow_mut().take().unwrap()), trace);
        }
        // Actual input-error renderings must not disclose caller-provided data.
        // Whitespace is an invalid ID, so use a distinctive Python-strip sequence.
        let invalid_id = "\u{2003}\u{2002}\u{2003}";
        for (id, path, ttl, expected) in [
            (
                invalid_id,
                "/path-secret-marker",
                1,
                Error::InvalidSandboxId,
            ),
            (
                "id-secret-marker",
                "relative-path-secret-marker",
                1,
                Error::InvalidConfig,
            ),
            (
                "id-secret-marker",
                "/path-secret-marker",
                0,
                Error::InvalidConfig,
            ),
        ] {
            let error = call(&c, upload, id, "base-secret-marker", path, ttl)
                .await
                .unwrap_err();
            assert_eq!(error, expected);
            for rendered in [format!("{error}"), format!("{error:?}")] {
                for secret in [id, path, "base-secret-marker", "platform-secret"] {
                    assert!(!rendered.contains(secret));
                }
            }
        }
        for clock in [
            Err(Error::InvalidConfig),
            Ok(Duration::from_secs(u64::MAX)),
            Ok(Duration::from_secs(253402300799)),
        ] {
            CLOCK.with(|c| *c.borrow_mut() = Some(clock));
            assert_eq!(
                call(&c, upload, "ok", "base", "/", 1).await.unwrap_err(),
                Error::InvalidConfig
            );
        }
    }
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}
#[test]
fn timestamps_strict_and_exact() {
    for (s, expected) in [
        ("1970-01-01t01:00:00.123456789+01:00", Some(0)),
        ("1969-12-31T23:59:59.5Z", Some(0)),
        ("1969-12-31T23:59:58.0000001z", Some(-2)),
        ("0001-01-01T00:00:00+00:01", None),
        ("9999-12-31T23:59:59-00:01", None),
        ("0001-01-01T00:00:00Z", Some(-62135596800)),
        ("9999-12-31T23:59:59Z", Some(253402300799)),
        ("2024-02-30T00:00:00Z", None),
        ("2024-01-01T00:00:60Z", None),
        ("2024-01-01T00:00:00+24:00", None),
        ("2024-01-01T00:00:00.Z", None),
    ] {
        assert_eq!(server_seconds(s), expected, "{s}");
    }
}
#[tokio::test]
async fn strict_responses_status_media_and_caps() {
    for upload in [false, true] {
        for body in ["", "null", "[]", "{}", "{\"signature\":\"\",\"expires_at\":\"1970-01-01T00:00:00Z\"}", "{\"signature\":null,\"expires_at\":\"1970-01-01T00:00:00Z\"}", "{\"signature\":\"x\",\"expires_at\":null}", "{\"signature\":\"x\",\"expires_at\":\"bad\"}", "{\"signature\":\"x\",\"signature\":\"y\",\"expires_at\":\"1970-01-01T00:00:00Z\"}", "{\"signature\":\"x\",\"expires_at\":\"1970-01-01T00:00:00Z\",\"extra\":{\"a\":1,\"a\":2}}"] {
            let (r,_,_) = exchange(upload,1,"secret-base","/secret-path",200,"Content-Type: application/json\r\n",body.as_bytes().to_vec()).await;
            assert_eq!(r.unwrap_err(),Error::InvalidResponse);
        }
        for status in [302, 400, 401, 403, 404] {
            let (r, _, _) = exchange(
                upload,
                1,
                "secret-base",
                "/secret-path",
                status,
                "Location: http://127.0.0.1:1/secret\r\n",
                b"secret-body".to_vec(),
            )
            .await;
            let e = r.unwrap_err();
            assert_eq!(e, Error::HttpStatus { status });
            for s in [format!("{e:?}"), format!("{e}")] {
                for secret in [
                    "secret-base",
                    "secret-path",
                    "platform-secret",
                    "secret-body",
                    "id /?#",
                ] {
                    assert!(!s.contains(secret));
                }
            }
        }
        let good = br#"{"signature":"s","expires_at":"1970-01-01T00:00:00Z"}"#;
        for h in [
            "",
            "Content-Type: text/plain\r\n",
            "Content-Type: application/json\r\nContent-Type: application/json\r\n",
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            "Content-Type: application/json; charset=\r\n",
            "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n",
        ] {
            let (r, _, _) = exchange(upload, 1, "", "/", 200, h, good.to_vec()).await;
            assert_eq!(r.unwrap_err(), Error::InvalidResponse);
        }
        for size in [65536, 65537] {
            let mut b = good.to_vec();
            b.resize(size, b' ');
            let (r,_,_) = exchange(upload,1,"","/",200,"Content-Type: application/vnd.x+json; charset=utf-8\r\nContent-Encoding: identity\r\n",b).await;
            if size == 65536 {
                assert!(r.is_ok());
            } else {
                assert_eq!(r.unwrap_err(), Error::ResponseTooLarge);
            }
        }
    }
}

async fn receive(s: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = String::from_utf8(data[..p].to_vec()).unwrap();
            let len = h
                .lines()
                .filter_map(|x| x.split_once(':'))
                .find_map(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= p + 4 + len {
                return (h, data[p + 4..p + 4 + len].to_vec());
            }
        }
    }
}

#[tokio::test]
async fn independent_clients_and_actually_prepared_filesystems() {
    for upload in [false, true] {
        let mut clients = Vec::new();
        let mut prepared = Vec::new();
        let mut servers = Vec::new();
        let mut toolboxes = Vec::new();
        for i in 0..2 {
            let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let toolbox_url = format!("http://{}/tool", toolbox.local_addr().unwrap());
            let c = DaytonaClient::new(DaytonaConfig {
                api_key: Some(format!("platform-{i}")),
                api_url: Some(format!("http://{}/base", platform.local_addr().unwrap())),
            })
            .unwrap();
            let server = tokio::spawn(async move {
                let values = [
                    serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":toolbox_url}),
                    serde_json::json!({"access_token":format!("fs-{i}"),"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:fs"],"ports":[]}),
                    serde_json::json!({"signature":"secret-signature","expires_at":"1970-01-01T00:00:00Z"}),
                ];
                for (n, value) in values.iter().chain(std::iter::once(&values[2])).enumerate() {
                    let (mut s, _) = platform.accept().await.unwrap();
                    let (h, _) = receive(&mut s).await;
                    assert!(h
                        .to_ascii_lowercase()
                        .contains(&format!("authorization: bearer platform-{i}")));
                    assert!(!h.contains("fs-0") && !h.contains("fs-1"));
                    if n >= 2 {
                        assert!(h.starts_with("POST /base/sandboxes/id/files/sign "));
                    }
                    let body = value.to_string();
                    s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
                }
                assert!(timeout(Duration::from_millis(100), platform.accept())
                    .await
                    .is_err());
            });
            prepared.push(c.prepare_filesystem("id").await.unwrap());
            clients.push(c);
            servers.push(server);
            toolboxes.push(toolbox);
        }
        for i in 0..2 {
            for base in [prepared[i].endpoint(), prepared[1 - i].endpoint()] {
                let u = call(&clients[i], upload, "id", base, "/x", 1)
                    .await
                    .unwrap();
                assert!(u.expose_url().starts_with(base));
            }
        }
        for s in servers {
            s.await.unwrap();
        }
        for t in toolboxes {
            assert!(timeout(Duration::from_millis(30), t.accept())
                .await
                .is_err());
        }
    }
}

#[tokio::test]
async fn observed_post_cancel_timeout_and_status_first() {
    for upload in [false, true] {
        for mode in 0..7 {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c = client(
                format!("http://{}", l.local_addr().unwrap()),
                if mode == 1 {
                    Duration::from_millis(100)
                } else {
                    Duration::from_secs(2)
                },
            );
            let (tx, rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let (h, _) = receive(&mut s).await;
                assert!(h.starts_with("POST /sandboxes/id/files/sign "));
                if mode >= 2 {
                    let status = [302, 400, 401, 403, 404][mode - 2];
                    s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: http://127.0.0.1:1/secret\r\nContent-Length: 9999999\r\nContent-Encoding: gzip\r\n\r\n").as_bytes()).await.unwrap();
                }
                tx.send(()).unwrap();
                assert!(timeout(Duration::from_millis(200), l.accept())
                    .await
                    .is_err());
                drop(s);
            });
            let call = tokio::spawn(async move {
                call(&c, upload, "id", "secret-base", "/secret-path", 1).await
            });
            rx.await.unwrap();
            if mode == 0 {
                call.abort();
                assert!(call.await.unwrap_err().is_cancelled());
            } else {
                let e = call.await.unwrap().unwrap_err();
                if mode == 1 {
                    assert_eq!(e, Error::Timeout);
                } else {
                    assert_eq!(
                        e,
                        Error::HttpStatus {
                            status: [302, 400, 401, 403, 404][mode - 2]
                        }
                    );
                }
                for x in ["secret-base", "secret-path", "platform-secret"] {
                    assert!(!format!("{e} {e:?}").contains(x));
                }
            }
            server.await.unwrap();
        }
    }
}

#[tokio::test]
async fn actual_chunked_size_and_misleading_length() {
    for upload in [false, true] {
        for misleading in [false, true] {
            for size in [65536, 65537] {
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let c = client(
                    format!("http://{}", l.local_addr().unwrap()),
                    Duration::from_secs(2),
                );
                let server = tokio::spawn(async move {
                    let (mut s, _) = l.accept().await.unwrap();
                    receive(&mut s).await;
                    let length = if misleading {
                        "Content-Length: 1\r\n"
                    } else {
                        ""
                    };
                    s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{length}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
                    let mut data =
                        br#"{"signature":"s","expires_at":"1970-01-01T00:00:00Z"}"#.to_vec();
                    data.resize(size, b' ');
                    for chunk in data.chunks(4096) {
                        if s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                            .await
                            .is_err()
                        {
                            break;
                        }
                        if s.write_all(chunk).await.is_err() {
                            break;
                        }
                        if s.write_all(b"\r\n").await.is_err() {
                            break;
                        }
                    }
                    let _ = s.write_all(b"0\r\n\r\n").await;
                    assert!(timeout(Duration::from_millis(20), l.accept())
                        .await
                        .is_err());
                });
                let r = call(&c, upload, "id", "", "/", 1).await;
                if size == 65536 {
                    assert!(r.is_ok())
                } else {
                    assert_eq!(r.unwrap_err(), Error::ResponseTooLarge)
                }
                server.await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn invalid_json_ignored_extras_and_compressed_wire() {
    use std::io::Write;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(br#"{"signature":"signature-marker","expires_at":"1970-01-01T00:00:00Z"}"#)
        .unwrap();
    let gzip = gzip.finish().unwrap();
    for upload in [false, true] {
        let mut bad = vec![vec![0xff], b"{} trailing".to_vec(), b"{\"signature\":12,\"expires_at\":\"1970-01-01T00:00:00Z\"}".to_vec(),b"{\"signature\":\"signature-marker\"}".to_vec(),b"{\"signature\":\"signature-marker\",\"expires_at\":12}".to_vec(),b"{\"signature\":\"signature-marker\",\"expires_at\":\"\"}".to_vec(),b"{\"signature\":\"signature-marker\",\"expires_at\":\"1970-01-01T00:00:00Z\",\"url\":NaN}".to_vec()];
        bad.push(format!("{{\"signature\":\"signature-marker\",\"expires_at\":\"1970-01-01T00:00:00Z\",\"ignored\":{}0{}}}","[".repeat(200),"]".repeat(200)).into_bytes());
        for body in bad {
            let (r, _, _) = exchange(
                upload,
                1,
                "base-marker",
                "/path-marker",
                200,
                "Content-Type: application/json\r\n",
                body,
            )
            .await;
            let e = r.unwrap_err();
            assert_eq!(e, Error::InvalidResponse);
            for s in [
                "signature-marker",
                "base-marker",
                "/path-marker",
                "platform-secret",
                "id /?#",
            ] {
                assert!(!format!("{e} {e:?}").contains(s));
            }
        }
        let (r, _, _) = exchange(
            upload,
            1,
            "",
            "/",
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            gzip.clone(),
        )
        .await;
        assert_eq!(r.unwrap_err(), Error::InvalidResponse);
        let body=br#"{"signature":"x","expires_at":"1970-01-01T00:00:00Z","url":null,"method":[null],"path":{"arbitrary":true},"next_cursor":false,"nested":{"a":[1,true,null]}}"#.to_vec();
        let (r,_,_)=exchange(upload,1,"","/",200,"Content-Type: Application/JSON; charset=\"utf-8\"\r\nContent-Encoding: IDENTITY\r\nContent-Encoding: identity\r\n",body).await;
        assert_eq!(
            r.unwrap().expose_url(),
            format!(
                "/files/{}?path=%2F&expires=0&signature=x",
                if upload { "upload" } else { "download" }
            )
        );
    }
}

#[tokio::test]
async fn stalled_success_body_and_transport_are_sanitized() {
    for upload in [false, true] {
        for body_stall in [false, true] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c = client(
                format!("http://{}", l.local_addr().unwrap()),
                Duration::from_millis(100),
            );
            let server = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                receive(&mut s).await;
                if body_stall {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99\r\n\r\n{\"signature\":\"body-marker").await.unwrap();
                    assert!(timeout(Duration::from_millis(180), l.accept())
                        .await
                        .is_err());
                }
            });
            let e = call(&c, upload, "id-marker", "base-marker", "/path-marker", 1)
                .await
                .unwrap_err();
            assert_eq!(
                e,
                if body_stall {
                    Error::Timeout
                } else {
                    Error::Transport
                }
            );
            for secret in [
                "id-marker",
                "base-marker",
                "/path-marker",
                "platform-secret",
                "body-marker",
            ] {
                assert!(!format!("{e} {e:?}").contains(secret));
            }
            server.await.unwrap();
        }
    }
}
#[tokio::test]
async fn server_offset_expiry_overrides_request() {
    for upload in [false, true] {
        let (r, _, _) = exchange(
            upload,
            1,
            "opaque///",
            "/x",
            200,
            "Content-Type: application/json\r\n",
            br#"{"signature":"a","expires_at":"1970-01-01t01:00:02.9999999+01:00"}"#.to_vec(),
        )
        .await;
        assert_eq!(
            r.unwrap().expose_url(),
            format!(
                "opaque/files/{}?path=%2Fx&expires=2&signature=a",
                if upload { "upload" } else { "download" }
            )
        );
    }
}
