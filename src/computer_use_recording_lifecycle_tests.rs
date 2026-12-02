use super::*;
use crate::PreparedComputerUse;
use crate::{DaytonaClient, DaytonaConfig, PreparedToolbox};
use std::io::Write;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(60);
const LIMIT: usize = 65_536;
const DETAIL: &[u8] = br#"{"id":"synthetic-secret","fileName":"n","filePath":"p","startTime":"2024-01-01T00:00:00Z","status":"ready"}"#;
const KEY1: &str = "platform-key-one-secret";
const KEY2: &str = "platform-key-two-secret";
const TOKEN1: &str = "desktop-token-one-secret";
const TOKEN2: &str = "desktop-token-two-secret";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}
fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN1.into(),
            expires_at: "expiry".into(),
        },
    }
}
fn header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers
        .lines()
        .filter_map(|s| s.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
async fn request(s: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut b = [0; 4096];
    loop {
        let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
        assert!(n > 0);
        data.extend_from_slice(&b[..n]);
        assert!(data.len() < 65536);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..i]).unwrap();
            let len = header(h, "content-length").map_or(0, |v| v.parse::<usize>().unwrap());
            if data.len() >= i + 4 + len {
                assert_eq!(data.len(), i + 4 + len);
                return data;
            }
        }
    }
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
async fn quiet(l: &TcpListener) {
    assert!(timeout(QUIET, l.accept()).await.is_err());
}
fn redacted(error: &Error, endpoint: &str) {
    for text in [format!("{error:?}"), error.to_string()] {
        for secret in [
            KEY1,
            KEY2,
            TOKEN1,
            TOKEN2,
            "synthetic-secret",
            "body-secret",
            endpoint,
        ] {
            assert!(!text.contains(secret));
        }
    }
}
#[derive(Clone, Copy)]
enum Verb {
    Start,
    Stop,
}
impl Verb {
    fn request_line(self) -> &'static str {
        match self {
            Self::Start => "POST /prefix/computeruse/recordings/start HTTP/1.1\r\n",
            Self::Stop => "POST /prefix/computeruse/recordings/stop HTTP/1.1\r\n",
        }
    }
    fn body(self) -> &'static [u8] {
        match self {
            Self::Start => DETAIL,
            Self::Stop => DETAIL,
        }
    }
    async fn call(
        self,
        p: &PreparedComputerUse,
        duration: Duration,
    ) -> Result<ComputerUseRecording, Error> {
        match (self, duration == Duration::from_secs(60)) {
            (Self::Start, true) => p.start_recording(None).await,
            (Self::Stop, true) => p.stop_recording("request-id").await,
            (Self::Start, false) => p.start_recording_with_timeout(None, duration).await,
            (Self::Stop, false) => p.stop_recording_with_timeout("request-id", duration).await,
        }
    }
}
async fn exchange(wire: Vec<u8>, verb: Verb) -> Result<ComputerUseRecording, Error> {
    let (l, url) = listener().await;
    let (release, released) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        let req = request(&mut s).await;
        assert!(req.starts_with(verb.request_line().as_bytes()));
        s.write_all(&wire).await.unwrap();
        s.shutdown().await.unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&l).await;
    });
    let result = timeout(
        WATCH,
        verb.call(&prepared(format!("{url}/prefix")), Duration::from_secs(60)),
    )
    .await
    .unwrap();
    if let Err(error) = &result {
        redacted(error, &url);
    }
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    result
}

#[tokio::test]
async fn strict_media_and_identity_even_with_real_gzip() {
    for verb in [Verb::Start, Verb::Stop] {
        for headers in ["Content-Type: application/json\r\n", "Content-Type: application/vnd.example+JSON; p=\"a\\\"b\"\r\nContent-Encoding: Identity\r\n"] {
        assert!(exchange(reply(200, headers, verb.body()), verb).await.is_ok());
    }
        for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/+json\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: \r\n"] {
        assert_eq!(exchange(reply(200, headers, verb.body()), verb).await.unwrap_err(), Error::InvalidResponse);
    }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(verb.body()).unwrap();
        let gzip = encoder.finish().unwrap();
        assert_eq!(
            exchange(
                reply(
                    200,
                    "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
                    &gzip
                ),
                verb
            )
            .await
            .unwrap_err(),
            Error::InvalidResponse
        );
    }
}

#[tokio::test]
async fn status_first_with_stalled_body_and_redirect_never_followed() {
    for verb in [Verb::Start, Verb::Stop] {
        for status in [302, 403, 404, 409, 422, 503] {
            let (l, url) = listener().await;
            let (destination, dest) = listener().await;
            let (release, released) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(format!("HTTP/1.1 {status} X\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nLocation: {dest}/redirect\r\nContent-Length: 999\r\n\r\nbody-secret").as_bytes()).await.unwrap();
                timeout(WATCH, released).await.unwrap().unwrap();
                let mut b = [0; 1];
                match timeout(WATCH, s.read(&mut b)).await.unwrap() {
                    Ok(0) | Err(_) => {}
                    x => panic!("expected closed peer: {x:?}"),
                }
                quiet(&l).await;
                quiet(&destination).await;
            });
            let error = timeout(
                WATCH,
                verb.call(&prepared(url.clone()), Duration::from_secs(60)),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(error, Error::HttpStatus { status });
            redacted(&error, &url);
            release.send(()).unwrap();
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn aggregate_limit_is_inclusive_with_streamed_chunks() {
    for verb in [Verb::Start, Verb::Stop] {
        for length in [LIMIT, LIMIT + 1] {
            for chunked in [false, true] {
                let (l, url) = listener().await;
                let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
                crate::resource_json::RESOURCE_CHUNK_OBSERVER
                    .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
                let (cont_tx, cont_rx) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                    request(&mut s).await;
                    let framing = if chunked {
                        "Transfer-Encoding: chunked\r\n"
                    } else {
                        ""
                    };
                    s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{framing}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
                    if chunked {
                        s.write_all(format!("{:x}\r\n", verb.body().len()).as_bytes())
                            .await
                            .unwrap();
                    }
                    s.write_all(verb.body()).await.unwrap();
                    if chunked {
                        s.write_all(b"\r\n").await.unwrap();
                    }
                    timeout(WATCH, cont_rx).await.unwrap().unwrap();
                    let mut left = length - verb.body().len();
                    let spaces = [b' '; 8192];
                    while left > 0 {
                        let n = left.min(spaces.len());
                        if chunked {
                            s.write_all(format!("{n:x}\r\n").as_bytes()).await.unwrap();
                        }
                        s.write_all(&spaces[..n]).await.unwrap();
                        if chunked {
                            s.write_all(b"\r\n").await.unwrap();
                        }
                        left -= n;
                    }
                    if chunked {
                        s.write_all(b"0\r\n\r\n").await.unwrap();
                    }
                    s.shutdown().await.unwrap();
                    quiet(&l).await;
                });
                let operation = tokio::spawn(async move {
                    verb.call(&prepared(url), Duration::from_secs(60)).await
                });
                timeout(WATCH, seen_rx).await.unwrap().unwrap();
                cont_tx.send(()).unwrap();
                let result = timeout(WATCH, operation).await.unwrap().unwrap();
                if length == LIMIT {
                    result.unwrap();
                } else {
                    assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
                }
                timeout(WATCH, server).await.unwrap().unwrap();
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn observed_mid_body_drop_and_short_timeout_close_peer() {
    for verb in [Verb::Start, Verb::Stop] {
        for cancel in [true, false] {
            let (l, url) = listener().await;
            let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
            crate::resource_json::RESOURCE_CHUNK_OBSERVER
                .with(|slot| assert!(slot.borrow_mut().replace(seen_tx).is_none()));
            let server = tokio::spawn(async move {
                let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                request(&mut s).await;
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"root\":").await.unwrap();
                let mut b = [0; 1];
                match timeout(WATCH, s.read(&mut b)).await.unwrap() {
                    Ok(0) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                        ) => {}
                    x => panic!("expected closed peer: {x:?}"),
                }
                quiet(&l).await;
            });
            let p = prepared(url.clone());
            let mut call = Box::pin(verb.call(
                &p,
                if cancel {
                    Duration::from_secs(60)
                } else {
                    Duration::from_millis(500)
                },
            ));
            tokio::select! { _ = &mut call => panic!("completed before chunk"), result = timeout(WATCH, seen_rx) => result.unwrap().unwrap() }
            if cancel {
                drop(call);
            } else {
                let error = timeout(WATCH, &mut call).await.unwrap().unwrap_err();
                assert_eq!(error, Error::Timeout);
                redacted(&error, &url);
                drop(call);
            }
            timeout(WATCH, server).await.unwrap().unwrap();
        }
    }
}

#[tokio::test]
async fn independent_preparations_never_forward_platform_keys_or_cross_tokens() {
    let (platform, platform_url) = listener().await;
    let (one, u1) = listener().await;
    let (two, u2) = listener().await;
    let urls = [format!("{u1}/prefix-one"), format!("{u2}/prefix-two")];
    let (release, released) = tokio::sync::oneshot::channel();
    let pt = tokio::spawn(async move {
        for (index, url) in urls.iter().enumerate() {
            let (id, key, token) = if index == 0 {
                ("id-one", KEY1, TOKEN1)
            } else {
                ("id-two", KEY2, TOKEN2)
            };
            for step in 0..2 {
                let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                let text = std::str::from_utf8(&req).unwrap();
                assert_eq!(
                    header(text, "authorization"),
                    Some(format!("Bearer {key}").as_str())
                );
                let value = if step == 0 {
                    assert!(text.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                    serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                } else {
                    assert!(text
                        .starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1\r\n")));
                    let i = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    assert_eq!(&req[i..], br#"{"operations":["desktop"],"ports":[]}"#);
                    serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
                };
                s.write_all(&reply(
                    200,
                    "Content-Type: application/json\r\n",
                    value.to_string().as_bytes(),
                ))
                .await
                .unwrap();
            }
        }
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&platform).await;
    });
    let client = |key: &str| {
        DaytonaClient::new(DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(platform_url.clone()),
        })
        .unwrap()
    };
    let a = timeout(WATCH, client(KEY1).prepare_computer_use("id-one"))
        .await
        .unwrap()
        .unwrap();
    let b = timeout(WATCH, client(KEY2).prepare_computer_use("id-two"))
        .await
        .unwrap()
        .unwrap();
    let (release_toolboxes, released_toolboxes) = tokio::sync::watch::channel(false);
    let serve = |l: TcpListener,
                 expected: &'static str,
                 token: &'static str,
                 other: &'static str,
                 status: u16,
                 mut release: tokio::sync::watch::Receiver<bool>| {
        tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let req = request(&mut s).await;
            let text = std::str::from_utf8(&req).unwrap();
            assert!(text.starts_with(expected));
            assert_eq!(header(text, "content-type"), Some("application/json"));
            assert_eq!(
                header(text, "authorization"),
                Some(format!("Bearer {token}").as_str())
            );
            assert_eq!(header(text, "accept"), Some("application/json"));
            assert_eq!(header(text, "accept-encoding"), Some("identity"));
            assert_eq!(header(text, "x-daytona-source"), Some("sdk-rust"));
            assert_eq!(
                header(text, "x-daytona-sdk-version"),
                Some(env!("CARGO_PKG_VERSION"))
            );
            assert_eq!(
                header(text, "user-agent"),
                Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
            );
            for secret in [KEY1, KEY2, other] {
                assert!(!text.contains(secret));
            }
            s.write_all(&reply(status, "Content-Type: application/json\r\n", DETAIL))
                .await
                .unwrap();
            if !*release.borrow() {
                timeout(WATCH, release.changed()).await.unwrap().unwrap();
            }
            quiet(&l).await;
        })
    };
    let ta = serve(
        one,
        "POST /prefix-one/id-one/computeruse/recordings/start HTTP/1.1\r\n",
        TOKEN1,
        TOKEN2,
        200,
        released_toolboxes.clone(),
    );
    let tb = serve(
        two,
        "POST /prefix-two/id-two/computeruse/recordings/stop HTTP/1.1\r\n",
        TOKEN2,
        TOKEN1,
        403,
        released_toolboxes,
    );
    timeout(WATCH, Verb::Start.call(&a, Duration::from_secs(60)))
        .await
        .unwrap()
        .unwrap();
    let error = timeout(WATCH, Verb::Stop.call(&b, Duration::from_secs(60)))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 403 });
    redacted(&error, &u2);
    release_toolboxes.send(true).unwrap();
    release.send(()).unwrap();
    timeout(WATCH, ta).await.unwrap().unwrap();
    timeout(WATCH, tb).await.unwrap().unwrap();
    timeout(WATCH, pt).await.unwrap().unwrap();
}

#[tokio::test]
async fn both_public_posts_strictly_project_complete_and_invalid_metadata() {
    const BASE: &str = r#"{"id":"result-secret","fileName":"name-secret","filePath":"path-secret","startTime":"2024-02-29T12:34:56.123+05:30","status":"future-secret"}"#;
    let extra = |fields: &str| format!("{},{fields}}}", &BASE[..BASE.len() - 1]);
    for verb in [Verb::Start, Verb::Stop] {
        let rich = extra(
            r#""endTime":"2000-02-29T00:00:00Z","durationSeconds":-1.25e2,"sizeBytes":-9223372036854775808,"extra":{"x":[1,2]}"#,
        );
        let value = exchange(
            reply(200, "Content-Type: application/json\r\n", rich.as_bytes()),
            verb,
        )
        .await
        .unwrap();
        assert_eq!(value.expose_id(), "result-secret");
        assert_eq!(value.expose_file_name(), "name-secret");
        assert_eq!(value.expose_file_path(), "path-secret");
        assert_eq!(value.expose_start_time(), "2024-02-29T12:34:56.123+05:30");
        assert_eq!(value.expose_status(), "future-secret");
        assert_eq!(value.expose_end_time(), Some("2000-02-29T00:00:00Z"));
        assert_eq!(value.duration_seconds(), Some(-125.0));
        assert_eq!(value.size_bytes(), Some(i64::MIN));
        for secret in [
            "result-secret",
            "name-secret",
            "path-secret",
            "future-secret",
            "2024-02",
            "2000-02",
            "125",
        ] {
            assert!(!format!("{value:?}").contains(secret));
        }
        for fields in [
            "",
            r#""endTime":null,"durationSeconds":null,"sizeBytes":null"#,
        ] {
            let body = if fields.is_empty() {
                BASE.to_owned()
            } else {
                extra(fields)
            };
            let value = exchange(
                reply(200, "Content-Type: application/json\r\n", body.as_bytes()),
                verb,
            )
            .await
            .unwrap();
            assert_eq!(
                (
                    value.expose_end_time(),
                    value.duration_seconds(),
                    value.size_bytes()
                ),
                (None, None, None)
            );
        }
        for (token, expected) in [("-0", 0), ("9223372036854775807", i64::MAX)] {
            let body = extra(&format!("\"sizeBytes\":{token}"));
            let value = exchange(
                reply(200, "Content-Type: application/json\r\n", body.as_bytes()),
                verb,
            )
            .await
            .unwrap();
            assert_eq!(value.size_bytes(), Some(expected));
        }
        let mut invalid = vec![
            "{}".to_owned(),
            BASE.replace("2024-02-29", "2023-02-29"),
            extra(r#""endTime":"2023-02-29T00:00:00Z""#),
            extra(r#""durationSeconds":1e9999"#),
            extra(r#""durationSeconds":true"#),
            extra(r#""sizeBytes":9223372036854775808"#),
            extra(r#""sizeBytes":-9223372036854775809"#),
            extra(r#""sizeBytes":1.0"#),
            extra(r#""sizeBytes":1e0"#),
            extra(r#""sizeBytes":true"#),
            extra(r#""extra":{"duplicate":1,"duplicate":2}"#),
            extra(r#""id":"duplicate-secret""#),
            format!("{BASE} trailing"),
            "{".to_owned(),
        ];
        for field in ["id", "fileName", "filePath", "startTime", "status"] {
            let mut object: serde_json::Value = serde_json::from_str(BASE).unwrap();
            object.as_object_mut().unwrap().remove(field);
            invalid.push(object.to_string());
        }
        for body in invalid {
            let error = exchange(
                reply(200, "Content-Type: application/json\r\n", body.as_bytes()),
                verb,
            )
            .await
            .unwrap_err();
            assert_eq!(error, Error::InvalidResponse);
            redacted(&error, "unrelated-endpoint-secret");
        }
        let error = exchange(
            reply(200, "Content-Type: application/json\r\n", b"\xff"),
            verb,
        )
        .await
        .unwrap_err();
        assert_eq!(error, Error::InvalidResponse);
    }
}

#[tokio::test]
async fn incomplete_advertised_body_is_transport_not_body_limit() {
    for verb in [Verb::Start, Verb::Stop] {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n{}".to_vec();
        assert_eq!(exchange(wire, verb).await.unwrap_err(), Error::Transport);
    }
}

#[test]
fn encoder_bounds_serialized_bytes_and_redacts_other_failures() {
    use serde::{Serialize, Serializer};
    struct Fail;
    impl Serialize for Fail {
        fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("serializer-secret"))
        }
    }
    assert_eq!(
        encode_recording_body(&"x".repeat(65_534)).unwrap().len(),
        65_536
    );
    assert_eq!(
        encode_recording_body(&"x".repeat(65_535)).unwrap_err(),
        Error::ResponseTooLarge
    );
    assert_eq!(
        encode_recording_body(&"\0".repeat(2_000_000)).unwrap_err(),
        Error::ResponseTooLarge
    );
    let error = encode_recording_body(&Fail).unwrap_err();
    assert_eq!(error, Error::InvalidConfig);
    assert!(!format!("{error:?} {error}").contains("serializer-secret"));
}
