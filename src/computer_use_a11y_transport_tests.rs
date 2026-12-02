use super::*;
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
const BODY: &[u8] = br#"{"root":{"id":"synthetic-secret","role":"r","name":"n","bounds":{"x":0,"y":0,"width":0,"height":0},"states":[]},"matches":[],"truncated":false}"#;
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
    Tree,
    Find,
}
impl Verb {
    fn request_line(self) -> &'static str {
        match self {
            Self::Tree => "GET /prefix/computeruse/a11y/tree?scope=all&maxDepth=32 HTTP/1.1\r\n",
            Self::Find => "POST /prefix/computeruse/a11y/find HTTP/1.1\r\n",
        }
    }
    async fn call(self, p: &PreparedComputerUse, duration: Duration) -> Result<(), Error> {
        match self {
            Self::Tree => p
                .accessibility_tree_with_timeout(ComputerUseA11yScope::All, None, None, duration)
                .await
                .map(|_| ()),
            Self::Find => p
                .accessibility_find_with_timeout(
                    ComputerUseA11yScope::All,
                    ComputerUseA11yFindOptions::default(),
                    duration,
                )
                .await
                .map(|_| ()),
        }
    }
}
async fn exchange(wire: Vec<u8>, verb: Verb) -> Result<(), Error> {
    let (l, url) = listener().await;
    let (release, released) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        let req = request(&mut s).await;
        assert!(req.starts_with(verb.request_line().as_bytes()));
        s.write_all(&wire).await.unwrap();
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
    for verb in [Verb::Tree, Verb::Find] {
        for headers in ["Content-Type: application/json\r\n", "Content-Type: application/vnd.example+JSON; p=\"a\\\"b\"\r\nContent-Encoding: Identity\r\n"] {
        assert!(exchange(reply(200, headers, BODY), verb).await.is_ok());
    }
        for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/+json\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: \r\n"] {
        assert_eq!(exchange(reply(200, headers, BODY), verb).await.unwrap_err(), Error::InvalidResponse);
    }
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(BODY).unwrap();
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
    for verb in [Verb::Tree, Verb::Find] {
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
    for verb in [Verb::Tree, Verb::Find] {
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
                        s.write_all(format!("{:x}\r\n", BODY.len()).as_bytes())
                            .await
                            .unwrap();
                    }
                    s.write_all(BODY).await.unwrap();
                    if chunked {
                        s.write_all(b"\r\n").await.unwrap();
                    }
                    timeout(WATCH, cont_rx).await.unwrap().unwrap();
                    let mut left = length - BODY.len();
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
    for verb in [Verb::Tree, Verb::Find] {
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
            if expected.starts_with("GET") {
                assert!(text.ends_with("\r\n\r\n"));
            } else {
                assert_eq!(header(text, "content-type"), Some("application/json"));
            }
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
            s.write_all(&reply(status, "Content-Type: application/json\r\n", BODY))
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
        "GET /prefix-one/id-one/computeruse/a11y/tree?scope=all&maxDepth=32 HTTP/1.1\r\n",
        TOKEN1,
        TOKEN2,
        200,
        released_toolboxes.clone(),
    );
    let tb = serve(
        two,
        "POST /prefix-two/id-two/computeruse/a11y/find HTTP/1.1\r\n",
        TOKEN2,
        TOKEN1,
        403,
        released_toolboxes,
    );
    timeout(WATCH, Verb::Tree.call(&a, Duration::from_secs(60)))
        .await
        .unwrap()
        .unwrap();
    let error = timeout(WATCH, Verb::Find.call(&b, Duration::from_secs(60)))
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
