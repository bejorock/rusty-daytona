use super::*;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(80);
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, url)
}
fn prepared(endpoint: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: "token-sentinel".into(),
        expires_at: "expiry".into(),
    }
}
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = timeout(WATCH, s.read(&mut buf)).await.unwrap().unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&buf[..n]);
        if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..p]).unwrap();
            let len = h
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find_map(|(k, v)| {
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if data.len() >= p + 4 + len {
                assert_eq!(data.len(), p + 4 + len);
                return (h.to_owned(), data[p + 4..].to_vec());
            }
        }
    }
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
async fn quiet(l: &TcpListener) {
    assert!(timeout(QUIET, l.accept()).await.is_err());
}
async fn exchange(
    env: &BTreeMap<String, String>,
    unset: &[String],
    response: Vec<u8>,
) -> (Result<(), Error>, String, Vec<u8>) {
    let (l, url) = listener().await;
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        let (h, b) = request(&mut s).await;
        s.write_all(&response).await.unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&l).await;
        (h, b)
    });
    let result = timeout(WATCH, prepared(url.clone()).update_env(env, unset))
        .await
        .unwrap();
    if let Err(error) = &result {
        assert_private(error, &url);
    }
    release.send(()).unwrap();
    let (h, b) = timeout(WATCH, task).await.unwrap().unwrap();
    (result, h, b)
}
fn header<'a>(h: &'a str, key: &str) -> Option<&'a str> {
    h.lines()
        .filter_map(|s| s.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(key).then_some(v.trim()))
}
#[tokio::test]
async fn wire_preserves_inputs_and_forwards_overlap() {
    let env = BTreeMap::from([
        (String::from("DAYTONA_X"), String::from("\"\\\n\r\t")),
        (" ".into(), "".into()),
        ("雪\u{1}".into(), "雪".into()),
    ]);
    let unset = vec!["DAYTONA_X".into(), "DAYTONA_X".into(), "\t".into()];
    let original = env.clone();
    let old_unset = unset.clone();
    let (result, h, b) = exchange(&env, &unset, reply(400, "", b"server-secret")).await;
    assert_eq!(result, Err(Error::HttpStatus { status: 400 }));
    assert_eq!(h.lines().next().unwrap(), "POST /prefix/env HTTP/1.1");
    for (k, v) in [
        ("authorization", "Bearer token-sentinel"),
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
        assert_eq!(header(&h, k), Some(v));
    }
    assert!(!h.contains("platform-secret"));
    assert_eq!(
        b,
        "{\"env\":{\" \":\"\",\"DAYTONA_X\":\"\\\"\\\\\\n\\r\\t\",\"雪\\u0001\":\"雪\"},\"unset\":[\"DAYTONA_X\",\"DAYTONA_X\",\"\\t\"]}".as_bytes()
    );
    let decoded: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(decoded, serde_json::json!({"env": env, "unset": unset}));
    assert_eq!(env, original);
    assert_eq!(unset, old_unset);
    let (r, _, b) = exchange(&BTreeMap::new(), &[], reply(204, "", b"")).await;
    assert_eq!(r, Ok(()));
    assert_eq!(b, br#"{"env":{},"unset":[]}"#);
}
#[tokio::test]
async fn validation_precedes_request_size_and_never_contacts_peer() {
    let (l, url) = listener().await;
    let p = prepared(url);
    for key in ["", "x=y", "x\0y", "x\ny", "x\ry"] {
        assert_eq!(
            p.update_env(&BTreeMap::from([(key.into(), "value".into())]), &[])
                .await,
            Err(Error::InvalidConfig)
        );
        assert_eq!(
            p.update_env(&BTreeMap::new(), &[key.into()]).await,
            Err(Error::InvalidConfig)
        );
    }
    assert_eq!(
        p.update_env(&BTreeMap::from([("x".into(), "x\0y".into())]), &["".into()])
            .await,
        Err(Error::InvalidConfig)
    );
    let huge = BTreeMap::from([
        ("a".into(), "x".repeat(MAX_REQUEST + 1)),
        ("z".into(), "\0".into()),
    ]);
    assert_eq!(p.update_env(&huge, &[]).await, Err(Error::InvalidConfig));
    let huge_valid = BTreeMap::from([("a".into(), "x".repeat(MAX_REQUEST + 1))]);
    assert_eq!(
        p.update_env(&huge_valid, &["bad=".into()]).await,
        Err(Error::InvalidConfig)
    );
    assert_eq!(
        p.update_env(
            &BTreeMap::from([("a".into(), "\0".into()), ("z=".into(), "x".into())]),
            &["".into()]
        )
        .await,
        Err(Error::InvalidConfig)
    );
    quiet(&l).await;
}
#[tokio::test]
async fn request_size_exact_and_bounded_writer() {
    let base = BTreeMap::from([("雪".into(), "\"雪".into())]);
    let start = encode(&base, &[]).unwrap().len();
    let mut exact = base;
    exact
        .get_mut("雪")
        .unwrap()
        .push_str(&"a".repeat(MAX_REQUEST - start));
    let (r, _, body) = exchange(&exact, &[], reply(204, "", b"")).await;
    assert_eq!(r, Ok(()));
    assert_eq!(body.len(), MAX_REQUEST);
    assert_eq!(body, encode(&exact, &[]).unwrap());
    exact.get_mut("雪").unwrap().push('a');
    let (l, url) = listener().await;
    assert_eq!(
        prepared(url).update_env(&exact, &[]).await,
        Err(Error::ResponseTooLarge)
    );
    quiet(&l).await;
    let mut writer = BoundedWriter {
        bytes: Vec::new(),
        limit: 4,
    };
    assert!(writer.write_all(b"abcd").is_ok());
    assert!(writer.write_all(b"z").is_err());
    assert_eq!(writer.bytes, b"abcd");
}
#[tokio::test]
async fn response_media_encoding_and_strict_json() {
    let deep = format!("{}0{}", "[".repeat(140), "]".repeat(140));
    let cases: Vec<(&str, Vec<u8>, Result<(), Error>)> = vec![
        ("Content-Type: application/json\r\n", vec![], Ok(())),
        (
            "Content-Type: Application/JSON; charset=utf-8\r\n",
            b"null".to_vec(),
            Ok(()),
        ),
        (
            "Content-Type: application/x+json\r\n",
            b"[1,{},true]".to_vec(),
            Ok(()),
        ),
        ("Content-Type: application/json\r\n", b"17".to_vec(), Ok(())),
        (
            "Content-Type: application/json\r\n",
            b"{\"x\":1}".to_vec(),
            Ok(()),
        ),
        ("", vec![255], Ok(())),
        ("Content-Type: text/plain\r\n", vec![255], Ok(())),
        (
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            vec![],
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Type: application/json\r\n",
            vec![255],
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Type: application/json\r\n",
            b"[".to_vec(),
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Type: application/json\r\n",
            br#"{"x":{"a":1,"a":2}}"#.to_vec(),
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Type: application/json\r\n",
            deep.into_bytes(),
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Type: application/json\r\n",
            b"1e9999".to_vec(),
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",
            vec![],
            Ok(()),
        ),
        (
            "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
            vec![],
            Err(Error::InvalidResponse),
        ),
        (
            "Content-Type: text/plain\r\nContent-Type: application/json\r\n",
            b"[".to_vec(),
            Ok(()),
        ),
        (
            "Content-Type: application/json\r\nContent-Type: text/plain\r\n",
            b"[".to_vec(),
            Err(Error::InvalidResponse),
        ),
    ];
    for (headers, body, expected) in cases {
        let (r, _, _) = exchange(&BTreeMap::new(), &[], reply(200, headers, &body)).await;
        assert_eq!(r, expected);
    }
}
#[tokio::test]
async fn response_actual_size_boundaries() {
    for json in [false, true] {
        for size in [65_536, 65_537] {
            let body = if json {
                format!("\"{}\"", "x".repeat(size - 2)).into_bytes()
            } else {
                vec![255; size]
            };
            let headers = if json {
                "Content-Type: application/json\r\n"
            } else {
                "Content-Type: text/plain\r\n"
            };
            let (r, _, _) = exchange(&BTreeMap::new(), &[], reply(200, headers, &body)).await;
            assert_eq!(
                r,
                if size == 65_536 {
                    Ok(())
                } else {
                    Err(Error::ResponseTooLarge)
                }
            );
        }
    }
}
#[tokio::test]
async fn status_precedes_body_and_has_no_redirect_or_retry() {
    for status in [302, 400, 403, 422, 500] {
        let (l, url) = listener().await;
        let (target, target_url) = listener().await;
        let (sent, received) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(format!("HTTP/1.1 {status} X\r\nLocation: {target_url}\r\nContent-Length: 9999999\r\n\r\n").as_bytes()).await.unwrap();
            sent.send(()).unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&l).await;
            quiet(&target).await;
        });
        let p = prepared(url);
        let empty = BTreeMap::new();
        let fut = p.update_env(&empty, &[]);
        tokio::pin!(fut);
        let result = tokio::select! { r = &mut fut => r, _ = received => timeout(WATCH,&mut fut).await.unwrap() };
        assert_eq!(result, Err(Error::HttpStatus { status }));
        release.send(()).unwrap();
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}
#[tokio::test]
async fn timeout_headers_and_body_and_error_redaction() {
    for body in [false, true] {
        let (l, url) = listener().await;
        let (seen, observed) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            if body {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nx")
                    .await
                    .unwrap();
            }
            seen.send(()).unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let p = prepared(url.clone());
        assert!(!format!("{p:?}").contains("token-sentinel"));
        let env = BTreeMap::from([("key-sentinel".into(), "value-sentinel".into())]);
        let unset = ["unset-sentinel".into()];
        let future = p.update_env_with_timeout(&env, &unset, Duration::from_millis(500));
        tokio::pin!(future);
        tokio::select! {
            result = &mut future => panic!("request ended before observed phase: {result:?}"),
            observed = timeout(WATCH, observed) => observed.unwrap().unwrap(),
        }
        let error = timeout(WATCH, &mut future).await.unwrap().unwrap_err();
        release.send(()).unwrap();
        assert_eq!(error, Error::Timeout);
        assert_private(&error, &url);
        for text in [format!("{error:?}"), error.to_string()] {
            for secret in [
                "key-sentinel",
                "value-sentinel",
                "unset-sentinel",
                "token-sentinel",
                "server-secret",
            ] {
                assert!(!text.contains(secret));
            }
        }
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn actual_future_cancellation_and_disconnect() {
    let (l, url) = listener().await;
    let (seen, observed) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        seen.send(()).unwrap();
        let mut b = [0; 1];
        match timeout(WATCH, s.read(&mut b)).await.unwrap() {
            Ok(0) => (),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
            other => panic!("unexpected closure: {other:?}"),
        }
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&l).await;
    });
    let task = tokio::spawn(async move { prepared(url).update_env(&BTreeMap::new(), &[]).await });
    timeout(WATCH, observed).await.unwrap().unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    let (l, url) = listener().await;
    let (release, released) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx")
            .await
            .unwrap();
        drop(s);
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&l).await;
    });
    let e = prepared(url.clone())
        .update_env(&BTreeMap::new(), &[])
        .await
        .unwrap_err();
    assert_eq!(e, Error::Transport);
    assert_private(&e, &url);
    assert!(!format!("{e:?} {e}").contains("token-sentinel"));
    release.send(()).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn chunked_body_crosses_actual_cap() {
    for json in [false, true] {
        for size in [65_536, 65_537] {
            for misleading in [false, true] {
                let (l, url) = listener().await;
                let (release, released) = tokio::sync::oneshot::channel();
                let server = tokio::spawn(async move {
                    let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
                    request(&mut s).await;
                    let content_type = if json {
                        "application/json"
                    } else {
                        "text/plain"
                    };
                    let length = if misleading {
                        "Content-Length: 1\r\n"
                    } else {
                        ""
                    };
                    s.write_all(format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n{length}Content-Type: {content_type}\r\n\r\n").as_bytes()).await.unwrap();
                    let body = if json {
                        format!("\"{}\"", "x".repeat(size - 2)).into_bytes()
                    } else {
                        vec![255; size]
                    };
                    for chunk in body.chunks(12_000) {
                        s.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                            .await
                            .unwrap();
                        s.write_all(chunk).await.unwrap();
                        s.write_all(b"\r\n").await.unwrap();
                    }
                    let _ = s.write_all(b"0\r\n\r\n").await;
                    timeout(WATCH, released).await.unwrap().unwrap();
                    quiet(&l).await;
                });
                let r = timeout(WATCH, prepared(url).update_env(&BTreeMap::new(), &[]))
                    .await
                    .unwrap();
                assert_eq!(
                    r,
                    if size == 65_536 {
                        Ok(())
                    } else {
                        Err(Error::ResponseTooLarge)
                    }
                );
                release.send(()).unwrap();
                timeout(WATCH, server).await.unwrap().unwrap();
            }
        }
    }
}

#[tokio::test]
async fn real_preparation_keeps_two_tokens_and_platforms_isolated() {
    use crate::{DaytonaClient, DaytonaConfig};
    let (platform_a, platform_a_url) = listener().await;
    let (platform_b, platform_b_url) = listener().await;
    let (tool_a, tool_a_url) = listener().await;
    let (tool_b, tool_b_url) = listener().await;
    let platform_server = |listener: TcpListener,
                           endpoint: String,
                           key: &'static str,
                           token: &'static str| {
        tokio::spawn(async move {
            let detail = serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint});
            let mint = serde_json::json!({"access_token":token,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]});
            for (i, value) in [detail, mint].into_iter().enumerate() {
                let (mut s, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
                let (h, body) = request(&mut s).await;
                assert_eq!(
                    header(&h, "authorization"),
                    Some(format!("Bearer {key}").as_str())
                );
                if i == 0 {
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "GET /prefix/sandboxes/id HTTP/1.1"
                    );
                    assert!(body.is_empty());
                } else {
                    assert_eq!(
                        h.lines().next().unwrap(),
                        "POST /prefix/sandboxes/id/access-token HTTP/1.1"
                    );
                    assert_eq!(body, br#"{"operations":["toolbox:exec"],"ports":[]}"#);
                }
                s.write_all(&reply(
                    200,
                    "Content-Type: application/json\r\n",
                    value.to_string().as_bytes(),
                ))
                .await
                .unwrap();
            }
            listener
        })
    };
    let pa = platform_server(platform_a, tool_a_url, "platform-key-a", "bearer-a");
    let pb = platform_server(platform_b, tool_b_url, "platform-key-b", "bearer-b");
    let a = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-key-a".into()),
        api_url: Some(platform_a_url),
    })
    .unwrap()
    .prepare_toolbox("id")
    .await
    .unwrap();
    let b = DaytonaClient::new(DaytonaConfig {
        api_key: Some("platform-key-b".into()),
        api_url: Some(platform_b_url),
    })
    .unwrap()
    .prepare_toolbox("id")
    .await
    .unwrap();
    let platform_a = timeout(WATCH, pa).await.unwrap().unwrap();
    let platform_b = timeout(WATCH, pb).await.unwrap().unwrap();
    let tool_server = |listener: TcpListener, token: &'static str, status| {
        tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
            let (h, body) = request(&mut s).await;
            assert_eq!(h.lines().next().unwrap(), "POST /prefix/id/env HTTP/1.1");
            assert_eq!(
                header(&h, "authorization"),
                Some(format!("Bearer {token}").as_str())
            );
            assert!(!h.contains("platform-key"));
            assert_eq!(body, br#"{"env":{},"unset":[]}"#);
            s.write_all(&reply(status, "", b"")).await.unwrap();
            listener
        })
    };
    let ta = tool_server(tool_a, "bearer-a", 403);
    let tb = tool_server(tool_b, "bearer-b", 204);
    assert_eq!(
        timeout(WATCH, a.update_env(&BTreeMap::new(), &[]))
            .await
            .unwrap(),
        Err(Error::HttpStatus { status: 403 })
    );
    assert_eq!(
        timeout(WATCH, b.update_env(&BTreeMap::new(), &[]))
            .await
            .unwrap(),
        Ok(())
    );
    let tool_a = timeout(WATCH, ta).await.unwrap().unwrap();
    let tool_b = timeout(WATCH, tb).await.unwrap().unwrap();
    tokio::join!(
        quiet(&platform_a),
        quiet(&platform_b),
        quiet(&tool_a),
        quiet(&tool_b)
    );
}

fn assert_private(error: &Error, endpoint: &str) {
    use std::error::Error as _;
    let mut texts = vec![format!("{error:?}"), error.to_string()];
    let mut source = error.source();
    while let Some(e) = source {
        texts.push(format!("{e:?} {e}"));
        source = e.source();
    }
    for text in texts {
        for secret in [
            "key-sentinel",
            "value-sentinel",
            "unset-sentinel",
            "token-sentinel",
            "body-sentinel",
            "server-sentinel",
            endpoint,
        ] {
            assert!(!text.contains(secret), "sensitive data exposed in error");
        }
    }
}

#[tokio::test]
async fn unpolled_future_and_error_surfaces_are_private() {
    let (l, url) = listener().await;
    let p = prepared(url.clone());
    let dbg = format!("{p:?}");
    assert!(!dbg.contains(&url) && !dbg.contains("token-sentinel"));
    let env = BTreeMap::from([("key-sentinel".into(), "value-sentinel".into())]);
    let unset = ["unset-sentinel".into()];
    drop(p.update_env(&env, &unset));
    quiet(&l).await;
    let e = p
        .update_env(
            &BTreeMap::from([("key-sentinel=".into(), "value-sentinel".into())]),
            &unset,
        )
        .await
        .unwrap_err();
    assert_private(&e, &url);
    let huge = BTreeMap::from([("key-sentinel".into(), "value-sentinel".repeat(MAX_REQUEST))]);
    let e = p.update_env(&huge, &unset).await.unwrap_err();
    assert_eq!(e, Error::ResponseTooLarge);
    assert_private(&e, &url);
    quiet(&l).await;
    for (status, headers, body, expected) in [
        (
            403,
            "",
            b"server-sentinel".as_slice(),
            Error::HttpStatus { status: 403 },
        ),
        (
            200,
            "Content-Type: application/json\r\n",
            b"body-sentinel".as_slice(),
            Error::InvalidResponse,
        ),
    ] {
        let (e, _, _) = exchange(&env, &unset, reply(status, headers, body)).await;
        let e = e.unwrap_err();
        assert_eq!(e, expected);
        assert_private(&e, &url);
    }
}

#[tokio::test]
async fn close_delimited_response_counts_actual_bytes() {
    for size in [65_536, 65_537] {
        let (l, url) = listener().await;
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let body = format!("\"{}\"", "x".repeat(size - 2));
            let _ = s.write_all(body.as_bytes()).await;
            drop(s);
            timeout(WATCH, released).await.unwrap().unwrap();
            quiet(&l).await;
        });
        let result = timeout(WATCH, prepared(url).update_env(&BTreeMap::new(), &[]))
            .await
            .unwrap();
        assert_eq!(
            result,
            if size == 65_536 {
                Ok(())
            } else {
                Err(Error::ResponseTooLarge)
            }
        );
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}
