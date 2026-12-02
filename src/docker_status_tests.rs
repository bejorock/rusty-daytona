use super::*;
use crate::{DaytonaClient, DaytonaConfig};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(80);
const BASE: &[u8] = br#"{"owner":"daemon","state":"ready"}"#;
const TOKEN: &str = "bearer-secret";
const PLATFORM: &str = "platform-secret";
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let u = format!("http://{}", l.local_addr().unwrap());
    (l, u)
}
fn prepared(endpoint: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: TOKEN.into(),
        expires_at: "expiry".into(),
    }
}
async fn request(s: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut b = [0; 4096];
    loop {
        let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
        assert!(n > 0);
        data.extend_from_slice(&b[..n]);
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
fn header<'a>(h: &'a str, name: &str) -> Option<&'a str> {
    h.lines()
        .filter_map(|s| s.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}
async fn quiet(l: &TcpListener) {
    assert!(timeout(QUIET, l.accept()).await.is_err());
}
fn private(e: &Error, url: &str) {
    for text in [format!("{e:?}"), e.to_string()] {
        for s in [TOKEN, PLATFORM, "response-secret", url] {
            assert!(!text.contains(s));
        }
    }
}
async fn exchange(wire: Vec<u8>) -> Result<DockerStatus, Error> {
    let (l, url) = listener().await;
    let (release, released) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        s.write_all(&wire).await.unwrap();
        timeout(WATCH, released).await.unwrap().unwrap();
        quiet(&l).await;
    });
    let r = timeout(WATCH, prepared(format!("{url}/prefix")).docker_status())
        .await
        .unwrap();
    if let Err(e) = &r {
        private(e, &url);
    }
    release.send(()).unwrap();
    timeout(WATCH, task).await.unwrap().unwrap();
    r
}
async fn json(body: &[u8]) -> Result<DockerStatus, Error> {
    exchange(reply(200, "Content-Type: application/json\r\n", body)).await
}

#[tokio::test]
async fn preparation_and_wire_isolation() {
    let (platform, platform_url) = listener().await;
    let (one, u1) = listener().await;
    let (two, u2) = listener().await;
    let urls = [format!("{u1}/prefix-one"), format!("{u2}/prefix-two")];
    let (release_platform, platform_released) = tokio::sync::oneshot::channel();
    let pt = tokio::spawn(async move {
        for (index, url) in urls.iter().enumerate() {
            let id = if index == 0 { "id-one" } else { "id-two" };
            for step in 0..2 {
                let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                let h = std::str::from_utf8(&req).unwrap();
                assert_eq!(header(h, "authorization"), Some("Bearer platform-secret"));
                let value = if step == 0 {
                    assert!(h.starts_with(&format!("GET /sandboxes/{id} HTTP/1.1\r\n")));
                    serde_json::json!({"id":id,"name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":url})
                } else {
                    assert!(
                        h.starts_with(&format!("POST /sandboxes/{id}/access-token HTTP/1.1\r\n"))
                    );
                    let i = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    assert_eq!(&req[i..], br#"{"operations":["toolbox:exec"],"ports":[]}"#);
                    serde_json::json!({"access_token":if index==0{"token-one"}else{"token-two"},"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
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
        timeout(WATCH, platform_released).await.unwrap().unwrap();
        quiet(&platform).await;
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(PLATFORM.into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let a = client.prepare_toolbox("id-one").await.unwrap();
    let b = client.prepare_toolbox("id-two").await.unwrap();
    let serve = |l: TcpListener, path: &'static str, token: &'static str| {
        tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            let req = request(&mut s).await;
            let text = std::str::from_utf8(&req).unwrap();
            assert!(text.starts_with(path));
            assert_eq!(header(text, "authorization"), Some(token));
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
            assert!(!text.contains(PLATFORM));
            assert!(text.ends_with("\r\n\r\n"));
            s.write_all(&reply(200, "Content-Type: application/json\r\n", BASE))
                .await
                .unwrap();
            quiet(&l).await;
        })
    };
    let ta = serve(
        one,
        "GET /prefix-one/id-one/docker/status HTTP/1.1\r\n",
        "Bearer token-one",
    );
    let tb = serve(
        two,
        "GET /prefix-two/id-two/docker/status HTTP/1.1\r\n",
        "Bearer token-two",
    );
    assert_eq!(a.docker_status().await.unwrap().state(), DockerState::Ready);
    assert_eq!(
        b.docker_status().await.unwrap().owner(),
        DockerOwner::Daemon
    );
    timeout(WATCH, ta).await.unwrap().unwrap();
    timeout(WATCH, tb).await.unwrap().unwrap();
    release_platform.send(()).unwrap();
    timeout(WATCH, pt).await.unwrap().unwrap();
}
#[tokio::test]
async fn prepared_failures_do_not_remint_or_leak_sensitive_data() {
    for status in [200, 401, 403, 404] {
        let (platform, platform_url) = listener().await;
        let (toolbox, toolbox_url) = listener().await;
        let (release_platform, platform_released) = tokio::sync::oneshot::channel();
        let endpoint = format!("{toolbox_url}/sensitive-endpoint");
        let endpoint_for_server = endpoint.clone();
        let pt = tokio::spawn(async move {
            for step in 0..2 {
                let (mut s, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
                let req = request(&mut s).await;
                let h = std::str::from_utf8(&req).unwrap();
                assert_eq!(header(h, "authorization"), Some("Bearer platform-secret"));
                let body = if step == 0 {
                    assert!(h.starts_with("GET /sandboxes/id HTTP/1.1\r\n"));
                    serde_json::json!({"id":"id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint_for_server})
                } else {
                    assert!(h.starts_with("POST /sandboxes/id/access-token HTTP/1.1\r\n"));
                    let i = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    assert_eq!(&req[i..], br#"{"operations":["toolbox:exec"],"ports":[]}"#);
                    serde_json::json!({"access_token":"prepared-token-secret","token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]})
                };
                s.write_all(&reply(
                    200,
                    "Content-Type: application/json\r\n",
                    body.to_string().as_bytes(),
                ))
                .await
                .unwrap();
            }
            timeout(WATCH, platform_released).await.unwrap().unwrap();
            quiet(&platform).await;
        });
        let (release_toolbox, toolbox_released) = tokio::sync::oneshot::channel();
        let tt = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, toolbox.accept()).await.unwrap().unwrap();
            let req = request(&mut s).await;
            let text = std::str::from_utf8(&req).unwrap();
            assert!(text.starts_with("GET /sensitive-endpoint/id/docker/status HTTP/1.1\r\n"));
            assert_eq!(
                header(text, "authorization"),
                Some("Bearer prepared-token-secret")
            );
            assert!(!text.contains(PLATFORM));
            let body = br#"{"owner":"daemon","state":"ready","extra":"response-secret","broken":}"#;
            s.write_all(&reply(status, "Content-Type: application/json\r\n", body))
                .await
                .unwrap();
            timeout(WATCH, toolbox_released).await.unwrap().unwrap();
            quiet(&toolbox).await;
        });
        let client = DaytonaClient::new(DaytonaConfig {
            api_key: Some(PLATFORM.into()),
            api_url: Some(platform_url.clone()),
        })
        .unwrap();
        let p = client.prepare_toolbox("id").await.unwrap();
        let error = timeout(WATCH, p.docker_status())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error,
            if status == 200 {
                Error::InvalidResponse
            } else {
                Error::HttpStatus { status }
            }
        );
        for formatted in [format!("{error:?}"), error.to_string()] {
            for secret in [
                "prepared-token-secret",
                PLATFORM,
                "response-secret",
                &endpoint,
                &toolbox_url,
                &platform_url,
            ] {
                assert!(!formatted.contains(secret), "error leaked a sentinel");
            }
        }
        release_toolbox.send(()).unwrap();
        release_platform.send(()).unwrap();
        timeout(WATCH, tt).await.unwrap().unwrap();
        timeout(WATCH, pt).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn projections() {
    for (raw, expected) in [
        ("none", DockerOwner::None),
        ("daemon", DockerOwner::Daemon),
        ("entrypoint", DockerOwner::Entrypoint),
        ("", DockerOwner::Unknown),
        ("unknown", DockerOwner::Unknown),
        ("Daemon", DockerOwner::Unknown),
        ("unknown_default_open_api", DockerOwner::Unknown),
    ] {
        let body = serde_json::json!({"owner":raw,"state":"ready"}).to_string();
        let r = json(body.as_bytes()).await.unwrap();
        assert_eq!((r.owner(), r.expose_raw_owner()), (expected, raw));
    }
    for (raw, expected) in [
        ("not_present", DockerState::NotPresent),
        ("disabled", DockerState::Disabled),
        ("unmanaged", DockerState::Unmanaged),
        ("deferred", DockerState::Deferred),
        ("starting", DockerState::Starting),
        ("ready", DockerState::Ready),
        ("failed", DockerState::Failed),
        ("unsupported", DockerState::Unsupported),
        ("", DockerState::Unknown),
        ("unknown", DockerState::Unknown),
        ("Ready", DockerState::Unknown),
        ("unknown_default_open_api", DockerState::Unknown),
    ] {
        let body = serde_json::json!({"owner":"daemon","state":raw}).to_string();
        let r = json(body.as_bytes()).await.unwrap();
        assert_eq!((r.state(), r.expose_raw_state()), (expected, raw));
    }
    let r=json(br#"{"reason":"reason-secret\n\u2603","processId":"process-secret","state":"failed","extra":{"nested":[1,true]},"owner":"owner-secret"}"#).await.unwrap();
    assert_eq!(r.state(), DockerState::Failed);
    assert_eq!(r.expose_raw_owner(), "owner-secret");
    assert_eq!(r.expose_raw_state(), "failed");
    assert_eq!(r.expose_process_id(), Some("process-secret"));
    assert_eq!(r.expose_reason(), Some("reason-secret\n☃"));
    assert_eq!(format!("{r:?}"), "DockerStatus([REDACTED])");
    let a = json(br#"{"owner":"none","state":"ready","process_id":"ignored-secret"}"#)
        .await
        .unwrap();
    let n = json(br#"{"owner":"none","state":"ready","processId":null,"reason":null}"#)
        .await
        .unwrap();
    let e = json(br#"{"owner":"none","state":"ready","processId":"","reason":""}"#)
        .await
        .unwrap();
    assert_eq!((a.expose_process_id(), a.expose_reason()), (None, None));
    assert_eq!((n.expose_process_id(), n.expose_reason()), (None, None));
    assert_eq!(
        (e.expose_process_id(), e.expose_reason()),
        (Some(""), Some(""))
    );
    assert_eq!(format!("{a:?}"), format!("{e:?}"));
}
#[tokio::test]
async fn malformed_projection_and_json() {
    for field in ["owner", "state", "processId", "reason"] {
        for value in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!(123)),
            Some(serde_json::json!({})),
        ] {
            if (field == "processId" || field == "reason")
                && (value.is_none() || value == Some(serde_json::Value::Null))
            {
                continue;
            }
            let mut o = serde_json::json!({"owner":"daemon","state":"ready","processId":"ok","reason":"ok"});
            if let Some(v) = value {
                o[field] = v;
            } else {
                o.as_object_mut().unwrap().remove(field);
            }
            assert_eq!(
                json(o.to_string().as_bytes()).await.unwrap_err(),
                Error::InvalidResponse
            );
        }
    }
    for body in [
        b"[]".as_slice(),
        b"null",
        b"{\"owner\":\"daemon\",\"state\":\"ready\"} trailing",
        b"{\"owner\":\"daemon\",\"state\":\"ready\",}",
        b"{\"owner\":\"daemon\",\"state\":\"ready\",\"extra\":\"\xff\"}",
        b"{\"owner\":\"daemon\",\"state\":\"ready\",\"extra\":{\"x\":1,\"x\":2}}",
        b"{\"owner\":\"daemon\",\"owner\":\"none\",\"state\":\"ready\"}",
        b"{\"owner\":\"daemon\",\"state\":\"ready\",\"extra\":1e999}",
    ] {
        assert_eq!(json(body).await.unwrap_err(), Error::InvalidResponse);
    }
    let deep = format!(
        "{{\"owner\":\"daemon\",\"state\":\"ready\",\"extra\":{}0{}}}",
        "[".repeat(128),
        "]".repeat(128)
    );
    assert_eq!(
        json(deep.as_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn success_header_validation_and_compression() {
    for headers in ["Content-Type: application/json\r\n", "Content-Type: application/vnd.example+JSON; p=\"a\\\"b\"\r\nContent-Encoding: Identity\r\n"] {
        assert!(exchange(reply(200, headers, BASE)).await.is_ok());
    }
    for headers in ["", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json, application/json\r\n", "Content-Type: application/+json\r\n", "Content-Type: application/json; x=\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n"] {
        assert_eq!(exchange(reply(200, headers, BASE)).await.unwrap_err(), Error::InvalidResponse);
    }
    let mut compressed = Vec::new();
    {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(&mut compressed, flate2::Compression::default());
        gz.write_all(BASE).unwrap();
        gz.finish().unwrap();
    }
    assert_eq!(
        exchange(reply(
            200,
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            &compressed
        ))
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn status_and_invalid_headers_precede_held_body_and_redirect() {
    for status in [302, 401, 403, 404, 500, 200] {
        let (l, url) = listener().await;
        let (destination, dest) = listener().await;
        let (sent, received) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            let h=format!("HTTP/1.1 {status} X\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nLocation: {dest}/redirect\r\nContent-Length: 999\r\n\r\n");
            s.write_all(h.as_bytes()).await.unwrap();
            sent.send(()).unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            let mut b = [0; 1];
            match timeout(WATCH, s.read(&mut b)).await.unwrap() {
                Ok(0) | Err(_) => {}
                other => panic!("expected closed peer: {other:?}"),
            };
            quiet(&l).await;
            quiet(&destination).await;
        });
        let p = prepared(url.clone());
        let call = p.docker_status();
        tokio::pin!(call);
        tokio::select! { r=&mut call => { let e=r.unwrap_err(); if status==200 {assert_eq!(e,Error::InvalidResponse);} else {assert_eq!(e,Error::HttpStatus{status});} private(&e,&url); }, _=timeout(WATCH, async {received.await.unwrap(); std::future::pending::<()>().await}) => panic!("body was read before error") }
        release.send(()).unwrap();
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn inclusive_streamed_boundaries() {
    for length in [65_536, 65_537] {
        let (l, url) = listener().await;
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| {
            assert!(slot.borrow_mut().replace(seen_tx).is_none());
        });
        let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
            request(&mut s).await;
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            s.write_all(BASE).await.unwrap();
            timeout(WATCH, continue_rx).await.unwrap().unwrap();
            s.write_all(&vec![b' '; length - BASE.len()]).await.unwrap();
            s.shutdown().await.unwrap();
            quiet(&l).await;
        });
        let operation = tokio::spawn(async move { prepared(url).docker_status().await });
        timeout(WATCH, seen_rx).await.unwrap().unwrap();
        continue_tx.send(()).unwrap();
        let result = timeout(WATCH, operation).await.unwrap().unwrap();
        if length == 65_536 {
            assert_eq!(result.unwrap().state(), DockerState::Ready);
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn cancel_observed_pre_header_request_closes_peer() {
    let (l, url) = listener().await;
    let (seen, observed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
        request(&mut s).await;
        seen.send(()).unwrap();
        let mut b = [0; 1];
        match timeout(WATCH, s.read(&mut b)).await.unwrap() {
            Ok(0) | Err(_) => {}
            other => panic!("expected closed peer: {other:?}"),
        };
        quiet(&l).await;
    });
    let p = prepared(url);
    {
        let call = p.docker_status();
        tokio::pin!(call);
        tokio::select! {
            _ = &mut call => panic!("request completed before headers"),
            result = timeout(WATCH, observed) => result.unwrap().unwrap(),
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn cancel_after_observed_body_chunk() {
    let (listener, url) = listener().await;
    let (chunk_tx, chunk_rx) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| {
        assert!(slot.borrow_mut().replace(chunk_tx).is_none());
    });
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"owner\":").await.unwrap();
        let mut buffer = [0; 1];
        match timeout(WATCH, stream.read(&mut buffer)).await.unwrap() {
            Ok(0) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ) => {}
            other => panic!("expected peer closure: {other:?}"),
        }
        quiet(&listener).await;
    });
    let operation = tokio::spawn(async move { prepared(url).docker_status().await });
    timeout(WATCH, chunk_rx).await.unwrap().unwrap();
    operation.abort();
    assert!(timeout(WATCH, operation)
        .await
        .unwrap()
        .unwrap_err()
        .is_cancelled());
    timeout(WATCH, server).await.unwrap().unwrap();
}
