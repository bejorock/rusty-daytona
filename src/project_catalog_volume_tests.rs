//! Synthetic loopback coverage of the project-token volume page.
use crate::{Error, ListVolumesOptions, ProjectReadClient, ProjectTokenAuth, VolumeListPage};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-volume-jwt";
const PROJECT: &str = "synthetic-volume-project";
const OLD: &str = "synthetic-volume-token-old";
const NEW: &str = "synthetic-volume-token-new";
const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(30);
const MEDIA: &str = "Content-Type: application/json\r\n";
const EMPTY: &str = r#"{"volumes":[]}"#;

#[derive(Debug)]
struct Request {
    line: String,
    headers: BTreeMap<String, Vec<String>>,
    body: Vec<u8>,
}

async fn request(stream: &mut TcpStream) -> Request {
    timeout(WAIT, async {
        let mut bytes = Vec::new();
        let mut buf = [0; 2048];
        let end = loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
            assert!(bytes.len() <= 131_072);
            if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let mut lines = std::str::from_utf8(&bytes[..end]).unwrap().split("\r\n");
        let line = lines.next().unwrap().to_owned();
        let mut headers = BTreeMap::<String, Vec<String>>::new();
        for h in lines.filter(|s| !s.is_empty()) {
            let (name, value) = h.split_once(':').unwrap();
            headers
                .entry(name.to_ascii_lowercase())
                .or_default()
                .push(value.trim().to_owned());
        }
        let len = headers
            .get("content-length")
            .map_or(0, |v| v[0].parse::<usize>().unwrap());
        while bytes.len() < end + len {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
        }
        assert_eq!(bytes.len(), end + len);
        Request {
            line,
            headers,
            body: bytes[end..].to_vec(),
        }
    })
    .await
    .expect("request watchdog")
}

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(WAIT, listener.accept()).await.unwrap().unwrap().0
}
async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected follow-up"
    );
}
async fn response(stream: &mut TcpStream, status: u16, headers: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let _ = stream.write_all(body).await;
}
async fn exchange(listener: &TcpListener, token: &str) {
    let mut stream = accept(listener).await;
    let req = request(&mut stream).await;
    assert_eq!(req.line, "POST /proxy/v2/auth/token HTTP/1.1");
    assert_eq!(req.headers["authorization"], [format!("Bearer {JWT}")]);
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(body["project_id"], PROJECT);
    assert_eq!(body["subject_token"], JWT);
    response(
        &mut stream,
        200,
        MEDIA,
        format!(r#"{{"access_token":"{token}","expires_in":120}}"#).as_bytes(),
    )
    .await;
}
fn check_get(req: &Request, target: &str, token: &str) {
    assert_eq!(req.line, format!("GET {target} HTTP/1.1"));
    for (name, value) in [
        ("authorization", format!("Bearer {token}")),
        ("accept", "application/json".into()),
        ("accept-encoding", "identity".into()),
        ("x-daytona-source", "sdk-rust".into()),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION").into()),
        (
            "user-agent",
            format!("sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(req.headers.get(name), Some(&vec![value]), "{name}");
    }
    assert!(!req.headers.contains_key("content-type"));
    assert!(!req.headers.contains_key("transfer-encoding"));
    assert!(!req
        .headers
        .keys()
        .any(|h| h.contains("api-key") || h.contains("api_key")));
    assert!(req.body.is_empty());
    let wire = format!("{} {:?} {:?}", req.line, req.headers, req.body);
    assert!(!wire.contains(JWT));
    assert!(!wire.contains(PROJECT));
}
async fn setup() -> (TcpListener, String, ProjectReadClient) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/proxy/v2///", listener.local_addr().unwrap());
    let client = ProjectReadClient::new(ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap());
    (listener, url, client)
}
fn item() -> Value {
    json!({"id":"id-1", "name":"volume", "status":"future-status", "type":"future-type", "created_at":"2024-02-29T12:13:14+02:30", "updated_at":"2020-01-02T03:04:05Z", "ignored":{"x":1}})
}

// Each fresh client sends a real exchange and one real GET. The full payload
// is sent as HTTP chunks so accounting is of streamed bytes, not a helper call.
async fn run(headers: &str, body: Vec<u8>) -> Result<VolumeListPage, Error> {
    let (listener, _, client) = setup().await;
    let headers = headers.to_owned();
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        let mut stream = accept(&listener).await;
        check_get(&request(&mut stream).await, "/proxy/v2/volumes", OLD);
        let head = format!(
            "HTTP/1.1 200 OK\r\n{headers}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        for chunk in body.chunks(1024) {
            let mut frame = format!("{:x}\r\n", chunk.len()).into_bytes();
            frame.extend_from_slice(chunk);
            frame.extend_from_slice(b"\r\n");
            if stream.write_all(&frame).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
        quiet(&listener).await;
    });
    let result = timeout(WAIT, client.list_volumes(ListVolumesOptions::default()))
        .await
        .unwrap();
    server.await.unwrap();
    result
}

#[tokio::test]
async fn routes_pagination_headers_and_preflight() {
    let (listener, _, client) = setup().await;
    for limit in [0, 201] {
        assert_eq!(
            client
                .list_volumes(ListVolumesOptions {
                    cursor: Some("secret"),
                    limit: Some(limit)
                })
                .await
                .unwrap_err(),
            Error::InvalidListLimit
        );
    }
    quiet(&listener).await;
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        for (target, cursor) in [
            ("/proxy/v2/volumes", "opaque"),
            ("/proxy/v2/volumes?cursor=a+b%2B%2F%E9%9B%AA&limit=1", ""),
            ("/proxy/v2/volumes?cursor=&limit=200", "next"),
        ] {
            let mut stream = accept(&listener).await;
            check_get(&request(&mut stream).await, target, OLD);
            response(
                &mut stream,
                200,
                MEDIA,
                json!({"volumes":[],"next_cursor":cursor})
                    .to_string()
                    .as_bytes(),
            )
            .await;
        }
        quiet(&listener).await;
    });
    for (cursor, limit, returned) in [
        (None, None, "opaque"),
        (Some("a b+/雪"), Some(1), ""),
        (Some(""), Some(200), "next"),
    ] {
        let page = client
            .list_volumes(ListVolumesOptions { cursor, limit })
            .await
            .unwrap();
        assert!(page.expose_items().is_empty());
        assert_eq!(page.expose_next_cursor(), Some(returned));
    }
    server.await.unwrap();
}

#[tokio::test]
async fn ordered_projection_cursor_and_timestamps() {
    let mut second = item();
    second["id"] = "id-2".into();
    let body = json!({"volumes":[item(), second, item()], "next_cursor":"opaque +/雪"});
    let page = run(MEDIA, body.to_string().into_bytes()).await.unwrap();
    assert_eq!(page.expose_next_cursor(), Some("opaque +/雪"));
    assert_eq!(
        page.expose_items()
            .iter()
            .map(|v| v.expose_id())
            .collect::<Vec<_>>(),
        ["id-1", "id-2", "id-1"]
    );
    let v = &page.expose_items()[0];
    assert_eq!(v.expose_name(), "volume");
    assert_eq!(v.expose_status(), "future-status");
    assert_eq!(v.expose_volume_type(), "future-type");
    assert_eq!(v.expose_created_at(), "2024-02-29T12:13:14+02:30");
    assert_eq!(v.expose_updated_at(), "2020-01-02T03:04:05Z");
    for body in [
        json!({"volumes":[]}),
        json!({"volumes":[],"next_cursor":null}),
        json!({"volumes":[],"nextCursor":"ignored"}),
    ] {
        assert_eq!(
            run(MEDIA, body.to_string().into_bytes())
                .await
                .unwrap()
                .expose_next_cursor(),
            None
        );
    }
    assert_eq!(
        run(MEDIA, br#"{"volumes":[],"next_cursor":""}"#.to_vec())
            .await
            .unwrap()
            .expose_next_cursor(),
        Some("")
    );
    for body in [
        json!([]),
        json!({}),
        json!({"volumes":null}),
        json!({"volumes":[null]}),
        json!({"volumes":[],"next_cursor":1}),
    ] {
        assert_eq!(
            run(MEDIA, body.to_string().into_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    for field in ["id", "name", "status", "type", "created_at", "updated_at"] {
        for value in [None, Some(Value::Null), Some(json!(false))] {
            let mut entry = item();
            if let Some(value) = value {
                entry[field] = value;
            } else {
                entry.as_object_mut().unwrap().remove(field);
            }
            assert_eq!(
                run(MEDIA, json!({"volumes":[entry]}).to_string().into_bytes())
                    .await
                    .unwrap_err(),
                Error::InvalidResponse
            );
        }
    }
    for timestamp in [
        "2023-02-29T12:00:00Z",
        "2024-13-01T12:00:00Z",
        "2024-01-01T25:00:00Z",
        "2024-01-01T12:00:00+25:00",
        "not-a-date",
    ] {
        let mut entry = item();
        entry["updated_at"] = timestamp.into();
        assert_eq!(
            run(MEDIA, json!({"volumes":[entry]}).to_string().into_bytes())
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    let body = json!({"volumes":vec![item(); 200]});
    assert_eq!(
        run(MEDIA, body.to_string().into_bytes())
            .await
            .unwrap()
            .expose_items()
            .len(),
        200
    );
    let body = json!({"volumes":vec![Value::Null; 201], "next_cursor":false});
    assert_eq!(
        run(MEDIA, body.to_string().into_bytes()).await.unwrap_err(),
        Error::ResponseTooLarge
    );
}

#[tokio::test]
async fn strict_headers_json_and_actual_streamed_limit() {
    for headers in [
        "", "Content-Type: text/plain\r\n", "Content-Type: application/json, application/json\r\n",
        "Content-Type: application/json; charset\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity, gzip\r\n",
        "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n",
    ] {
        assert_eq!(run(headers, EMPTY.as_bytes().to_vec()).await.unwrap_err(), Error::InvalidResponse, "{headers}");
    }
    for headers in [
        "Content-Type: application/json; charset=utf-8\r\n",
        "Content-Type: application/problem+json\r\nContent-Encoding: Identity\r\n",
    ] {
        assert!(run(headers, EMPTY.as_bytes().to_vec()).await.is_ok());
    }
    for body in [
        b"\xff".as_slice(),
        b"{".as_slice(),
        b"{\"volumes\":[]} trailing".as_slice(),
        b"{\"volumes\":[],\"ignored\":{\"x\":1,\"x\":2}}".as_slice(),
    ] {
        assert_eq!(
            run(MEDIA, body.to_vec()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    let nested = format!(
        r#"{{"volumes":[],"extra":{}0{}}}"#,
        "[".repeat(129),
        "]".repeat(129)
    );
    assert_eq!(
        run(MEDIA, nested.into_bytes()).await.unwrap_err(),
        Error::InvalidResponse
    );
    let mut exact = EMPTY.as_bytes().to_vec();
    exact.resize(65_536, b' ');
    assert!(run(MEDIA, exact.clone()).await.is_ok());
    assert!(run(
        "Content-Type: application/json\r\nContent-Length: 1\r\n",
        exact.clone()
    )
    .await
    .is_ok());
    exact.push(b' ');
    assert_eq!(
        run(MEDIA, exact.clone()).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    assert_eq!(
        run(
            "Content-Type: application/json\r\nContent-Length: 1\r\n",
            exact
        )
        .await
        .unwrap_err(),
        Error::ResponseTooLarge
    );
}

#[tokio::test]
async fn non_success_is_unread_no_fallback_or_redirect_and_redacted() {
    for status in [302, 404, 410, 501, 503] {
        let (listener, url, client) = setup().await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_url = format!("http://{}/secret", target.local_addr().unwrap());
        let server = tokio::spawn(async move {
            exchange(&listener, OLD).await;
            let mut stream = accept(&listener).await;
            check_get(
                &request(&mut stream).await,
                "/proxy/v2/volumes?cursor=cursor-secret",
                OLD,
            );
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nLocation: {target_url}\r\nContent-Length: 10000\r\n\r\nbody-secret").as_bytes()).await.unwrap();
            let mut byte = [0];
            let closed = timeout(WAIT, stream.read(&mut byte)).await.unwrap();
            assert!(matches!(closed, Ok(0) | Err(_)));
            quiet(&listener).await;
            quiet(&target).await;
        });
        let error = timeout(
            Duration::from_secs(2),
            client.list_volumes(ListVolumesOptions {
                cursor: Some("cursor-secret"),
                limit: None,
            }),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        for text in [format!("{client:?}"), format!("{error:?} {error}")] {
            for secret in [
                JWT,
                PROJECT,
                OLD,
                "cursor-secret",
                "body-secret",
                url.as_str(),
            ] {
                assert!(!text.contains(secret));
            }
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn unauthorized_replays_only_for_changed_project_token() {
    for (second, expected_gets) in [(NEW, 2), (OLD, 1)] {
        let (listener, _, client) = setup().await;
        let server = tokio::spawn(async move {
            exchange(&listener, OLD).await;
            let mut first = accept(&listener).await;
            let a = request(&mut first).await;
            check_get(&a, "/proxy/v2/volumes?cursor=x&limit=2", OLD);
            first
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9999\r\n\r\nstalled")
                .await
                .unwrap();
            exchange(&listener, second).await;
            if expected_gets == 2 {
                let mut retry = accept(&listener).await;
                let b = request(&mut retry).await;
                check_get(&b, "/proxy/v2/volumes?cursor=x&limit=2", NEW);
                let mut first_headers = a.headers.clone();
                first_headers.insert("authorization".into(), vec![format!("Bearer {NEW}")]);
                assert_eq!(first_headers, b.headers);
                response(&mut retry, 200, MEDIA, EMPTY.as_bytes()).await;
            }
            quiet(&listener).await;
        });
        let result = timeout(
            WAIT,
            client.list_volumes(ListVolumesOptions {
                cursor: Some("x"),
                limit: Some(2),
            }),
        )
        .await
        .unwrap();
        if expected_gets == 2 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.unwrap_err(), Error::HttpStatus { status: 401 });
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn refresh_error_and_final_401_do_not_replay_again() {
    for fail_exchange in [false, true] {
        let (listener, _, client) = setup().await;
        let server = tokio::spawn(async move {
            exchange(&listener, OLD).await;
            let mut first = accept(&listener).await;
            check_get(&request(&mut first).await, "/proxy/v2/volumes", OLD);
            response(&mut first, 401, "", b"unread").await;
            if fail_exchange {
                let mut refresh = accept(&listener).await;
                let req = request(&mut refresh).await;
                assert_eq!(req.line, "POST /proxy/v2/auth/token HTTP/1.1");
                assert_eq!(req.headers["authorization"], [format!("Bearer {JWT}")]);
                response(&mut refresh, 503, "", b"secret").await;
            } else {
                exchange(&listener, NEW).await;
                let mut retry = accept(&listener).await;
                check_get(&request(&mut retry).await, "/proxy/v2/volumes", NEW);
                response(&mut retry, 401, "", b"secret").await;
            }
            quiet(&listener).await;
        });
        let error = timeout(WAIT, client.list_volumes(ListVolumesOptions::default()))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error,
            Error::HttpStatus {
                status: if fail_exchange { 503 } else { 401 }
            }
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn collector_observes_real_body_chunks_and_rejects_compressed_body() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER.with(|slot| *slot.borrow_mut() = Some(tx));
    assert!(run(MEDIA, EMPTY.as_bytes().to_vec()).await.is_ok());
    timeout(WAIT, rx).await.unwrap().unwrap();
    // A genuine gzip member, never decoded by this identity-only transport.
    let gzip = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xab, 0x56, 0x2a, 0xcb, 0xcf,
        0x29, 0xcd, 0x4d, 0x2d, 0x56, 0xb2, 0x8a, 0x8e, 0xad, 0x05, 0x00, 0x70, 0x09, 0x73, 0xa4,
        0x0e, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        run(
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            gzip.to_vec()
        )
        .await
        .unwrap_err(),
        Error::InvalidResponse
    );
}

#[tokio::test]
async fn stalled_success_body_is_bounded_by_outer_deadline() {
    let (listener, url, _) = setup().await;
    let auth = ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap();
    let client = ProjectReadClient::new_with_timeout_for_test(auth, Duration::from_millis(200));
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        let mut stream = accept(&listener).await;
        check_get(&request(&mut stream).await, "/proxy/v2/volumes", OLD);
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{").await.unwrap();
        let mut byte = [0];
        assert!(matches!(
            timeout(WAIT, stream.read(&mut byte)).await.unwrap(),
            Ok(0) | Err(_)
        ));
        quiet(&listener).await;
    });
    let error = timeout(WAIT, client.list_volumes(ListVolumesOptions::default()))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::Timeout);
    server.await.unwrap();
}

// A wall-clock watchdog remains effective while virtual time is paused. The
// runnable task prevents Tokio from advancing time before our phase barriers.
async fn paused_guard<T>(future: impl std::future::Future<Output = T>) -> T {
    let (stop, stopped) = std::sync::mpsc::channel();
    let (fired, alarm) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        if stopped.recv_timeout(WAIT).is_err() {
            let _ = fired.send(());
        }
    });
    let runnable = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let result = tokio::select! { value = future => Some(value), _ = alarm => None };
    runnable.abort();
    let _ = runnable.await;
    let _ = stop.send(());
    thread.join().unwrap();
    result.expect("volume fixture watchdog expired")
}

fn volume_task(
    client: &ProjectReadClient,
) -> tokio::task::JoinHandle<Result<VolumeListPage, Error>> {
    let client = client.clone();
    tokio::spawn(async move { client.list_volumes(ListVolumesOptions::default()).await })
}

fn deadline_client(url: &str) -> ProjectReadClient {
    ProjectReadClient::new_with_timeout_for_test(
        ProjectTokenAuth::new(url, JWT, PROJECT).unwrap(),
        Duration::from_secs(10),
    )
}

#[tokio::test(start_paused = true)]
async fn cumulative_exchange_get_refresh_deadline_prevents_volume_replay() {
    paused_guard(async {
        let (listener, url, _) = setup().await;
        let client = deadline_client(&url);
        let task = volume_task(&client);
        let mut initial = accept(&listener).await;
        let req = request(&mut initial).await;
        assert_eq!(req.line, "POST /proxy/v2/auth/token HTTP/1.1");
        assert_eq!(req.headers["authorization"], [format!("Bearer {JWT}")]);
        tokio::time::advance(Duration::from_secs(3)).await;
        response(
            &mut initial,
            200,
            MEDIA,
            format!(r#"{{"access_token":"{OLD}","expires_in":120}}"#).as_bytes(),
        )
        .await;
        let mut get = accept(&listener).await;
        check_get(&request(&mut get).await, "/proxy/v2/volumes", OLD);
        tokio::time::advance(Duration::from_secs(3)).await;
        response(&mut get, 401, "", b"unread").await;
        let mut refresh = accept(&listener).await;
        let req = request(&mut refresh).await;
        assert_eq!(req.line, "POST /proxy/v2/auth/token HTTP/1.1");
        assert_eq!(req.headers["authorization"], [format!("Bearer {JWT}")]);
        tokio::time::advance(Duration::from_secs(4)).await;
        // Keep the observed refresh open until the shared budget expires.
        assert_eq!(task.await.unwrap().unwrap_err(), Error::Timeout);
        drop(refresh);
        // Retain the listener while giving any erroneously detached work time to run.
        let (_, ()) = tokio::join!(quiet(&listener), async {
            tokio::task::yield_now().await;
            tokio::time::advance(QUIET).await;
        });
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn volume_projection_success_at_deadline_is_timeout() {
    paused_guard(async {
        let (listener, url, _) = setup().await;
        let client = deadline_client(&url);
        let (observed, completed) = tokio::sync::oneshot::channel();
        crate::project_read_client::PROJECTION_COMPLETE_OBSERVER.with(|slot| {
            *slot.borrow_mut() = Some((observed, Duration::from_secs(10)));
        });
        let task = volume_task(&client);
        exchange(&listener, OLD).await;
        let mut get = accept(&listener).await;
        check_get(&request(&mut get).await, "/proxy/v2/volumes", OLD);
        response(
            &mut get,
            200,
            MEDIA,
            json!({"volumes":[item()]}).to_string().as_bytes(),
        )
        .await;
        completed.await.unwrap();
        assert_eq!(task.await.unwrap().unwrap_err(), Error::Timeout);
        let (_, ()) = tokio::join!(quiet(&listener), async {
            tokio::task::yield_now().await;
            tokio::time::advance(QUIET).await;
        });
    })
    .await;
}

#[tokio::test]
async fn cancellation_after_observed_volume_get_has_no_follow_up() {
    let (listener, _, client) = setup().await;
    let task = volume_task(&client);
    exchange(&listener, OLD).await;
    let mut get = accept(&listener).await;
    check_get(&request(&mut get).await, "/proxy/v2/volumes", OLD);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let mut byte = [0];
    assert!(matches!(
        timeout(WAIT, get.read(&mut byte)).await.unwrap(),
        Ok(0) | Err(_)
    ));
    quiet(&listener).await;
}

#[tokio::test]
async fn cancellation_during_observed_volume_refresh_has_no_replay() {
    let (listener, url, _) = setup().await;
    let auth = ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap();
    let client = ProjectReadClient::new(auth.clone());
    let task = volume_task(&client);
    exchange(&listener, OLD).await;
    let mut get = accept(&listener).await;
    check_get(&request(&mut get).await, "/proxy/v2/volumes", OLD);
    let (observed, release) = auth.observe_body_for_test();
    response(&mut get, 401, "", b"unread").await;
    let mut refresh = accept(&listener).await;
    let req = request(&mut refresh).await;
    assert_eq!(req.line, "POST /proxy/v2/auth/token HTTP/1.1");
    assert_eq!(req.headers["authorization"], [format!("Bearer {JWT}")]);
    response(
        &mut refresh,
        200,
        MEDIA,
        format!(r#"{{"access_token":"{NEW}","expires_in":120}}"#).as_bytes(),
    )
    .await;
    timeout(WAIT, observed).await.unwrap().unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let _ = release.send(());
    quiet(&listener).await;
    // Cancellation before commit leaves the prior token available to a clone.
    let retry = volume_task(&client.clone());
    let mut get = accept(&listener).await;
    check_get(&request(&mut get).await, "/proxy/v2/volumes", OLD);
    response(&mut get, 200, MEDIA, EMPTY.as_bytes()).await;
    assert!(timeout(WAIT, retry).await.unwrap().unwrap().is_ok());
    quiet(&listener).await;
}
