//! Synthetic loopback coverage of the project-token snapshot page.
use crate::{Error, ListSnapshotsOptions, ProjectReadClient, ProjectTokenAuth, SnapshotSearchPage};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-snapshot-jwt";
const PROJECT: &str = "synthetic-snapshot-project";
const OLD: &str = "synthetic-snapshot-token-old";
const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(30);
const MEDIA: &str = "Content-Type: application/json\r\n";
const EMPTY: &str = r#"{"snapshots":[]}"#;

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
fn item(id: &str) -> Value {
    json!({"id":id, "name":"raw name", "status":"future-status", "region_id":"home", "kind":"future-kind", "class":"future-class", "region_ids":["a","a","雪"], "created_at":"2024-02-29T12:13:14+02:30", "updated_at":"2020-01-02T03:04:05Z", "ignored":{"x":1}})
}

// A real project exchange and GET; stream chunks to test aggregate accounting.
async fn run(headers: &str, body: Vec<u8>) -> Result<SnapshotSearchPage, Error> {
    let (listener, _, client) = setup().await;
    let headers = headers.to_owned();
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        let mut stream = accept(&listener).await;
        check_get(
            &request(&mut stream).await,
            "/proxy/v2/snapshots/search",
            OLD,
        );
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
    let result = timeout(WAIT, client.list_snapshots(ListSnapshotsOptions::default()))
        .await
        .unwrap();
    server.await.unwrap();
    result
}

#[tokio::test]
async fn exact_queries_preflight_and_single_page() {
    let (listener, _, client) = setup().await;
    for limit in [0, 201] {
        assert_eq!(
            client
                .list_snapshots(ListSnapshotsOptions {
                    limit: Some(limit),
                    ..Default::default()
                })
                .await
                .unwrap_err(),
            Error::InvalidListLimit
        );
    }
    quiet(&listener).await;
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        for target in [
            "/proxy/v2/snapshots/search",
            "/proxy/v2/snapshots/search?cursor=&limit=1&name=&sandbox_id=",
            "/proxy/v2/snapshots/search?cursor=a+b%2B%2F%E9%9B%AA&limit=200&name=n+%2B%2F%C3%A9&sandbox_id=s+%2B%2F%E9%9B%AA",
        ] {
            let mut s = accept(&listener).await;
            check_get(&request(&mut s).await, target, OLD);
            response(&mut s, 200, MEDIA, br#"{"snapshots":[],"next_cursor":"next"}"#).await;
        }
        let query = "?cursor=%2B&limit=1&name=n+s&sandbox_id=%2F";
        let mut s = accept(&listener).await;
        check_get(
            &request(&mut s).await,
            &format!("/proxy/v2/snapshots/search{query}"),
            OLD,
        );
        response(&mut s, 404, "", b"").await;
        let mut s = accept(&listener).await;
        check_get(
            &request(&mut s).await,
            &format!("/proxy/v2/snapshots{query}"),
            OLD,
        );
        response(
            &mut s,
            200,
            MEDIA,
            br#"{"snapshots":[],"next_cursor":"next"}"#,
        )
        .await;
        quiet(&listener).await;
    });
    for options in [
        ListSnapshotsOptions::default(),
        ListSnapshotsOptions {
            cursor: Some(""),
            limit: Some(1),
            name: Some(""),
            sandbox_id: Some(""),
        },
        ListSnapshotsOptions {
            cursor: Some("a b+/雪"),
            limit: Some(200),
            name: Some("n +/é"),
            sandbox_id: Some("s +/雪"),
        },
        ListSnapshotsOptions {
            cursor: Some("+"),
            limit: Some(1),
            name: Some("n s"),
            sandbox_id: Some("/"),
        },
    ] {
        let page = timeout(WAIT, client.list_snapshots(options))
            .await
            .unwrap()
            .unwrap();
        assert!(page.expose_items().is_empty());
        assert_eq!(page.expose_next_cursor(), Some("next"));
    }
    server.await.unwrap();
}

#[tokio::test]
async fn partial_projection_order_cursor_and_member_bounds() {
    let body = json!({"snapshots":[item("one"),item("two"),item("one")],"next_cursor":"opaque +/雪","nextCursor":"ignored"});
    let page = run(MEDIA, body.to_string().into_bytes()).await.unwrap();
    assert_eq!(page.expose_next_cursor(), Some("opaque +/雪"));
    assert_eq!(
        page.expose_items()
            .iter()
            .map(|s| s.expose_id())
            .collect::<Vec<_>>(),
        ["one", "two", "one"]
    );
    let s = &page.expose_items()[0];
    assert_eq!(s.expose_name(), "raw name");
    assert_eq!(s.expose_status(), "future-status");
    assert_eq!(s.expose_region_id(), "home");
    assert_eq!(s.expose_kind(), "future-kind");
    assert_eq!(s.expose_sandbox_class(), "future-class");
    assert_eq!(s.expose_region_ids(), ["a", "a", "雪"]);
    assert_eq!(s.expose_created_at(), "2024-02-29T12:13:14+02:30");
    assert_eq!(s.expose_updated_at(), "2020-01-02T03:04:05Z");
    for body in [
        json!({"snapshots":[]}),
        json!({"snapshots":[],"next_cursor":null}),
        json!({"snapshots":[],"nextCursor":"ignored"}),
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
        run(MEDIA, br#"{"snapshots":[],"next_cursor":""}"#.to_vec())
            .await
            .unwrap()
            .expose_next_cursor(),
        Some("")
    );
    assert_eq!(
        run(
            MEDIA,
            json!({"snapshots":vec![item("a");200]})
                .to_string()
                .into_bytes()
        )
        .await
        .unwrap()
        .expose_items()
        .len(),
        200
    );
    assert_eq!(
        run(
            MEDIA,
            json!({"snapshots":vec![Value::Null;201],"next_cursor":false})
                .to_string()
                .into_bytes()
        )
        .await
        .unwrap_err(),
        Error::ResponseTooLarge
    );
    for body in [
        json!([]),
        json!({}),
        json!({"snapshots":null}),
        json!({"snapshots":[null]}),
        json!({"snapshots":[],"next_cursor":1}),
    ] {
        assert_eq!(
            run(MEDIA, body.to_string().into_bytes()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    for field in [
        "id",
        "name",
        "status",
        "region_id",
        "kind",
        "class",
        "region_ids",
        "created_at",
        "updated_at",
    ] {
        for value in [None, Some(Value::Null)] {
            let mut entry = item("a");
            if let Some(value) = value {
                entry[field] = value;
            } else {
                entry.as_object_mut().unwrap().remove(field);
            }
            assert_eq!(
                run(MEDIA, json!({"snapshots":[entry]}).to_string().into_bytes())
                    .await
                    .unwrap_err(),
                Error::InvalidResponse,
                "{field}"
            );
        }
    }
    for (field, value) in [
        ("region_ids", json!(["a", 1])),
        ("created_at", json!("2023-02-29T12:00:00Z")),
        ("updated_at", json!("invalid")),
    ] {
        let mut entry = item("a");
        entry[field] = value;
        assert_eq!(
            run(MEDIA, json!({"snapshots":[entry]}).to_string().into_bytes())
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
}

#[tokio::test]
async fn strict_success_and_streamed_size_no_projection_fallback() {
    for headers in ["", "Content-Type: text/plain\r\n", "Content-Type: application/json; charset\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: identity\r\n"] {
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
        b"{\"snapshots\":[]} trailing".as_slice(),
        b"{\"snapshots\":[],\"ignored\":{\"x\":1,\"x\":2}}".as_slice(),
    ] {
        assert_eq!(
            run(MEDIA, body.to_vec()).await.unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut body = EMPTY.as_bytes().to_vec();
    body.resize(65_536, b' ');
    assert!(run(MEDIA, body.clone()).await.is_ok());
    body.push(b' ');
    assert_eq!(run(MEDIA, body).await.unwrap_err(), Error::ResponseTooLarge);
}

#[tokio::test]
async fn both_snapshot_routes_refresh_and_replay_with_same_query() {
    let (listener, _, client) = setup().await;
    let server = tokio::spawn(async move {
        exchange(&listener, OLD).await;
        let query = "?cursor=%2B&limit=1&name=&sandbox_id=s%2F";
        let search = format!("/proxy/v2/snapshots/search{query}");
        let list = format!("/proxy/v2/snapshots{query}");
        let mut s = accept(&listener).await;
        check_get(&request(&mut s).await, &search, OLD);
        response(&mut s, 401, "", b"").await;
        exchange(&listener, "synthetic-snapshot-token-two").await;
        let mut s = accept(&listener).await;
        check_get(
            &request(&mut s).await,
            &search,
            "synthetic-snapshot-token-two",
        );
        response(&mut s, 404, "", b"").await;
        let mut s = accept(&listener).await;
        check_get(
            &request(&mut s).await,
            &list,
            "synthetic-snapshot-token-two",
        );
        response(&mut s, 401, "", b"").await;
        exchange(&listener, "synthetic-snapshot-token-three").await;
        let mut s = accept(&listener).await;
        check_get(
            &request(&mut s).await,
            &list,
            "synthetic-snapshot-token-three",
        );
        response(&mut s, 200, MEDIA, br#"{"snapshots":[],"next_cursor":"+"}"#).await;
        quiet(&listener).await;
    });
    let page = timeout(
        WAIT,
        client.list_snapshots(ListSnapshotsOptions {
            cursor: Some("+"),
            limit: Some(1),
            name: Some(""),
            sandbox_id: Some("s/"),
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(page.expose_next_cursor(), Some("+"));
    server.await.unwrap();
}

// A wall-clock guard prevents a hung local fixture while virtual time is paused.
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
    result.expect("snapshot fixture watchdog expired")
}

#[tokio::test(start_paused = true)]
async fn one_deadline_spans_authentication_and_fallback() {
    paused_guard(async {
        let (listener, url, _) = setup().await;
        let client = ProjectReadClient::new_with_timeout_for_test(
            ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap(),
            Duration::from_secs(10),
        );
        let task =
            tokio::spawn(
                async move { client.list_snapshots(ListSnapshotsOptions::default()).await },
            );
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
        let mut search = accept(&listener).await;
        check_get(
            &request(&mut search).await,
            "/proxy/v2/snapshots/search",
            OLD,
        );
        tokio::time::advance(Duration::from_secs(3)).await;
        response(&mut search, 404, "", b"").await;
        let mut list = accept(&listener).await;
        check_get(&request(&mut list).await, "/proxy/v2/snapshots", OLD);
        list.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{",
        )
        .await
        .unwrap();
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(task.await.unwrap().unwrap_err(), Error::Timeout);
        drop(list);
        let (_, ()) = tokio::join!(quiet(&listener), async {
            tokio::task::yield_now().await;
            tokio::time::advance(QUIET).await;
        });
    })
    .await;
}
