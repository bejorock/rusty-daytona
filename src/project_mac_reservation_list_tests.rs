//! Project reservation-page tests using synthetic loopback peers only.
use crate::{
    Error, ListMacReservationsOptions, MacReservationPage, ProjectReadClient, ProjectTokenAuth,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const JWT: &str = "synthetic-page-jwt";
const PROJECT: &str = "synthetic-page-project";
const TOKEN: &str = "synthetic-page-token";
const WATCHDOG: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);

struct Request {
    line: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn capture(stream: &mut TcpStream) -> Request {
    timeout(WATCHDOG, async {
        let mut bytes = Vec::new();
        let end = loop {
            let mut buf = [0; 4096];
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
        let mut headers = BTreeMap::new();
        for header in lines.filter(|s| !s.is_empty()) {
            let (key, value) = header.split_once(':').unwrap();
            assert!(headers
                .insert(key.to_ascii_lowercase(), value.trim().to_owned())
                .is_none());
        }
        let length = headers
            .get("content-length")
            .map_or(0, |s| s.parse::<usize>().unwrap());
        while bytes.len() < end + length {
            let mut buf = [0; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buf[..n]);
        }
        assert_eq!(bytes.len(), end + length);
        Request {
            line,
            headers,
            body: bytes[end..].to_vec(),
        }
    })
    .await
    .expect("request watchdog")
}

async fn respond(stream: &mut TcpStream, body: &str) {
    let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WATCHDOG, stream.write_all(wire.as_bytes()))
        .await
        .expect("response watchdog")
        .unwrap();
}

fn common(request: &Request, bearer: &str) {
    for (key, value) in [
        ("authorization", format!("Bearer {bearer}")),
        ("accept", "application/json".to_owned()),
        ("accept-encoding", "identity".to_owned()),
        ("x-daytona-source", "sdk-rust".to_owned()),
        (
            "x-daytona-sdk-version",
            env!("CARGO_PKG_VERSION").to_owned(),
        ),
        (
            "user-agent",
            format!("sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        assert_eq!(request.headers.get(key), Some(&value), "{key}");
    }
    assert!(!request
        .headers
        .keys()
        .any(|key| key.contains("api-key") || key.contains("api_key")));
}

struct Peer {
    listener: TcpListener,
    client: ProjectReadClient,
}
impl Peer {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/proxy/v2///", listener.local_addr().unwrap());
        let client = ProjectReadClient::new(ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap());
        Self { listener, client }
    }
    async fn next(&self) -> (Request, TcpStream) {
        let (mut stream, _) = timeout(WATCHDOG, self.listener.accept())
            .await
            .expect("accept watchdog")
            .unwrap();
        let request = capture(&mut stream).await;
        (request, stream)
    }
    async fn token(&self) {
        let (request, mut stream) = self.next().await;
        assert_eq!(request.line, "POST /proxy/v2/auth/token HTTP/1.1");
        common(&request, JWT);
        assert_eq!(
            request.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            json!({"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange", "subject_token":JWT, "subject_token_type":"urn:ietf:params:oauth:token-type:jwt", "project_id":PROJECT})
        );
        respond(
            &mut stream,
            &format!(r#"{{"access_token":"{TOKEN}","expires_in":3600}}"#),
        )
        .await;
    }
    async fn get(&self, route: &str, body: &str) {
        let (request, mut stream) = self.next().await;
        assert_eq!(request.line, format!("GET {route} HTTP/1.1"));
        common(&request, TOKEN);
        assert!(!request.headers.contains_key("content-type"));
        assert!(request.body.is_empty());
        assert!(
            !format!("{} {:?} {:?}", request.line, request.headers, request.body).contains(JWT)
        );
        respond(&mut stream, body).await;
    }
    fn start(
        &self,
        cursor: Option<&'static str>,
        limit: Option<u16>,
    ) -> JoinHandle<Result<MacReservationPage, Error>> {
        let client = self.client.clone();
        tokio::spawn(async move {
            client
                .list_mac_reservations(ListMacReservationsOptions { cursor, limit })
                .await
        })
    }
    async fn finish<T>(&self, operation: JoinHandle<T>) -> T {
        tokio::select! {
            result = operation => result.unwrap(),
            result = self.listener.accept() => panic!("unexpected follow-up: {:?}", result.map(|(_, address)| address)),
            _ = tokio::time::sleep(WATCHDOG) => panic!("completion watchdog"),
        }
    }
    async fn quiet(&self) {
        assert!(
            timeout(QUIET, self.listener.accept()).await.is_err(),
            "unexpected follow-up"
        );
    }
}

fn item(id: &str) -> Value {
    json!({"id":id,"org_id":"org","project_id":"project","region_id":"region",
        "status":"future-state","origin":"future-origin","created_at":"not-a-date",
        "period_n":-7,"period_seconds":0,"slots_used":9,"renewal_pending":true,"auto_renew":false})
}

async fn call(body: &str) -> Result<MacReservationPage, Error> {
    let peer = Peer::new().await;
    let operation = peer.start(None, None);
    peer.token().await;
    peer.get("/proxy/v2/reservations", body).await;
    peer.finish(operation).await
}

#[tokio::test]
async fn routes_preflight_and_no_implicit_followup() {
    let peer = Peer::new().await;
    for limit in [0, 201, u16::MAX] {
        assert_eq!(
            timeout(
                WATCHDOG,
                peer.client
                    .list_mac_reservations(ListMacReservationsOptions {
                        cursor: None,
                        limit: Some(limit)
                    })
            )
            .await
            .unwrap()
            .unwrap_err(),
            Error::InvalidListLimit
        );
    }
    peer.quiet().await;
    for (cursor, limit, route) in [
        (None, None, "/proxy/v2/reservations"),
        (
            Some(""),
            Some(200),
            "/proxy/v2/reservations?cursor=&limit=200",
        ),
        (
            Some(" +/雪"),
            Some(1),
            "/proxy/v2/reservations?cursor=+%2B%2F%E9%9B%AA&limit=1",
        ),
    ] {
        let operation = peer.start(cursor, limit);
        if cursor.is_none() {
            peer.token().await;
        }
        peer.get(route, r#"{"reservations":[],"next_cursor":"follow-me"}"#)
            .await;
        assert_eq!(
            peer.finish(operation).await.unwrap().expose_next_cursor(),
            Some("follow-me")
        );
        peer.quiet().await;
    }
}

#[tokio::test]
async fn ordered_raw_projection_cursor_and_all_or_error() {
    let mut first = item("first");
    first["model"] = Value::Null;
    first["period_end"] = Value::Null;
    let mut second = item("second");
    second["model"] = json!("");
    second["period_end"] = json!("not-a-date-either");
    second["resources_used"] = json!({"extra":true});
    let body =
        json!({"reservations":[first.clone(), second, first], "next_cursor":"opaque"}).to_string();
    let page = call(&body).await.unwrap();
    assert_eq!(page.expose_next_cursor(), Some("opaque"));
    let items = page.expose_items();
    assert_eq!(
        items.iter().map(|r| r.expose_id()).collect::<Vec<_>>(),
        ["first", "second", "first"]
    );
    let r = &items[0];
    assert_eq!(
        (
            r.expose_org_id(),
            r.expose_project_id(),
            r.expose_region_id()
        ),
        ("org", "project", "region")
    );
    assert_eq!(
        (r.expose_status(), r.expose_origin(), r.expose_created_at()),
        ("future-state", "future-origin", "not-a-date")
    );
    assert_eq!(
        (r.period_n(), r.period_seconds(), r.slots_used()),
        (-7, 0, 9)
    );
    assert!(r.renewal_pending());
    assert!(!r.auto_renew());
    assert_eq!((r.expose_model(), r.expose_period_end()), (None, None));
    assert_eq!(
        (items[1].expose_model(), items[1].expose_period_end()),
        (Some(""), Some("not-a-date-either"))
    );
    assert!(!format!("{page:?} {r:?}").contains("first"));
    for (extra, expected) in [
        ("", None),
        (r#", "next_cursor":null"#, None),
        (r#", "next_cursor":"""#, Some("")),
        (r#", "next_cursor":"x", "nextCursor":"ignored""#, Some("x")),
        (r#", "nextCursor":"ignored""#, None),
    ] {
        let body = format!(r#"{{"reservations":[]{extra}}}"#);
        assert_eq!(call(&body).await.unwrap().expose_next_cursor(), expected);
    }
    for invalid in ["0", "false", "[]", "{}"] {
        assert_eq!(
            call(&format!(r#"{{"reservations":[],"next_cursor":{invalid}}}"#))
                .await
                .unwrap_err(),
            Error::InvalidResponse
        );
    }
    let mut bad = item("bad");
    bad["auto_renew"] = json!("false");
    assert_eq!(
        call(&json!({"reservations":[item("good"),bad]}).to_string())
            .await
            .unwrap_err(),
        Error::InvalidResponse
    );
    for body in [
        r#"{}"#,
        r#"{"reservations":null}"#,
        r#"{"reservations":[null]}"#,
        r#"{"reservations":[],"ignored":{"x":1,"x":2}}"#,
    ] {
        assert_eq!(call(body).await.unwrap_err(), Error::InvalidResponse);
    }
}

#[tokio::test]
async fn bounded_item_count_precedes_projection() {
    for n in [200, 201] {
        let body = json!({"reservations":vec![item("duplicate");n]}).to_string();
        assert!(body.len() <= 65_536);
        let result = call(&body).await;
        if n == 200 {
            assert_eq!(result.unwrap().expose_items().len(), 200);
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
    let mut items = vec![item("duplicate"); 201];
    items[0]["period_n"] = json!(1.5);
    let body = json!({"reservations":items,"next_cursor":false}).to_string();
    assert!(body.len() <= 65_536);
    assert_eq!(call(&body).await.unwrap_err(), Error::ResponseTooLarge);
}

#[tokio::test]
async fn selected_integer_lexemes_and_ignored_nested_numbers() {
    for field in ["period_n", "period_seconds", "slots_used"] {
        for (token, expected) in [
            ("-0", 0),
            ("9223372036854775807", i64::MAX),
            ("-9223372036854775808", i64::MIN),
        ] {
            let base = item("id");
            let body = json!({"reservations":[base.clone()]}).to_string().replace(
                &format!("\"{field}\":{}", base[field]),
                &format!("\"{field}\":{token}"),
            );
            let page = call(&body).await.unwrap();
            let r = &page.expose_items()[0];
            assert_eq!(
                match field {
                    "period_n" => r.period_n(),
                    "period_seconds" => r.period_seconds(),
                    _ => r.slots_used(),
                },
                expected,
                "{field}: {token}"
            );
        }
        for token in [
            "1.0",
            "1e0",
            "9223372036854775808",
            "-9223372036854775809",
            "\"1\"",
            "true",
            "null",
        ] {
            let base = item("id");
            let body = json!({"reservations":[base.clone()]}).to_string().replace(
                &format!("\"{field}\":{}", base[field]),
                &format!("\"{field}\":{token}"),
            );
            assert_eq!(
                call(&body).await.unwrap_err(),
                Error::InvalidResponse,
                "{field}: {token}"
            );
        }
    }
    let mut base = item("id");
    base["nested"] = json!({"period_n":0,"period_seconds":0,"slots_used":0});
    let body = json!({"reservations":[base], "period_n":0})
        .to_string()
        .replace(":0", ":-0");
    let page = call(&body).await.unwrap();
    assert_eq!(page.expose_items()[0].period_seconds(), 0);
    // The ignored locations have generic number behavior, not selected-field normalization.
    let generic = crate::JsonParser::parse(body.as_bytes()).unwrap();
    let mac = crate::JsonParser::parse_mac(body.as_bytes(), false).unwrap();
    assert_eq!(mac["period_n"], generic["period_n"]);
    assert_eq!(
        mac["reservations"][0]["nested"],
        generic["reservations"][0]["nested"]
    );
    assert_eq!(mac["reservations"][0]["period_seconds"].as_i64(), Some(0));
}

// A wall-clock guard keeps the paused-clock loopback test finite.
async fn paused_guard<T>(future: impl std::future::Future<Output = T>) -> T {
    let (stop, stopped) = std::sync::mpsc::channel();
    let (fired, alarm) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        if stopped.recv_timeout(WATCHDOG).is_err() {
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
    result.expect("reservation fixture watchdog expired")
}

#[tokio::test(start_paused = true)]
async fn projection_success_at_outer_deadline_is_timeout() {
    paused_guard(async {
        let mut peer = Peer::new().await;
        let url = format!("http://{}/proxy/v2///", peer.listener.local_addr().unwrap());
        peer.client = ProjectReadClient::new_with_timeout_for_test(
            ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap(),
            Duration::from_secs(60),
        );
        let (observed, completed) = tokio::sync::oneshot::channel();
        crate::project_read_client::PROJECTION_COMPLETE_OBSERVER.with(|slot| {
            *slot.borrow_mut() = Some((observed, Duration::from_secs(60)));
        });
        let operation = peer.start(None, None);
        peer.token().await;
        peer.get(
            "/proxy/v2/reservations",
            &json!({"reservations":[item("id")]}).to_string(),
        )
        .await;
        completed.await.unwrap();
        assert_eq!(peer.finish(operation).await.unwrap_err(), Error::Timeout);
        let (_, ()) = tokio::join!(peer.quiet(), async {
            tokio::task::yield_now().await;
            tokio::time::advance(QUIET).await;
        });
    })
    .await;
}
