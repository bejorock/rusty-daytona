//! Project catalog fixtures: synthetic loopback only, with no remote access.
use crate::{Error, MacCatalog, ProjectReadClient, ProjectTokenAuth};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const JWT: &str = "synthetic-catalog-jwt";
const PROJECT: &str = "synthetic-catalog-project";
const TOKEN: &str = "synthetic-catalog-token";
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

async fn respond(stream: &mut TcpStream, media: &str, body: &str) {
    let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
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
            "application/json",
            &format!(r#"{{"access_token":"{TOKEN}","expires_in":3600}}"#),
        )
        .await;
    }
    async fn get(&self, route: &str, media: &str, body: &str) {
        let (request, mut stream) = self.next().await;
        assert_eq!(request.line, format!("GET {route} HTTP/1.1"));
        common(&request, TOKEN);
        assert!(!request.headers.contains_key("content-type"));
        assert!(request.body.is_empty());
        assert!(
            !format!("{} {:?} {:?}", request.line, request.headers, request.body).contains(JWT)
        );
        respond(&mut stream, media, body).await;
    }
    fn start(&self, region: Option<&'static str>) -> JoinHandle<Result<MacCatalog, Error>> {
        let client = self.client.clone();
        tokio::spawn(async move { client.get_mac_catalog(region).await })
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

fn entry(id: &str) -> Value {
    json!({"model":{"id":id,"name":"sensitive-name","cores":1,"memory_mib":2,"disk_mib":3,"sandbox_disk_mib":4,"max_sandboxes":5,"default_size":{"cores":6,"memory_mib":7,"disk_mib":8}},"available":-2,"price":{"currency":"sensitive-currency","cents_per_hour":1.25,"period_cents":-4,"period_seconds":0}})
}
fn region(id: &str, models: Vec<Value>) -> Value {
    json!({"id":id,"default_model":"sensitive-default","models":models})
}
async fn call_with_media(body: &str, media: &str) -> Result<MacCatalog, Error> {
    let peer = Peer::new().await;
    let operation = peer.start(None);
    peer.token().await;
    peer.get("/proxy/v2/mac-catalog", media, body).await;
    let result = peer.finish(operation).await;
    peer.quiet().await;
    result
}
async fn call(body: &str) -> Result<MacCatalog, Error> {
    call_with_media(body, "application/json").await
}

#[tokio::test]
async fn exact_routes_authentication_and_no_follow_ons() {
    let peer = Peer::new().await;
    for (input, route) in [
        (None, "/proxy/v2/mac-catalog"),
        (Some(""), "/proxy/v2/mac-catalog?region_ids="),
        (
            Some(" +/雪"),
            "/proxy/v2/mac-catalog?region_ids=+%2B%2F%E9%9B%AA",
        ),
    ] {
        let operation = peer.start(input);
        if input.is_none() {
            peer.token().await;
        }
        peer.get(route, "application/json", r#"{"regions":[]}"#)
            .await;
        assert!(peer.finish(operation).await.unwrap().regions().is_empty());
        peer.quiet().await;
    }
}

#[tokio::test]
async fn ordered_grouped_projection_nullable_price_and_redaction() {
    let first = entry("sensitive-model-first");
    let mut second = entry("sensitive-model-second");
    second["available"] = json!(22);
    second["price"] = Value::Null;
    let body = json!({"regions":[region("sensitive-region-first", vec![first.clone(), second.clone(), first.clone()]), region("sensitive-region-second", vec![second, first])], "ignored":{"valid":true}}).to_string();
    let result = call(&body).await.unwrap();
    assert_eq!(
        result
            .regions()
            .iter()
            .map(|r| r.expose_id())
            .collect::<Vec<_>>(),
        ["sensitive-region-first", "sensitive-region-second"]
    );
    assert_eq!(
        result.regions()[0].expose_default_model(),
        "sensitive-default"
    );
    assert_eq!(
        result.regions()[0]
            .models()
            .iter()
            .map(|e| e.model().expose_id())
            .collect::<Vec<_>>(),
        [
            "sensitive-model-first",
            "sensitive-model-second",
            "sensitive-model-first"
        ]
    );
    assert_eq!(
        result.regions()[1]
            .models()
            .iter()
            .map(|e| e.model().expose_id())
            .collect::<Vec<_>>(),
        ["sensitive-model-second", "sensitive-model-first"]
    );
    let first = &result.regions()[0].models()[0];
    assert_eq!(
        (
            first.available(),
            first.model().expose_name(),
            first.model().cores(),
            first.model().default_size().unwrap().disk_mib()
        ),
        (-2, "sensitive-name", 1, 8)
    );
    let price = first.price().unwrap();
    assert_eq!(
        (
            price.expose_currency(),
            price.cents_per_hour(),
            price.period_cents(),
            price.period_seconds()
        ),
        ("sensitive-currency", 1.25, -4, 0)
    );
    assert_eq!(result.regions()[0].models()[1].available(), 22);
    assert!(result.regions()[0].models()[1].price().is_none());
    let debug = format!(
        "{result:?} {:?} {first:?} {:?} {price:?}",
        result.regions()[0],
        first.model()
    );
    for sentinel in ["sensitive", JWT, PROJECT, TOKEN] {
        assert!(!debug.contains(sentinel));
    }
}

#[tokio::test]
async fn selected_catalog_integer_lexemes() {
    for (path, select) in [
        ("available", 0),
        ("price/period_cents", 1),
        ("model/cores", 2),
        ("model/default_size/disk_mib", 3),
    ] {
        for (raw, expected) in [
            ("-0", Some(0)),
            ("9223372036854775807", Some(i64::MAX)),
            ("-9223372036854775808", Some(i64::MIN)),
            ("1.0", None),
            ("1e0", None),
        ] {
            let mut value = json!({"regions":[region("r", vec![entry("m")])]});
            *value
                .pointer_mut(&format!("/regions/0/models/0/{path}"))
                .unwrap() = json!("LEXEME_SENTINEL");
            let body = value.to_string().replace("\"LEXEME_SENTINEL\"", raw);
            let result = call(&body).await;
            if let Some(expected) = expected {
                let catalog = result.unwrap();
                let e = &catalog.regions()[0].models()[0];
                let n = match select {
                    0 => e.available(),
                    1 => e.price().unwrap().period_cents(),
                    2 => e.model().cores(),
                    _ => e.model().default_size().unwrap().disk_mib(),
                };
                assert_eq!(n, expected, "{path}: {raw}");
            } else {
                assert_eq!(result.unwrap_err(), Error::InvalidResponse, "{path}: {raw}");
            }
        }
    }
}

#[tokio::test]
async fn aggregate_count_and_container_shape_precedence() {
    for n in [200, 201] {
        let body = json!({"regions":[region("first", vec![entry("m");100]), region("second", vec![entry("m");n-100])]}).to_string();
        assert!(body.len() <= 65_536);
        let result = call(&body).await;
        if n == 200 {
            let catalog = result.unwrap();
            assert_eq!(
                catalog
                    .regions()
                    .iter()
                    .map(|r| r.models().len())
                    .collect::<Vec<_>>(),
                [100, 100]
            );
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
    let body = json!({"regions":[region("first", vec![entry("m");101]), region("second", vec![entry("m");100]), {"id":"malformed", "models":null}]}).to_string();
    assert!(body.len() <= 65_536);
    assert_eq!(call(&body).await.unwrap_err(), Error::InvalidResponse);
}

#[tokio::test]
async fn malformed_success_and_actual_error_are_redacted() {
    let body =
        json!({"regions":[region("sensitive-body-sentinel", vec![entry("sensitive-model")])]})
            .to_string();
    let error = call_with_media(&body, "text/plain").await.unwrap_err();
    assert_eq!(error, Error::InvalidResponse);
    for rendered in [format!("{error}"), format!("{error:?}")] {
        for sentinel in ["sensitive", JWT, PROJECT, TOKEN, "127.0.0.1", "mac-catalog"] {
            assert!(!rendered.contains(sentinel), "error leaked {sentinel}");
        }
    }
}
