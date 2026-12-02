//! Project Mac model tests use only synthetic loopback peers.
use crate::{Error, MacModel, ProjectReadClient, ProjectTokenAuth};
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

async fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let wire = format!("HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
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
    async fn token(&self, token: &str) {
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
            200,
            &format!(r#"{{"access_token":"{token}","expires_in":3600}}"#),
        )
        .await;
    }
    async fn get(&self, token: &str) -> (Request, TcpStream) {
        let (request, stream) = self.next().await;
        assert_eq!(request.line, "GET /proxy/v2/mac-models HTTP/1.1");
        common(&request, token);
        assert!(!request.headers.contains_key("content-type"));
        assert!(request.body.is_empty());
        assert!(
            !format!("{} {:?} {:?}", request.line, request.headers, request.body).contains(JWT)
        );
        (request, stream)
    }
    fn start(&self) -> JoinHandle<Result<Vec<MacModel>, Error>> {
        let client = self.client.clone();
        tokio::spawn(async move { client.list_mac_models().await })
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

async fn call(body: &str) -> Result<Vec<MacModel>, Error> {
    let peer = Peer::new().await;
    let operation = peer.start();
    peer.token(TOKEN).await;
    let (_, mut stream) = peer.get(TOKEN).await;
    respond(&mut stream, 200, body).await;
    let result = peer.finish(operation).await;
    peer.quiet().await;
    result
}

fn item(id: &str) -> Value {
    json!({"id":id,"name":"name", "cores":1,"memory_mib":2,"disk_mib":3,
        "max_sandboxes":4,"sandbox_disk_mib":5,"default_size":null})
}

#[tokio::test]
async fn prefixed_get_preserves_order_all_fields_and_signed_zero() {
    let a = r#"{"id":"A","name":"first","cores":-0,"memory_mib":-2,"disk_mib":3,"max_sandboxes":4,"sandbox_disk_mib":5,"default_size":null}"#;
    let b = r#"{"id":"B","name":"second","cores":6,"memory_mib":7,"disk_mib":8,"max_sandboxes":-9,"sandbox_disk_mib":10,"default_size":{"cores":-0,"memory_mib":-11,"disk_mib":12}}"#;
    let models = call(&format!(r#"{{"mac_models":[{a},{b},{a}]}}"#))
        .await
        .unwrap();
    assert_eq!(models.len(), 3);
    for i in [0, 2] {
        let model = &models[i];
        assert_eq!((model.expose_id(), model.expose_name()), ("A", "first"));
        assert_eq!(
            (
                model.cores(),
                model.memory_mib(),
                model.disk_mib(),
                model.max_sandboxes(),
                model.sandbox_disk_mib()
            ),
            (0, -2, 3, 4, 5)
        );
        assert!(model.default_size().is_none());
    }
    let model = &models[1];
    assert_eq!((model.expose_id(), model.expose_name()), ("B", "second"));
    assert_eq!(
        (
            model.cores(),
            model.memory_mib(),
            model.disk_mib(),
            model.max_sandboxes(),
            model.sandbox_disk_mib()
        ),
        (6, 7, 8, -9, 10)
    );
    let size = model.default_size().unwrap();
    assert_eq!(
        (size.cores(), size.memory_mib(), size.disk_mib()),
        (0, -11, 12)
    );
}

#[tokio::test]
async fn selected_decimal_and_exponent_are_rejected() {
    for token in ["1.0", "1e0"] {
        let body = format!(
            r#"{{"mac_models":[{{"id":"a","name":"n","cores":{token},"memory_mib":2,"disk_mib":3,"max_sandboxes":4,"sandbox_disk_mib":5,"default_size":null}}]}}"#
        );
        assert_eq!(
            call(&body).await.unwrap_err(),
            Error::InvalidResponse,
            "{token}"
        );
    }
}

#[tokio::test]
async fn compact_http_bodies_enforce_model_count() {
    for n in [200, 201] {
        let body = json!({"mac_models":vec![item("same"); n]}).to_string();
        assert!(body.len() <= 65_536);
        let result = call(&body).await;
        if n == 200 {
            assert_eq!(result.unwrap().len(), 200);
        } else {
            assert_eq!(result.unwrap_err(), Error::ResponseTooLarge);
        }
    }
}

#[tokio::test]
async fn actual_401_refreshes_changed_token_and_replays_only_once() {
    const SECOND: &str = "synthetic-page-token-two";
    let peer = Peer::new().await;
    let operation = peer.start();
    peer.token(TOKEN).await;
    let (first, mut stream) = peer.get(TOKEN).await;
    timeout(
        WATCHDOG,
        stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9999\r\n\r\nx"),
    )
    .await
    .expect("response watchdog")
    .unwrap();
    peer.token(SECOND).await;
    let (second, mut stream) = peer.get(SECOND).await;
    let mut first_headers = first.headers.clone();
    let mut second_headers = second.headers.clone();
    first_headers.remove("authorization");
    second_headers.remove("authorization");
    assert_eq!(first.line, second.line);
    assert_eq!(first_headers, second_headers);
    assert_eq!(first.body, second.body);
    respond(&mut stream, 401, "synthetic-private-response").await;
    assert_eq!(
        peer.finish(operation).await.unwrap_err(),
        Error::HttpStatus { status: 401 }
    );
    peer.quiet().await;
}
