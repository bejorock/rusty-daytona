//! Project-token secret iteration fixtures: synthetic credentials and loopback only.
use crate::{Error, ListSecretsOptions, ProjectReadClient, ProjectTokenAuth};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const JWT: &str = "synthetic-iterator-jwt";
const PROJECT: &str = "synthetic-iterator-project";
const OLD: &str = "synthetic-iterator-old-bearer";
const NEW: &str = "synthetic-iterator-new-bearer";
const A: &str = r#"{"name":"synthetic-name-A","allowed_domains":["synthetic-domain-b","synthetic-domain-a","synthetic-domain-b"],"description":"synthetic-description","created_at":"2024-02-29T23:59:59Z","updated_at":"2020-01-02T03:04:05Z","value":"synthetic-discarded-value"}"#;
const B: &str = r#"{"name":"synthetic-name-B","allowed_domains":[],"description":null,"created_at":"2024-02-29T23:59:59Z","updated_at":"2020-01-02T03:04:05Z","value":"synthetic-discarded-value"}"#;

struct Request {
    line: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn request(listener: &TcpListener) -> (Request, TcpStream) {
    timeout(WAIT, async {
        let (mut stream, _) = listener.accept().await.unwrap();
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
        for header in lines.filter(|line| !line.is_empty()) {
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
            assert!(bytes.len() <= 131_072);
        }
        assert_eq!(bytes.len(), end + length);
        (
            Request {
                line,
                headers,
                body: bytes[end..].to_vec(),
            },
            stream,
        )
    })
    .await
    .expect("request watchdog")
}

async fn response(stream: &mut TcpStream, status: u16, body: &str) {
    let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WAIT, stream.write_all(wire.as_bytes()))
        .await
        .expect("write watchdog")
        .unwrap();
}

fn headers(req: &Request, bearer: &str) {
    for (name, value) in [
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
        assert_eq!(req.headers.get(name), Some(&value), "{name}");
    }
    assert!(!req
        .headers
        .keys()
        .any(|k| k.contains("api-key") || k.contains("api_key")));
}

async fn token(listener: &TcpListener, bearer: &str) {
    let (req, mut stream) = request(listener).await;
    assert_eq!(req.line, "POST /proxy/v2/auth/token HTTP/1.1");
    headers(&req, JWT);
    assert_eq!(
        req.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&req.body).unwrap(),
        serde_json::json!({"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange", "subject_token":JWT, "subject_token_type":"urn:ietf:params:oauth:token-type:jwt", "project_id":PROJECT})
    );
    response(
        &mut stream,
        200,
        &format!(r#"{{"access_token":"{bearer}","expires_in":3600}}"#),
    )
    .await;
}

async fn get(listener: &TcpListener, route: &str, bearer: &str, status: u16, body: &str) {
    let (req, mut stream) = request(listener).await;
    assert_eq!(req.line, format!("GET {route} HTTP/1.1"));
    headers(&req, bearer);
    assert!(!req.headers.contains_key("content-type"));
    assert!(req.body.is_empty());
    response(&mut stream, status, body).await;
}

async fn setup() -> (TcpListener, ProjectReadClient, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/proxy/v2///", listener.local_addr().unwrap());
    let client = ProjectReadClient::new(ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap());
    (listener, client, url)
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected connection"
    );
}

#[tokio::test]
async fn changed_bearer_replay_and_ordered_metadata_projection() {
    let (listener, client, url) = setup().await;
    let cursor = String::from("initial +/雪");
    let mut iter = client.iter_secrets(ListSecretsOptions {
        cursor: Some(&cursor),
        limit: Some(17),
    });
    let debug = format!("{iter:?}");
    drop(cursor);
    drop(client);
    quiet(&listener).await;
    let server = tokio::spawn(async move {
        token(&listener, OLD).await;
        let route = "/proxy/v2/secrets?cursor=initial+%2B%2F%E9%9B%AA&limit=17";
        get(&listener, route, OLD, 401, "{}").await;
        token(&listener, NEW).await;
        get(
            &listener,
            route,
            NEW,
            200,
            &format!(r#"{{"secrets":[{A},{B}],"next_cursor":"next +/雪"}}"#),
        )
        .await;
        get(
            &listener,
            "/proxy/v2/secrets?cursor=next+%2B%2F%E9%9B%AA&limit=17",
            NEW,
            200,
            &format!(r#"{{"secrets":[{A}],"next_cursor":null}}"#),
        )
        .await;
        listener
    });
    let a = timeout(WAIT, iter.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(format!("{iter:?}"), debug);
    assert_eq!(a.expose_name(), "synthetic-name-A");
    assert_eq!(
        a.expose_allowed_domains(),
        &[
            "synthetic-domain-b",
            "synthetic-domain-a",
            "synthetic-domain-b"
        ]
    );
    assert_eq!(a.expose_description(), Some("synthetic-description"));
    assert_eq!(a.expose_created_at(), "2024-02-29T23:59:59Z");
    assert_eq!(a.expose_updated_at(), "2020-01-02T03:04:05Z");
    assert!(!format!("{a:?}").contains("synthetic-discarded-value"));
    let b = timeout(WAIT, iter.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(b.expose_name(), "synthetic-name-B");
    assert!(b.expose_allowed_domains().is_empty());
    assert_eq!(b.expose_description(), None);
    assert_eq!(b.expose_created_at(), "2024-02-29T23:59:59Z");
    assert_eq!(b.expose_updated_at(), "2020-01-02T03:04:05Z");
    let duplicate = timeout(WAIT, iter.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(duplicate.expose_name(), a.expose_name());
    assert_eq!(
        duplicate.expose_allowed_domains(),
        a.expose_allowed_domains()
    );
    assert_eq!(duplicate.expose_description(), a.expose_description());
    assert_eq!(duplicate.expose_created_at(), a.expose_created_at());
    assert_eq!(duplicate.expose_updated_at(), a.expose_updated_at());
    assert!(timeout(WAIT, iter.next()).await.unwrap().unwrap().is_none());
    assert_eq!(format!("{iter:?}"), debug);
    for sensitive in [
        JWT,
        PROJECT,
        OLD,
        NEW,
        url.as_str(),
        "initial",
        "next",
        "synthetic-name-A",
        "synthetic-name-B",
        "synthetic-domain-b",
        "synthetic-description",
        "synthetic-discarded-value",
        "17",
    ] {
        assert!(
            !debug.contains(sensitive),
            "iterator debug leaked {sensitive}"
        );
    }
    let listener = timeout(WAIT, server).await.unwrap().unwrap();
    quiet(&listener).await;
}

#[tokio::test]
async fn malformed_later_page_is_atomic_and_error_fuses() {
    let (listener, client, _) = setup().await;
    let mut iter = client.iter_secrets(ListSecretsOptions {
        cursor: None,
        limit: Some(2),
    });
    let server = tokio::spawn(async move {
        token(&listener, OLD).await;
        get(
            &listener,
            "/proxy/v2/secrets?limit=2",
            OLD,
            200,
            &format!(r#"{{"secrets":[{A}],"next_cursor":"later"}}"#),
        )
        .await;
        get(
            &listener,
            "/proxy/v2/secrets?cursor=later&limit=2",
            OLD,
            200,
            &format!(r#"{{"secrets":[{B},{{"name":"malformed"}}],"next_cursor":"unexpected"}}"#),
        )
        .await;
        listener
    });
    assert_eq!(
        timeout(WAIT, iter.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .expose_name(),
        "synthetic-name-A"
    );
    assert_eq!(
        timeout(WAIT, iter.next()).await.unwrap().unwrap_err(),
        Error::InvalidResponse
    );
    assert!(timeout(WAIT, iter.next()).await.unwrap().unwrap().is_none());
    assert!(timeout(WAIT, iter.next()).await.unwrap().unwrap().is_none());
    let listener = timeout(WAIT, server).await.unwrap().unwrap();
    quiet(&listener).await;
}

#[tokio::test]
async fn absent_and_empty_next_cursor_stop_after_items() {
    for body in [
        format!(r#"{{"secrets":[{A}]}}"#),
        format!(r#"{{"secrets":[{A}],"next_cursor":""}}"#),
    ] {
        let (listener, client, _) = setup().await;
        let mut iter = client.iter_secrets(ListSecretsOptions {
            cursor: Some(""),
            limit: Some(1),
        });
        let server = tokio::spawn(async move {
            token(&listener, OLD).await;
            get(
                &listener,
                "/proxy/v2/secrets?cursor=&limit=1",
                OLD,
                200,
                &body,
            )
            .await;
            listener
        });
        assert_eq!(
            timeout(WAIT, iter.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .expose_name(),
            "synthetic-name-A"
        );
        assert!(timeout(WAIT, iter.next()).await.unwrap().unwrap().is_none());
        assert!(timeout(WAIT, iter.next()).await.unwrap().unwrap().is_none());
        let listener = timeout(WAIT, server).await.unwrap().unwrap();
        quiet(&listener).await;
    }
}
