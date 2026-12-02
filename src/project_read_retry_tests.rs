//! Loopback-only integration fixtures for the project read 401 state machine.
use super::{Error, ProjectReadClient, ProjectTokenAuth};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-jwt-retry-secret";
const PROJECT: &str = "synthetic-project-retry-secret";
const OLD: &str = "synthetic-old-token";
const NEW: &str = "synthetic-new-token";
const WAIT: Duration = Duration::from_secs(4);
const QUIET: Duration = Duration::from_millis(100);
const BUDGET: &str =
    r#"{"created_at":null,"updated_at":null,"monthly_limit_cents":null,"period_start_date":null}"#;

#[derive(Debug)]
struct Request {
    line: String,
    headers: BTreeMap<String, Vec<String>>,
    body: Vec<u8>,
}

async fn capture(stream: &mut TcpStream) -> Request {
    timeout(WAIT, async {
        let mut bytes = Vec::new();
        let mut buf = [0; 2048];
        let end = loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0, "request ended before headers");
            bytes.extend_from_slice(&buf[..n]);
            assert!(bytes.len() <= 131_072);
            if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let text = std::str::from_utf8(&bytes[..end]).unwrap();
        let mut lines = text.split("\r\n");
        let line = lines.next().unwrap().to_string();
        let mut headers = BTreeMap::<String, Vec<String>>::new();
        for line in lines.filter(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').unwrap();
            headers
                .entry(name.to_ascii_lowercase())
                .or_default()
                .push(value.trim().to_owned());
        }
        let len = headers
            .get("content-length")
            .map(|v| v[0].parse::<usize>().unwrap())
            .unwrap_or(0);
        assert!(len <= 65_536);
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
    .expect("capture watchdog")
}

fn response(status: u16, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}
fn token(text: &str) -> Vec<u8> {
    response(
        200,
        &format!(r#"{{"access_token":"{text}","expires_in":120}}"#),
    )
}

// Each script entry produces one request and response. A None response sends
// headers for a 401 with an indefinitely incomplete body and retains that
// socket while subsequent exchanges proceed. Completion proves no body wait.
async fn scripted(
    script: Vec<Option<Vec<u8>>>,
) -> (
    String,
    tokio::task::JoinHandle<Vec<Request>>,
    tokio::sync::oneshot::Sender<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/proxy/v2///", listener.local_addr().unwrap());
    let (done, done_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        let mut retained = Vec::new();
        for reply in script {
            let (mut stream, _) = timeout(WAIT, listener.accept())
                .await
                .expect("accept watchdog")
                .unwrap();
            requests.push(capture(&mut stream).await);
            match reply {
                Some(wire) => timeout(WAIT, stream.write_all(&wire))
                    .await
                    .unwrap()
                    .unwrap(),
                None => {
                    timeout(WAIT, stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Type: invalid\r\nContent-Length: 9999\r\n\r\nnot-json")).await.unwrap().unwrap();
                    retained.push(stream);
                }
            }
        }
        timeout(WAIT, done_rx)
            .await
            .expect("completion watchdog")
            .unwrap();
        assert!(
            timeout(QUIET, listener.accept()).await.is_err(),
            "unexpected extra request"
        );
        drop(retained);
        requests
    });
    (url, task, done)
}
fn client(url: &str) -> ProjectReadClient {
    ProjectReadClient::new(ProjectTokenAuth::new(url, JWT, PROJECT).unwrap())
}
async fn finish(
    task: tokio::task::JoinHandle<Vec<Request>>,
    done: tokio::sync::oneshot::Sender<()>,
) -> Vec<Request> {
    done.send(()).unwrap();
    timeout(WAIT, task).await.unwrap().unwrap()
}
fn header(req: &Request, name: &str, expected: &str) {
    assert_eq!(
        req.headers.get(name),
        Some(&vec![expected.to_owned()]),
        "{name}"
    );
}
fn common(req: &Request) {
    for (name, value) in [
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
        header(req, name, &value);
    }
    assert!(!req
        .headers
        .keys()
        .any(|h| h.contains("api-key") || h.contains("api_key")));
}
fn exchange(req: &Request) {
    assert_eq!(req.line, "POST /proxy/v2/auth/token HTTP/1.1");
    common(req);
    header(req, "authorization", &format!("Bearer {JWT}"));
    header(req, "content-type", "application/json");
    let parsed: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(
        parsed,
        json!({"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange", "subject_token":JWT, "subject_token_type":"urn:ietf:params:oauth:token-type:jwt", "project_id":PROJECT})
    );
}
fn read(req: &Request, path: &str, bearer: &str) {
    assert_eq!(req.line, format!("GET /proxy/v2{path} HTTP/1.1"));
    common(req);
    header(req, "authorization", &format!("Bearer {bearer}"));
    assert!(!req.headers.contains_key("content-type"));
    assert!(req.body.is_empty());
    assert!(!req.line.contains('?'));
}

#[tokio::test]
async fn stalled_401_is_unread_and_retry_changes_only_bearer() {
    let (url, task, done) = scripted(vec![
        Some(token(OLD)),
        None,
        Some(token(NEW)),
        Some(response(200, BUDGET)),
    ])
    .await;
    let c = client(&url);
    for text in [format!("{c:?}"), format!("{:?}", c.clone())] {
        for secret in [JWT, PROJECT, OLD, NEW, url.as_str()] {
            assert!(!text.contains(secret));
        }
    }
    let budget = timeout(WAIT, c.get_project_budget())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(budget.monthly_limit_cents(), None);
    let requests = finish(task, done).await;
    assert_eq!(requests.len(), 4);
    exchange(&requests[0]);
    exchange(&requests[2]);
    read(&requests[1], "/usage/budget", OLD);
    read(&requests[3], "/usage/budget", NEW);
    let mut first = requests[1].headers.clone();
    let mut second = requests[3].headers.clone();
    first.remove("authorization");
    second.remove("authorization");
    assert_eq!(first, second);
    assert_eq!(requests[1].line, requests[3].line);
    assert_eq!(requests[1].body, requests[3].body);
}

#[tokio::test]
async fn same_token_stops_at_original_401_and_second_401_is_final() {
    for (fresh, second_read, expected_count) in [(OLD, false, 3), (NEW, true, 4)] {
        let mut script = vec![Some(token(OLD)), None, Some(token(fresh))];
        if second_read {
            script.push(Some(response(401, "second-secret")));
        }
        let (url, task, done) = scripted(script).await;
        let error = timeout(WAIT, client(&url).get_project_budget())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error, Error::HttpStatus { status: 401 });
        for secret in [JWT, PROJECT, OLD, NEW, "second-secret", url.as_str()] {
            assert!(!format!("{error:?} {error}").contains(secret));
        }
        let r = finish(task, done).await;
        assert_eq!(r.len(), expected_count);
        exchange(&r[0]);
        read(&r[1], "/usage/budget", OLD);
        exchange(&r[2]);
        if second_read {
            read(&r[3], "/usage/budget", NEW);
        }
    }
}

#[tokio::test]
async fn exchange_failure_non401_and_invalid_success_never_refresh() {
    // Initial exchange failure, ordinary resource status, invalid 2xx and
    // refresh failure have distinct terminal positions in the state machine.
    for case in 0..4 {
        let script = match case {
            0 => vec![Some(response(503, "initial-secret"))],
            1 => vec![Some(token(OLD)), Some(response(403, "status-secret"))],
            2 => vec![Some(token(OLD)), Some(response(200, "{invalid"))],
            _ => vec![
                Some(token(OLD)),
                None,
                Some(response(503, "refresh-secret")),
            ],
        };
        let (url, task, done) = scripted(script).await;
        let error = timeout(WAIT, client(&url).get_project_budget())
            .await
            .unwrap()
            .unwrap_err();
        let expected = match case {
            0 | 3 => Error::HttpStatus { status: 503 },
            1 => Error::HttpStatus { status: 403 },
            _ => Error::InvalidResponse,
        };
        assert_eq!(error, expected);
        for secret in [
            JWT,
            PROJECT,
            OLD,
            "initial-secret",
            "status-secret",
            "refresh-secret",
            url.as_str(),
        ] {
            assert!(!format!("{error:?} {error}").contains(secret));
        }
        let r = finish(task, done).await;
        assert_eq!(r.len(), [1, 2, 2, 3][case]);
        exchange(&r[0]);
        if case != 0 {
            read(&r[1], "/usage/budget", OLD);
        }
        if case == 3 {
            exchange(&r[2]);
        }
    }
}

#[tokio::test]
async fn redirect_does_not_forward_project_bearer_to_retained_target() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("http://{}/stolen", target.local_addr().unwrap());
    let wire = format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes();
    let (url, task, done) = scripted(vec![Some(token(OLD)), Some(wire)]).await;
    let error = timeout(WAIT, client(&url).get_project_budget())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 302 });
    let r = finish(task, done).await;
    assert_eq!(r.len(), 2);
    exchange(&r[0]);
    read(&r[1], "/usage/budget", OLD);
    assert!(
        timeout(QUIET, target.accept()).await.is_err(),
        "redirect target received a connection"
    );
}

#[tokio::test]
async fn fixed_id_routes_are_encoded_and_invalid_success_does_not_refresh() {
    for image in [false, true] {
        let (url, task, done) = scripted(vec![Some(token(OLD)), Some(response(200, "{}"))]).await;
        let c = client(&url);
        let error = if image {
            timeout(WAIT, c.get_image("名/a?%#"))
                .await
                .unwrap()
                .unwrap_err()
        } else {
            timeout(WAIT, c.get_sandbox("名/a?%#"))
                .await
                .unwrap()
                .unwrap_err()
        };
        assert_eq!(error, Error::InvalidResponse);
        let r = finish(task, done).await;
        assert_eq!(r.len(), 2);
        exchange(&r[0]);
        read(
            &r[1],
            if image {
                "/images/%E5%90%8D%2Fa%3F%25%23"
            } else {
                "/sandboxes/%E5%90%8D%2Fa%3F%25%23"
            },
            OLD,
        );
    }
}

#[tokio::test]
async fn retry_reuses_different_token_already_cached_by_competing_refresh() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/proxy/v2///", listener.local_addr().unwrap());
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        let (mut initial, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        requests.push(capture(&mut initial).await);
        initial.write_all(&token(OLD)).await.unwrap();
        let (mut first, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        requests.push(capture(&mut first).await);
        seen_tx.send(()).unwrap();
        let (mut refresh, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        requests.push(capture(&mut refresh).await);
        refresh.write_all(&token(NEW)).await.unwrap();
        timeout(WAIT, release_rx).await.unwrap().unwrap();
        first.write_all(&response(401, "irrelevant")).await.unwrap();
        let (mut retry, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        requests.push(capture(&mut retry).await);
        retry.write_all(&response(200, BUDGET)).await.unwrap();
        timeout(WAIT, done_rx).await.unwrap().unwrap();
        assert!(timeout(QUIET, listener.accept()).await.is_err());
        requests
    });
    let auth = ProjectTokenAuth::new(&url, JWT, PROJECT).unwrap();
    let original = timeout(WAIT, auth.get_token()).await.unwrap().unwrap();
    let c = ProjectReadClient::new(auth.clone());
    let operation = tokio::spawn(async move { c.get_project_budget().await });
    timeout(WAIT, seen_rx).await.unwrap().unwrap();
    let refreshed = timeout(WAIT, auth.refresh_after_unauthorized(&original))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(refreshed.expose_access_token(), NEW);
    release_tx.send(()).unwrap();
    timeout(WAIT, operation).await.unwrap().unwrap().unwrap();
    done_tx.send(()).unwrap();
    let r = timeout(WAIT, server).await.unwrap().unwrap();
    assert_eq!(r.len(), 4);
    exchange(&r[0]);
    read(&r[1], "/usage/budget", OLD);
    exchange(&r[2]);
    read(&r[3], "/usage/budget", NEW);
}

#[tokio::test]
async fn invalid_identifiers_fail_before_any_exchange() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/proxy/v2", listener.local_addr().unwrap());
    let c = client(&url);
    for id in ["", " \t\n", ".", ".."] {
        assert_eq!(
            c.get_sandbox(id).await.unwrap_err(),
            Error::InvalidSandboxId
        );
        assert_eq!(c.get_image(id).await.unwrap_err(), Error::InvalidConfig);
    }
    assert_eq!(
        c.get_image("search").await.unwrap_err(),
        Error::InvalidConfig
    );
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

#[tokio::test]
async fn invalid_success_media_never_triggers_refresh() {
    let wire = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BUDGET}", BUDGET.len()).into_bytes();
    let (url, task, done) = scripted(vec![Some(token(OLD)), Some(wire)]).await;
    let error = timeout(WAIT, client(&url).get_project_budget())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error, Error::InvalidResponse);
    let r = finish(task, done).await;
    assert_eq!(r.len(), 2);
    exchange(&r[0]);
    read(&r[1], "/usage/budget", OLD);
}
