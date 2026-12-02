//! Public Mac reservation-detail calls over synthetic loopback only.
use crate::{Error, MacReservationSummary, ProjectReadClient, ProjectTokenAuth};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

const JWT: &str = "synthetic-reservation-jwt";
const PROJECT: &str = "synthetic-reservation-project";
const ONE: &str = "synthetic-reservation-token-one";
const TWO: &str = "synthetic-reservation-token-two";
const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const REFERENCE: &str = " alias +/%?雪 ";
const ROUTE: &str = "/proxy/v2/reservations/%20alias%20%2B%2F%25%3F%E9%9B%AA%20";
const RESERVATION: &str = r#"{"id":"different-id","org_id":"synthetic-org","project_id":"synthetic-project-id","region_id":"synthetic-region","status":"future-status","origin":"future-origin","created_at":"raw date not validated","period_n":-9223372036854775808,"period_seconds":9223372036854775807,"slots_used":-0,"renewal_pending":true,"auto_renew":false,"model":"synthetic-model","period_end":"raw end date","ignored":{"period_n":1.25,"period_seconds":1e2,"slots_used":false}}"#;

struct Request {
    line: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn capture(stream: &mut TcpStream) -> Request {
    timeout(WAIT, async {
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
    let wire = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    timeout(WAIT, stream.write_all(wire.as_bytes()))
        .await
        .expect("response watchdog")
        .unwrap();
}

fn common(request: &Request, bearer: &str) {
    for (key, value) in [
        ("authorization", format!("Bearer {bearer}")),
        ("accept", "application/json".into()),
        ("accept-encoding", "identity".into()),
        ("x-daytona-source", "sdk-rust".into()),
        ("x-daytona-sdk-version", env!("CARGO_PKG_VERSION").into()),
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

fn exchange(request: &Request) {
    assert_eq!(request.line, "POST /proxy/v2/auth/token HTTP/1.1");
    common(request, JWT);
    assert_eq!(
        request.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange", "subject_token":JWT, "subject_token_type":"urn:ietf:params:oauth:token-type:jwt", "project_id":PROJECT})
    );
}

fn resource(request: &Request, route: &str, bearer: &str) {
    assert_eq!(request.line, format!("GET {route} HTTP/1.1"));
    common(request, bearer);
    assert!(!request.headers.contains_key("content-type"));
    assert!(request.body.is_empty());
    assert!(!format!("{} {:?} {:?}", request.line, request.headers, request.body).contains(JWT));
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
        let (mut stream, _) = timeout(WAIT, self.listener.accept())
            .await
            .expect("accept watchdog")
            .unwrap();
        let request = capture(&mut stream).await;
        (request, stream)
    }
    async fn token(&self, bearer: &str) {
        let (request, mut stream) = self.next().await;
        exchange(&request);
        respond(
            &mut stream,
            200,
            &format!(r#"{{"access_token":"{bearer}","expires_in":3600}}"#),
        )
        .await;
    }
    async fn get(&self, route: &str, bearer: &str) -> (Request, TcpStream) {
        let (request, stream) = self.next().await;
        resource(&request, route, bearer);
        (request, stream)
    }
    async fn finish<T>(&self, operation: JoinHandle<T>) -> T {
        tokio::select! {
            result = operation => result.unwrap(),
            result = self.listener.accept() => panic!("unexpected additional connection: {:?}", result.map(|(_, address)| address)),
            _ = tokio::time::sleep(WAIT) => panic!("completion watchdog"),
        }
    }
    async fn quiet(&self) {
        assert!(
            timeout(QUIET, self.listener.accept()).await.is_err(),
            "unexpected additional connection"
        );
    }
    fn start(&self, reference: &'static str) -> JoinHandle<Result<MacReservationSummary, Error>> {
        let client = self.client.clone();
        tokio::spawn(async move { client.get_mac_reservation(reference).await })
    }
}

fn assert_projection(reservation: &MacReservationSummary) {
    assert_eq!(reservation.expose_id(), "different-id");
    assert_eq!(reservation.expose_org_id(), "synthetic-org");
    assert_eq!(reservation.expose_project_id(), "synthetic-project-id");
    assert_eq!(reservation.expose_region_id(), "synthetic-region");
    assert_eq!(reservation.expose_status(), "future-status");
    assert_eq!(reservation.expose_origin(), "future-origin");
    assert_eq!(reservation.expose_created_at(), "raw date not validated");
    assert_eq!(reservation.period_n(), i64::MIN);
    assert_eq!(reservation.period_seconds(), i64::MAX);
    assert_eq!(reservation.slots_used(), 0);
    assert!(reservation.renewal_pending());
    assert!(!reservation.auto_renew());
    assert_eq!(reservation.expose_model(), Some("synthetic-model"));
    assert_eq!(reservation.expose_period_end(), Some("raw end date"));
    let debug = format!("{reservation:?}");
    for private in [
        "different-id",
        "synthetic-org",
        "future-status",
        "raw date not validated",
    ] {
        assert!(!debug.contains(private));
    }
}

#[tokio::test]
async fn preflight_rejects_blank_and_dots_before_any_io() {
    let peer = Peer::new().await;
    for reference in ["", " \t\n", "\u{1c}\u{1d}\u{1e}\u{1f}", "\u{a0}", ".", ".."] {
        assert_eq!(
            timeout(WAIT, peer.client.get_mac_reservation(reference))
                .await
                .expect("preflight watchdog")
                .unwrap_err(),
            Error::InvalidConfig
        );
    }
    peer.quiet().await;
}

#[tokio::test]
async fn encoded_detail_route_and_exact_projection() {
    let peer = Peer::new().await;
    let operation = peer.start(REFERENCE);
    peer.token(ONE).await;
    let (_, mut stream) = peer.get(ROUTE, ONE).await;
    respond(&mut stream, 200, RESERVATION).await;
    assert_projection(&peer.finish(operation).await.unwrap());
    peer.quiet().await;
}

#[tokio::test]
async fn selected_integers_must_be_lexical_signed_i64() {
    for field in ["period_n", "period_seconds", "slots_used"] {
        for invalid in [
            "1.0",
            "1e2",
            "true",
            "9223372036854775808",
            "-9223372036854775809",
        ] {
            let peer = Peer::new().await;
            let operation = peer.start(REFERENCE);
            peer.token(ONE).await;
            let (_, mut stream) = peer.get(ROUTE, ONE).await;
            let original = match field {
                "period_n" => "-9223372036854775808",
                "period_seconds" => "9223372036854775807",
                _ => "-0",
            };
            let body = RESERVATION.replacen(
                &format!("\"{field}\":{original}"),
                &format!("\"{field}\":{invalid}"),
                1,
            );
            assert_ne!(body, RESERVATION);
            respond(&mut stream, 200, &body).await;
            assert_eq!(
                peer.finish(operation).await.unwrap_err(),
                Error::InvalidResponse,
                "{field} {invalid}"
            );
            peer.quiet().await;
        }
    }
}

#[tokio::test]
async fn forbidden_and_missing_are_final_status_only_and_redacted() {
    for status in [403, 404] {
        let peer = Peer::new().await;
        let operation = peer.start(REFERENCE);
        peer.token(ONE).await;
        let (_, mut stream) = peer.get(ROUTE, ONE).await;
        respond(&mut stream, status, "synthetic-private-response-body").await;
        let error = peer.finish(operation).await.unwrap_err();
        assert_eq!(error, Error::HttpStatus { status });
        let rendered = format!("{error:?} {error} {:?}", peer.client);
        for private in [
            REFERENCE,
            JWT,
            PROJECT,
            ONE,
            "synthetic-private-response-body",
            "/proxy/v2",
        ] {
            assert!(!rendered.contains(private));
        }
        peer.quiet().await;
    }
}

#[tokio::test]
async fn changed_token_replays_exact_get_once_then_second_401_is_final() {
    let peer = Peer::new().await;
    let operation = peer.start(REFERENCE);
    peer.token(ONE).await;
    let (first, mut stream) = peer.get(ROUTE, ONE).await;
    timeout(
        WAIT,
        stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 9999\r\n\r\nx"),
    )
    .await
    .expect("response watchdog")
    .unwrap();
    peer.token(TWO).await;
    let (second, mut stream) = peer.get(ROUTE, TWO).await;
    let mut first_headers = first.headers.clone();
    let mut second_headers = second.headers.clone();
    first_headers.remove("authorization");
    second_headers.remove("authorization");
    assert_eq!(first.line, second.line);
    assert_eq!(first_headers, second_headers);
    assert_eq!(first.body, second.body);
    respond(&mut stream, 401, "synthetic-private-response-body").await;
    let error = peer.finish(operation).await.unwrap_err();
    assert_eq!(error, Error::HttpStatus { status: 401 });
    let rendered = format!("{error:?} {error}");
    for private in [
        REFERENCE,
        JWT,
        PROJECT,
        ONE,
        TWO,
        "synthetic-private-response-body",
    ] {
        assert!(!rendered.contains(private));
    }
    peer.quiet().await;
}
