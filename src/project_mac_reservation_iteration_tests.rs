//! Project reservation iterator fixtures; synthetic loopback peers only.
use crate::{
    Error, ListMacReservationsOptions, MacReservationSummary, ProjectMacReservationIterator,
    ProjectReadClient, ProjectTokenAuth,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const JWT: &str = "synthetic-iterator-jwt-secret";
const PROJECT: &str = "synthetic-iterator-project-secret";
const TOKEN: &str = "synthetic-iterator-bearer-secret";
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
            let mut buffer = [0; 4096];
            let n = stream.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buffer[..n]);
            assert!(bytes.len() <= 131_072);
            if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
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
        assert!(end + length <= 131_072);
        while bytes.len() < end + length {
            let mut buffer = [0; 4096];
            let n = stream.read(&mut buffer).await.unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&buffer[..n]);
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
    endpoint: String,
}
impl Peer {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "http://{}/private-iterator-prefix/v2///",
            listener.local_addr().unwrap()
        );
        let client =
            ProjectReadClient::new(ProjectTokenAuth::new(&endpoint, JWT, PROJECT).unwrap());
        Self {
            listener,
            client,
            endpoint,
        }
    }
    async fn next(&self) -> (Request, TcpStream) {
        let (mut stream, _) = timeout(WATCHDOG, self.listener.accept())
            .await
            .expect("accept watchdog")
            .unwrap();
        let request = capture(&mut stream).await;
        (request, stream)
    }
    async fn reply(stream: &mut TcpStream, status: &str, body: &str) {
        let wire = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        timeout(WATCHDOG, stream.write_all(wire.as_bytes()))
            .await
            .expect("response watchdog")
            .unwrap();
    }
    async fn token(&self) {
        let (request, mut stream) = self.next().await;
        assert_eq!(
            request.line,
            "POST /private-iterator-prefix/v2/auth/token HTTP/1.1"
        );
        common(&request, JWT);
        assert_eq!(
            request.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            json!({
                "grant_type":"urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token":JWT,
                "subject_token_type":"urn:ietf:params:oauth:token-type:jwt",
                "project_id":PROJECT
            })
        );
        Self::reply(
            &mut stream,
            "200 OK",
            &format!(r#"{{"access_token":"{TOKEN}","expires_in":3600}}"#),
        )
        .await;
    }
    async fn get(&self, route: &str, status: &str, body: &str) {
        let (request, mut stream) = self.next().await;
        assert_eq!(request.line, format!("GET {route} HTTP/1.1"));
        common(&request, TOKEN);
        assert!(request.body.is_empty());
        assert!(!request.headers.contains_key("content-type"));
        assert!(
            !format!("{} {:?} {:?}", request.line, request.headers, request.body).contains(JWT)
        );
        Self::reply(&mut stream, status, body).await;
    }
    async fn fetch(
        &self,
        iter: &mut ProjectMacReservationIterator,
        token: bool,
        route: &str,
        status: &str,
        body: &str,
    ) -> Result<Option<MacReservationSummary>, Error> {
        timeout(WATCHDOG, async {
            let (result, ()) = tokio::join!(iter.next(), async {
                if token {
                    self.token().await;
                }
                self.get(route, status, body).await;
            });
            result
        })
        .await
        .expect("page watchdog")
    }
    async fn local(
        &self,
        iter: &mut ProjectMacReservationIterator,
    ) -> Result<Option<MacReservationSummary>, Error> {
        let result = tokio::select! {
            result = iter.next() => result,
            accepted = self.listener.accept() => panic!("unexpected request: {:?}", accepted.map(|(_, address)| address)),
            _ = tokio::time::sleep(WATCHDOG) => panic!("local next watchdog"),
        };
        self.quiet().await;
        result
    }
    async fn quiet(&self) {
        assert!(
            timeout(QUIET, self.listener.accept()).await.is_err(),
            "unexpected follow-up request"
        );
    }
}

fn item(id: &str) -> Value {
    json!({"id":id,"org_id":"org-iterator","project_id":"project-iterator","region_id":"region-iterator",
        "status":"future-state","origin":"future-origin","created_at":"not-a-date",
        "period_n":-7,"period_seconds":0,"slots_used":9,"renewal_pending":true,"auto_renew":false,
        "model":"model-iterator","period_end":"end-iterator"})
}

fn assert_projection(reservation: &MacReservationSummary, id: &str) {
    assert_eq!(reservation.expose_id(), id);
    assert_eq!(
        (
            reservation.expose_org_id(),
            reservation.expose_project_id(),
            reservation.expose_region_id()
        ),
        ("org-iterator", "project-iterator", "region-iterator")
    );
    assert_eq!(
        (
            reservation.expose_status(),
            reservation.expose_origin(),
            reservation.expose_created_at()
        ),
        ("future-state", "future-origin", "not-a-date")
    );
    assert_eq!(
        (
            reservation.period_n(),
            reservation.period_seconds(),
            reservation.slots_used()
        ),
        (-7, 0, 9)
    );
    assert!(reservation.renewal_pending());
    assert!(!reservation.auto_renew());
    assert_eq!(
        (reservation.expose_model(), reservation.expose_period_end()),
        (Some("model-iterator"), Some("end-iterator"))
    );
}

#[tokio::test]
async fn interleaved_iterators_share_bearer_not_cursor_history_or_buffers() {
    let peer = Peer::new().await;
    let cloned = peer.client.clone();
    let mut a = peer
        .client
        .iter_mac_reservations(ListMacReservationsOptions {
            cursor: None,
            limit: Some(4),
        });
    // The borrowed input is deliberately dropped before polling.
    let mut b = {
        let empty = String::new();
        cloned.iter_mac_reservations(ListMacReservationsOptions {
            cursor: Some(&empty),
            limit: Some(7),
        })
    };
    let initial_a = format!("{a:?}");
    let initial_b = format!("{b:?}");
    assert_eq!(initial_a, initial_b);
    peer.quiet().await; // construction is lazy

    let body_a = json!({"reservations":[item("a-item-sentinel"),item("a-item-sentinel"),item("a-third")],"next_cursor":"cursor-sentinel +/雪"}).to_string();
    let first_a = peer
        .fetch(
            &mut a,
            true,
            "/private-iterator-prefix/v2/reservations?limit=4",
            "200 OK",
            &body_a,
        )
        .await
        .unwrap()
        .unwrap();
    assert_projection(&first_a, "a-item-sentinel");
    let body_b = json!({"reservations":[item("b-first"),item("b-first"),item("b-third")],"next_cursor":"cursor-sentinel +/雪"}).to_string();
    let first_b = peer
        .fetch(
            &mut b,
            false,
            "/private-iterator-prefix/v2/reservations?cursor=&limit=7",
            "200 OK",
            &body_b,
        )
        .await
        .unwrap()
        .unwrap();
    assert_projection(&first_b, "b-first");

    assert_eq!(format!("{a:?}"), initial_a);
    assert_eq!(format!("{b:?}"), initial_a);
    for secret in [
        JWT,
        PROJECT,
        TOKEN,
        peer.endpoint.as_str(),
        "private-iterator-prefix",
        "reservations",
        "cursor-sentinel",
        "a-item-sentinel",
        "b-first",
        "limit",
    ] {
        assert!(
            !initial_a.contains(secret),
            "iterator Debug leaked {secret}"
        );
    }
    let value = peer.local(&mut b).await.unwrap().unwrap();
    assert_projection(&value, "b-first");
    let value = peer.local(&mut a).await.unwrap().unwrap();
    assert_projection(&value, "a-item-sentinel");
    let value = peer.local(&mut a).await.unwrap().unwrap();
    assert_projection(&value, "a-third");
    let value = peer.local(&mut b).await.unwrap().unwrap();
    assert_projection(&value, "b-third");

    let last_a = json!({"reservations":[item("a-last")],"next_cursor":null}).to_string();
    let value = peer.fetch(&mut a, false, "/private-iterator-prefix/v2/reservations?cursor=cursor-sentinel+%2B%2F%E9%9B%AA&limit=4", "200 OK", &last_a).await.unwrap().unwrap();
    assert_projection(&value, "a-last");
    let last_b = json!({"reservations":[item("b-last")],"next_cursor":""}).to_string();
    let value = peer.fetch(&mut b, false, "/private-iterator-prefix/v2/reservations?cursor=cursor-sentinel+%2B%2F%E9%9B%AA&limit=7", "200 OK", &last_b).await.unwrap().unwrap();
    assert_projection(&value, "b-last");
    for iter in [&mut a, &mut b] {
        assert!(peer.local(iter).await.unwrap().is_none());
        assert!(peer.local(iter).await.unwrap().is_none());
        assert_eq!(format!("{iter:?}"), initial_a);
    }
}

#[tokio::test]
async fn status_error_is_redacted_once_then_fused() {
    let peer = Peer::new().await;
    let mut iter = peer
        .client
        .iter_mac_reservations(ListMacReservationsOptions {
            cursor: Some("initial-error-cursor"),
            limit: Some(3),
        });
    let debug_before = format!("{iter:?}");
    let body = json!({"reservations":[item("error-test-item")],"next_cursor":"error-next-cursor"})
        .to_string();
    let value = peer
        .fetch(
            &mut iter,
            true,
            "/private-iterator-prefix/v2/reservations?cursor=initial-error-cursor&limit=3",
            "200 OK",
            &body,
        )
        .await
        .unwrap()
        .unwrap();
    assert_projection(&value, "error-test-item");
    assert_eq!(format!("{iter:?}"), debug_before);
    let err = peer
        .fetch(
            &mut iter,
            false,
            "/private-iterator-prefix/v2/reservations?cursor=error-next-cursor&limit=3",
            "403 Forbidden",
            r#"{"secret":"sensitive-error-body"}"#,
        )
        .await
        .unwrap_err();
    assert_eq!(err, Error::HttpStatus { status: 403 });
    let error_surfaces = format!("{err:?} {err}");
    for secret in [
        JWT,
        PROJECT,
        TOKEN,
        peer.endpoint.as_str(),
        "private-iterator-prefix",
        "reservations",
        "error-next-cursor",
        "sensitive-error-body",
    ] {
        assert!(!debug_before.contains(secret));
        assert!(!error_surfaces.contains(secret));
    }
    assert_eq!(format!("{iter:?}"), debug_before);
    assert!(peer.local(&mut iter).await.unwrap().is_none());
    assert!(peer.local(&mut iter).await.unwrap().is_none());
}

#[tokio::test]
async fn invalid_limit_is_deferred_until_next_and_fuses_without_network() {
    let peer = Peer::new().await;
    let mut iter = peer
        .client
        .iter_mac_reservations(ListMacReservationsOptions {
            cursor: Some("not-sent"),
            limit: Some(0),
        });
    peer.quiet().await;
    assert_eq!(
        peer.local(&mut iter).await.unwrap_err(),
        Error::InvalidListLimit
    );
    assert!(peer.local(&mut iter).await.unwrap().is_none());
}
