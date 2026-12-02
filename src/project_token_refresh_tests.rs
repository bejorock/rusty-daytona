use super::{Error, ProjectAccessToken, ProjectTokenAuth};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
    time::{advance, timeout},
};

const JWT: &str = "synthetic-jwt-private";
const PROJECT: &str = "synthetic-project-private";
const WAIT: Duration = Duration::from_secs(3);

// A deliberately small loopback peer: each accepted request is surfaced to the
// test, which chooses when (or whether) to reply. It never acts as a service.
struct Peer {
    url: String,
    requests: mpsc::UnboundedReceiver<String>,
    replies: mpsc::UnboundedSender<Vec<u8>>,
    task: JoinHandle<()>,
}

async fn read_request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&bytes[..end]);
            let len: usize = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse().unwrap())
                })
                .unwrap();
            if bytes.len() >= end + 4 + len {
                return String::from_utf8(bytes).unwrap();
            }
        }
    }
}

impl Peer {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/proxy", listener.local_addr().unwrap());
        let (request_tx, requests) = mpsc::unbounded_channel();
        let (replies, mut reply_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = read_request(&mut stream).await;
                if request_tx.send(request).is_err() {
                    break;
                }
                let Some(reply) = reply_rx.recv().await else {
                    break;
                };
                // The client may deliberately have cancelled the request.
                let _ = stream.write_all(&reply).await;
            }
        });
        Self {
            url,
            requests,
            replies,
            task,
        }
    }

    fn provider(&self) -> ProjectTokenAuth {
        ProjectTokenAuth::new(&self.url, JWT, PROJECT).unwrap()
    }

    async fn received(&mut self) {
        let request = timeout(WAIT, self.requests.recv()).await.unwrap().unwrap();
        let (headers, body) = request.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("POST /proxy/auth/token HTTP/1.1\r\n"));
        let lower = headers.to_ascii_lowercase();
        assert!(lower.contains(&format!(
            "authorization: bearer {}\r\n",
            JWT.to_ascii_lowercase()
        )));
        assert!(lower.contains("content-type: application/json\r\n"));
        assert!(lower.contains("accept: application/json\r\n"));
        assert!(!lower.contains("x-api-key:"));
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["subject_token"], JWT);
        assert_eq!(body["project_id"], PROJECT);
    }

    fn reply(&self, status: u16, body: &str) {
        self.replies.send(format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()).unwrap();
    }

    fn token(&self, text: &str, ttl: u64) {
        self.reply(
            200,
            &format!(r#"{{"access_token":"{text}","expires_in":{ttl}}}"#),
        );
    }

    async fn no_more(&mut self) {
        assert!(timeout(Duration::from_millis(60), self.requests.recv())
            .await
            .is_err());
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn start_get(auth: &ProjectTokenAuth) -> JoinHandle<Result<ProjectAccessToken, Error>> {
    let auth = auth.clone();
    tokio::spawn(async move { auth.get_token().await })
}
fn start_refresh(
    auth: &ProjectTokenAuth,
    token: &ProjectAccessToken,
) -> JoinHandle<Result<Option<ProjectAccessToken>, Error>> {
    let auth = auth.clone();
    let token = token.clone();
    tokio::spawn(async move { auth.refresh_after_unauthorized(&token).await })
}
async fn initial(
    peer: &mut Peer,
    auth: &ProjectTokenAuth,
    text: &str,
    ttl: u64,
) -> ProjectAccessToken {
    let task = start_get(auth);
    peer.received().await;
    peer.token(text, ttl);
    task.await.unwrap().unwrap()
}
fn text(token: &ProjectAccessToken) -> &str {
    token.expose_access_token()
}

#[tokio::test]
async fn refresh_changed_and_fresh_different_reuse_without_replay() {
    let mut peer = Peer::new().await;
    let auth = peer.provider();
    let old = initial(&mut peer, &auth, "old-private", 60).await;
    let refresh = start_refresh(&auth, &old);
    peer.received().await;
    peer.token("new-private", 60);
    let new = refresh.await.unwrap().unwrap().unwrap();
    assert_eq!(text(&new), "new-private");
    let again = auth
        .clone()
        .refresh_after_unauthorized(&old)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(text(&again), "new-private");
    assert_eq!(text(&auth.get_token().await.unwrap()), "new-private");
    peer.no_more().await;
    for rendered in [format!("{auth:?}"), format!("{new:?}")] {
        for secret in [
            JWT,
            PROJECT,
            "old-private",
            "new-private",
            peer.url.as_str(),
        ] {
            assert!(!rendered.contains(secret));
        }
    }
}

// Prevent Tokio's paused-clock auto-advance while the loopback socket is idle.
fn keep_clock_manual() -> JoinHandle<()> {
    tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    })
}

#[tokio::test]
async fn same_text_exchange_commits_fresh_ttl_and_compares_text_not_identity() {
    let mut peer = Peer::new().await;
    let auth = peer.provider();
    tokio::time::pause();
    let spinner = keep_clock_manual();
    let old = initial(&mut peer, &auth, "same-private", 2).await;
    advance(Duration::from_millis(900)).await;
    let refresh = start_refresh(&auth, &old);
    peer.received().await;
    peer.token("same-private", 60);
    assert!(refresh.await.unwrap().unwrap().is_none());
    advance(Duration::from_millis(200)).await;
    let new_handle = auth.get_token().await.unwrap();
    assert_eq!(text(&new_handle), text(&old));
    // The cached token came from a second exchange but has equal text.
    let refresh = start_refresh(&auth, &old);
    peer.received().await;
    peer.token("different-private", 60);
    assert_eq!(
        text(&refresh.await.unwrap().unwrap().unwrap()),
        "different-private"
    );
    spinner.abort();
    tokio::time::resume();
    peer.no_more().await;
}

#[tokio::test]
async fn different_cached_token_is_reused_at_equality_but_not_after() {
    let mut peer = Peer::new().await;
    let auth = peer.provider();
    tokio::time::pause();
    let spinner = keep_clock_manual();
    let old = initial(&mut peer, &auth, "old", 60).await;
    let refresh = start_refresh(&auth, &old);
    peer.received().await;
    peer.token("new", 60);
    refresh.await.unwrap().unwrap().unwrap();
    advance(Duration::from_secs(30)).await;
    assert_eq!(
        text(
            &auth
                .refresh_after_unauthorized(&old)
                .await
                .unwrap()
                .unwrap()
        ),
        "new"
    );
    advance(Duration::from_nanos(1)).await;
    let refresh = start_refresh(&auth, &old);
    peer.received().await;
    peer.token("newest", 60);
    assert_eq!(text(&refresh.await.unwrap().unwrap().unwrap()), "newest");
    spinner.abort();
    tokio::time::resume();
    peer.no_more().await;
}

#[tokio::test]
async fn overlapping_notifications_reuse_different_but_each_same_text_can_exchange() {
    let mut peer = Peer::new().await;
    let auth = peer.provider();
    let old = initial(&mut peer, &auth, "old", 60).await;
    let first = start_refresh(&auth, &old);
    peer.received().await;
    let second = start_refresh(&auth, &old);
    tokio::task::yield_now().await;
    peer.token("new", 60);
    assert_eq!(text(&first.await.unwrap().unwrap().unwrap()), "new");
    assert_eq!(text(&second.await.unwrap().unwrap().unwrap()), "new");
    peer.no_more().await;

    let first = start_refresh(&auth, &old);
    // Use the current token as the failed text, so same-text replies cannot
    // satisfy a waiting notification without its own exchange.
    assert_eq!(text(&first.await.unwrap().unwrap().unwrap()), "new");
    let current = auth.get_token().await.unwrap();
    let first = start_refresh(&auth, &current);
    peer.received().await;
    let second = start_refresh(&auth, &current);
    tokio::task::yield_now().await;
    peer.token("new", 60);
    assert!(first.await.unwrap().unwrap().is_none());
    peer.received().await;
    peer.token("new", 60);
    assert!(second.await.unwrap().unwrap().is_none());
    peer.no_more().await;
}

#[tokio::test]
async fn foreign_identical_token_is_rejected_without_io_and_clone_is_accepted() {
    let mut a = Peer::new().await;
    let mut b = Peer::new().await;
    let auth_a = a.provider();
    let auth_b = b.provider();
    let token_a = initial(&mut a, &auth_a, "same-private", 60).await;
    let token_b = initial(&mut b, &auth_b, "same-private", 60).await;
    let err = auth_a
        .refresh_after_unauthorized(&token_b)
        .await
        .unwrap_err();
    assert_eq!(err, Error::InvalidConfig);
    for rendered in [format!("{err:?}"), format!("{err}"), format!("{token_b:?}")] {
        for secret in [JWT, PROJECT, "same-private", a.url.as_str(), b.url.as_str()] {
            assert!(!rendered.contains(secret));
        }
    }
    a.no_more().await;
    b.no_more().await;
    let refresh = start_refresh(&auth_a.clone(), &token_a);
    a.received().await;
    a.token("new", 60);
    assert_eq!(text(&refresh.await.unwrap().unwrap().unwrap()), "new");
    a.no_more().await;
    b.no_more().await;
}

#[tokio::test]
async fn failed_and_cancelled_exchanges_leave_old_cache_and_later_call_can_exchange() {
    let mut peer = Peer::new().await;
    let auth = peer.provider();
    let old = initial(&mut peer, &auth, "old-private", 60).await;
    let failing = start_refresh(&auth, &old);
    peer.received().await;
    peer.reply(401, "response-secret-private");
    let err = failing.await.unwrap().unwrap_err();
    assert_eq!(err, Error::HttpStatus { status: 401 });
    for rendered in [format!("{err:?}"), format!("{err}"), format!("{auth:?}")] {
        for secret in [
            JWT,
            PROJECT,
            "old-private",
            "response-secret-private",
            peer.url.as_str(),
        ] {
            assert!(!rendered.contains(secret));
        }
    }
    assert_eq!(text(&auth.get_token().await.unwrap()), "old-private");

    let cancelled = start_refresh(&auth, &old);
    peer.received().await;
    let waiting = start_refresh(&auth, &old);
    tokio::task::yield_now().await;
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    // Release the peer's pending response; the cancelled SDK future must not
    // commit it, and the waiter will acquire the mutex for its own exchange.
    peer.token("cancelled-private", 60);
    peer.received().await;
    peer.token("replacement-private", 60);
    assert_eq!(
        text(&waiting.await.unwrap().unwrap().unwrap()),
        "replacement-private"
    );
    assert_eq!(
        text(&auth.get_token().await.unwrap()),
        "replacement-private"
    );
    peer.no_more().await;
}

#[tokio::test]
async fn stale_failed_refresh_returns_error_without_fallback_and_can_recover() {
    let mut peer = Peer::new().await;
    let auth = peer.provider();
    tokio::time::pause();
    let spinner = keep_clock_manual();
    let old = initial(&mut peer, &auth, "old", 2).await;
    advance(Duration::from_millis(1001)).await;
    let failing = start_refresh(&auth, &old);
    peer.received().await;
    peer.reply(503, "not disclosed");
    assert_eq!(
        failing.await.unwrap().unwrap_err(),
        Error::HttpStatus { status: 503 }
    );
    let later = start_get(&auth);
    peer.received().await;
    peer.token("recovered", 60);
    assert_eq!(text(&later.await.unwrap().unwrap()), "recovered");
    spinner.abort();
    tokio::time::resume();
    peer.no_more().await;
}
