use super::*;
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
    task::JoinHandle,
};

fn detail(id: &str) -> Value {
    json!({"id":id,"name":"name","status":"running","class":"class","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[]})
}
fn page(ids: &[&str], cursor: Value) -> Value {
    json!({"sandboxes": ids.iter().map(|id| detail(id)).collect::<Vec<_>>(), "next_cursor":cursor})
}
fn opts(cursor: Option<&str>, limit: Option<u16>) -> ListSandboxesOptions {
    ListSandboxesOptions {
        cursor: cursor.map(str::to_owned),
        limit,
    }
}
enum Reply {
    Json(Value),
    Status(u16),
    Hold,
}
struct Server {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
    notified: mpsc::UnboundedReceiver<()>,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Server {
    async fn new(replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let output = requests.clone();
        let (tx, notified) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut replies = replies.into_iter();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let reply = replies.next();
                let output = output.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0; 4096];
                    loop {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&buf[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let request = String::from_utf8(req).unwrap();
                    output
                        .lock()
                        .unwrap()
                        .push(request.lines().next().unwrap().to_owned());
                    tx.send(()).unwrap();
                    let (status, body) = match reply {
                        Some(Reply::Json(value)) => (200, value.to_string()),
                        Some(Reply::Status(status)) => (status, "secret-body".into()),
                        Some(Reply::Hold) => {
                            let mut b = [0; 1];
                            let _ = socket.read(&mut b).await;
                            return;
                        }
                        None => (500, "unexpected request".into()),
                    };
                    let response = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        Self {
            url,
            requests,
            notified,
            task,
        }
    }
    fn client(&self) -> DaytonaClient {
        DaytonaClient::new(DaytonaConfig {
            api_key: Some("secret-key".into()),
            api_url: Some(format!("{}/secret-endpoint", self.url)),
        })
        .unwrap()
    }
    fn targets(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
    fn assert_targets(&self, queries: &[&str]) {
        assert_eq!(
            self.targets(),
            queries
                .iter()
                .map(|q| format!("GET /secret-endpoint/sandboxes/search{q} HTTP/1.1"))
                .collect::<Vec<_>>()
        );
    }
}
async fn id(it: &mut SandboxIterator) -> Option<String> {
    it.next().await.unwrap().map(|v| v.id)
}

#[tokio::test]
async fn lazy_defaults_and_invalid_limit() {
    let server = Server::new(vec![Reply::Json(page(&[], Value::Null))]).await;
    let client = server.client();
    drop(client.iter_sandboxes(opts(Some("secret"), Some(0))));
    let mut invalid = client.iter_sandboxes(opts(None, Some(0)));
    assert_eq!(invalid.next().await.unwrap_err(), Error::InvalidListLimit);
    assert!(invalid.next().await.unwrap().is_none());
    server.assert_targets(&[]);
    let mut iter = client.iter_sandboxes(Default::default());
    assert!(iter.next().await.unwrap().is_none());
    assert!(iter.next().await.unwrap().is_none());
    server.assert_targets(&[""]);
}

#[tokio::test]
async fn buffered_order_and_encoded_cursor() {
    let server = Server::new(vec![
        Reply::Json(page(&["a", "b"], json!(" +/%é"))),
        Reply::Json(page(&["c", "d"], json!(""))),
    ])
    .await;
    let mut it = server.client().iter_sandboxes(opts(Some(""), Some(1)));
    assert_eq!(id(&mut it).await.as_deref(), Some("a"));
    server.assert_targets(&["?cursor=&limit=1"]);
    assert_eq!(id(&mut it).await.as_deref(), Some("b"));
    server.assert_targets(&["?cursor=&limit=1"]);
    assert_eq!(id(&mut it).await.as_deref(), Some("c"));
    assert_eq!(id(&mut it).await.as_deref(), Some("d"));
    assert_eq!(id(&mut it).await, None);
    assert_eq!(id(&mut it).await, None);
    server.assert_targets(&["?cursor=&limit=1", "?cursor=+%2B%2F%25%C3%A9&limit=1"]);
}

#[tokio::test]
async fn empty_pages_whitespace_and_cursor_precedence() {
    let server = Server::new(vec![
        Reply::Json(page(&[], json!(" "))),
        Reply::Json(json!({"sandboxes":[],"next_cursor":null,"nextCursor":"B"})),
        Reply::Json(json!({"sandboxes":[detail("x")],"next_cursor":"","nextCursor":"ignored"})),
    ])
    .await;
    let mut it = server.client().iter_sandboxes(opts(None, Some(200)));
    assert_eq!(id(&mut it).await.as_deref(), Some("x"));
    assert_eq!(id(&mut it).await, None);
    server.assert_targets(&["?limit=200", "?cursor=+&limit=200", "?cursor=B&limit=200"]);
    let server = Server::new(vec![Reply::Json(json!({"sandboxes":[]}))]).await;
    let mut it = server.client().iter_sandboxes(opts(Some(""), None));
    assert_eq!(id(&mut it).await, None);
    server.assert_targets(&["?cursor="]);
    let server = Server::new(vec![Reply::Json(page(&[], json!("")))]).await;
    let mut it = server.client().iter_sandboxes(opts(Some(""), None));
    assert_eq!(id(&mut it).await, None);
    server.assert_targets(&["?cursor="]);
}

#[tokio::test]
async fn cycles_are_reported_after_items_once() {
    let server = Server::new(vec![Reply::Json(page(&["a", "b"], json!("secret-A")))]).await;
    let mut it = server.client().iter_sandboxes(opts(Some("secret-A"), None));
    assert_eq!(id(&mut it).await.as_deref(), Some("a"));
    assert_eq!(id(&mut it).await.as_deref(), Some("b"));
    let err = it.next().await.unwrap_err();
    assert_eq!(err, Error::PaginationCycle);
    assert!(!format!("{err:?} {err}").contains("secret"));
    assert_eq!(id(&mut it).await, None);
    server.assert_targets(&["?cursor=secret-A"]);
    let server = Server::new(vec![
        Reply::Json(page(&["a"], json!("B"))),
        Reply::Json(page(&["b"], json!("A"))),
    ])
    .await;
    let mut it = server.client().iter_sandboxes(opts(Some("A"), None));
    assert_eq!(id(&mut it).await.as_deref(), Some("a"));
    assert_eq!(id(&mut it).await.as_deref(), Some("b"));
    assert_eq!(it.next().await.unwrap_err(), Error::PaginationCycle);
    assert_eq!(id(&mut it).await, None);
    server.assert_targets(&["?cursor=A", "?cursor=B"]);
    let server = Server::new(vec![Reply::Json(page(&[], json!("A")))]).await;
    let mut it = server.client().iter_sandboxes(opts(Some("A"), None));
    assert_eq!(it.next().await.unwrap_err(), Error::PaginationCycle);
    assert_eq!(id(&mut it).await, None);
    server.assert_targets(&["?cursor=A"]);
}

#[tokio::test]
async fn errors_terminate_and_explicit_retry() {
    for (bad, expected) in [
        (Reply::Status(503), Error::HttpStatus { status: 503 }),
        (
            Reply::Json(json!({"sandboxes":[detail("hidden"), {}]})),
            Error::InvalidResponse,
        ),
        (
            Reply::Json(json!({"sandboxes":[],"next_cursor":42})),
            Error::InvalidResponse,
        ),
    ] {
        let server = Server::new(vec![
            Reply::Json(page(&["first"], json!("secret-next"))),
            bad,
            Reply::Json(page(&["retry"], Value::Null)),
        ])
        .await;
        let client = server.client();
        let mut it = client.iter_sandboxes(Default::default());
        assert_eq!(id(&mut it).await.as_deref(), Some("first"));
        let error = it.next().await.unwrap_err();
        assert_eq!(error, expected);
        assert!(!format!("{error:?} {error}").contains("secret"));
        assert_eq!(id(&mut it).await, None);
        assert_eq!(id(&mut it).await, None);
        let mut retry = client.iter_sandboxes(opts(Some("chosen"), None));
        assert_eq!(id(&mut retry).await.as_deref(), Some("retry"));
        assert_eq!(id(&mut retry).await, None);
        server.assert_targets(&["", "?cursor=secret-next", "?cursor=chosen"]);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some("secret-key".into()),
        api_url: Some(url),
    })
    .unwrap();
    let mut it = client.iter_sandboxes(opts(Some("secret-cursor"), None));
    let error = it.next().await.unwrap_err();
    assert_eq!(error, Error::Transport);
    assert!(!format!("{error:?} {error}").contains("secret"));
    assert_eq!(id(&mut it).await, None);
}

#[tokio::test]
async fn independent_interleaved_iterators() {
    let server = Server::new(vec![
        Reply::Json(page(&["a1", "a2"], json!("B"))),
        Reply::Json(page(&["b1", "b2"], json!(""))),
        Reply::Json(page(&["a3"], json!("A"))),
    ])
    .await;
    let client = server.client();
    let mut a = client.iter_sandboxes(opts(Some("A"), None));
    let mut b = client.iter_sandboxes(opts(Some("B"), None));
    drop(client);
    assert_eq!(id(&mut a).await.as_deref(), Some("a1"));
    assert_eq!(id(&mut b).await.as_deref(), Some("b1"));
    assert_eq!(id(&mut a).await.as_deref(), Some("a2"));
    assert_eq!(id(&mut b).await.as_deref(), Some("b2"));
    assert_eq!(id(&mut b).await, None);
    assert_eq!(id(&mut a).await.as_deref(), Some("a3"));
    assert_eq!(a.next().await.unwrap_err(), Error::PaginationCycle);
    assert_eq!(id(&mut a).await, None);
    assert_eq!(id(&mut b).await, None);
    server.assert_targets(&["?cursor=A", "?cursor=B", "?cursor=B"]);
}

#[tokio::test]
async fn cancel_pending_request_retries_same_cursor() {
    let mut server =
        Server::new(vec![Reply::Hold, Reply::Json(page(&["only"], Value::Null))]).await;
    let mut it = server
        .client()
        .iter_sandboxes(opts(Some("retry-me"), Some(200)));
    {
        let future = it.next();
        tokio::pin!(future);
        tokio::select! {
            result = &mut future => panic!("unexpected completion: {result:?}"),
            notification = server.notified.recv() => assert!(notification.is_some()),
        }
    }
    assert_eq!(id(&mut it).await.as_deref(), Some("only"));
    assert_eq!(id(&mut it).await, None);
    server.assert_targets(&["?cursor=retry-me&limit=200", "?cursor=retry-me&limit=200"]);
}
