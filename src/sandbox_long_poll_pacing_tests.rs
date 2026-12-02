use super::*;
use crate::DaytonaConfig;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::{timeout, Instant},
};

const WATCHDOG: Duration = Duration::from_secs(8);
const QUIET: Duration = Duration::from_millis(350);

fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some("synthetic-pacing-key".into()),
        api_url: Some(url.into()),
    }
}

fn options(total: Duration, interval: Duration) -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout: total,
        poll_interval: interval,
    }
}

fn reply(state: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&json!({"id":"id", "name":"n", "status":state, "class":"c", "region_id":"", "cpu":1, "cores_max":2, "memory_mib":3, "disk_mib":4, "port_map":[]})).unwrap();
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(&body);
    response
}

async fn bind() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn accept(listener: &TcpListener) -> (TcpStream, Instant) {
    let (stream, _) = timeout(WATCHDOG, listener.accept())
        .await
        .expect("accept watchdog")
        .unwrap();
    (stream, Instant::now())
}

async fn request(stream: &mut TcpStream) {
    timeout(WATCHDOG, async {
        let mut bytes = Vec::new();
        let mut buffer = [0; 1024];
        loop {
            let count = stream.read(&mut buffer).await.unwrap();
            assert!(count > 0);
            bytes.extend_from_slice(&buffer[..count]);
            if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                assert!(bytes.starts_with(b"GET /sandboxes/id?"));
                assert!(bytes.ends_with(b"\r\n\r\n"));
                break;
            }
        }
    })
    .await
    .expect("request watchdog");
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected local request"
    );
}

async fn join<T>(task: tokio::task::JoinHandle<T>) -> T {
    timeout(WATCHDOG, task)
        .await
        .expect("task watchdog")
        .unwrap()
}

#[tokio::test]
async fn early_response_waits_until_launch_floor() {
    let (listener, url) = bind().await;
    let (times_tx, times_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut first, first_at) = accept(&listener).await;
        request(&mut first).await;
        first.write_all(&reply("queued")).await.unwrap();
        let (mut second, second_at) = accept(&listener).await;
        request(&mut second).await;
        times_tx.send((first_at, second_at)).unwrap();
        second.write_all(&reply("running")).await.unwrap();
        quiet(&listener).await;
    });
    let mut client = DaytonaClient::new(config(&url)).unwrap();
    let (sleep_tx, mut sleep_rx) = mpsc::unbounded_channel();
    client.wait_sleep_observer = Some(sleep_tx);
    let task = tokio::spawn(async move {
        client
            .wait_sandbox_long_poll(
                "id",
                SandboxWaitTarget::Started,
                options(Duration::from_secs(5), Duration::from_millis(600)),
            )
            .await
    });
    let sleep_at = timeout(WATCHDOG, sleep_rx.recv()).await.unwrap().unwrap();
    let (first_at, second_at) = timeout(WATCHDOG, times_rx).await.unwrap().unwrap();
    // The launch precedes accept; allow a small scheduling margin for that gap.
    assert!(second_at.duration_since(first_at) >= Duration::from_millis(550));
    assert!(second_at > sleep_at);
    assert_eq!(join(task).await.unwrap().state, SandboxState::Started);
    join(server).await;
}

#[tokio::test]
async fn body_longer_than_floor_does_not_add_completion_interval_or_overlap() {
    let (listener, url) = bind().await;
    let (release_tx, release_rx) = oneshot::channel();
    let (second_tx, second_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut first, _) = accept(&listener).await;
        request(&mut first).await;
        let response = reply("queued");
        first
            .write_all(&response[..response.len() - 1])
            .await
            .unwrap();
        tokio::select! {
            result = listener.accept() => panic!("overlapping request: {}", result.is_ok()),
            result = timeout(WATCHDOG, release_rx) => result.unwrap().unwrap(),
        }
        first
            .write_all(&response[response.len() - 1..])
            .await
            .unwrap();
        let released_at = Instant::now();
        let (mut second, second_at) = accept(&listener).await;
        request(&mut second).await;
        second_tx.send((released_at, second_at)).unwrap();
        second.write_all(&reply("running")).await.unwrap();
        quiet(&listener).await;
    });
    let mut client = DaytonaClient::new(config(&url)).unwrap();
    let (body_tx, mut body_rx) = mpsc::unbounded_channel();
    let (sleep_tx, mut sleep_rx) = mpsc::unbounded_channel();
    client.test_body_chunk_observer = Some(body_tx);
    client.wait_sleep_observer = Some(sleep_tx);
    let task = tokio::spawn(async move {
        client
            .wait_sandbox_long_poll(
                "id",
                SandboxWaitTarget::Started,
                options(Duration::from_secs(7), Duration::from_millis(1200)),
            )
            .await
    });
    timeout(WATCHDOG, body_rx.recv()).await.unwrap().unwrap();
    assert!(timeout(Duration::from_millis(1500), sleep_rx.recv())
        .await
        .is_err());
    release_tx.send(()).unwrap();
    let (released_at, second_at) = timeout(WATCHDOG, second_rx).await.unwrap().unwrap();
    assert!(second_at.duration_since(released_at) < Duration::from_millis(900));
    assert_eq!(join(task).await.unwrap().state, SandboxState::Started);
    assert!(
        sleep_rx.try_recv().is_err(),
        "no sleep is needed after a long response"
    );
    join(server).await;
}

#[tokio::test]
async fn deadline_caps_observed_sleep_without_final_probe() {
    let (listener, url) = bind().await;
    let (finished_tx, finished_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = accept(&listener).await;
        request(&mut stream).await;
        stream.write_all(&reply("queued")).await.unwrap();
        tokio::select! {
            result = listener.accept() => panic!("unexpected probe: {}", result.is_ok()),
            result = timeout(WATCHDOG, finished_rx) => result.unwrap().unwrap(),
        }
        quiet(&listener).await;
    });
    let mut client = DaytonaClient::new(config(&url)).unwrap();
    let (sleep_tx, mut sleep_rx) = mpsc::unbounded_channel();
    client.wait_sleep_observer = Some(sleep_tx);
    let task = tokio::spawn(async move {
        client
            .wait_sandbox_long_poll(
                "id",
                SandboxWaitTarget::Started,
                options(Duration::from_millis(500), Duration::from_secs(3)),
            )
            .await
    });
    timeout(WATCHDOG, sleep_rx.recv()).await.unwrap().unwrap();
    assert_eq!(join(task).await.unwrap_err(), Error::WaitTimeout);
    finished_tx.send(()).unwrap();
    join(server).await;
}

#[tokio::test]
async fn cancellation_after_observed_body_or_sleep_stops_local_reads() {
    for cancel_in_sleep in [false, true] {
        let (listener, url) = bind().await;
        let (cancelled_tx, cancelled_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = accept(&listener).await;
            request(&mut stream).await;
            if cancel_in_sleep {
                stream.write_all(&reply("queued")).await.unwrap();
            } else {
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{").await.unwrap();
            }
            tokio::select! {
                result = listener.accept() => panic!("unexpected request before cancellation: {}", result.is_ok()),
                result = timeout(WATCHDOG, cancelled_rx) => result.unwrap().unwrap(),
            }
            quiet(&listener).await;
        });
        let mut client = DaytonaClient::new(config(&url)).unwrap();
        let (body_tx, mut body_rx) = mpsc::unbounded_channel();
        let (sleep_tx, mut sleep_rx) = mpsc::unbounded_channel();
        client.test_body_chunk_observer = Some(body_tx);
        client.wait_sleep_observer = Some(sleep_tx);
        let task = tokio::spawn(async move {
            client
                .wait_sandbox_long_poll(
                    "id",
                    SandboxWaitTarget::Started,
                    options(Duration::from_secs(6), Duration::from_millis(200)),
                )
                .await
        });
        timeout(WATCHDOG, body_rx.recv()).await.unwrap().unwrap();
        if cancel_in_sleep {
            timeout(WATCHDOG, sleep_rx.recv()).await.unwrap().unwrap();
        }
        task.abort();
        assert!(timeout(WATCHDOG, task)
            .await
            .unwrap()
            .unwrap_err()
            .is_cancelled());
        cancelled_tx.send(()).unwrap();
        join(server).await;
    }
}

#[tokio::test]
async fn errors_never_trigger_retry_or_extra_read() {
    let cases: [(Vec<u8>, Error); 4] = [
        (b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(), Error::HttpStatus { status: 404 }),
        (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{".to_vec(), Error::InvalidResponse),
        (reply("failed"), Error::SandboxTerminalState { state: SandboxState::Error }),
        (b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(), Error::HttpStatus { status: 503 }),
    ];
    for (response, expected) in cases {
        let (listener, url) = bind().await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = accept(&listener).await;
            request(&mut stream).await;
            stream.write_all(&response).await.unwrap();
            quiet(&listener).await;
        });
        let client = DaytonaClient::new(config(&url)).unwrap();
        let result = timeout(
            WATCHDOG,
            client.wait_sandbox_long_poll(
                "id",
                SandboxWaitTarget::Started,
                options(Duration::from_secs(5), Duration::from_millis(200)),
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err(), expected);
        join(server).await;
    }
}
