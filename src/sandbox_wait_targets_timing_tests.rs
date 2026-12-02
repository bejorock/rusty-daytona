use super::*;
use crate::{DaytonaConfig, MAX_BODY};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::{timeout, Instant},
};

fn config(url: &str) -> DaytonaConfig {
    DaytonaConfig {
        api_key: Some("timing-key-secret".into()),
        api_url: Some(url.into()),
    }
}

fn options(timeout: Duration, interval: Duration) -> WaitSandboxOptions {
    WaitSandboxOptions {
        timeout,
        poll_interval: interval,
    }
}

fn reply(status: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&json!({"id":"id", "name":"n", "status":status, "class":"c", "region_id":"", "cpu":1, "cores_max":2, "memory_mib":3, "disk_mib":4, "port_map":[]})).unwrap();
    let mut result = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    result.extend_from_slice(&body);
    result
}

async fn bind() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn request(socket: &mut TcpStream) {
    let mut bytes = Vec::new();
    let mut buffer = [0; 1024];
    loop {
        let n = socket.read(&mut buffer).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buffer[..n]);
        if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
            assert!(bytes.starts_with(b"GET /sandboxes/id HTTP/1.1\r\n"));
            assert!(bytes.ends_with(b"\r\n\r\n"));
            return;
        }
    }
}

async fn no_more_requests(listener: &TcpListener) {
    assert!(timeout(Duration::from_millis(350), listener.accept())
        .await
        .is_err());
}

// Exercise the same deadline wrapper used around a whole GET/parse by the waiter.
// advance inside the wrapped future makes ties deterministic without relying on
// a paused runtime auto-advancing while loopback I/O is in flight.
#[tokio::test(start_paused = true)]
async fn deadline_priority_for_success_terminal_http_and_parse_results() {
    for outcome in [
        Ok(()),
        Err(Error::SandboxTerminalState {
            state: SandboxState::Error,
        }),
        Err(Error::HttpStatus { status: 404 }),
        Err(Error::InvalidResponse),
    ] {
        for elapsed in [
            Duration::from_millis(999),
            Duration::from_secs(1),
            Duration::from_millis(1001),
        ] {
            let deadline = Instant::now() + Duration::from_secs(1);
            let expected = if elapsed < Duration::from_secs(1) {
                outcome.clone()
            } else {
                Err(Error::WaitTimeout)
            };
            let actual = before_deadline(deadline, async {
                tokio::time::advance(elapsed).await;
                outcome.clone()
            })
            .await
            .and_then(|result| result);
            assert_eq!(actual, expected);
        }
    }
}

#[tokio::test]
async fn completion_spacing_begins_after_observed_final_body_byte() {
    let (listener, url) = bind().await;
    let (release_tx, release_rx) = oneshot::channel();
    let (final_tx, final_rx) = oneshot::channel();
    let (second_tx, second_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        request(&mut first).await;
        let response = reply("queued");
        first
            .write_all(&response[..response.len() - 1])
            .await
            .unwrap();
        tokio::select! {
            result = listener.accept() => panic!("overlapping request: {}", result.is_ok()),
            result = release_rx => result.unwrap(),
        }
        first
            .write_all(&response[response.len() - 1..])
            .await
            .unwrap();
        final_tx.send(()).unwrap();
        let (mut second, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        second_tx.send(Instant::now()).unwrap();
        request(&mut second).await;
        second.write_all(&reply("running")).await.unwrap();
        no_more_requests(&listener).await;
    });
    let mut client = DaytonaClient::new(config(&url)).unwrap();
    let (body_tx, mut body_rx) = mpsc::unbounded_channel();
    let (sleep_tx, mut sleep_rx) = mpsc::unbounded_channel();
    client.test_body_chunk_observer = Some(body_tx);
    client.wait_sleep_observer = Some(sleep_tx);
    let task = tokio::spawn(async move {
        client
            .wait_sandbox_until(
                "id",
                &[SandboxWaitTarget::Started],
                options(Duration::from_secs(10), Duration::from_millis(400)),
            )
            .await
    });
    timeout(Duration::from_secs(5), body_rx.recv())
        .await
        .unwrap()
        .unwrap();
    // More than one full interval while the first body is incomplete: no
    // sleep entry, and the server has not yet been permitted to finish it.
    assert!(timeout(Duration::from_millis(550), sleep_rx.recv())
        .await
        .is_err());
    release_tx.send(()).unwrap();
    final_rx.await.unwrap();
    timeout(Duration::from_secs(5), body_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let sleep_entered = timeout(Duration::from_secs(5), sleep_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let second_at = timeout(Duration::from_secs(5), second_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(second_at.duration_since(sleep_entered) >= Duration::from_millis(400));
    let detail = task.await.unwrap().unwrap();
    assert_eq!(detail.state, SandboxState::Started);
    server.await.unwrap();
}

#[tokio::test]
async fn timeout_in_sleep_never_sends_final_probe() {
    let (listener, url) = bind().await;
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        socket.write_all(&reply("queued")).await.unwrap();
        tokio::select! {
            result = listener.accept() => panic!("unexpected request: {}", result.is_ok()),
            result = release_rx => result.unwrap(),
        }
        no_more_requests(&listener).await;
    });
    let mut client = DaytonaClient::new(config(&url)).unwrap();
    let (sleep_tx, mut sleep_rx) = mpsc::unbounded_channel();
    client.wait_sleep_observer = Some(sleep_tx);
    let task = tokio::spawn(async move {
        client
            .wait_sandbox_until(
                "id",
                &[SandboxWaitTarget::Started],
                options(Duration::from_millis(500), Duration::from_secs(3)),
            )
            .await
    });
    timeout(Duration::from_secs(5), sleep_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(task.await.unwrap().unwrap_err(), Error::WaitTimeout);
    release_tx.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn abort_after_consumed_body_or_sleep_prevents_later_requests() {
    for in_sleep in [false, true] {
        let (listener, url) = bind().await;
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            request(&mut socket).await;
            if in_sleep {
                socket.write_all(&reply("queued")).await.unwrap();
            } else {
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").await.unwrap();
            }
            release_rx.await.unwrap();
            no_more_requests(&listener).await;
        });
        let mut client = DaytonaClient::new(config(&url)).unwrap();
        let (body_tx, mut body_rx) = mpsc::unbounded_channel();
        let (sleep_tx, mut sleep_rx) = mpsc::unbounded_channel();
        client.test_body_chunk_observer = Some(body_tx);
        client.wait_sleep_observer = Some(sleep_tx);
        let task = tokio::spawn(async move {
            client
                .wait_sandbox_until(
                    "id",
                    &[SandboxWaitTarget::Started],
                    options(Duration::from_secs(10), Duration::from_millis(200)),
                )
                .await
        });
        timeout(Duration::from_secs(5), body_rx.recv())
            .await
            .unwrap()
            .unwrap();
        if in_sleep {
            timeout(Duration::from_secs(5), sleep_rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        release_tx.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn held_malformed_body_and_transport_timeout_have_distinct_deadlines() {
    for request_is_shorter in [false, true] {
        let (listener, url) = bind().await;
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            request(&mut socket).await;
            // A complete body would be malformed; withhold its last byte.
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{").await.unwrap();
            release_rx.await.unwrap();
            no_more_requests(&listener).await;
        });
        let network = if request_is_shorter {
            Duration::from_millis(500)
        } else {
            Duration::from_secs(5)
        };
        let overall = if request_is_shorter {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(500)
        };
        let mut client = DaytonaClient::build(config(&url), network, MAX_BODY).unwrap();
        let (body_tx, mut body_rx) = mpsc::unbounded_channel();
        client.test_body_chunk_observer = Some(body_tx);
        let task = tokio::spawn(async move {
            client
                .wait_sandbox_until(
                    "id",
                    &[SandboxWaitTarget::Started],
                    options(overall, Duration::from_millis(200)),
                )
                .await
        });
        timeout(Duration::from_secs(5), body_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let error = task.await.unwrap().unwrap_err();
        assert_eq!(
            error,
            if request_is_shorter {
                Error::Timeout
            } else {
                Error::WaitTimeout
            }
        );
        for text in [format!("{error:?}"), error.to_string()] {
            assert!(!text.contains("timing-key-secret"));
            assert!(!text.contains(&url));
        }
        release_tx.send(()).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test]
async fn delayed_completed_malformed_body_propagates_before_deadline() {
    let (listener, url) = bind().await;
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        request(&mut socket).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{",
            )
            .await
            .unwrap();
        tokio::select! {
            result = listener.accept() => panic!("overlapping request: {}", result.is_ok()),
            result = release_rx => result.unwrap(),
        }
        socket.write_all(b"!").await.unwrap();
        no_more_requests(&listener).await;
    });
    let mut client = DaytonaClient::new(config(&url)).unwrap();
    let (body_tx, mut body_rx) = mpsc::unbounded_channel();
    client.test_body_chunk_observer = Some(body_tx);
    let task = tokio::spawn(async move {
        client
            .wait_sandbox_until(
                "id",
                &[SandboxWaitTarget::Started],
                options(Duration::from_secs(10), Duration::from_millis(200)),
            )
            .await
    });
    timeout(Duration::from_secs(5), body_rx.recv())
        .await
        .unwrap()
        .unwrap();
    release_tx.send(()).unwrap();
    assert_eq!(task.await.unwrap().unwrap_err(), Error::InvalidResponse);
    server.await.unwrap();
}
