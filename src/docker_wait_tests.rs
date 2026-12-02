use super::*;
use crate::DockerOwner;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const TOKEN: &str = "bearer-private-sentinel";
const SECRET: &str = "response-private-sentinel";

async fn make_listener() -> (TcpListener, PreparedToolbox) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = PreparedToolbox {
        endpoint: format!(
            "http://{}/endpoint-private-sentinel",
            listener.local_addr().unwrap()
        ),
        token: TOKEN.into(),
        expires_at: "expiry".into(),
    };
    (listener, toolbox)
}
async fn accept(listener: &TcpListener) -> (TcpStream, String) {
    let (mut socket, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
    let mut bytes = Vec::new();
    loop {
        let mut buf = [0; 4096];
        let n = timeout(WATCH, socket.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        bytes.extend_from_slice(&buf[..n]);
        if bytes.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    (socket, String::from_utf8(bytes).unwrap())
}
fn query(request: &str) -> u64 {
    let line = request.lines().next().unwrap();
    let suffix = line
        .strip_prefix("GET /endpoint-private-sentinel/docker/status?waitMs=")
        .unwrap();
    let digits = suffix.strip_suffix(" HTTP/1.1").unwrap();
    let n: u64 = digits.parse().unwrap();
    assert!((1..=1000).contains(&n));
    n
}
fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}
async fn respond(socket: &mut TcpStream, body: &[u8]) {
    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
    socket.write_all(body).await.unwrap();
}
fn status(state: &str) -> Vec<u8> {
    format!(r#"{{"owner":"daemon","state":"{state}","processId":"pid-private-sentinel","reason":"{SECRET}"}}"#).into_bytes()
}
fn assert_private(error: &DockerWaitError, endpoint: &str) {
    for text in [format!("{error:?}"), error.to_string()] {
        for private in [
            TOKEN,
            SECRET,
            endpoint,
            "pid-private-sentinel",
            "future-private-state",
            "body-private-sentinel",
        ] {
            assert!(!text.contains(private), "leaked {private}");
        }
    }
}

#[test]
fn query_rounding_and_cap() {
    assert_eq!(wait_ms(Duration::from_nanos(1)), 1);
    assert_eq!(wait_ms(Duration::from_millis(1)), 1);
    assert_eq!(
        wait_ms(Duration::from_millis(1) + Duration::from_nanos(1)),
        2
    );
    assert_eq!(wait_ms(Duration::from_secs(86_400)), 1000);
}

#[tokio::test]
async fn preflight_and_wire() {
    let (listener, toolbox) = make_listener().await;
    for duration in [
        Duration::ZERO,
        Duration::from_nanos(1),
        Duration::from_micros(999),
        Duration::from_secs(86_400) + Duration::from_nanos(1),
    ] {
        let error = toolbox.wait_docker_ready(duration).await.unwrap_err();
        assert_eq!(error.kind(), DockerWaitErrorKind::InvalidTimeout);
        assert!(error.last_status().is_none() && error.request_error().is_none());
    }
    assert!(timeout(Duration::from_millis(80), listener.accept())
        .await
        .is_err());
    let task = tokio::spawn(async move {
        let (mut socket, req) = accept(&listener).await;
        assert_eq!(query(&req), 1000);
        assert_eq!(
            header(&req, "authorization"),
            Some("Bearer bearer-private-sentinel")
        );
        assert_eq!(header(&req, "accept"), Some("application/json"));
        assert_eq!(header(&req, "accept-encoding"), Some("identity"));
        assert_eq!(header(&req, "x-daytona-source"), Some("sdk-rust"));
        assert_eq!(
            header(&req, "x-daytona-sdk-version"),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            header(&req, "user-agent"),
            Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
        );
        assert!(!req.contains("platform-private-sentinel"));
        respond(&mut socket, &status("ready")).await;
        assert!(timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err());
    });
    let result = timeout(
        WATCH,
        toolbox.wait_docker_ready(Duration::from_secs(86_400)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.owner(), DockerOwner::Daemon);
    assert_eq!(result.state(), DockerState::Ready);
    assert_eq!(result.expose_raw_owner(), "daemon");
    assert_eq!(result.expose_raw_state(), "ready");
    assert_eq!(result.expose_process_id(), Some("pid-private-sentinel"));
    assert_eq!(result.expose_reason(), Some(SECRET));
    assert!(!format!("{result:?}").contains(SECRET));
    timeout(WATCH, task).await.unwrap().unwrap();
    let (listener, toolbox) = make_listener().await;
    let result = toolbox.wait_docker_ready(Duration::from_millis(1)).await;
    assert_ne!(
        result.unwrap_err().kind(),
        DockerWaitErrorKind::InvalidTimeout
    );
    drop(listener);
}

#[tokio::test]
async fn terminal_states_are_complete_and_redacted() {
    for state in [
        "not_present",
        "disabled",
        "unmanaged",
        "failed",
        "unsupported",
    ] {
        let (listener, toolbox) = make_listener().await;
        let task = tokio::spawn(async move {
            let (mut socket, req) = accept(&listener).await;
            query(&req);
            respond(&mut socket, &status(state)).await;
            assert!(timeout(Duration::from_millis(80), listener.accept())
                .await
                .is_err());
        });
        let error = toolbox
            .wait_docker_ready(Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), DockerWaitErrorKind::NotReady);
        let last = error.last_status().unwrap();
        assert_eq!(last.expose_raw_state(), state);
        assert_eq!(last.expose_reason(), Some(SECRET));
        assert_eq!(last.expose_process_id(), Some("pid-private-sentinel"));
        assert!(error.request_error().is_none());
        assert_private(&error, &toolbox.endpoint);
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn polling_observes_start_spacing_and_remaining_budget() {
    POLL_START_OBSERVER.with(|slot| assert!(slot.borrow_mut().replace(Vec::new()).is_none()));
    let (listener, toolbox) = make_listener().await;
    let task = tokio::spawn(async move {
        let mut observations = Vec::new();
        for state in ["starting", "deferred", "future-private-state", "ready"] {
            let (mut socket, req) = accept(&listener).await;
            observations.push((Instant::now(), query(&req)));
            respond(&mut socket, &status(state)).await;
        }
        observations
    });
    let result = timeout(
        WATCH,
        toolbox.wait_docker_ready(Duration::from_millis(1900)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.state(), DockerState::Ready);
    let observations = timeout(WATCH, task).await.unwrap().unwrap();
    let starts = POLL_START_OBSERVER.with(|slot| slot.borrow_mut().take().unwrap());
    assert_eq!(starts.len(), 4);
    for pair in starts.windows(2) {
        assert!(pair[1].duration_since(pair[0]) >= Duration::from_millis(500));
    }
    assert_eq!(observations[0].1, 1000);
    assert!(observations[3].1 < 600);
}

#[tokio::test]
async fn slow_poll_does_not_add_completion_spacing() {
    let (listener, toolbox) = make_listener().await;
    let task = tokio::spawn(async move {
        let (mut socket, req) = accept(&listener).await;
        query(&req);
        tokio::time::sleep(Duration::from_millis(700)).await;
        let release = Instant::now();
        respond(&mut socket, &status("starting")).await;
        let (mut socket, req) = accept(&listener).await;
        let elapsed = release.elapsed();
        query(&req);
        respond(&mut socket, &status("ready")).await;
        elapsed
    });
    toolbox
        .wait_docker_ready(Duration::from_secs(3))
        .await
        .unwrap();
    assert!(timeout(WATCH, task).await.unwrap().unwrap() < Duration::from_millis(400));
}

#[tokio::test]
async fn deadline_holds_and_control_releases() {
    for control in [false, true] {
        let (listener, toolbox) = make_listener().await;
        let (seen, observed) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut socket, req) = accept(&listener).await;
            query(&req);
            seen.send(()).unwrap();
            if control {
                timeout(WATCH, released).await.unwrap().unwrap();
                respond(&mut socket, &status("ready")).await;
            } else {
                let mut byte = [0; 1];
                let result = timeout(WATCH, socket.read(&mut byte)).await.unwrap();
                assert!(matches!(result, Ok(0) | Err(_)));
                drop(released);
            }
        });
        let waiter = tokio::spawn(async move {
            toolbox
                .wait_docker_ready(if control {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(250)
                })
                .await
        });
        timeout(WATCH, observed).await.unwrap().unwrap();
        if control {
            release.send(()).unwrap();
        }
        let result = timeout(WATCH, waiter).await.unwrap().unwrap();
        if control {
            assert_eq!(result.unwrap().state(), DockerState::Ready);
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), DockerWaitErrorKind::WaitTimeout);
            assert!(error.last_status().is_none());
        }
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn timeout_retains_previous_status() {
    let (listener, toolbox) = make_listener().await;
    let task = tokio::spawn(async move {
        let (mut socket, _) = accept(&listener).await;
        respond(&mut socket, &status("future-private-state")).await;
        let (mut socket, req) = accept(&listener).await;
        assert!(query(&req) < 600);
        let mut b = [0];
        assert!(matches!(
            timeout(WATCH, socket.read(&mut b)).await.unwrap(),
            Ok(0) | Err(_)
        ));
        assert!(timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err());
    });
    let error = toolbox
        .wait_docker_ready(Duration::from_millis(850))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), DockerWaitErrorKind::WaitTimeout);
    assert_eq!(
        error.last_status().unwrap().expose_raw_state(),
        "future-private-state"
    );
    assert_private(&error, &toolbox.endpoint);
    timeout(WATCH, task).await.unwrap().unwrap();
}

#[tokio::test]
async fn status_first_and_transport_failure() {
    for code in [404, 503] {
        let (listener, toolbox) = make_listener().await;
        let task = tokio::spawn(async move {
            let (mut socket, _) = accept(&listener).await;
            socket.write_all(format!("HTTP/1.1 {code} Error\r\nContent-Type: invalid\r\nContent-Encoding: gzip\r\nContent-Length: 9999\r\n\r\nbody-private-sentinel").as_bytes()).await.unwrap();
            let mut b = [0];
            assert!(matches!(
                timeout(WATCH, socket.read(&mut b)).await.unwrap(),
                Ok(0) | Err(_)
            ));
        });
        let error = timeout(WATCH, toolbox.wait_docker_ready(Duration::from_secs(2)))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), DockerWaitErrorKind::Request);
        assert!(
            matches!(error.request_error(), Some(Error::HttpStatus { status }) if *status == code)
        );
        assert_private(&error, &toolbox.endpoint);
        timeout(WATCH, task).await.unwrap().unwrap();
    }
    let (listener, toolbox) = make_listener().await;
    drop(listener);
    let error = toolbox
        .wait_docker_ready(Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), DockerWaitErrorKind::Request);
    assert!(error.request_error().is_some());
    assert_private(&error, &toolbox.endpoint);
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_preheader_and_sleep() {
    for sleep_phase in [false, true] {
        let (listener, toolbox) = make_listener().await;
        let (seen, observed) = oneshot::channel();
        let (sleep_seen, sleep_observed) = oneshot::channel();
        if sleep_phase {
            POLL_SLEEP_OBSERVER
                .with(|slot| assert!(slot.borrow_mut().replace(sleep_seen).is_none()));
        }
        let task = tokio::spawn(async move {
            let (mut socket, _) = accept(&listener).await;
            if sleep_phase {
                respond(&mut socket, &status("starting")).await;
            }
            seen.send(()).unwrap();
            if !sleep_phase {
                let mut b = [0];
                assert!(matches!(
                    timeout(WATCH, socket.read(&mut b)).await.unwrap(),
                    Ok(0) | Err(_)
                ));
            }
            assert!(timeout(Duration::from_millis(750), listener.accept())
                .await
                .is_err());
        });
        let waiter =
            tokio::spawn(async move { toolbox.wait_docker_ready(Duration::from_secs(3)).await });
        timeout(WATCH, observed).await.unwrap().unwrap();
        if sleep_phase {
            timeout(WATCH, sleep_observed).await.unwrap().unwrap();
        }
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn integrated_strict_shape_and_headers() {
    let cases: &[(&str, &[u8])] = &[
        (
            "Content-Type: application/json\r\n",
            br#"{"state":"ready"}"#,
        ),
        (
            "Content-Type: application/json\r\n",
            br#"{"owner":1,"state":"ready"}"#,
        ),
        (
            "Content-Type: application/json\r\n",
            br#"{"owner":"daemon","state":"ready","reason":1}"#,
        ),
        (
            "Content-Type: application/json\r\n",
            br#"{"owner":"daemon","state":"ready","extra":{"a":1,"a":2}}"#,
        ),
        (
            "Content-Type: text/plain\r\n",
            br#"{"owner":"daemon","state":"ready"}"#,
        ),
        (
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            br#"{"owner":"daemon","state":"ready"}"#,
        ),
    ];
    for &(headers, body) in cases {
        let (listener, toolbox) = make_listener().await;
        let task = tokio::spawn(async move {
            let (mut socket, _) = accept(&listener).await;
            socket.write_all(format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            socket.write_all(body).await.unwrap();
        });
        let error = toolbox
            .wait_docker_ready(Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), DockerWaitErrorKind::Request);
        assert!(matches!(
            error.request_error(),
            Some(Error::InvalidResponse)
        ));
        assert_private(&error, &toolbox.endpoint);
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn streamed_limits_are_inclusive() {
    for length in [65_536, 65_537] {
        let (listener, toolbox) = make_listener().await;
        let (seen, observed) = oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(seen).is_none()));
        let (release, released) = oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut socket, _) = accept(&listener).await;
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n").await.unwrap();
            let first = status("ready");
            socket.write_all(&first).await.unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            socket
                .write_all(&vec![b' '; length - first.len()])
                .await
                .unwrap();
            socket.shutdown().await.unwrap();
        });
        let operation =
            tokio::spawn(async move { toolbox.wait_docker_ready(Duration::from_secs(3)).await });
        timeout(WATCH, observed).await.unwrap().unwrap();
        release.send(()).unwrap();
        let result = timeout(WATCH, operation).await.unwrap().unwrap();
        if length == 65_536 {
            assert_eq!(result.unwrap().state(), DockerState::Ready);
        } else {
            assert!(matches!(
                result.unwrap_err().request_error(),
                Some(Error::ResponseTooLarge)
            ));
        }
        timeout(WATCH, task).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn cancel_observed_body() {
    let (listener, toolbox) = make_listener().await;
    let (seen, observed) = oneshot::channel();
    crate::resource_json::RESOURCE_CHUNK_OBSERVER
        .with(|slot| assert!(slot.borrow_mut().replace(seen).is_none()));
    let task = tokio::spawn(async move {
        let (mut socket, _) = accept(&listener).await;
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"owner\":").await.unwrap();
        let mut b = [0];
        assert!(matches!(
            timeout(WATCH, socket.read(&mut b)).await.unwrap(),
            Ok(0) | Err(_)
        ));
        assert!(timeout(Duration::from_millis(750), listener.accept())
            .await
            .is_err());
    });
    let waiter =
        tokio::spawn(async move { toolbox.wait_docker_ready(Duration::from_secs(3)).await });
    timeout(WATCH, observed).await.unwrap().unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    timeout(WATCH, task).await.unwrap().unwrap();
}

#[tokio::test]
async fn request_error_retains_previous_completed_status() {
    let (listener, toolbox) = make_listener().await;
    let task = tokio::spawn(async move {
        let (mut socket, _) = accept(&listener).await;
        respond(&mut socket, &status("future-private-state")).await;
        let (mut socket, _) = accept(&listener).await;
        respond(&mut socket, br#"{"owner":"daemon","state":7}"#).await;
    });
    let error = toolbox
        .wait_docker_ready(Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), DockerWaitErrorKind::Request);
    assert!(matches!(
        error.request_error(),
        Some(Error::InvalidResponse)
    ));
    assert_eq!(
        error.last_status().unwrap().expose_raw_state(),
        "future-private-state"
    );
    assert_private(&error, &toolbox.endpoint);
    timeout(WATCH, task).await.unwrap().unwrap();
}

#[test]
fn deadline_precedence_at_projection_boundary() {
    let deadline = Instant::now() + Duration::from_secs(1);
    for wire in [status("ready"), status("failed"), b"not json".to_vec()] {
        let prior = project(JsonParser::parse(&status("future-private-state")).unwrap()).unwrap();
        let result = JsonParser::parse(&wire).and_then(project);
        let error = completed_projection(deadline, deadline, Some(prior), result).unwrap_err();
        assert_eq!(error.kind(), DockerWaitErrorKind::WaitTimeout);
        assert_eq!(
            error.last_status().unwrap().expose_raw_state(),
            "future-private-state"
        );
        assert!(error.request_error().is_none());
    }
    let prior = project(JsonParser::parse(&status("starting")).unwrap()).unwrap();
    let error =
        completed_projection(deadline, deadline, Some(prior), Err(Error::Timeout)).unwrap_err();
    assert_eq!(error.kind(), DockerWaitErrorKind::WaitTimeout);
    assert_eq!(error.last_status().unwrap().state(), DockerState::Starting);
    let error = completed_projection(
        deadline - Duration::from_nanos(1),
        deadline,
        None,
        Err(Error::Timeout),
    )
    .unwrap_err();
    assert_eq!(error.kind(), DockerWaitErrorKind::Request);
    assert!(matches!(error.request_error(), Some(Error::Timeout)));
}
