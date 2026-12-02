use crate::{
    Error, ExecuteProcessOptions, PreparedToolbox, ProcessCommand, ProcessExecutionPhase,
    ShellSessionCommandOptions, ShellSessionKeepLogs,
};
use serde_json::{json, Value};
use std::{
    future::Future,
    io::ErrorKind,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const SESSION: &str = "session-secret /?☃";
const TOKEN: &str = "toolbox-secret-marker";
const COMMAND: &str = "command-secret-marker";
const NAME: &str = "name-secret-marker";
const WATCHDOG: Duration = Duration::from_secs(5);

fn prepared(endpoint: String) -> PreparedToolbox {
    PreparedToolbox {
        endpoint,
        token: TOKEN.into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}

fn no_io_fixture() -> (std::net::TcpListener, PreparedToolbox) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let toolbox = prepared(format!("http://{}/prefix", listener.local_addr().unwrap()));
    (listener, toolbox)
}

fn assert_no_connection(listener: &std::net::TcpListener) {
    match listener.accept() {
        Err(e) if e.kind() == ErrorKind::WouldBlock => (),
        Err(e) => panic!("listener failed: {e}"),
        Ok(_) => panic!("unexpected connection"),
    }
}

fn assert_preflight(
    toolbox: &PreparedToolbox,
    command: &str,
    command_options: ShellSessionCommandOptions<'_>,
    options: ExecuteProcessOptions,
    expected: Error,
) {
    let session = toolbox.connect_shell_session(SESSION).unwrap();
    let mut future = Box::pin(session.run(command, command_options, options));
    let error = match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(Err(e)) => e,
        _ => panic!("expected a first-poll preflight rejection"),
    };
    assert_eq!(error.phase(), ProcessExecutionPhase::Preflight);
    assert_eq!(error.error(), &expected);
    assert!(error.process_id().is_none());
    assert!(error.status().is_none());
    let rendered = format!("{error:?} {error} {:?}", std::error::Error::source(&error));
    for secret in [SESSION, TOKEN, COMMAND, NAME, "cursor-secret-marker"] {
        assert!(!rendered.contains(secret));
    }
}

async fn request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0, "request closed early");
        data.extend_from_slice(&buf[..n]);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..end]).unwrap();
            let len: usize = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse().unwrap())
                })
                .unwrap();
            if data.len() >= end + 4 + len {
                return data;
            }
        }
    }
}

fn body(request: &[u8]) -> &[u8] {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    &request[end + 4..]
}

// A 400 response ends run at Start, proving preflight accepted without relying on
// wait/log fixtures, phase timings, or any remote process behavior.
async fn observed_run(
    command: &str,
    command_options: ShellSessionCommandOptions<'_>,
    options: ExecuteProcessOptions,
) -> Value {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = prepared(format!("http://{}/prefix", listener.local_addr().unwrap()));
    let server = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
        let req = timeout(WATCHDOG, request(&mut stream)).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        req
    });
    let session = toolbox.connect_shell_session(SESSION).unwrap();
    let err = timeout(WATCHDOG, session.run(command, command_options, options))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.phase(), ProcessExecutionPhase::Start);
    assert_eq!(err.error(), &Error::HttpStatus { status: 400 });
    assert!(err.process_id().is_none());
    assert!(err.status().is_none());
    let req = timeout(WATCHDOG, server).await.unwrap().unwrap();
    serde_json::from_slice(body(&req)).unwrap()
}

#[tokio::test]
async fn indistinguishable_config_failures_observe_preflight_order_without_io() {
    use crate::shell_session_run::preflight_observation::{begin, take, Stage};

    let (listener, toolbox) = no_io_fixture();
    let huge = "x".repeat(65_537);
    let cases = [
        (
            ShellSessionCommandOptions {
                open_stdin: true,
                keep_logs: ShellSessionKeepLogs::None,
                ..Default::default()
            },
            vec![Stage::OpenStdin],
        ),
        (
            ShellSessionCommandOptions {
                keep_logs: ShellSessionKeepLogs::None,
                ..Default::default()
            },
            vec![Stage::OpenStdin, Stage::Retention],
        ),
        (
            ShellSessionCommandOptions::default(),
            vec![Stage::OpenStdin, Stage::Retention, Stage::Body],
        ),
    ];
    for (command_options, expected_stages) in cases {
        begin();
        assert_preflight(
            &toolbox,
            &huge,
            command_options,
            ExecuteProcessOptions::default(),
            Error::InvalidConfig,
        );
        assert_eq!(take(), expected_stages);
        assert_no_connection(&listener);
    }
}

#[tokio::test]
async fn local_failures_and_distinguishable_precedence_are_first_poll_no_io() {
    let (listener, toolbox) = no_io_fixture();
    let huge = format!("{COMMAND}{}", "x".repeat(65_537));
    let bad_timeout = Duration::from_millis(2_147_483_647) + Duration::from_nanos(1);
    let commands = [
        (
            ShellSessionCommandOptions {
                open_stdin: true,
                ..Default::default()
            },
            Error::InvalidConfig,
        ),
        (
            ShellSessionCommandOptions {
                keep_logs: ShellSessionKeepLogs::None,
                ..Default::default()
            },
            Error::InvalidConfig,
        ),
        (
            ShellSessionCommandOptions {
                open_stdin: true,
                keep_logs: ShellSessionKeepLogs::None,
                execution_timeout: bad_timeout,
                ..Default::default()
            },
            Error::InvalidConfig,
        ),
        (
            ShellSessionCommandOptions {
                keep_logs: ShellSessionKeepLogs::None,
                execution_timeout: bad_timeout,
                ..Default::default()
            },
            Error::InvalidConfig,
        ),
    ];
    for (mut command_options, expected) in commands {
        command_options.name = Some(NAME);
        assert_preflight(
            &toolbox,
            COMMAND,
            command_options,
            ExecuteProcessOptions::default(),
            expected,
        );
        assert_no_connection(&listener);
    }
    assert_preflight(
        &toolbox,
        &huge,
        ShellSessionCommandOptions {
            execution_timeout: bad_timeout,
            name: Some(NAME),
            ..Default::default()
        },
        ExecuteProcessOptions::default(),
        Error::InvalidProcessExecutionTimeout,
    );
    assert_no_connection(&listener);
    let mut options = ExecuteProcessOptions::default();
    options.wait.timeout = Duration::ZERO;
    assert_preflight(
        &toolbox,
        &huge,
        ShellSessionCommandOptions::default(),
        options,
        Error::InvalidConfig,
    );
    assert_no_connection(&listener);
    let mut options = ExecuteProcessOptions::default();
    options.wait.timeout = Duration::ZERO;
    options.logs.cursor = Some("cursor-secret-marker".into());
    options.timeout = Duration::ZERO;
    assert_preflight(
        &toolbox,
        COMMAND,
        ShellSessionCommandOptions::default(),
        options,
        Error::InvalidWaitOptions,
    );
    assert_no_connection(&listener);
    let mut options = ExecuteProcessOptions::default();
    options.logs.cursor = Some("cursor-secret-marker".into());
    options.timeout = Duration::ZERO;
    assert_preflight(
        &toolbox,
        COMMAND,
        ShellSessionCommandOptions::default(),
        options,
        Error::InvalidLogCollectOptions,
    );
    assert_no_connection(&listener);
}

#[tokio::test]
async fn timeout_conversion_and_empty_literals_reach_post() {
    for (duration, value) in [
        (Duration::ZERO, None),
        (Duration::from_nanos(1), Some(1)),
        (Duration::from_millis(1) + Duration::from_nanos(1), Some(2)),
        (Duration::from_millis(2_147_483_647), Some(2_147_483_647)),
    ] {
        let got = observed_run(
            "",
            ShellSessionCommandOptions {
                name: Some(""),
                execution_timeout: duration,
                ..Default::default()
            },
            ExecuteProcessOptions::default(),
        )
        .await;
        assert_eq!(got["shellCommand"], "");
        assert_eq!(got["name"], "");
        assert_eq!(got["sessionId"], SESSION);
        assert_eq!(got["stdin"], "closed");
        assert_eq!(got["keepLogs"], "on_exit_ttl");
        assert_eq!(
            got.get("timeoutMs"),
            value.as_ref().map(|n| json!(n)).as_ref()
        );
    }
    let got = observed_run(
        COMMAND,
        ShellSessionCommandOptions {
            keep_logs: ShellSessionKeepLogs::UntilCleanup,
            ..Default::default()
        },
        ExecuteProcessOptions::default(),
    )
    .await;
    assert_eq!(got["keepLogs"], "until_cleanup");
    let (listener, toolbox) = no_io_fixture();
    for duration in [
        Duration::from_millis(2_147_483_647) + Duration::from_nanos(1),
        Duration::MAX,
    ] {
        assert_preflight(
            &toolbox,
            COMMAND,
            ShellSessionCommandOptions {
                execution_timeout: duration,
                ..Default::default()
            },
            ExecuteProcessOptions::default(),
            Error::InvalidProcessExecutionTimeout,
        );
        assert_no_connection(&listener);
    }
}

#[tokio::test]
async fn local_option_bounds_and_standalone_categories() {
    type Change = fn(&mut ExecuteProcessOptions);
    let cases: &[(Change, Error)] = &[
        (
            |o| o.wait.timeout = Duration::ZERO,
            Error::InvalidWaitOptions,
        ),
        (
            |o| o.wait.timeout = Duration::from_nanos(999_999),
            Error::InvalidWaitOptions,
        ),
        (
            |o| o.wait.timeout = Duration::from_secs(86_400) + Duration::from_nanos(1),
            Error::InvalidWaitOptions,
        ),
        (
            |o| o.wait.poll_interval = Duration::from_millis(200) - Duration::from_nanos(1),
            Error::InvalidWaitOptions,
        ),
        (
            |o| o.wait.poll_interval = Duration::from_secs(60) + Duration::from_nanos(1),
            Error::InvalidWaitOptions,
        ),
        (|o| o.logs.page_limit = 0, Error::InvalidLogCollectOptions),
        (|o| o.logs.page_limit = 257, Error::InvalidLogCollectOptions),
        (|o| o.logs.max_pages = 0, Error::InvalidLogCollectOptions),
        (|o| o.logs.max_pages = 17, Error::InvalidLogCollectOptions),
        (|o| o.logs.max_frames = 0, Error::InvalidLogCollectOptions),
        (
            |o| o.logs.max_frames = 4097,
            Error::InvalidLogCollectOptions,
        ),
        (
            |o| o.logs.max_decoded_bytes = 0,
            Error::InvalidLogCollectOptions,
        ),
        (
            |o| o.logs.max_decoded_bytes = 1_048_577,
            Error::InvalidLogCollectOptions,
        ),
        (
            |o| o.logs.timeout = Duration::ZERO,
            Error::InvalidLogCollectOptions,
        ),
        (
            |o| o.logs.timeout = Duration::from_secs(86_400) + Duration::from_nanos(1),
            Error::InvalidLogCollectOptions,
        ),
        (
            |o| o.logs.cursor = Some(String::new()),
            Error::InvalidLogCollectOptions,
        ),
        (
            |o| o.logs.cursor = Some("cursor-secret-marker".into()),
            Error::InvalidLogCollectOptions,
        ),
        (
            |o| o.timeout = Duration::from_nanos(999_999),
            Error::InvalidWaitOptions,
        ),
        (
            |o| o.timeout = Duration::from_secs(86_400) + Duration::from_nanos(1),
            Error::InvalidWaitOptions,
        ),
    ];
    let (listener, toolbox) = no_io_fixture();
    for (change, expected) in cases {
        let mut options = ExecuteProcessOptions::default();
        change(&mut options);
        assert_preflight(
            &toolbox,
            COMMAND,
            ShellSessionCommandOptions::default(),
            options,
            expected.clone(),
        );
        assert_no_connection(&listener);
        let mut options = ExecuteProcessOptions::default();
        change(&mut options);
        let mut future =
            Box::pin(toolbox.execute_process(ProcessCommand::Shell(COMMAND.into()), options));
        let error = match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Err(e)) => e,
            _ => panic!("standalone must reject on first poll"),
        };
        assert_eq!(error.phase(), ProcessExecutionPhase::Preflight);
        assert_eq!(error.error(), expected);
        assert!(error.process_id().is_none());
        assert!(error.status().is_none());
        assert_no_connection(&listener);
    }
}

#[tokio::test]
async fn inclusive_local_option_limits_reach_post() {
    let mut minimum = ExecuteProcessOptions::default();
    minimum.wait.timeout = Duration::from_millis(1);
    minimum.wait.poll_interval = Duration::from_millis(200);
    minimum.logs.page_limit = 1;
    minimum.logs.max_pages = 1;
    minimum.logs.max_frames = 1;
    minimum.logs.max_decoded_bytes = 1;
    minimum.logs.timeout = Duration::from_nanos(1);
    // Tiny *phase* budgets are valid, but an overall 1 ms budget could expire
    // before a loopback roundtrip. Test that boundary separately on first poll.
    observed_run(COMMAND, ShellSessionCommandOptions::default(), minimum).await;
    let mut maximum = ExecuteProcessOptions::default();
    maximum.wait.timeout = Duration::from_secs(86_400);
    maximum.wait.poll_interval = Duration::from_secs(60);
    maximum.logs.page_limit = 256;
    maximum.logs.max_pages = 16;
    maximum.logs.max_frames = 4096;
    maximum.logs.max_decoded_bytes = 1_048_576;
    maximum.logs.timeout = Duration::from_secs(86_400);
    maximum.timeout = Duration::from_secs(86_400);
    observed_run(COMMAND, ShellSessionCommandOptions::default(), maximum).await;

    let (listener, toolbox) = no_io_fixture();
    let session = toolbox.connect_shell_session(SESSION).unwrap();
    let options = ExecuteProcessOptions {
        timeout: Duration::from_millis(1),
        ..Default::default()
    };
    let mut future = Box::pin(session.run(COMMAND, ShellSessionCommandOptions::default(), options));
    // A valid run cannot return a preflight error, regardless of scheduling.
    if let Poll::Ready(Err(error)) = future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        assert_ne!(error.phase(), ProcessExecutionPhase::Preflight);
    }
    drop(future);
    drop(listener);
}

#[tokio::test]
async fn legacy_request_start_still_accepts_open_and_no_retention() {
    for (open, retention, wire) in [
        (true, ShellSessionKeepLogs::OnExitTtl, "on_exit_ttl"),
        (false, ShellSessionKeepLogs::None, "none"),
        (true, ShellSessionKeepLogs::None, "none"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = prepared(format!("http://{}/prefix", listener.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (mut stream, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
            let req = timeout(WATCHDOG, request(&mut stream)).await.unwrap();
            let ack = json!({"id":"command-id", "kind":"exec", "cwd":"/", "stdin":"closed", "keepLogs":"on_exit_ttl", "state":"running", "createdAt":"2030-02-28T12:34:56Z", "truncatedHead":false}).to_string();
            let response = format!("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", ack.len(), ack);
            stream.write_all(response.as_bytes()).await.unwrap();
            req
        });
        let session = toolbox.connect_shell_session(SESSION).unwrap();
        timeout(
            WATCHDOG,
            session.request_command_start(
                "",
                ShellSessionCommandOptions {
                    open_stdin: open,
                    keep_logs: retention,
                    name: Some(""),
                    execution_timeout: Duration::from_nanos(1),
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let req = timeout(WATCHDOG, server).await.unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(body(&req)).unwrap(),
            json!({"kind":"exec", "shellCommand":"", "sessionId":SESSION, "stdin":if open { "open" } else { "closed" }, "keepLogs":wire, "name":"", "timeoutMs":1})
        );
    }
    let (listener, toolbox) = no_io_fixture();
    let session = toolbox.connect_shell_session(SESSION).unwrap();
    let oversized = "x".repeat(65_537);
    let mut future = Box::pin(session.request_command_start(
        &oversized,
        ShellSessionCommandOptions {
            open_stdin: true,
            keep_logs: ShellSessionKeepLogs::None,
            execution_timeout: Duration::MAX,
            ..Default::default()
        },
    ));
    assert!(matches!(
        future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(Error::InvalidProcessExecutionTimeout))
    ));
    assert_no_connection(&listener);
}
