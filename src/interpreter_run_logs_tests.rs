use crate::{
    CollectProcessLogsOptions, Error, ExecuteProcessOptions, PreparedToolbox,
    ProcessExecutionError, ProcessExecutionPhase, ProcessLogCollectStop, ProcessStartState,
};
use serde_json::{json, Value};
use std::{error::Error as _, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const CHILD: &str = "child-secret /☃";
const CONTEXT: &str = "context-secret";
const TOKEN: &str = "bearer-secret";

fn dto(id: &str, state: &str, kind: &str) -> Value {
    json!({"id":id,"kind":kind,"cwd":"cwd-secret","stdin":"closed","keepLogs":"on_exit_ttl","state":state,"createdAt":"2030-02-28T12:34:56Z","truncatedHead":false,"exitCode":7,"reason":"timed_out"})
}
fn frame(cursor: &str, channel: &str, timestamp: i64, data: &str) -> Value {
    json!({"cursor":cursor,"channel":channel,"timestamp":timestamp,"data":data})
}
fn page(next: &str, eof: bool, frames: Vec<Value>) -> Value {
    json!({"frames":frames,"nextCursor":next,"truncatedHead":false,"eof":eof})
}
fn prepared(listener: &TcpListener) -> PreparedToolbox {
    PreparedToolbox {
        endpoint: format!(
            "http://{}/prefix-secret/box%2Fid",
            listener.local_addr().unwrap()
        ),
        token: TOKEN.into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    }
}
async fn read_request(socket: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 2048];
    loop {
        let n = socket.read(&mut buf).await.unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(end) = bytes.windows(4).position(|x| x == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&bytes[..end]).unwrap();
            let len = headers
                .lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if bytes.len() >= end + 4 + len {
                return String::from_utf8(bytes).unwrap();
            }
        }
    }
}
async fn reply(socket: &mut TcpStream, status: u16, body: &str) {
    let header = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    socket.write_all(header.as_bytes()).await.unwrap();
    socket.write_all(body.as_bytes()).await.unwrap();
}
async fn accept_request(listener: &TcpListener) -> (TcpStream, String) {
    let (mut socket, _) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let request = timeout(Duration::from_secs(3), read_request(&mut socket))
        .await
        .unwrap();
    (socket, request)
}
async fn no_more(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "unexpected extra request"
    );
}
async fn server(
    replies: Vec<(u16, String)>,
) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = prepared(&listener);
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for (status, body) in replies {
            let (mut socket, request) = accept_request(&listener).await;
            requests.push(request);
            reply(&mut socket, status, &body).await;
        }
        no_more(&listener).await;
        requests
    });
    (toolbox, task)
}
fn responses(pages: Vec<Value>) -> Vec<(u16, String)> {
    let mut replies = vec![
        (200, dto(CHILD, "terminal", "code").to_string()),
        (200, dto(CHILD, "terminal", "code").to_string()),
    ];
    replies.extend(pages.into_iter().map(|p| (200, p.to_string())));
    replies
}
async fn run(
    toolbox: &PreparedToolbox,
    options: ExecuteProcessOptions,
) -> Result<crate::InterpreterRunResult, ProcessExecutionError> {
    let context = toolbox
        .connect_interpreter_context(CONTEXT, "python")
        .unwrap();
    timeout(
        Duration::from_secs(4),
        context.run("never execute", None, options),
    )
    .await
    .unwrap()
}
fn assert_log_error(error: &ProcessExecutionError, expected: Error) {
    assert_eq!(error.phase(), ProcessExecutionPhase::Logs);
    assert_eq!(error.error(), &expected);
    assert_eq!(error.process_id(), Some(CHILD));
    let status = error.status().unwrap();
    assert_eq!(status.process_id(), CHILD);
    assert_eq!(status.state(), ProcessStartState::Terminal);
    let mut text = format!("{error:?} {error}");
    let mut source = error.source();
    while let Some(e) = source {
        text.push_str(&format!(" {e:?} {e}"));
        source = e.source();
    }
    for secret in [
        CHILD,
        CONTEXT,
        TOKEN,
        "prefix-secret",
        "cursor-secret",
        "channel-secret",
        "payload-secret",
        "body-secret",
    ] {
        assert!(!text.contains(secret), "error leaks {secret}");
    }
}

#[tokio::test]
async fn terminal_then_two_pages_preserve_wire_order_bytes_and_metadata() {
    let mut first = page(
        "cursor-secret/☃",
        false,
        vec![
            frame("frame-one", "stdout", 1, "AP8="),
            frame("frame-two", "odd-channel", 2, "4oI="),
        ],
    );
    first["truncatedHead"] = json!(true);
    first["firstAvailableCursor"] = json!("first-secret");
    let mut second = page(
        "last-secret",
        true,
        vec![
            frame("frame-two", "odd-channel", 2, "4oI="),
            frame("frame-three", "stderr", 3, "rA=="),
        ],
    );
    second["firstAvailableCursor"] = json!("second-secret");
    let (toolbox, task) = server(responses(vec![first, second])).await;
    let options = ExecuteProcessOptions {
        logs: CollectProcessLogsOptions {
            page_limit: 3,
            max_frames: 4,
            ..Default::default()
        },
        ..Default::default()
    };
    let result = run(&toolbox, options).await.unwrap();
    assert_eq!(result.status().process_id(), CHILD);
    assert_eq!(result.status().state(), ProcessStartState::Terminal);
    assert_eq!(result.status().completion().unwrap().exit_code, Some(7));
    let logs = result.raw_logs();
    assert_eq!(logs.stop(), ProcessLogCollectStop::Eof);
    assert_eq!(logs.resume_cursor(), None);
    assert_eq!(logs.pages().len(), 2);
    let a = &logs.pages()[0];
    let b = &logs.pages()[1];
    assert_eq!(a.next_cursor(), "cursor-secret/☃");
    assert_eq!(a.first_available_cursor(), Some("first-secret"));
    assert!(a.truncated_head());
    assert!(!a.eof());
    assert_eq!(b.next_cursor(), "last-secret");
    assert_eq!(b.first_available_cursor(), Some("second-secret"));
    assert!(!b.truncated_head());
    assert!(b.eof());
    assert_eq!(a.frames()[0].data(), &[0, 255]);
    assert_eq!(a.frames()[0].cursor(), "frame-one");
    assert_eq!(a.frames()[0].channel(), "stdout");
    assert_eq!(a.frames()[0].timestamp_ms(), 1);
    assert_eq!(a.frames()[1].data(), &[0xe2, 0x82]);
    assert_eq!(b.frames()[0].data(), a.frames()[1].data());
    assert_eq!(b.frames()[0].cursor(), a.frames()[1].cursor());
    assert_eq!(b.frames()[1].data(), &[0xac]);
    let text = format!("{result:?} {logs:?} {a:?} {:?}", a.frames()[0]);
    for secret in [
        CHILD,
        CONTEXT,
        TOKEN,
        "cursor-secret",
        "first-secret",
        "odd-channel",
        "frame-one",
        "AP8=",
    ] {
        assert!(!text.contains(secret));
    }
    let requests = task.await.unwrap();
    assert_eq!(requests.len(), 4);
    assert!(requests[0].starts_with("POST /prefix-secret/box%2Fid/processes HTTP/1.1\r\n"));
    assert!(requests[1].starts_with(
        "GET /prefix-secret/box%2Fid/processes/child-secret%20%2F%E2%98%83 HTTP/1.1\r\n"
    ));
    assert!(requests[2].starts_with("GET /prefix-secret/box%2Fid/processes/child-secret%20%2F%E2%98%83/logs?encoding=base64&limit=3 HTTP/1.1\r\n"));
    assert!(requests[3].starts_with("GET /prefix-secret/box%2Fid/processes/child-secret%20%2F%E2%98%83/logs?encoding=base64&limit=2&cursor=cursor-secret%2F%E2%98%83 HTTP/1.1\r\n"));
    for request in &requests[2..] {
        let lower = request.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer bearer-secret\r\n"));
        assert!(lower.contains("accept: application/json\r\n"));
        assert!(lower.contains("accept-encoding: identity\r\n"));
        assert!(lower.contains("x-daytona-source: sdk-rust\r\n"));
        assert!(lower.contains(&format!(
            "x-daytona-sdk-version: {}\r\n",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(lower.contains(&format!(
            "user-agent: sdk-rust/{}\r\n",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(!lower.contains("follow="));
        assert!(!lower.contains("last-event-id"));
        assert!(!lower.contains("platform-key"));
        assert!(request.ends_with("\r\n\r\n"));
    }
}

#[tokio::test]
async fn admitted_budget_stops_and_priority_preserve_continuations() {
    use ProcessLogCollectStop::*;
    for (logs, stop) in [
        (
            CollectProcessLogsOptions {
                max_pages: 1,
                max_frames: 1,
                max_decoded_bytes: 1,
                ..Default::default()
            },
            PageBudget,
        ),
        (
            CollectProcessLogsOptions {
                max_frames: 1,
                max_decoded_bytes: 1,
                ..Default::default()
            },
            FrameBudget,
        ),
        (
            CollectProcessLogsOptions {
                max_decoded_bytes: 1,
                ..Default::default()
            },
            ByteBudget,
        ),
    ] {
        let (toolbox, task) = server(responses(vec![page(
            "cursor-secret",
            false,
            vec![frame("f", "stdout", 0, "eA==")],
        )]))
        .await;
        let result = run(
            &toolbox,
            ExecuteProcessOptions {
                logs,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(result.raw_logs().stop(), stop);
        assert_eq!(result.raw_logs().resume_cursor(), Some("cursor-secret"));
        assert_eq!(result.raw_logs().pages()[0].frames()[0].data(), b"x");
        assert_eq!(task.await.unwrap().len(), 3);
    }
    let scenarios = vec![
        (
            vec![page("fresh", true, vec![frame("f", "stdout", 0, "eA==")])],
            Eof,
        ),
        (vec![page("", false, vec![])], EmptyCursor),
        (vec![page("fresh", false, vec![])], EmptyPage),
        (
            vec![page(
                &"z".repeat(4097),
                false,
                vec![frame("f", "stdout", 0, "eA==")],
            )],
            CursorTooLong,
        ),
        (
            vec![
                page("a", false, vec![frame("f", "stdout", 0, "eA==")]),
                page("b", false, vec![frame("f", "stdout", 0, "eA==")]),
                page("a", false, vec![frame("f", "stdout", 0, "eA==")]),
            ],
            CursorCycle,
        ),
    ];
    for (pages, stop) in scenarios {
        let count = pages.len();
        let (toolbox, task) = server(responses(pages)).await;
        let mut options = ExecuteProcessOptions::default();
        if stop == Eof {
            options.logs.max_pages = 1;
            options.logs.max_frames = 1;
            options.logs.max_decoded_bytes = 1;
        }
        let result = run(&toolbox, options).await.unwrap();
        assert_eq!(result.raw_logs().stop(), stop);
        assert_eq!(result.raw_logs().resume_cursor(), None);
        assert_eq!(result.raw_logs().pages().len(), count);
        assert_eq!(task.await.unwrap().len(), count + 2);
    }
}

#[tokio::test]
async fn later_page_errors_discard_admitted_output_and_preserve_recovery() {
    for (second, options, expected) in [
        (
            (
                200,
                page("end", true, vec![frame("f", "stdout", 0, "eHk=")]).to_string(),
            ),
            CollectProcessLogsOptions {
                max_decoded_bytes: 2,
                ..Default::default()
            },
            Error::ProcessLogCollectLimitExceeded,
        ),
        (
            (
                200,
                page(
                    "end",
                    true,
                    vec![frame("f", "stdout", 0, ""), frame("g", "stdout", 0, "")],
                )
                .to_string(),
            ),
            CollectProcessLogsOptions {
                max_frames: 2,
                ..Default::default()
            },
            Error::ProcessLogCollectLimitExceeded,
        ),
        (
            (
                200,
                page(
                    "end",
                    true,
                    vec![frame("f", "channel-secret", 0, "!!!body-secret")],
                )
                .to_string(),
            ),
            CollectProcessLogsOptions::default(),
            Error::InvalidResponse,
        ),
        (
            (
                200,
                format!("{{\"body-secret\":\"{}\"}}", "x".repeat(65_536)),
            ),
            CollectProcessLogsOptions::default(),
            Error::ResponseTooLarge,
        ),
        (
            (403, "body-secret".into()),
            CollectProcessLogsOptions::default(),
            Error::HttpStatus { status: 403 },
        ),
        (
            (404, "body-secret".into()),
            CollectProcessLogsOptions::default(),
            Error::HttpStatus { status: 404 },
        ),
        (
            (409, "body-secret".into()),
            CollectProcessLogsOptions::default(),
            Error::HttpStatus { status: 409 },
        ),
        (
            (500, "body-secret".into()),
            CollectProcessLogsOptions::default(),
            Error::HttpStatus { status: 500 },
        ),
    ] {
        let mut replies = responses(vec![page(
            "cursor-secret",
            false,
            vec![frame("frame-secret", "channel-secret", 0, "eA==")],
        )]);
        replies.push(second);
        let (toolbox, task) = server(replies).await;
        let error = run(
            &toolbox,
            ExecuteProcessOptions {
                logs: options,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_log_error(&error, expected);
        assert_eq!(task.await.unwrap().len(), 4);
    }
}

#[tokio::test]
async fn wait_failures_do_not_enter_logs() {
    for status in [
        dto("wrong-secret", "terminal", "code"),
        dto(CHILD, "terminal", "exec"),
        json!({"body-secret":true}),
    ] {
        let (toolbox, task) = server(vec![
            (200, dto(CHILD, "terminal", "code").to_string()),
            (200, status.to_string()),
        ])
        .await;
        let error = run(&toolbox, ExecuteProcessOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.phase(), ProcessExecutionPhase::Wait);
        assert_eq!(error.error(), &Error::InvalidResponse);
        assert_eq!(error.process_id(), Some(CHILD));
        assert!(error.status().is_none());
        assert_eq!(task.await.unwrap().len(), 2);
    }
    let (toolbox, task) = server(vec![(403, "body-secret".into())]).await;
    let error = run(&toolbox, ExecuteProcessOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error.phase(), ProcessExecutionPhase::Start);
    assert_eq!(error.error(), &Error::HttpStatus { status: 403 });
    assert_eq!(task.await.unwrap().len(), 1);
}

#[tokio::test]
async fn observed_logs_cancellation_and_independent_deadlines() {
    for mode in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let toolbox = prepared(&listener);
        let (observed_tx, observed_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            for body in [
                dto(CHILD, "terminal", "code"),
                dto(CHILD, "terminal", "code"),
            ] {
                let (mut socket, _) = accept_request(&listener).await;
                reply(&mut socket, 200, &body.to_string()).await;
            }
            let (mut socket, request) = accept_request(&listener).await;
            assert!(request.contains("/logs?encoding=base64&limit=128"));
            observed_tx.send(()).unwrap();
            let mut buf = [0u8; 1];
            let n = timeout(Duration::from_secs(3), socket.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 0, "client did not close stalled response");
            no_more(&listener).await;
        });
        let mut options = ExecuteProcessOptions::default();
        if mode == 1 {
            options.logs.timeout = Duration::from_millis(200);
        }
        if mode == 2 {
            options.timeout = Duration::from_millis(200);
        }
        let context = toolbox
            .connect_interpreter_context(CONTEXT, "python")
            .unwrap();
        let mut future = Box::pin(context.run("not executed", None, options));
        tokio::select! {
            observed = observed_rx => observed.unwrap(),
            result = &mut future => panic!("run ended before observed logs: {result:?}"),
            _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("watchdog"),
        }
        if mode == 0 {
        } else {
            let error = timeout(Duration::from_secs(3), &mut future)
                .await
                .unwrap()
                .unwrap_err();
            assert_log_error(
                &error,
                if mode == 1 {
                    Error::ProcessLogCollectTimeout
                } else {
                    Error::ProcessExecutionTimeout
                },
            );
        }
        drop(future);
        drop(context);
        timeout(Duration::from_secs(4), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn unpolled_future_and_transport_failure_never_trigger_followups() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = prepared(&listener);
    let context = toolbox
        .connect_interpreter_context(CONTEXT, "python")
        .unwrap();
    let future = context.run("not executed", None, ExecuteProcessOptions::default());
    drop(future);
    no_more(&listener).await;
    let server = tokio::spawn(async move {
        for body in [
            dto(CHILD, "terminal", "code"),
            dto(CHILD, "terminal", "code"),
            page(
                "cursor-secret",
                false,
                vec![frame("f", "stdout", 0, "eA==")],
            ),
        ] {
            let (mut socket, _) = accept_request(&listener).await;
            reply(&mut socket, 200, &body.to_string()).await;
        }
        let (socket, request) = accept_request(&listener).await;
        assert!(request.contains("cursor=cursor-secret"));
        drop(socket);
        no_more(&listener).await;
    });
    let error = run(&toolbox, ExecuteProcessOptions::default())
        .await
        .unwrap_err();
    assert_log_error(&error, Error::Transport);
    timeout(Duration::from_secs(4), server)
        .await
        .unwrap()
        .unwrap();
}
