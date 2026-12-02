use crate::{
    CollectProcessLogsOptions, Error, ExecuteProcessOptions, PreparedToolbox,
    ProcessExecutionPhase, ProcessLogCollectStop, ProcessTerminalReason,
    ShellSessionCommandOptions, ShellSessionKeepLogs,
};
use serde_json::{json, Value};
use std::{error::Error as _, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

const SESSION: &str = "session-secret /☃";
const CHILD: &str = "child-secret /☃?%";
const TOKEN: &str = "bearer-secret";
const CURSOR: &str = "next-secret/☃?%";
const WATCHDOG: Duration = Duration::from_secs(5);

fn dto(state: &str, reason: &str) -> Value {
    json!({"id": CHILD, "kind":"exec", "cwd":"cwd-secret", "stdin":"closed",
        "keepLogs":"until_cleanup", "state":state, "createdAt":"2030-01-01T00:00:00Z",
        "truncatedHead":false, "exitCode":7, "reason":reason})
}
fn page(next: &str, eof: bool, data: &str) -> Value {
    json!({"frames":[{"cursor":"frame-secret", "channel":"channel-secret", "timestamp":123,
        "data":data}], "nextCursor":next, "firstAvailableCursor":"first-secret",
        "truncatedHead":true, "eof":eof})
}
fn reply(status: u16, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}
async fn fixture() -> (TcpListener, PreparedToolbox) {
    fixture_with_token(TOKEN).await
}
async fn fixture_with_token(token: &str) -> (TcpListener, PreparedToolbox) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = PreparedToolbox {
        endpoint: format!("http://{}/prefix%2Fbox", l.local_addr().unwrap()),
        token: token.into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    };
    (l, p)
}
async fn read_request(s: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCHDOG, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..pos]).unwrap();
            let len = head
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if bytes.len() >= pos + 4 + len {
                return String::from_utf8(bytes).unwrap();
            }
        }
    }
}
async fn accept(l: &TcpListener) -> (TcpStream, String) {
    let (mut s, _) = timeout(WATCHDOG, l.accept()).await.unwrap().unwrap();
    let req = read_request(&mut s).await;
    (s, req)
}
async fn no_extra(l: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(150), l.accept())
            .await
            .is_err(),
        "unexpected extra request"
    );
}
async fn scripted(l: TcpListener, responses: Vec<Vec<u8>>) -> Vec<String> {
    let mut requests = Vec::new();
    for response in responses {
        let (mut stream, req) = accept(&l).await;
        requests.push(req);
        stream.write_all(&response).await.unwrap();
    }
    no_extra(&l).await;
    requests
}
fn check_requests(requests: &[String], token: &str) {
    assert!(requests[0].starts_with("POST /prefix%2Fbox/processes HTTP/1.1\r\n"));
    assert!(requests[1]
        .starts_with("GET /prefix%2Fbox/processes/child-secret%20%2F%E2%98%83%3F%25 HTTP/1.1\r\n"));
    assert!(requests[2].starts_with(
        "GET /prefix%2Fbox/processes/child-secret%20%2F%E2%98%83%3F%25/logs?encoding=base64&limit="
    ));
    for r in requests {
        let h = r.split_once("\r\n\r\n").unwrap().0.to_ascii_lowercase();
        for expected in [
            format!("authorization: bearer {token}"),
            "accept: application/json".into(),
            "accept-encoding: identity".into(),
            "x-daytona-source: sdk-rust".into(),
            format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
            format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(h.contains(&expected), "missing {expected}");
        }
        assert!(!h.contains("platform-secret"));
        assert!(!r.contains("follow="));
    }
    let body = requests[0].split_once("\r\n\r\n").unwrap().1;
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({"kind":"exec", "shellCommand":"command-secret", "sessionId":SESSION, "stdin":"closed", "keepLogs":"until_cleanup", "name":"name-secret"})
    );
}
fn command_options() -> ShellSessionCommandOptions<'static> {
    ShellSessionCommandOptions {
        name: Some("name-secret"),
        keep_logs: ShellSessionKeepLogs::UntilCleanup,
        ..Default::default()
    }
}
fn responses(reason: &str, pages: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut out = vec![
        reply(201, &dto("terminal", reason).to_string()),
        reply(200, &dto("terminal", reason).to_string()),
    ];
    out.extend(pages);
    out
}
fn assert_redacted(text: &str) {
    for s in [
        SESSION,
        CHILD,
        TOKEN,
        CURSOR,
        "frame-secret",
        "channel-secret",
        "first-secret",
        "command-secret",
        "name-secret",
        "output-secret",
        "b3V0cHV0LXNlY3JldA==",
        "cwd-secret",
        "body-secret",
    ] {
        assert!(!text.contains(s), "sensitive value leaked");
    }
}

#[tokio::test]
async fn exact_child_pages_budget_resume_and_sensitive_debug() {
    let (l, p) = fixture().await;
    let server = tokio::spawn(scripted(
        l,
        responses(
            "exited",
            vec![
                reply(200, &page(CURSOR, false, "AP8=").to_string()),
                reply(
                    200,
                    &page("resume-secret", false, "b3V0cHV0LXNlY3JldA==").to_string(),
                ),
            ],
        ),
    ));
    let session = p.connect_shell_session(SESSION).unwrap();
    let opts = ExecuteProcessOptions {
        logs: CollectProcessLogsOptions {
            page_limit: 4,
            max_frames: 2,
            ..Default::default()
        },
        ..Default::default()
    };
    let result = session
        .run("command-secret", command_options(), opts)
        .await
        .unwrap();
    assert_eq!(result.status().process_id(), CHILD);
    assert_eq!(result.status().completion().unwrap().exit_code, Some(7));
    assert_eq!(
        result.status().completion().unwrap().reason,
        Some(ProcessTerminalReason::Exited)
    );
    let logs = result.logs();
    assert_eq!(logs.stop(), ProcessLogCollectStop::FrameBudget);
    assert_eq!(logs.resume_cursor(), Some("resume-secret"));
    assert_eq!(logs.pages().len(), 2);
    let first = &logs.pages()[0];
    assert!(first.truncated_head());
    assert_eq!(first.first_available_cursor(), Some("first-secret"));
    assert_eq!(first.next_cursor(), CURSOR);
    assert!(!first.eof());
    assert_eq!(first.frames()[0].cursor(), "frame-secret");
    assert_eq!(first.frames()[0].channel(), "channel-secret");
    assert_eq!(first.frames()[0].timestamp_ms(), 123);
    assert_eq!(first.frames()[0].data(), &[0, 255]);
    assert_eq!(logs.pages()[1].frames()[0].data(), b"output-secret");
    let text = format!(
        "{result:?} {:?} {logs:?} {first:?} {:?}",
        result.status(),
        first.frames()[0]
    );
    assert_redacted(&text);
    assert!(!text.contains("resume-secret"));
    let requests = timeout(WATCHDOG, server).await.unwrap().unwrap();
    check_requests(&requests, TOKEN);
    assert!(requests[2].starts_with("GET /prefix%2Fbox/processes/child-secret%20%2F%E2%98%83%3F%25/logs?encoding=base64&limit=2 HTTP/1.1\r\n"));
    assert!(requests[3].starts_with("GET /prefix%2Fbox/processes/child-secret%20%2F%E2%98%83%3F%25/logs?encoding=base64&limit=1&cursor=next-secret%2F%E2%98%83%3F%25 HTTP/1.1\r\n"));
}

#[tokio::test]
async fn remote_timeout_is_data_and_eof_has_no_resume() {
    let (l, p) = fixture().await;
    let server = tokio::spawn(scripted(
        l,
        responses(
            "timed_out",
            vec![reply(200, &page("end-secret", true, "AP8=").to_string())],
        ),
    ));
    let session = p.connect_shell_session(SESSION).unwrap();
    let result = session
        .run("command-secret", command_options(), Default::default())
        .await
        .unwrap();
    assert_eq!(
        result.status().completion().unwrap().reason,
        Some(ProcessTerminalReason::TimedOut)
    );
    assert_eq!(result.logs().stop(), ProcessLogCollectStop::Eof);
    assert_eq!(result.logs().resume_cursor(), None);
    assert!(result.logs().pages()[0].eof());
    let requests = timeout(WATCHDOG, server).await.unwrap().unwrap();
    check_requests(&requests, TOKEN);
    assert!(requests[2].starts_with("GET /prefix%2Fbox/processes/child-secret%20%2F%E2%98%83%3F%25/logs?encoding=base64&limit=128 HTTP/1.1\r\n"));
}

#[tokio::test]
async fn late_http_error_discards_first_page_and_redacts_real_error() {
    let (l, p) = fixture().await;
    let server = tokio::spawn(scripted(
        l,
        responses(
            "exited",
            vec![
                reply(
                    200,
                    &page(CURSOR, false, "b3V0cHV0LXNlY3JldA==").to_string(),
                ),
                reply(409, "body-secret"),
            ],
        ),
    ));
    let session = p.connect_shell_session(SESSION).unwrap();
    let err = session
        .run("command-secret", command_options(), Default::default())
        .await
        .unwrap_err();
    assert_eq!(err.phase(), ProcessExecutionPhase::Logs);
    assert_eq!(err.error(), &Error::HttpStatus { status: 409 });
    assert_eq!(err.process_id(), Some(CHILD));
    assert_eq!(err.status().unwrap().process_id(), CHILD);
    assert_eq!(
        err.status().unwrap().completion().unwrap().exit_code,
        Some(7)
    );
    let source = err.source().unwrap();
    assert_redacted(&format!("{err:?} {err} {source:?} {source}"));
    let requests = timeout(WATCHDOG, server).await.unwrap().unwrap();
    check_requests(&requests, TOKEN);
    assert!(requests[3].contains("&cursor=next-secret%2F%E2%98%83%3F%25 HTTP/1.1"));
}

// Synchronize on an actual held log request, not a wall-clock guess about the phase.
#[tokio::test]
async fn local_cancellation_and_shared_deadline_during_observed_logs() {
    for mode in 0..3 {
        let (l, p) = fixture().await;
        let (seen_tx, seen_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for body in [dto("running", "exited"), dto("terminal", "exited")] {
                let (mut stream, req) = accept(&l).await;
                requests.push(req);
                stream
                    .write_all(&reply(200, &body.to_string()))
                    .await
                    .unwrap();
            }
            let (mut stream, req) = accept(&l).await;
            requests.push(req);
            seen_tx.send(()).unwrap();
            release_rx.await.unwrap();
            let mut byte = [0; 1];
            // The client must close the held response locally when dropped/timed out.
            let n = timeout(WATCHDOG, stream.read(&mut byte))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 0);
            no_extra(&l).await;
            requests
        });
        let session = p.connect_shell_session(SESSION).unwrap();
        let opts = ExecuteProcessOptions {
            timeout: Duration::from_secs(120),
            logs: CollectProcessLogsOptions {
                timeout: if mode == 2 {
                    Duration::from_secs(30)
                } else {
                    Duration::from_secs(300)
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let mut run = Box::pin(session.run("command-secret", command_options(), opts));
        timeout(WATCHDOG, async {
            tokio::select! {
                r = seen_rx => r.unwrap(),
                result = &mut run => panic!("run ended before logs were observed: {result:?}"),
            }
        })
        .await
        .unwrap();
        if mode != 0 {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(if mode == 2 { 31 } else { 121 })).await;
            let err = run.await.unwrap_err();
            assert_eq!(err.phase(), ProcessExecutionPhase::Logs);
            assert_eq!(
                err.error(),
                if mode == 2 {
                    &Error::ProcessLogCollectTimeout
                } else {
                    &Error::ProcessExecutionTimeout
                }
            );
            assert_eq!(err.process_id(), Some(CHILD));
            assert_eq!(err.status().unwrap().process_id(), CHILD);
            assert_eq!(
                err.status().unwrap().completion().unwrap().exit_code,
                Some(7)
            );
            assert_redacted(&format!("{err:?} {err} {}", err.source().unwrap()));
            tokio::time::resume();
        } else {
            drop(run);
        }
        release_tx.send(()).unwrap();
        let requests = timeout(WATCHDOG, server).await.unwrap().unwrap();
        check_requests(&requests, TOKEN);
        assert_eq!(requests.len(), 3);
    }
}

#[tokio::test]
async fn independent_prepared_pairs_remain_isolated_through_log_phase() {
    let (l1, p1) = fixture_with_token("token-one").await;
    let (l2, p2) = fixture_with_token("token-two").await;
    let replies = || {
        responses(
            "exited",
            vec![reply(200, &page("", true, "AP8=").to_string())],
        )
    };
    let a = tokio::spawn(scripted(l1, replies()));
    let b = tokio::spawn(scripted(l2, replies()));
    let s1 = p1.connect_shell_session(SESSION).unwrap();
    let s2 = p2.connect_shell_session(SESSION).unwrap();
    let (r1, r2) = tokio::join!(
        s1.run("command-secret", command_options(), Default::default()),
        s2.run("command-secret", command_options(), Default::default()),
    );
    assert_eq!(r1.unwrap().logs().pages()[0].frames()[0].data(), &[0, 255]);
    assert_eq!(r2.unwrap().logs().pages()[0].frames()[0].data(), &[0, 255]);
    let req1 = timeout(WATCHDOG, a).await.unwrap().unwrap();
    let req2 = timeout(WATCHDOG, b).await.unwrap().unwrap();
    check_requests(&req1, "token-one");
    check_requests(&req2, "token-two");
    assert!(req1.iter().all(|r| !r.contains("token-two")));
    assert!(req2.iter().all(|r| !r.contains("token-one")));
}
