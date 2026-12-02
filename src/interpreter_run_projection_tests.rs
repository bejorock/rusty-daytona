use crate::{
    CollectProcessLogsOptions, ExecuteProcessOptions, PreparedToolbox, ProcessLogCollectStop,
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCHDOG: Duration = Duration::from_secs(5);
const CHILD: &str = "child /☃?%";
const CONTEXT: &str = "context-secret";
const TOKEN: &str = "bearer-secret";

// Encode synthetic fixture bytes only; the real SDK decodes them at its HTTP boundary.
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(a >> 2) as usize] as char);
        out.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}
fn frame(channel: &str, data: &[u8], n: i64) -> Value {
    json!({"cursor":format!("frame-{n}"), "channel":channel, "timestamp":n, "data":base64(data)})
}
fn page(frames: Vec<Value>, next: &str, eof: bool) -> Value {
    json!({"frames":frames,"nextCursor":next,"firstAvailableCursor":"first-secret","truncatedHead":true,"eof":eof})
}
fn dto() -> Value {
    json!({"id":CHILD,"kind":"code","cwd":"cwd-secret","stdin":"closed","keepLogs":"on_exit_ttl","state":"terminal","createdAt":"2030-01-01T00:00:00Z","truncatedHead":false,"exitCode":7,"reason":"exited"})
}
fn reply(body: &Value) -> Vec<u8> {
    let body = body.to_string();
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}
async fn read_request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let n = timeout(WATCHDOG, stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&bytes[..pos]).unwrap();
            let len = head
                .lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if bytes.len() >= pos + 4 + len {
                return String::from_utf8(bytes).unwrap();
            }
        }
    }
}
async fn setup(pages: Vec<Value>) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let toolbox = PreparedToolbox {
        endpoint: format!("http://{}/prefix%2Fbox", listener.local_addr().unwrap()),
        token: TOKEN.into(),
        expires_at: "2030-01-01T00:00:00Z".into(),
    };
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        let mut responses = vec![dto(), dto()];
        responses.extend(pages);
        for body in responses {
            let (mut stream, _) = timeout(WATCHDOG, listener.accept()).await.unwrap().unwrap();
            requests.push(read_request(&mut stream).await);
            stream.write_all(&reply(&body)).await.unwrap();
        }
        assert!(
            timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err(),
            "unexpected request"
        );
        requests
    });
    (toolbox, server)
}
async fn check_server(server: tokio::task::JoinHandle<Vec<String>>, count: usize) {
    let requests = timeout(WATCHDOG, server).await.unwrap().unwrap();
    assert_eq!(requests.len(), count + 2);
    assert!(requests[0].starts_with("POST /prefix%2Fbox/processes HTTP/1.1\r\n"));
    assert!(requests[1]
        .starts_with("GET /prefix%2Fbox/processes/child%20%2F%E2%98%83%3F%25 HTTP/1.1\r\n"));
    for request in &requests[2..] {
        assert!(request.starts_with(
            "GET /prefix%2Fbox/processes/child%20%2F%E2%98%83%3F%25/logs?encoding=base64&limit="
        ));
    }
    for request in &requests {
        assert!(request
            .to_ascii_lowercase()
            .contains("authorization: bearer bearer-secret"));
    }
    let body: Value = serde_json::from_str(requests[0].split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(
        body,
        json!({"kind":"code","code":"not executed","language":"python","sessionId":CONTEXT,"stdin":"closed","keepLogs":"on_exit_ttl"})
    );
    if count == 2 {
        assert!(requests[3].contains("&cursor=next%2Fsecret"));
    }
}

#[tokio::test]
async fn pages_preserve_raw_metadata_and_decode_per_frame() {
    let first = vec![
        frame("stdout", &[b'A', 0, 0xe2], 1),
        frame("stderr", &[0xf0, 0x9f], 2),
        frame("unknown-secret", b"ignored-secret", 3),
        frame("display", br#"{"text/plain":"first"}"#, 4),
    ];
    let second = vec![
        frame("stdout", &[0x82, 0xac, b'B'], 5),
        frame("stderr", &[0x92, 0xa9, b'!', 0xff], 6),
        frame("stdout", "雪".as_bytes(), 7),
        frame(
            "execute_result",
            br#"{"data":{"application/json":{"ok":true}}}"#,
            8,
        ),
    ];
    let (toolbox, server) = setup(vec![
        page(first, "next/secret", false),
        page(second, "resume-secret", false),
    ])
    .await;
    let context = toolbox
        .connect_interpreter_context(CONTEXT, "python")
        .unwrap();
    let options = ExecuteProcessOptions {
        logs: CollectProcessLogsOptions {
            max_pages: 2,
            ..Default::default()
        },
        ..Default::default()
    };
    let result = timeout(WATCHDOG, context.run("not executed", None, options))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.status().process_id(), CHILD);
    assert_eq!(result.status().completion().unwrap().exit_code, Some(7));
    assert_eq!(result.expose_stdout(), "A\0���B雪");
    assert_eq!(result.expose_stderr(), "���!�");
    let logs = result.raw_logs();
    assert_eq!(logs.stop(), ProcessLogCollectStop::PageBudget);
    assert_eq!(logs.resume_cursor(), Some("resume-secret"));
    assert_eq!(logs.pages().len(), 2);
    for (i, page) in logs.pages().iter().enumerate() {
        assert!(page.truncated_head());
        assert_eq!(page.first_available_cursor(), Some("first-secret"));
        assert!(!page.eof());
        assert_eq!(page.next_cursor(), ["next/secret", "resume-secret"][i]);
    }
    let frames = logs
        .pages()
        .iter()
        .flat_map(|p| p.frames())
        .collect::<Vec<_>>();
    assert_eq!(
        frames.iter().map(|f| f.timestamp_ms()).collect::<Vec<_>>(),
        (1..=8).collect::<Vec<_>>()
    );
    assert_eq!(frames[0].cursor(), "frame-1");
    assert_eq!(frames[0].data(), &[b'A', 0, 0xe2]);
    assert_eq!(frames[2].channel(), "unknown-secret");
    assert_eq!(frames[2].data(), b"ignored-secret");
    assert_eq!(frames[4].data(), &[0x82, 0xac, b'B']);
    assert_eq!(result.expose_outputs().len(), 2);
    assert!(!result.expose_outputs()[0].is_main_result());
    assert!(result.expose_outputs()[1].is_main_result());
    assert_eq!(
        result.expose_outputs()[1].expose_data(),
        json!({"application/json":{"ok":true}}).as_object().unwrap()
    );
    check_server(server, 2).await;
}

#[tokio::test]
async fn mime_selection_is_ordered_and_opaque_for_both_channels() {
    let mut frames = Vec::new();
    let cases = [
        (
            br#"{"text/plain":"whole-secret","application/nested":{"x":[null,true,3]}}"#.as_slice(),
            Some(json!({"text/plain":"whole-secret","application/nested":{"x":[null,true,3]}})),
        ),
        (
            br#"{"mime":"ignored","data":{"nested/key":[1,{"z":false}]}}"#,
            Some(json!({"nested/key":[1,{"z":false}]})),
        ),
        (
            br#"{"mime":"scalar/key","data":42}"#,
            Some(json!({"scalar/key":42})),
        ),
        (
            br#"{"mime":"null/key","data":null}"#,
            Some(json!({"null/key":null})),
        ),
        (br#"{"data":{}}"#, Some(json!({}))),
        (br#"{}"#, Some(json!({}))),
        (br#"{"data":42}"#, None),
        (br#"{"mime":false,"data":42}"#, None),
        (br#"{"mime":null,"data":null}"#, None),
    ];
    let mut expected = Vec::new();
    for channel in ["display", "execute_result"] {
        for (bytes, value) in &cases {
            frames.push(frame(channel, bytes, frames.len() as i64));
            if let Some(value) = value {
                expected.push((channel == "execute_result", value.clone()));
            }
        }
    }
    let (toolbox, server) = setup(vec![page(frames, "end", true)]).await;
    let context = toolbox
        .connect_interpreter_context(CONTEXT, "python")
        .unwrap();
    let result = timeout(
        WATCHDOG,
        context.run("not executed", None, Default::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.expose_outputs().len(), expected.len());
    for (output, (main, data)) in result.expose_outputs().iter().zip(expected) {
        assert_eq!(output.is_main_result(), main);
        assert_eq!(output.expose_data(), data.as_object().unwrap());
    }
    assert_eq!(result.raw_logs().stop(), ProcessLogCollectStop::Eof);
    assert_eq!(result.raw_logs().resume_cursor(), None);
    check_server(server, 1).await;
}

#[tokio::test]
async fn malformed_json_frames_are_skipped_without_losing_raw_or_later_values() {
    let deep = format!("{{\"x\":{}0{}}}", "[".repeat(130), "]".repeat(130)).into_bytes();
    let invalid: Vec<Vec<u8>> = vec![
        br#"{"x":1,"x":2}"#.to_vec(),
        vec![b'{', b'"', b'x', b'"', b':', b'"', 0xff, b'"', b'}'],
        br#"{"x":NaN}"#.to_vec(),
        br#"{"x":Infinity}"#.to_vec(),
        deep,
        br#"{"x":}"#.to_vec(),
        br#"[1,2]"#.to_vec(),
        br#"null"#.to_vec(),
    ];
    let mut frames = vec![frame("error", br#"{"ename":"earlier"}"#, 0)];
    for bytes in &invalid {
        frames.push(frame("display", bytes, frames.len() as i64));
        frames.push(frame("execute_result", bytes, frames.len() as i64));
        frames.push(frame("error", bytes, frames.len() as i64));
    }
    frames.push(frame(
        "display",
        br#"{"text/plain":"later"}"#,
        frames.len() as i64,
    ));
    let (toolbox, server) = setup(vec![page(frames, "end", true)]).await;
    let context = toolbox
        .connect_interpreter_context(CONTEXT, "python")
        .unwrap();
    let result = timeout(
        WATCHDOG,
        context.run("not executed", None, Default::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.expose_outputs().len(), 1);
    assert_eq!(
        result.expose_outputs()[0].expose_data().get("text/plain"),
        Some(&json!("later"))
    );
    assert_eq!(result.expose_error().unwrap().expose_name(), "earlier");
    let raw = result.raw_logs().pages()[0].frames();
    assert_eq!(raw.len(), invalid.len() * 3 + 2);
    for (i, bytes) in invalid.iter().enumerate() {
        for j in 0..3 {
            assert_eq!(raw[1 + 3 * i + j].data(), bytes);
        }
    }
    check_server(server, 1).await;
}

#[tokio::test]
async fn error_last_valid_wins_string_only_and_debug_is_redacted() {
    let frames = vec![
        frame("stdout", b"stdout-sentinel", 1),
        frame("stderr", b"stderr-sentinel", 2),
        frame("display", br#"{"mime-secret":{"nested":"payload-secret"}}"#, 3),
        frame("error", br#"{"ename":"old-name","evalue":"old-value","traceback":["old-trace"]}"#, 4),
        frame("error", br#"{"ename":"name-sentinel","evalue":"value-sentinel","traceback":["trace-one",4,false,null,"trace-two"]}"#, 5),
        frame("error", br#"{"ename":"duplicate","ename":"invalid"}"#, 6),
        frame("error", b"false", 7),
    ];
    let (toolbox, server) = setup(vec![page(frames, "end", true)]).await;
    let context = toolbox
        .connect_interpreter_context(CONTEXT, "python")
        .unwrap();
    let result = timeout(
        WATCHDOG,
        context.run("not executed", None, Default::default()),
    )
    .await
    .unwrap()
    .unwrap();
    let error = result.expose_error().unwrap();
    assert_eq!(error.expose_name(), "name-sentinel");
    assert_eq!(error.expose_value(), "value-sentinel");
    assert_eq!(error.expose_traceback(), ["trace-one", "trace-two"]);
    assert_eq!(
        result.expose_outputs()[0].expose_data().get("mime-secret"),
        Some(&json!({"nested":"payload-secret"}))
    );
    assert_eq!(result.expose_stdout(), "stdout-sentinel");
    assert_eq!(result.expose_stderr(), "stderr-sentinel");
    let debug = format!("{result:?} {:?} {error:?}", result.expose_outputs()[0]);
    for secret in [
        "stdout-sentinel",
        "stderr-sentinel",
        "mime-secret",
        "payload-secret",
        "name-sentinel",
        "value-sentinel",
        "trace-one",
        "trace-two",
        CONTEXT,
        CHILD,
        TOKEN,
    ] {
        assert!(!debug.contains(secret), "result debug leaked a sentinel");
    }
    check_server(server, 1).await;
}

#[tokio::test]
async fn mistyped_and_empty_last_valid_error_override_previous_error() {
    for last in [
        br#"{"ename":42,"evalue":false,"traceback":null}"#.as_slice(),
        br#"{}"#,
        br#"{"ename":null,"evalue":0,"traceback":"not-array"}"#,
    ] {
        let frames = vec![
            frame(
                "error",
                br#"{"ename":"old","evalue":"old","traceback":["old"]}"#,
                1,
            ),
            frame("error", last, 2),
            frame("error", b"[1]", 3),
        ];
        let (toolbox, server) = setup(vec![page(frames, "end", true)]).await;
        let context = toolbox
            .connect_interpreter_context(CONTEXT, "python")
            .unwrap();
        let result = timeout(
            WATCHDOG,
            context.run("not executed", None, Default::default()),
        )
        .await
        .unwrap()
        .unwrap();
        let error = result.expose_error().unwrap();
        assert_eq!(error.expose_name(), "");
        assert_eq!(error.expose_value(), "");
        assert!(error.expose_traceback().is_empty());
        check_server(server, 1).await;
    }
}

#[tokio::test]
async fn production_driver_checks_deadline_after_retained_frame_projection() {
    use crate::{Error, ProcessExecutionPhase, ProcessTerminalReason};
    for offset in [-1_i64, 0, 1] {
        let (toolbox, server) = setup(vec![page(
            vec![frame("stdout", b"retained frame", 1)],
            "",
            true,
        )])
        .await;
        let context = toolbox
            .connect_interpreter_context(CONTEXT, "python")
            .unwrap();
        let result = timeout(
            WATCHDOG,
            context.run_with_projection_clock(
                "not executed",
                None,
                ExecuteProcessOptions::default(),
                |deadline| {
                    if offset < 0 {
                        deadline - Duration::from_millis(1)
                    } else {
                        deadline + Duration::from_millis(offset as u64)
                    }
                },
            ),
        )
        .await
        .unwrap();
        if offset < 0 {
            let value = result.unwrap();
            assert_eq!(value.expose_stdout(), "retained frame");
            assert_eq!(value.raw_logs().pages()[0].frames().len(), 1);
            assert_eq!(value.status().completion().unwrap().exit_code, Some(7));
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.phase(), ProcessExecutionPhase::Logs);
            assert_eq!(error.error(), &Error::ProcessExecutionTimeout);
            assert_eq!(error.process_id(), Some(CHILD));
            let status = error.status().unwrap();
            assert_eq!(status.process_id(), CHILD);
            let completion = status.completion().unwrap();
            assert_eq!(completion.exit_code, Some(7));
            assert_eq!(completion.reason, Some(ProcessTerminalReason::Exited));
        }
        check_server(server, 1).await;
    }
}

#[tokio::test]
async fn locally_prepared_public_context_run_separates_platform_and_toolbox() {
    use crate::{DaytonaClient, DaytonaConfig};
    const KEY: &str = "platform-key-203";
    let toolbox = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prepared-box", toolbox.local_addr().unwrap());
    let platform = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", platform.local_addr().unwrap());
    let platform_task = tokio::spawn(async move {
        let replies = [
            json!({"id":"sandbox","name":"n","status":"future","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":endpoint}),
            json!({"access_token":TOKEN,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["toolbox:exec"],"ports":[]}),
        ];
        for (i, body) in replies.iter().enumerate() {
            let (mut stream, _) = timeout(WATCHDOG, platform.accept()).await.unwrap().unwrap();
            let req = read_request(&mut stream).await;
            let path = if i == 0 {
                "GET /sandboxes/sandbox HTTP/1.1\r\n"
            } else {
                "POST /sandboxes/sandbox/access-token HTTP/1.1\r\n"
            };
            assert!(req.starts_with(path));
            assert!(req
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {KEY}")));
            assert!(!req.contains(TOKEN));
            if i == 1 {
                assert_eq!(
                    req.split_once("\r\n\r\n").unwrap().1,
                    r#"{"operations":["toolbox:exec"],"ports":[]}"#
                );
            }
            stream.write_all(&reply(body)).await.unwrap();
        }
        platform
    });
    let toolbox_task = tokio::spawn(async move {
        for (i, body) in [
            dto(),
            dto(),
            page(
                vec![
                    frame("stdout", b"projected", 1),
                    frame("display", br#"{"text/plain":"ok"}"#, 2),
                ],
                "",
                true,
            ),
        ]
        .iter()
        .enumerate()
        {
            let (mut stream, _) = timeout(WATCHDOG, toolbox.accept()).await.unwrap().unwrap();
            let req = read_request(&mut stream).await;
            let expected = match i {
                0 => "POST /prepared-box/sandbox/processes HTTP/1.1\r\n",
                1 => "GET /prepared-box/sandbox/processes/child%20%2F%E2%98%83%3F%25 HTTP/1.1\r\n",
                _ => "GET /prepared-box/sandbox/processes/child%20%2F%E2%98%83%3F%25/logs?encoding=base64&limit=128 HTTP/1.1\r\n",
            };
            assert!(req.starts_with(expected), "{req}");
            assert!(req
                .to_ascii_lowercase()
                .contains("authorization: bearer bearer-secret"));
            assert!(!req.contains(KEY));
            stream.write_all(&reply(body)).await.unwrap();
        }
        assert!(timeout(Duration::from_millis(200), toolbox.accept())
            .await
            .is_err());
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(base),
    })
    .unwrap();
    let prepared = timeout(WATCHDOG, client.prepare_toolbox("sandbox"))
        .await
        .unwrap()
        .unwrap();
    let platform = timeout(WATCHDOG, platform_task).await.unwrap().unwrap();
    let context = prepared
        .connect_interpreter_context(CONTEXT, "python")
        .unwrap();
    let result = timeout(
        WATCHDOG,
        context.run("not executed", None, ExecuteProcessOptions::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.expose_stdout(), "projected");
    assert_eq!(result.expose_outputs()[0].expose_data()["text/plain"], "ok");
    timeout(WATCHDOG, toolbox_task).await.unwrap().unwrap();
    assert!(timeout(Duration::from_millis(200), platform.accept())
        .await
        .is_err());
}
