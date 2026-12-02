use super::*;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn options() -> CollectProcessLogsOptions {
    CollectProcessLogsOptions::default()
}
fn frame(data: &str) -> Value {
    json!({"cursor":"frame-secret", "channel":"channel-secret", "timestamp":0, "data":data})
}
fn page(next: &str, eof: bool, frames: Vec<Value>) -> Value {
    json!({"frames":frames,"nextCursor":next,"truncatedHead":false,"eof":eof})
}
async fn server(
    replies: Vec<(u16, String)>,
) -> (PreparedToolbox, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/prefix/box%2Fid", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for (status, body) in replies {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut b = [0; 2048];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = socket.read(&mut b).await.unwrap();
                assert!(n > 0);
                request.extend_from_slice(&b[..n]);
            }
            requests.push(String::from_utf8(request).unwrap());
            let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            socket.write_all(response.as_bytes()).await.unwrap();
        }
        requests
    });
    (
        PreparedToolbox {
            endpoint,
            token: "token-secret".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        },
        task,
    )
}
fn replies(pages: Vec<Value>) -> Vec<(u16, String)> {
    pages.into_iter().map(|p| (200, p.to_string())).collect()
}
#[tokio::test]
async fn ordered_pages_and_route() {
    let mut a = page("a/☃", false, vec![frame("AP8=")]);
    a["truncatedHead"] = json!(true);
    a["firstAvailableCursor"] = json!("first-secret");
    let mut b = page("b", true, vec![frame("AP8=")]);
    b["firstAvailableCursor"] = json!("changed-secret");
    let (p, t) = server(replies(vec![a, b])).await;
    let opts = CollectProcessLogsOptions {
        cursor: Some("".into()),
        page_limit: 5,
        max_frames: 2,
        ..options()
    };
    let result = p.collect_process_logs(" x/☃", opts).await.unwrap();
    assert_eq!(result.stop(), ProcessLogCollectStop::Eof);
    assert_eq!(result.resume_cursor(), None);
    assert_eq!(result.pages().len(), 2);
    assert!(result.pages()[0].truncated_head());
    assert_eq!(
        result.pages()[0].first_available_cursor(),
        Some("first-secret")
    );
    assert_eq!(
        result.pages()[1].first_available_cursor(),
        Some("changed-secret")
    );
    assert_eq!(result.pages()[1].frames()[0].data(), &[0, 255]);
    let req = t.await.unwrap();
    assert!(req[0].starts_with("GET /prefix/box%2Fid/processes/%20x%2F%E2%98%83/logs?encoding=base64&limit=2&cursor= HTTP/1.1\r\n"));
    assert!(req[1].starts_with("GET /prefix/box%2Fid/processes/%20x%2F%E2%98%83/logs?encoding=base64&limit=1&cursor=a%2F%E2%98%83 HTTP/1.1\r\n"));
    for r in req {
        let lower = r.to_lowercase();
        assert!(lower.contains("authorization: bearer token-secret"));
        assert!(!lower.contains("follow="));
    }
    let text = format!(
        "{result:?} {:?} {:?}",
        result.pages()[0],
        result.pages()[0].frames()[0]
    );
    for secret in [
        "frame-secret",
        "channel-secret",
        "first-secret",
        "changed-secret",
        "AP8=",
    ] {
        assert!(!text.contains(secret));
    }
}
#[tokio::test]
async fn stops_and_priority() {
    use ProcessLogCollectStop::*;
    let cases = vec![
        (page("", true, vec![]), Eof),
        (page("", false, vec![]), EmptyCursor),
        (page("fresh", false, vec![]), EmptyPage),
        (
            page(&"x".repeat(4097), false, vec![frame("")]),
            CursorTooLong,
        ),
        (page(&"x".repeat(4097), true, vec![]), Eof),
        (page("seed", false, vec![frame("")]), CursorCycle),
        (page("seed", true, vec![]), Eof),
    ];
    for (p1, stop) in cases {
        let (p, t) = server(replies(vec![p1])).await;
        let o = CollectProcessLogsOptions {
            cursor: Some("seed".into()),
            ..options()
        };
        let r = p.collect_process_logs("id", o).await.unwrap();
        assert_eq!(r.stop(), stop);
        assert_eq!(r.resume_cursor(), None);
        assert_eq!(t.await.unwrap().len(), 1);
    }
    let (p, t) = server(replies(vec![
        page("a", false, vec![frame("")]),
        page("b", false, vec![frame("")]),
        page("a", false, vec![frame("")]),
    ]))
    .await;
    let r = p.collect_process_logs("id", options()).await.unwrap();
    assert_eq!(r.stop(), CursorCycle);
    assert_eq!(r.pages().len(), 3);
    assert_eq!(t.await.unwrap().len(), 3);
}
#[tokio::test]
async fn budgets_and_overshoot() {
    use ProcessLogCollectStop::*;
    for (o, stop) in [
        (
            CollectProcessLogsOptions {
                max_pages: 1,
                max_frames: 1,
                max_decoded_bytes: 1,
                ..options()
            },
            PageBudget,
        ),
        (
            CollectProcessLogsOptions {
                max_frames: 1,
                max_decoded_bytes: 1,
                ..options()
            },
            FrameBudget,
        ),
        (
            CollectProcessLogsOptions {
                max_decoded_bytes: 1,
                ..options()
            },
            ByteBudget,
        ),
    ] {
        let (p, t) = server(replies(vec![page("next", false, vec![frame("eA==")])])).await;
        let r = p.collect_process_logs("id", o).await.unwrap();
        assert_eq!(r.stop(), stop);
        assert_eq!(r.resume_cursor(), Some("next"));
        t.await.unwrap();
    }
    for eof in [false, true] {
        let (p, t) = server(replies(vec![page("next", eof, vec![frame("eHk=")])])).await;
        let o = CollectProcessLogsOptions {
            max_decoded_bytes: 1,
            ..options()
        };
        assert_eq!(
            p.collect_process_logs("id", o).await.unwrap_err(),
            Error::ProcessLogCollectLimitExceeded
        );
        t.await.unwrap();
        let (p, t) = server(replies(vec![page("next", eof, vec![frame(""), frame("")])])).await;
        let o = CollectProcessLogsOptions {
            max_frames: 1,
            ..options()
        };
        assert_eq!(
            p.collect_process_logs("id", o).await.unwrap_err(),
            Error::ProcessLogCollectLimitExceeded
        );
        t.await.unwrap();
    }
    let (p, t) = server(replies(vec![
        page("next", false, vec![frame("eA==")]),
        page("end", true, vec![frame("eHk=")]),
    ]))
    .await;
    let o = CollectProcessLogsOptions {
        max_decoded_bytes: 2,
        ..options()
    };
    assert_eq!(
        p.collect_process_logs("id", o).await.unwrap_err(),
        Error::ProcessLogCollectLimitExceeded
    );
    assert_eq!(t.await.unwrap().len(), 2);
}
#[tokio::test]
async fn validation_and_laziness() {
    let (p, t) = server(vec![]).await;
    let invalids = vec![
        CollectProcessLogsOptions {
            page_limit: 0,
            ..options()
        },
        CollectProcessLogsOptions {
            page_limit: 257,
            ..options()
        },
        CollectProcessLogsOptions {
            max_pages: 0,
            ..options()
        },
        CollectProcessLogsOptions {
            max_pages: 17,
            ..options()
        },
        CollectProcessLogsOptions {
            max_frames: usize::MAX,
            ..options()
        },
        CollectProcessLogsOptions {
            max_frames: 0,
            ..options()
        },
        CollectProcessLogsOptions {
            max_decoded_bytes: usize::MAX,
            ..options()
        },
        CollectProcessLogsOptions {
            max_decoded_bytes: 0,
            ..options()
        },
        CollectProcessLogsOptions {
            cursor: Some("é".repeat(2049)),
            ..options()
        },
        CollectProcessLogsOptions {
            timeout: Duration::ZERO,
            ..options()
        },
        CollectProcessLogsOptions {
            timeout: Duration::from_secs(86401),
            ..options()
        },
    ];
    for o in invalids {
        assert_eq!(
            p.collect_process_logs("id", o).await.unwrap_err(),
            Error::InvalidLogCollectOptions
        );
    }
    assert_eq!(
        p.collect_process_logs(
            "",
            CollectProcessLogsOptions {
                max_pages: 0,
                ..options()
            }
        )
        .await
        .unwrap_err(),
        Error::InvalidProcessId
    );
    let future = p.collect_process_logs("id", options());
    drop(future);
    assert_eq!(t.await.unwrap().len(), 0);
    assert!(!format!(
        "{:?}",
        CollectProcessLogsOptions {
            cursor: Some("secret".into()),
            ..options()
        }
    )
    .contains("secret"));
    let (p, t) = server(replies(vec![page("", true, vec![])])).await;
    let o = CollectProcessLogsOptions {
        page_limit: 256,
        max_pages: 16,
        max_frames: 4096,
        max_decoded_bytes: 1_048_576,
        timeout: Duration::from_secs(86400),
        cursor: Some("x".repeat(4096)),
    };
    assert_eq!(
        p.collect_process_logs("id", o).await.unwrap().stop(),
        ProcessLogCollectStop::Eof
    );
    t.await.unwrap();
}
#[tokio::test]
async fn errors_are_terminal_without_partial() {
    for status in [301, 401, 403, 404, 409, 500, 503] {
        let (p, t) = server(vec![
            (200, page("next", false, vec![frame("")]).to_string()),
            (status, "secret".into()),
        ])
        .await;
        let e = p
            .collect_process_logs("secret-id", options())
            .await
            .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        assert!(!format!("{e:?} {e}").contains("secret"));
        assert_eq!(t.await.unwrap().len(), 2);
    }
    let (p, t) = server(vec![
        (200, page("next", false, vec![frame("")]).to_string()),
        (200, "bad secret".into()),
    ])
    .await;
    assert_eq!(
        p.collect_process_logs("id", options()).await.unwrap_err(),
        Error::InvalidResponse
    );
    assert_eq!(t.await.unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn deadline_wins_even_if_future_completes_at_tie() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let result = process::before_collect_deadline(deadline, async {
        tokio::time::advance(Duration::from_secs(1)).await;
        true
    })
    .await;
    assert_eq!(result, Err(Error::ProcessLogCollectTimeout));
}

#[tokio::test]
async fn stalled_request_body_and_cancel() {
    for mode in 0..4 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = PreparedToolbox {
            endpoint: format!("http://{}", l.local_addr().unwrap()),
            token: "secret".into(),
            expires_at: "x".into(),
        };
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0);
                request.extend_from_slice(&buf[..n]);
            }
            if mode == 1 {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{").await.unwrap();
            }
            seen_tx.send(()).unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await;
            assert!(tokio::time::timeout(Duration::from_millis(150), l.accept())
                .await
                .is_err());
        });
        let task = tokio::spawn(async move {
            let timeout = if mode == 2 {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(100)
            };
            let req = if mode == 2 {
                Duration::from_millis(100)
            } else {
                Duration::from_secs(2)
            };
            p.collect_process_logs_inner(
                "secret-id",
                CollectProcessLogsOptions {
                    timeout,
                    ..options()
                },
                req,
            )
            .await
        });
        seen_rx.await.unwrap();
        if mode == 3 {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(
                err,
                if mode == 2 {
                    Error::Timeout
                } else {
                    Error::ProcessLogCollectTimeout
                }
            );
            assert!(!format!("{err:?} {err}").contains("secret"));
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn strict_pages_and_frame_count_cap_propagate() {
    let valid = page("next", false, vec![frame("eA==")]).to_string();
    let mut bads = vec![
        valid.replace(
            "\"channel\":\"channel-secret\"",
            "\"channel\":\"channel-secret\",\"channel\":\"other\"",
        ),
        valid.replace("\"timestamp\":0", "\"timestamp\":1.5"),
        valid.replace("\"data\":\"eA==\"", "\"data\":\"!!!!\""),
    ];
    let mut deep = valid.clone();
    deep.pop();
    deep.push_str(",\"unknown\":");
    deep.push_str(&"[".repeat(130));
    deep.push_str("null");
    deep.push_str(&"]".repeat(130));
    deep.push('}');
    bads.push(deep);
    for bad in bads {
        assert_ne!(bad, valid);
        let (p, t) = server(vec![
            (200, page("a", false, vec![frame("")]).to_string()),
            (200, bad),
        ])
        .await;
        assert_eq!(
            p.collect_process_logs("id", options()).await.unwrap_err(),
            Error::InvalidResponse
        );
        assert_eq!(t.await.unwrap().len(), 2);
    }
    let (p, t) = server(replies(vec![page("x", false, vec![frame(""); 257])])).await;
    assert_eq!(
        p.collect_process_logs("id", options()).await.unwrap_err(),
        Error::ResponseTooLarge
    );
    t.await.unwrap();
}

#[tokio::test]
async fn bounded_many_empty_frames_and_large_cursors() {
    let pages: Vec<_> = (0..16)
        .map(|i| {
            page(
                &format!("{i:04}{}", "x".repeat(4092)),
                false,
                vec![frame(""); 256],
            )
        })
        .collect();
    let (p, t) = server(replies(pages)).await;
    let o = CollectProcessLogsOptions {
        page_limit: 256,
        max_pages: 16,
        max_frames: 4096,
        ..options()
    };
    let r = p.collect_process_logs("id", o).await.unwrap();
    assert_eq!(r.stop(), ProcessLogCollectStop::PageBudget);
    assert_eq!(r.pages().len(), 16);
    assert_eq!(
        r.pages().iter().map(|p| p.frames().len()).sum::<usize>(),
        4096
    );
    assert_eq!(r.resume_cursor().unwrap().len(), 4096);
    assert_eq!(t.await.unwrap().len(), 16);
}

#[tokio::test]
async fn later_transport_and_deadline_discard_prior_page() {
    for stall in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = PreparedToolbox {
            endpoint: format!("http://{}", l.local_addr().unwrap()),
            token: "token-secret".into(),
            expires_at: "x".into(),
        };
        let server = tokio::spawn(async move {
            for i in 0..2 {
                let (mut s, _) = l.accept().await.unwrap();
                let mut req = Vec::new();
                let mut b = [0; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut b).await.unwrap();
                    assert!(n > 0);
                    req.extend_from_slice(&b[..n]);
                }
                if i == 0 {
                    let body = page("next-secret", false, vec![frame("eA==")]).to_string();
                    s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
                } else if stall {
                    let _ = tokio::time::timeout(Duration::from_secs(1), s.read(&mut b)).await;
                }
            }
            assert!(tokio::time::timeout(Duration::from_millis(100), l.accept())
                .await
                .is_err());
        });
        let o = CollectProcessLogsOptions {
            timeout: Duration::from_millis(150),
            ..options()
        };
        let e = p.collect_process_logs("id-secret", o).await.unwrap_err();
        assert_eq!(
            e,
            if stall {
                Error::ProcessLogCollectTimeout
            } else {
                Error::Transport
            }
        );
        assert!(!format!("{e} {e:?}").contains("secret"));
        server.await.unwrap();
    }
}

#[tokio::test]
async fn unpolled_future_and_invalid_options_do_not_connect() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = PreparedToolbox {
        endpoint: format!("http://{}", l.local_addr().unwrap()),
        token: "secret".into(),
        expires_at: "x".into(),
    };
    let future = p.collect_process_logs("id", options());
    drop(future);
    assert_eq!(
        p.collect_process_logs(
            "id",
            CollectProcessLogsOptions {
                max_pages: 0,
                ..options()
            }
        )
        .await
        .unwrap_err(),
        Error::InvalidLogCollectOptions
    );
    assert!(tokio::time::timeout(Duration::from_millis(100), l.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn deadline_spans_completed_pages() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = PreparedToolbox {
        endpoint: format!("http://{}", l.local_addr().unwrap()),
        token: "secret".into(),
        expires_at: "x".into(),
    };
    let s = tokio::spawn(async move {
        for i in 0..2 {
            let (mut socket, _) = l.accept().await.unwrap();
            let mut req = Vec::new();
            let mut b = [0; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = socket.read(&mut b).await.unwrap();
                assert!(n > 0);
                req.extend_from_slice(&b[..n]);
            }
            tokio::time::sleep(Duration::from_millis(90)).await;
            let body =
                page(if i == 0 { "next" } else { "end" }, i == 1, vec![frame("")]).to_string();
            let _=socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await;
        }
        assert!(tokio::time::timeout(Duration::from_millis(100), l.accept())
            .await
            .is_err());
    });
    let e = p
        .collect_process_logs(
            "id",
            CollectProcessLogsOptions {
                timeout: Duration::from_millis(150),
                ..options()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e, Error::ProcessLogCollectTimeout);
    s.await.unwrap();
}

#[tokio::test]
async fn later_page_ignoring_remaining_frame_limit_fails_closed() {
    for eof in [false, true] {
        let (p, t) = server(replies(vec![
            page("next", false, vec![frame("")]),
            page("end", eof, vec![frame(""), frame("")]),
        ]))
        .await;
        let o = CollectProcessLogsOptions {
            max_frames: 2,
            ..options()
        };
        assert_eq!(
            p.collect_process_logs("id", o).await.unwrap_err(),
            Error::ProcessLogCollectLimitExceeded
        );
        let requests = t.await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].starts_with("GET /prefix/box%2Fid/processes/id/logs?encoding=base64&limit=1&cursor=next HTTP/1.1\r\n"));
    }
}

#[tokio::test]
async fn deadline_wins_after_accounting_oversized_later_page() {
    let (p, t) = server(replies(vec![
        page("next", false, vec![frame("")]),
        page("end", true, vec![frame(""), frame("")]),
    ]))
    .await;
    let o = CollectProcessLogsOptions {
        max_frames: 2,
        ..options()
    };
    let mut calls = 0;
    let e = p
        .collect_process_logs_with_accounting_clock("id", o, Duration::from_secs(2), || {
            calls += 1;
            tokio::time::Instant::now()
                + if calls == 2 {
                    Duration::from_secs(30)
                } else {
                    Duration::ZERO
                }
        })
        .await
        .unwrap_err();
    assert_eq!(e, Error::ProcessLogCollectTimeout);
    assert_eq!(calls, 2);
    assert_eq!(t.await.unwrap().len(), 2);
}
