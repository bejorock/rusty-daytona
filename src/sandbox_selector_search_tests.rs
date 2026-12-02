use super::*;
use crate::DaytonaConfig;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const KEY: &str = "synthetic-selector-secret";
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/prefix", l.local_addr().unwrap());
    (l, url)
}
fn client(url: &str, key: &str, cap: usize, deadline: Duration) -> DaytonaClient {
    DaytonaClient::build(
        DaytonaConfig {
            api_key: Some(key.into()),
            api_url: Some(url.into()),
        },
        deadline,
        cap,
    )
    .unwrap()
}
async fn accept(l: &TcpListener) -> (TcpStream, String) {
    let (mut s, _) = timeout(WATCH, l.accept()).await.unwrap().unwrap();
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        let mut b = [0; 1024];
        let n = timeout(WATCH, s.read(&mut b)).await.unwrap().unwrap();
        assert!(n > 0);
        data.extend_from_slice(&b[..n]);
    }
    (s, String::from_utf8(data).unwrap())
}
async fn no_extra(l: &TcpListener) {
    assert!(timeout(Duration::from_millis(100), l.accept())
        .await
        .is_err());
}
async fn response(s: &mut TcpStream, status: &str, headers: &str, body: &str) {
    s.write_all(
        format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
}
fn detail(id: &str) -> Value {
    json!({"id":id,"name":"private-name","status":"running","class":"small","region_id":"r","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[]})
}
fn page(items: Vec<Value>) -> String {
    json!({"sandboxes":items,"total":9,"total_relation":"gte","next_cursor":"private-cursor"})
        .to_string()
}
fn assert_headers(req: &str, key: &str) {
    let lower = req.to_ascii_lowercase();
    for h in [
        format!("authorization: bearer {key}"),
        "accept: application/json".into(),
        "accept-encoding: identity".into(),
        "x-daytona-source: sdk-rust".into(),
        format!("x-daytona-sdk-version: {}", env!("CARGO_PKG_VERSION")),
        format!("user-agent: sdk-rust/{}", env!("CARGO_PKG_VERSION")),
    ] {
        assert!(lower.contains(&format!("\r\n{h}\r\n")));
    }
    assert!(req.ends_with("\r\n\r\n"));
    assert!(!lower.contains("content-length:"));
}
#[tokio::test]
async fn full_wire_and_default_snapshot() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for (target,key) in [
            ("/prefix/sandboxes/search?q=+%C3%A9%2F%2B%0A&status=queued%2Cpending%2Cassigned%2Cbooting%2Crunning%2Cpausing%2Cpaused%2Cstopping%2Cstopped%2Cdeleting%2Cdeleted%2Cfailed%2Clost&class=macos%2Clinux%2Cmacos&region_ids=+%2F%E9%9B%AA%0A%2Cr%2Cr&image_ref=&image_ref_prefix=a%26b&spot=false&forked_from=%3F&sort=last_activity_at&order=desc&name_prefix=n+%25&id_prefix=%23&cursor=%2F%2B%E9%9B%AA&limit=200", KEY),
            ("/prefix/sandboxes/search", "another-synthetic-key"),
            ("/prefix/sandboxes/search", KEY),
        ] {
            let (mut s,req)=accept(&l).await;
            assert!(req.starts_with(&format!("GET {target} HTTP/1.1\r\n")), "{req}");
            assert_headers(&req,key);
            response(&mut s,"200 OK","Content-Type: application/json\r\n",&page(vec![detail("first"),detail("second")])).await;
        }
        no_extra(&l).await;
    });
    let c = client(&url, KEY, 65_536, WATCH);
    let selectors = SandboxSearchSelectors {
        states: Some(&[
            SandboxState::Queued,
            SandboxState::Creating,
            SandboxState::Starting,
            SandboxState::Started,
            SandboxState::Pausing,
            SandboxState::Paused,
            SandboxState::Stopping,
            SandboxState::Stopped,
            SandboxState::Destroying,
            SandboxState::Destroyed,
            SandboxState::Error,
            SandboxState::Creating,
            SandboxState::Error,
        ]),
        sandbox_classes: Some(&[
            SandboxSearchClass::Macos,
            SandboxSearchClass::Linux,
            SandboxSearchClass::Macos,
        ]),
        regions: Some(&[" /雪\n", "r", "r"]),
        sort: Some(SandboxSearchSort::LastActivityAt),
        order: Some(SandboxSearchOrder::Desc),
    };
    assert_eq!(
        format!("{selectors:?}"),
        "SandboxSearchSelectors([REDACTED])"
    );
    assert_eq!(
        format!("{:?}", SandboxSearchSelectors::default()),
        "SandboxSearchSelectors([REDACTED])"
    );
    let p = c
        .search_sandboxes_with_selectors(
            SearchSandboxesOptions {
                q: Some(" é/+\n"),
                image_ref: Some(""),
                image_ref_prefix: Some("a&b"),
                spot: Some(false),
                forked_from: Some("?"),
                name_prefix: Some("n %"),
                id_prefix: Some("#"),
                cursor: Some("/+雪"),
                limit: Some(200),
            },
            selectors,
        )
        .await
        .unwrap();
    assert_eq!(format!("{p:?}"), "SandboxSearchPage([REDACTED])");
    assert_eq!(
        p.expose_items()
            .iter()
            .map(|i| i.id.as_str())
            .collect::<Vec<_>>(),
        ["first", "second"]
    );
    assert_eq!(p.expose_next_cursor(), Some("private-cursor"));
    assert_eq!(p.total(), 9);
    assert_eq!(p.expose_raw_total_relation(), "gte");
    client(&url, "another-synthetic-key", 65_536, WATCH)
        .search_sandboxes_with_selectors(Default::default(), Default::default())
        .await
        .unwrap();
    c.search_sandboxes(Default::default()).await.unwrap();
    server.await.unwrap();
}
#[tokio::test]
async fn sort_order_choices() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for target in [
            "created_at",
            "updated_at",
            "last_activity_at",
            "name",
            "cores",
            "memory_mib",
            "disk_mib",
        ] {
            for order in ["asc", "desc"] {
                let (mut s, req) = accept(&l).await;
                assert!(req.starts_with(&format!(
                    "GET /prefix/sandboxes/search?sort={target}&order={order} HTTP/1.1\r\n"
                )));
                response(
                    &mut s,
                    "200 OK",
                    "Content-Type: application/json\r\n",
                    &page(vec![]),
                )
                .await;
            }
        }
        no_extra(&l).await;
    });
    let c = client(&url, KEY, 65_536, WATCH);
    for sort in [
        SandboxSearchSort::CreatedAt,
        SandboxSearchSort::UpdatedAt,
        SandboxSearchSort::LastActivityAt,
        SandboxSearchSort::Name,
        SandboxSearchSort::Cores,
        SandboxSearchSort::MemoryMib,
        SandboxSearchSort::DiskMib,
    ] {
        for order in [SandboxSearchOrder::Asc, SandboxSearchOrder::Desc] {
            c.search_sandboxes_with_selectors(
                Default::default(),
                SandboxSearchSelectors {
                    sort: Some(sort),
                    order: Some(order),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
    }
    server.await.unwrap();
}
#[tokio::test]
async fn invalid_preflight_without_io() {
    let (l, url) = listener().await;
    let c = client(&url, KEY, 65_536, WATCH);
    let selectors = [
        SandboxSearchSelectors {
            states: Some(&[]),
            ..Default::default()
        },
        SandboxSearchSelectors {
            states: Some(&[SandboxState::Started, SandboxState::Unknown]),
            ..Default::default()
        },
        SandboxSearchSelectors {
            sandbox_classes: Some(&[]),
            ..Default::default()
        },
        SandboxSearchSelectors {
            regions: Some(&[]),
            ..Default::default()
        },
        SandboxSearchSelectors {
            regions: Some(&["private-marker", ""]),
            ..Default::default()
        },
        SandboxSearchSelectors {
            regions: Some(&["private-marker,region"]),
            ..Default::default()
        },
        SandboxSearchSelectors {
            states: Some(&[SandboxState::Unknown]),
            sandbox_classes: Some(&[]),
            regions: Some(&["private-marker,region"]),
            ..Default::default()
        },
        SandboxSearchSelectors {
            sandbox_classes: Some(&[]),
            regions: Some(&["private-marker,region"]),
            ..Default::default()
        },
    ];
    for s in selectors {
        let e = c
            .search_sandboxes_with_selectors(
                SearchSandboxesOptions {
                    q: Some("private-marker"),
                    ..Default::default()
                },
                s.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidConfig);
        for text in [format!("{e:?}"), format!("{e}")] {
            assert!(!text.contains("private-marker"));
        }
        let e = c
            .search_sandboxes_with_selectors(
                SearchSandboxesOptions {
                    limit: Some(0),
                    ..Default::default()
                },
                s,
            )
            .await
            .unwrap_err();
        assert_eq!(e, Error::InvalidSearchLimit);
    }
    no_extra(&l).await;
}
#[tokio::test]
async fn strict_projection_and_streamed_cap() {
    let mut overflow = vec![detail("x"); 201];
    overflow[0] = json!({});
    let cases = [
        (page(vec![detail("x"); 200]), None),
        (page(overflow), Some(Error::ResponseTooLarge)),
        (
            page(vec![detail("x"), json!({"id":"bad"})]),
            Some(Error::InvalidResponse),
        ),
        ("{}".into(), Some(Error::InvalidResponse)),
    ];
    let replies = cases.iter().map(|(b, _)| b.clone()).collect::<Vec<_>>();
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for body in replies {
            let (mut s, _) = accept(&l).await;
            response(
                &mut s,
                "200 OK",
                "Content-Type: application/json\r\n",
                &body,
            )
            .await;
        }
        for h in [
            "Content-Type: text/plain\r\n",
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
        ] {
            let (mut s, _) = accept(&l).await;
            response(&mut s, "200 OK", h, &page(vec![])).await;
        }
        no_extra(&l).await;
    });
    let c = client(&url, KEY, 65_536, WATCH);
    for (_, expected) in cases {
        let result = c
            .search_sandboxes_with_selectors(Default::default(), Default::default())
            .await;
        assert_eq!(result.as_ref().err().cloned(), expected);
        if let Err(e) = result {
            for text in [format!("{e}"), format!("{e:?}")] {
                assert!(!text.contains(KEY));
                assert!(!text.contains(&url));
            }
        }
    }
    for _ in 0..2 {
        assert_eq!(
            c.search_sandboxes_with_selectors(Default::default(), Default::default())
                .await
                .err(),
            Some(Error::InvalidResponse)
        );
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn observed_streamed_selector_cap() {
    for over in [false, true] {
        let (l, url) = listener().await;
        let body = page(vec![]);
        let cap = body.len() - usize::from(over);
        let (seen, observed) = tokio::sync::oneshot::channel();
        crate::resource_json::RESOURCE_CHUNK_OBSERVER
            .with(|slot| assert!(slot.borrow_mut().replace(seen).is_none()));
        let (release, released) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, request) = accept(&l).await;
            assert!(request.starts_with("GET /prefix/sandboxes/search HTTP/1.1\r\n"));
            let split = 8;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").await.unwrap();
            s.write_all(format!("{split:x}\r\n{}\r\n", &body[..split]).as_bytes())
                .await
                .unwrap();
            timeout(WATCH, released).await.unwrap().unwrap();
            let rest = &body[split..];
            s.write_all(format!("{:x}\r\n{rest}\r\n0\r\n\r\n", rest.len()).as_bytes())
                .await
                .unwrap();
        });
        let operation = tokio::spawn(async move {
            client(&url, KEY, cap, WATCH)
                .search_sandboxes_with_selectors(Default::default(), Default::default())
                .await
        });
        timeout(WATCH, observed).await.unwrap().unwrap();
        release.send(()).unwrap();
        let result = timeout(WATCH, operation).await.unwrap().unwrap();
        if over {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        } else {
            assert!(result.is_ok());
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn status_wins_and_does_not_follow_redirect() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        for status in [404, 501, 503, 302] {
            let (mut s, req) = accept(&l).await;
            assert!(req.starts_with(
                "GET /prefix/sandboxes/search?region_ids=private-region HTTP/1.1\r\n"
            ));
            s.write_all(format!("HTTP/1.1 {status} Error\r\nLocation: http://127.0.0.1:1/private-redirect\r\nContent-Encoding: gzip\r\nContent-Length: 99999\r\n\r\nprivate-body").as_bytes()).await.unwrap();
            let mut b = [0];
            assert!(matches!(
                timeout(WATCH, s.read(&mut b)).await.unwrap(),
                Ok(0) | Err(_)
            ));
        }
        no_extra(&l).await;
    });
    let c = client(&url, KEY, 65_536, WATCH);
    for status in [404, 501, 503, 302] {
        let e = c
            .search_sandboxes_with_selectors(
                Default::default(),
                SandboxSearchSelectors {
                    regions: Some(&["private-region"]),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e, Error::HttpStatus { status });
        for text in [format!("{e}"), format!("{e:?}")] {
            for secret in [
                KEY,
                &url,
                "private-region",
                "private-body",
                "private-redirect",
            ] {
                assert!(!text.contains(secret));
            }
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}
#[tokio::test]
async fn cancellation_and_timeout_after_accept() {
    for cancel in [true, false] {
        let (l, url) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut s, _) = accept(&l).await;
            tx.send(()).unwrap();
            let mut b = [0];
            assert!(matches!(
                timeout(WATCH, s.read(&mut b)).await.unwrap(),
                Ok(0) | Err(_)
            ));
            no_extra(&l).await;
        });
        let c = client(
            &url,
            KEY,
            65_536,
            if cancel {
                WATCH
            } else {
                Duration::from_millis(500)
            },
        );
        let task = tokio::spawn(async move {
            c.search_sandboxes_with_selectors(
                Default::default(),
                SandboxSearchSelectors {
                    regions: Some(&["private-region"]),
                    ..Default::default()
                },
            )
            .await
        });
        timeout(WATCH, rx).await.unwrap().unwrap();
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            let e = timeout(WATCH, task).await.unwrap().unwrap().unwrap_err();
            assert_eq!(e, Error::Timeout);
            for text in [format!("{e}"), format!("{e:?}")] {
                for secret in [KEY, &url, "private-region"] {
                    assert!(!text.contains(secret));
                }
            }
        }
        timeout(WATCH, server).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn list_cache_does_not_change_selected_route() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, req) = accept(&l).await;
        assert!(req.starts_with("GET /prefix/sandboxes/search HTTP/1.1\r\n"));
        response(&mut s, "404 Not Found", "", "").await;
        let (mut s, req) = accept(&l).await;
        assert!(req.starts_with("GET /prefix/sandboxes HTTP/1.1\r\n"));
        response(
            &mut s,
            "200 OK",
            "Content-Type: application/json\r\n",
            &page(vec![]),
        )
        .await;
        let (mut s, req) = accept(&l).await;
        assert!(req.starts_with("GET /prefix/sandboxes/search?class=linux HTTP/1.1\r\n"));
        response(
            &mut s,
            "200 OK",
            "Content-Type: application/json\r\n",
            &page(vec![]),
        )
        .await;
        let (mut s, req) = accept(&l).await;
        assert!(req.starts_with("GET /prefix/sandboxes HTTP/1.1\r\n"));
        response(
            &mut s,
            "200 OK",
            "Content-Type: application/json\r\n",
            &page(vec![]),
        )
        .await;
        no_extra(&l).await;
    });
    let c = client(&url, KEY, 65_536, WATCH);
    c.list_sandboxes(Default::default()).await.unwrap();
    c.search_sandboxes_with_selectors(
        Default::default(),
        SandboxSearchSelectors {
            sandbox_classes: Some(&[SandboxSearchClass::Linux]),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    c.list_sandboxes(Default::default()).await.unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn transport_errors_do_not_expose_selector_or_credentials() {
    let (l, url) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = accept(&l).await;
        s.write_all(b"not-http\r\n\r\n").await.unwrap();
        drop(s);
        no_extra(&l).await;
    });
    let e = client(&url, KEY, 65_536, WATCH)
        .search_sandboxes_with_selectors(
            Default::default(),
            SandboxSearchSelectors {
                regions: Some(&["private-region"]),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e, Error::Transport);
    for text in [format!("{e}"), format!("{e:?}")] {
        for secret in [KEY, &url, "private-region"] {
            assert!(!text.contains(secret));
        }
    }
    timeout(WATCH, server).await.unwrap().unwrap();
}
