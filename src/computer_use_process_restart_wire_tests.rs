use crate::{DaytonaClient, DaytonaConfig, Error};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(75);
const KEY: &str = "synthetic-platform-key-wire";
const TOKEN: &str = "synthetic-desktop-token-wire";

async fn bind_listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let mut values = text.lines().filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then_some(value.trim())
    });
    let result = values.next();
    assert!(values.next().is_none(), "duplicate {name} header");
    result
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        data.extend_from_slice(&chunk[..n]);
        assert!(data.len() < 65_536);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&data[..end]).unwrap();
            let len = header(headers, "content-length").map_or(0, |v| v.parse::<usize>().unwrap());
            if data.len() >= end + 4 + len {
                assert_eq!(data.len(), end + 4 + len);
                return data;
            }
        }
    }
}

fn response(body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

async fn quiet(listener: &TcpListener) {
    assert!(
        timeout(QUIET, listener.accept()).await.is_err(),
        "unexpected connection"
    );
}

#[tokio::test]
async fn public_restart_validates_before_io_and_sends_one_encoded_bodyless_post() {
    let (platform, platform_url) = bind_listener().await;
    let (toolbox, toolbox_url) = bind_listener().await;
    let preparation = tokio::spawn(async move {
        for step in 0..2 {
            let (mut stream, _) = timeout(WATCH, platform.accept()).await.unwrap().unwrap();
            let data = read_request(&mut stream).await;
            let text = std::str::from_utf8(&data).unwrap();
            assert_eq!(
                header(text, "authorization"),
                Some(format!("Bearer {KEY}").as_str())
            );
            let body = if step == 0 {
                assert!(text.starts_with("GET /sandboxes/wire-id HTTP/1.1\r\n"));
                serde_json::json!({"id":"wire-id","name":"n","status":"started","class":"c","region_id":"","cpu":1,"cores_max":2,"memory_mib":3,"disk_mib":4,"port_map":[],"toolbox_proxy_url":format!("{toolbox_url}/prefix")})
            } else {
                assert!(text.starts_with("POST /sandboxes/wire-id/access-token HTTP/1.1\r\n"));
                let start = data.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                assert_eq!(&data[start..], br#"{"operations":["desktop"],"ports":[]}"#);
                serde_json::json!({"access_token":TOKEN,"token_type":"Bearer","expires_at":"2030-01-01T00:00:00Z","operations":["desktop"],"ports":[]})
            };
            timeout(
                WATCH,
                stream.write_all(&response(body.to_string().as_bytes())),
            )
            .await
            .unwrap()
            .unwrap();
        }
        platform
    });
    let client = DaytonaClient::new(DaytonaConfig {
        api_key: Some(KEY.into()),
        api_url: Some(platform_url),
    })
    .unwrap();
    let prepared = timeout(WATCH, client.prepare_computer_use("wire-id"))
        .await
        .unwrap()
        .unwrap();
    let platform = timeout(WATCH, preparation).await.unwrap().unwrap();

    for name in [
        "",
        " ",
        "\t\n\r",
        "\u{001c}\u{0085}\u{00a0}\u{2003}\u{2028}\u{2029}\u{3000}",
        ".",
        "..",
    ] {
        assert!(matches!(
            timeout(WATCH, prepared.restart_addon_process(name))
                .await
                .unwrap(),
            Err(Error::InvalidConfig)
        ));
    }
    quiet(&toolbox).await;
    quiet(&platform).await;

    let cases = [
        ("aZ09-._~", "aZ09-._~"),
        (" . ", "%20.%20"),
        ("x..y", "x..y"),
        (" /?#%+\\:;@&= ", "%20%2F%3F%23%25%2B%5C%3A%3B%40%26%3D%20"),
        ("雪 café", "%E9%9B%AA%20caf%C3%A9"),
        ("\tname\n", "%09name%0A"),
    ];
    let (release, mut released) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(async move {
        for (_, encoded) in cases {
            let (mut stream, _) = timeout(WATCH, toolbox.accept()).await.unwrap().unwrap();
            let data = read_request(&mut stream).await;
            let text = std::str::from_utf8(&data).unwrap();
            assert_eq!(
                text.lines().next(),
                Some(
                    format!("POST /prefix/wire-id/computeruse/process/{encoded}/restart HTTP/1.1")
                        .as_str()
                )
            );
            assert!(text.ends_with("\r\n\r\n"));
            assert_eq!(
                header(text, "authorization"),
                Some(format!("Bearer {TOKEN}").as_str())
            );
            assert_eq!(header(text, "accept"), Some("application/json"));
            assert_eq!(header(text, "accept-encoding"), Some("identity"));
            assert_eq!(header(text, "x-daytona-source"), Some("sdk-rust"));
            assert_eq!(
                header(text, "x-daytona-sdk-version"),
                Some(env!("CARGO_PKG_VERSION"))
            );
            assert_eq!(
                header(text, "user-agent"),
                Some(concat!("sdk-rust/", env!("CARGO_PKG_VERSION")))
            );
            assert_eq!(header(text, "content-type"), None);
            assert_eq!(header(text, "transfer-encoding"), None);
            assert!(matches!(header(text, "content-length"), None | Some("0")));
            assert!(!text.contains(KEY));
            let mut extra = [0; 1];
            assert!(
                timeout(QUIET, stream.read(&mut extra)).await.is_err(),
                "unexpected body bytes"
            );
            timeout(
                WATCH,
                stream.write_all(&response(br#"{"message":"ok","processName":"reported"}"#)),
            )
            .await
            .unwrap()
            .unwrap();
        }
        if !*released.borrow() {
            timeout(WATCH, released.changed()).await.unwrap().unwrap();
        }
        quiet(&toolbox).await;
    });
    for (name, _) in cases {
        let result = timeout(WATCH, prepared.restart_addon_process(name))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.expose_message(), "ok");
        assert_eq!(result.expose_process_name(), "reported");
    }
    quiet(&platform).await;
    release.send(true).unwrap();
    timeout(WATCH, server).await.unwrap().unwrap();
    quiet(&platform).await;
}
