use super::*;
use crate::PreparedToolbox;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const WATCH: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(75);
const TOKEN: &str = "synthetic-route-bearer";
const PLATFORM: &str = "synthetic-route-platform-key";

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/opaque/%2F/雪", listener.local_addr().unwrap());
    (listener, endpoint)
}

fn prepared(endpoint: String) -> PreparedComputerUse {
    PreparedComputerUse {
        toolbox: PreparedToolbox {
            endpoint,
            token: TOKEN.into(),
            expires_at: "synthetic-expiry".into(),
        },
    }
}

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value.trim()))
}

async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let count = timeout(WATCH, stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(count, 0);
        request.extend_from_slice(&chunk[..count]);
        if request.windows(4).any(|part| part == b"\r\n\r\n") {
            return request;
        }
        assert!(request.len() < 16384);
    }
}

async fn quiet(listener: &TcpListener) {
    assert!(timeout(QUIET, listener.accept()).await.is_err());
}

async fn check_route(options: ComputerUseScreenshotOptions, suffix: &str) {
    let (listener, endpoint) = listener().await;
    let expected = format!("GET /opaque/%2F/%E9%9B%AA/computeruse/screenshot{suffix} HTTP/1.1");
    let task = tokio::spawn(async move {
        let (mut stream, _) = timeout(WATCH, listener.accept()).await.unwrap().unwrap();
        let request = read_request(&mut stream).await;
        let end = request
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap()
            + 4;
        assert_eq!(request.len(), end, "GET must have no body");
        let text = std::str::from_utf8(&request).unwrap();
        assert_eq!(text.lines().next(), Some(expected.as_str()));
        assert!(header(text, "authorization") == Some("Bearer synthetic-route-bearer"));
        assert!(!text.contains(PLATFORM));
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
        assert!(matches!(header(text, "content-length"), None | Some("0")));
        assert!(header(text, "transfer-encoding").is_none());
        let body = br#"{"screenshot":"synthetic","sizeBytes":0}"#;
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        drop(stream);
        quiet(&listener).await;
    });
    let result = timeout(WATCH, prepared(endpoint).screenshot(options))
        .await
        .unwrap();
    assert!(result.is_ok());
    timeout(WATCH, task).await.unwrap().unwrap();
}

#[tokio::test]
async fn exact_routes_and_query_order() {
    check_route(ComputerUseScreenshotOptions::default(), "").await;
    check_route(
        ComputerUseScreenshotOptions {
            show_cursor: Some(false),
            ..Default::default()
        },
        "?show_cursor=false",
    )
    .await;
    let region = ComputerUseScreenshotRegion {
        x: i32::MIN,
        y: i32::MAX,
        width: 0,
        height: -1,
    };
    check_route(
        ComputerUseScreenshotOptions {
            region: Some(region),
            ..Default::default()
        },
        "/region?x=-2147483648&y=2147483647&width=0&height=-1",
    )
    .await;
    check_route(
        ComputerUseScreenshotOptions {
            format: Some(ComputerUseScreenshotFormat::Png),
            ..Default::default()
        },
        "/compressed?format=png",
    )
    .await;
    check_route(
        ComputerUseScreenshotOptions {
            quality: Some(0),
            ..Default::default()
        },
        "/compressed?quality=0",
    )
    .await;
    check_route(
        ComputerUseScreenshotOptions {
            scale: Some(0.0),
            ..Default::default()
        },
        "/compressed?scale=0",
    )
    .await;
    check_route(
        ComputerUseScreenshotOptions {
            scale: Some(-1.5),
            ..Default::default()
        },
        "/compressed?scale=-1.5",
    )
    .await;
    check_route(
        ComputerUseScreenshotOptions {
            scale: Some(1.0),
            ..Default::default()
        },
        "/compressed?scale=1",
    )
    .await;
    check_route(ComputerUseScreenshotOptions { region: Some(region), format: Some(ComputerUseScreenshotFormat::Jpeg), quality: Some(i32::MIN), scale: Some(-2.5), show_cursor: Some(true) }, "/region/compressed?x=-2147483648&y=2147483647&width=0&height=-1&format=jpeg&quality=-2147483648&scale=-2.5&show_cursor=true").await;
}

#[tokio::test]
async fn nonfinite_scales_fail_before_any_io() {
    let (listener, endpoint) = listener().await;
    let prepared = prepared(endpoint);
    for scale in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let result = timeout(
            WATCH,
            prepared.screenshot(ComputerUseScreenshotOptions {
                scale: Some(scale),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(Error::InvalidConfig)));
        quiet(&listener).await;
    }
}
