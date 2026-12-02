use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "fs-secret".into(),
        expires_at: "expiry".into(),
    }
}
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/private", l.local_addr().unwrap());
    (l, url)
}
async fn request(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut data = Vec::new();
    let mut b = [0; 8192];
    loop {
        let n = s.read(&mut b).await.unwrap();
        assert!(n > 0);
        data.extend_from_slice(&b[..n]);
        if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = std::str::from_utf8(&data[..p]).unwrap();
            let len: usize = h
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().unwrap())
                })
                .unwrap();
            if data.len() >= p + 4 + len {
                assert_eq!(data.len(), p + 4 + len);
                return (h.to_owned(), data[p + 4..].to_vec());
            }
        }
    }
}
fn header<'a>(headers: &'a str, name: &str) -> &'a str {
    headers
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
        .unwrap()
}
// Parse actual multipart delimiters, part headers and the closing delimiter, rather
// than looking for payload/header substrings. The returned filename is wire encoded.
fn multipart<'a>(h: &str, body: &'a [u8]) -> (String, String, &'a [u8]) {
    let ct = header(h, "content-type");
    let boundary = ct.strip_prefix("multipart/form-data; boundary=").unwrap();
    let initial = format!("--{boundary}\r\n");
    let body = body.strip_prefix(initial.as_bytes()).unwrap();
    let hp = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let part_headers = std::str::from_utf8(&body[..hp]).unwrap();
    assert_eq!(part_headers.lines().count(), 2);
    let disposition = header(part_headers, "content-disposition");
    let filename = disposition
        .strip_prefix("form-data; name=\"file\"; filename=\"")
        .unwrap()
        .strip_suffix('"')
        .unwrap();
    let mut chars = filename.chars();
    while let Some(c) = chars.next() {
        assert_ne!(c, '"');
        assert!(!c.is_control());
        if c == '\\' {
            assert_eq!(chars.next(), Some('\\'));
        }
    }
    let mime = header(part_headers, "content-type").to_owned();
    let payload = &body[hp + 4..];
    let delim = format!("\r\n--{boundary}");
    let end = payload
        .windows(delim.len())
        .position(|w| w == delim.as_bytes())
        .unwrap();
    assert_eq!(&payload[end..], format!("{delim}--\r\n").as_bytes());
    (filename.to_owned(), mime, &payload[..end])
}
fn reply(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}
async fn exchange(
    path: &str,
    data: &[u8],
    response: Vec<u8>,
) -> (Result<(), Error>, String, Vec<u8>) {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let req = request(&mut s).await;
        s.write_all(&response).await.unwrap();
        assert!(timeout(Duration::from_millis(20), l.accept())
            .await
            .is_err());
        req
    });
    let result = fs(url).write_bytes(path, data).await;
    let (h, b) = task.await.unwrap();
    (result, h, b)
}
#[tokio::test]
async fn multipart_wire_paths_and_binary() {
    let path = "//./../ a+%?#雪\"\\\r\n\0\u{1b}.txt";
    let content = b"binary\0\r\n--daytona-boundary-0\r\nmore\xff";
    let (result, h, b) = exchange(path, content, reply(200, "", b"")).await;
    result.unwrap();
    assert!(h.starts_with("POST /private/files/upload?path=%2F%2F.%2F..%2F%20a%2B%25%3F%23%E9%9B%AA%22%5C%0D%0A%00%1B.txt HTTP/1.1\r\n"));
    assert_eq!(header(&h, "authorization"), "Bearer fs-secret");
    assert_eq!(header(&h, "accept"), "application/json");
    assert_eq!(header(&h, "accept-encoding"), "identity");
    assert_eq!(header(&h, "x-daytona-source"), "sdk-rust");
    assert_eq!(
        header(&h, "x-daytona-sdk-version"),
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        header(&h, "user-agent"),
        concat!("sdk-rust/", env!("CARGO_PKG_VERSION"))
    );
    assert!(!h.contains("platform-secret"));
    assert!(!h.to_lowercase().contains("region:"));
    let (name, mime, bytes) = multipart(&h, &b);
    assert_eq!(name, " a+%?#雪%22\\\\%0D%0A%00%1B.txt");
    assert_eq!(mime, "text/plain");
    assert_eq!(bytes, content);
    assert!(header(&h, "content-type").ends_with("daytona-boundary-1"));
    for (path, name, mime, data) in [
        ("/", "file", "application/octet-stream", &b""[..]),
        ("/a.json", "a.json", "application/json", &b"x"[..]),
        (
            "/x.unknownextension",
            "x.unknownextension",
            "application/octet-stream",
            &b"x"[..],
        ),
    ] {
        let (r, h, b) = exchange(path, data, reply(204, "", b"")).await;
        r.unwrap();
        let (n, m, p) = multipart(&h, &b);
        assert_eq!((n.as_str(), m.as_str(), p), (name, mime, data));
    }
    let data = vec![42; 1_048_576];
    let (r, h, b) = exchange("/big", &data, reply(200, "", b"")).await;
    r.unwrap();
    assert_eq!(multipart(&h, &b).2, data);
}
#[tokio::test]
async fn validation_before_io() {
    let (l, url) = listener().await;
    let f = fs(url);
    let large = vec![0; 1_048_577];
    assert!(matches!(
        f.write_bytes("relative", &large).await,
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        f.write_bytes("", b"").await,
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        f.write_bytes("/valid", &large).await,
        Err(Error::InvalidConfig)
    ));
    assert!(timeout(Duration::from_millis(30), l.accept())
        .await
        .is_err());
}
#[tokio::test]
async fn acknowledgement_strictness_and_encoding() {
    for (headers, body, ok) in [
        ("Content-Type: application/json\r\n", &b""[..], true),
        (
            "Content-Type: Application/JSON; charset=utf-8\r\n",
            &b"null"[..],
            true,
        ),
        (
            "Content-Type: application/foo+json\r\n",
            &b"[1,{},true]"[..],
            true,
        ),
        ("Content-Type: application/json\r\n", &b"17"[..], true),
        (
            "Content-Type: application/json\r\n",
            &b"{\"a\":{\"x\":1,\"x\":2}}"[..],
            false,
        ),
        ("Content-Type: application/json\r\n", &b"\xff"[..], false),
        (
            "Content-Type: application/json\r\n",
            &b"null trailing"[..],
            false,
        ),
        ("Content-Type: application/json\r\n", &b"1e9999"[..], false),
        ("Content-Type: text/plain\r\n", &b"\xff invalid"[..], true),
        (
            "Content-Encoding: identity\r\nContent-Encoding: IDENTITY\r\n",
            &b""[..],
            true,
        ),
        (
            "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
            &b""[..],
            false,
        ),
    ] {
        let (r, _, _) = exchange("/f", b"x", reply(201, headers, body)).await;
        assert_eq!(r.is_ok(), ok, "{headers} {body:?}");
        if !ok {
            assert!(matches!(r, Err(Error::InvalidResponse)));
        }
    }
    let deep = format!("{}0{}", "[".repeat(140), "]".repeat(140));
    let (r, _, _) = exchange(
        "/f",
        b"",
        reply(200, "Content-Type: application/json\r\n", deep.as_bytes()),
    )
    .await;
    assert!(matches!(r, Err(Error::InvalidResponse)));
}

async fn chunked_response(is_json: bool, size: usize) -> Result<(), Error> {
    let (l, url) = listener().await;
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        let ty = if is_json {
            "application/json"
        } else {
            "application/octet-stream"
        };
        s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {ty}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let body = if is_json {
            let mut b = vec![b' '; size];
            b[0] = b'0';
            b
        } else {
            vec![0xff; size]
        };
        for chunk in body.chunks(20_000) {
            if s.write_all(format!("{:X}\r\n", chunk.len()).as_bytes())
                .await
                .is_err()
            {
                return;
            }
            if s.write_all(chunk).await.is_err() {
                return;
            }
            if s.write_all(b"\r\n").await.is_err() {
                return;
            }
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
    });
    let r = fs(url).write_bytes("/f", b"data").await;
    task.await.unwrap();
    r
}
#[tokio::test]
async fn streamed_aggregate_caps() {
    for json in [false, true] {
        assert!(chunked_response(json, 65_536).await.is_ok());
        assert!(matches!(
            chunked_response(json, 65_537).await,
            Err(Error::ResponseTooLarge)
        ));
    }
    // A deliberately overstated length terminates early: HTTP framing, not the
    // advertised length, determines whether this incomplete response is accepted.
    let (l, url) = listener().await;
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\nx")
            .await
            .unwrap();
    });
    assert!(matches!(
        fs(url).write_bytes("/f", b"").await,
        Err(Error::Transport)
    ));
    t.await.unwrap();
}
#[tokio::test]
async fn status_only_redirect_and_stalled_errors() {
    for status in [302, 400, 401, 403, 404, 500] {
        let (target, _) = listener().await;
        let (l, url) = listener().await;
        let t = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            let h=format!("HTTP/1.1 {status} X\r\nLocation: http://{}/secret\r\nContent-Length: 9999999\r\nX-Marker: server-secret\r\n\r\n",target.local_addr().unwrap());
            s.write_all(h.as_bytes()).await.unwrap();
            assert!(timeout(Duration::from_millis(120), target.accept())
                .await
                .is_err());
            assert!(timeout(Duration::from_millis(30), l.accept())
                .await
                .is_err());
        });
        let f = fs(url);
        let r = timeout(
            Duration::from_millis(100),
            f.write_bytes("/path-secret", b"content-secret"),
        )
        .await
        .unwrap();
        assert!(matches!(r,Err(Error::HttpStatus { status: s }) if s==status));
        let text = format!("{:?} {} {:?}", r, r.as_ref().unwrap_err(), f);
        for marker in [
            "server-secret",
            "path-secret",
            "content-secret",
            "fs-secret",
            "private",
        ] {
            assert!(!text.contains(marker));
        }
        t.await.unwrap();
    }
}
#[tokio::test]
async fn observed_post_timeout_and_cancellation() {
    for body_stall in [false, true] {
        let (l, url) = listener().await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let t = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            if body_stall {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nx")
                    .await
                    .unwrap();
            }
            tx.send(()).unwrap();
            assert!(timeout(Duration::from_millis(180), l.accept())
                .await
                .is_err());
        });
        let f = fs(url);
        let call = f.write_bytes_inner("/f", b"x", Duration::from_millis(60));
        tokio::pin!(call);
        tokio::select! { _=rx=>{}, r=&mut call=>panic!("completed before observation: {r:?}") }
        assert!(matches!(call.await, Err(Error::Timeout)));
        t.await.unwrap();
    }
    let (l, url) = listener().await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let t = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        request(&mut s).await;
        tx.send(()).unwrap();
        assert!(timeout(Duration::from_millis(180), l.accept())
            .await
            .is_err());
    });
    let call = tokio::spawn(async move { fs(url).write_bytes("/f", b"x").await });
    rx.await.unwrap();
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    t.await.unwrap();
}

#[tokio::test]
async fn close_delimited_and_disconnect() {
    for (wire, ok) in [
        (
            &b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n\xff"[..],
            true,
        ),
        (&b""[..], false),
    ] {
        let (l, url) = listener().await;
        let t = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            request(&mut s).await;
            s.write_all(wire).await.unwrap();
        });
        let r = fs(url).write_bytes("/f", b"secret").await;
        if ok {
            assert!(r.is_ok());
        } else {
            assert!(matches!(r, Err(Error::Transport)));
        }
        t.await.unwrap();
    }
}

#[tokio::test]
async fn many_adversarial_boundary_collisions_are_linear_and_exact() {
    let mut content = Vec::new();
    for i in 0..30_000 {
        content.extend_from_slice(format!("\r\n--daytona-boundary-{i}\r\n").as_bytes());
    }
    assert!(content.len() <= 1_048_576);
    let (r, h, body) = exchange("/f", &content, reply(200, "", b"")).await;
    r.unwrap();
    assert!(header(&h, "content-type").ends_with("daytona-boundary-30000"));
    assert_eq!(multipart(&h, &body).2, content);
}
