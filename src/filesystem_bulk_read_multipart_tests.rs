//! Slice 039 parser/projection tests through the public HTTP operation.
use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn multipart(boundary: &str, parts: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (headers, contents) in parts {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(headers);
        body.extend_from_slice(b"\r\n\r\n");
        body.extend_from_slice(contents);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    body
}

async fn read_response(content_type: &str, body: Vec<u8>) -> Result<BulkReadResult, Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prepared = PreparedFilesystem {
        endpoint: format!("http://{}/prefix", listener.local_addr().unwrap()),
        token: "test-fs-token".into(),
        expires_at: "expiry".into(),
    };
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body,
    ]
    .concat();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buf = [0; 1024];
        let header_end = loop {
            if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = socket.read(&mut buf).await.unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buf[..n]);
        };
        let headers = std::str::from_utf8(&request[..header_end]).unwrap();
        let length: usize = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().unwrap())
            })
            .unwrap();
        while request.len() < header_end + length {
            let n = socket.read(&mut buf).await.unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buf[..n]);
        }
        socket.write_all(&response).await.unwrap();
    });
    let result = prepared.read_many(&["/requested".into()], 1_048_576).await;
    task.await.unwrap();
    result
}

async fn read_body(body: Vec<u8>) -> Result<BulkReadResult, Error> {
    read_response("multipart/form-data; boundary=B", body).await
}

async fn invalid_body(body: Vec<u8>) {
    assert!(matches!(read_body(body).await, Err(Error::InvalidResponse)));
}

const FILE: &[u8] = b"Content-Disposition: form-data; name=\"file\"; filename=\"x\"";
const ERROR: &[u8] = b"Content-Disposition: form-data; name=\"error\"";
const UNKNOWN: &[u8] = b"Content-Disposition: form-data; name=\"unknown\"";

#[tokio::test]
async fn mixed_projection_preserves_bytes_and_server_reports() {
    let data = b"\0\xff\r\n--B-not-a-delimiter\r\n--BX\r\nend";
    let body = multipart(
        "B",
        &[
            (b"Content-Disposition: FORM-DATA; name=\"file\"; filename=\"first\"", b"old"),
            (b"Content-Disposition: form-data; name=\"file\"; filename=\"second\"", data),
            (ERROR, br#"{"path":"unrequested","message":"first error","code":"E","source":"S","extra":{"ok":true}}"#),
            (UNKNOWN, b"ignored\0not json"),
            (b"Content-Disposition: form-data; name=\"file\"; filename=\"first\"", b"new"),
            (ERROR, br#"{"path":"unrequested","message":"second error","code":null,"source":""}"#),
            (b"Content-Disposition: form-data; name=\"file\"; filename=\"empty\"", b""),
        ],
    );
    let result = read_body(body).await.unwrap();
    let files = result.files();
    assert_eq!(files.len(), 3);
    assert_eq!(
        (files[0].path(), files[0].expose_bytes()),
        ("first", b"new".as_slice())
    );
    assert_eq!(
        (files[1].path(), files[1].expose_bytes()),
        ("second", data.as_slice())
    );
    assert_eq!(
        (files[2].path(), files[2].expose_bytes()),
        ("empty", b"".as_slice())
    );
    let errors = result.errors();
    assert_eq!(errors.len(), 2);
    assert_eq!(
        (
            errors[0].path(),
            errors[0].message(),
            errors[0].code(),
            errors[0].source()
        ),
        ("unrequested", "first error", Some("E"), Some("S"))
    );
    assert_eq!(
        (
            errors[1].path(),
            errors[1].message(),
            errors[1].code(),
            errors[1].source()
        ),
        ("unrequested", "second error", None, Some(""))
    );
}

#[tokio::test]
async fn filenames_boundaries_and_quoted_parameters() {
    let latin = b"Content-Disposition: form-data; name=\"file\"; filename=\"caf\xe9\"";
    let star = b"Content-Disposition: form-data; name=\"file\"; filename=\"fallback\"; filename*=UTF-8''%E2%98%83+%2B";
    let empty = b"Content-Disposition: form-data; name=\"file\"; filename=\"\"";
    let escaped = b"Content-Disposition: form-data; name=\"file\"; filename=\"a\\\"b\\\\c\"";
    for (boundary, content_type) in [
        ("B", "MuLtIpArT/FoRm-DaTa; BoUnDaRy=\"B\""),
        (
            "DAYTONA-FILE-BOUNDARY",
            "multipart/form-data; boundary=DAYTONA-FILE-BOUNDARY",
        ),
        ("a:b", "multipart/form-data; boundary=\"a\\:b\""),
    ] {
        let body = multipart(
            boundary,
            &[(latin, b"l"), (star, b"s"), (empty, b"e"), (escaped, b"q")],
        );
        let result = read_response(content_type, body).await.unwrap();
        let names: Vec<_> = result.files().iter().map(|f| f.path()).collect();
        assert_eq!(names, ["café", "☃++", "", "a\"b\\c"]);
        assert!(result.errors().is_empty());
    }
}

#[tokio::test]
async fn invalid_filenames_reject_entire_response() {
    let headers: &[&[u8]] = &[
        b"Content-Disposition: form-data; name=\"file\"",
        b"Content-Disposition: form-data; name=\"file\"; filename=bare",
        b"Content-Disposition: form-data; name=\"file\"; filename*=utf-8''%",
        b"Content-Disposition: form-data; name=\"file\"; filename*=utf-8''%GG",
        b"Content-Disposition: form-data; name=\"file\"; filename*=utf-8''%FF",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"ok\"; filename*=utf-8''%FF",
        b"Content-Disposition: form-data; name=\"file\"; filename*=utf-8'en'abc",
        b"Content-Disposition: form-data; name=\"file\"; filename*=latin-1''abc",
        b"Content-Disposition: form-data; name=\"file\"; filename*=\"utf-8''abc\"",
        b"Content-Disposition: form-data; name=\"file\"; filename*=utf-8''abc*def",
    ];
    for header in headers {
        let body = multipart("B", &[(FILE, b"valid first"), (header, b"bad")]);
        assert!(
            matches!(read_body(body).await, Err(Error::InvalidResponse)),
            "header: {header:?}"
        );
    }
}

#[tokio::test]
async fn invalid_framing_and_headers_reject_late_parts() {
    let headers: &[&[u8]] = &[
        b"Content-Disposition: form-data; name=\"file\"; filename=\"x\"\r\ncontent-disposition: form-data; name=\"file\"; filename=\"x\"",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"x\"\r\nX: a\r\nx: b",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"x\"\r\n folded: value",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"x\"\r\nBad Name: value",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"x\"\r\nX: a\0b",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"x\"\r\nX: a\rb",
        b"Content-Type: text/plain",
        b"Content-Disposition: attachment; name=\"file\"; filename=\"x\"",
        b"Content-Disposition: form-data; name=file; filename=\"x\"",
        b"Content-Disposition: form-data; name=\"file\"; NAME=\"file\"; filename=\"x\"",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"x\"; FILENAME=\"y\"",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"unterminated",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"bad\\q\"",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"x\";",
        b"Content-Disposition: form-data; name=\"file\"; filename=\"x\"; bad",
    ];
    for header in headers {
        let body = multipart("B", &[(FILE, b"valid"), (header, b"bad")]);
        assert!(
            matches!(read_body(body).await, Err(Error::InvalidResponse)),
            "header: {header:?}"
        );
    }
    for body in [
        b"preamble\r\n--B--\r\n".to_vec(),
        b"--B--epilogue".to_vec(),
        b"--B--\r\nmore".to_vec(),
        b"--B--\r\n\r\n".to_vec(),
        b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x\"".to_vec(),
        b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x\"\r\n\r\npayload".to_vec(),
        b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x\"\r\n\r\npayload\r\n--B-".to_vec(),
        b"--B\nContent-Disposition: form-data; name=\"file\"; filename=\"x\"\n\npayload\n--B--".to_vec(),
    ] {
        invalid_body(body).await;
    }
}

#[tokio::test]
async fn error_parts_project_optional_values_without_correlating_paths() {
    let body = multipart("B", &[
        (ERROR, br#"{"path":"","message":""}"#),
        (ERROR, br#"{"path":"not/requested","message":"m","code":null,"source":null,"extra":[1,{"nested":false}]}"#),
        (ERROR, br#"{"path":"p","message":"m","code":"","source":""}"#),
    ]);
    let result = read_body(body).await.unwrap();
    assert!(result.files().is_empty());
    let errors = result.errors();
    assert_eq!(errors.len(), 3);
    assert_eq!(
        (
            errors[0].path(),
            errors[0].message(),
            errors[0].code(),
            errors[0].source()
        ),
        ("", "", None, None)
    );
    assert_eq!(
        (
            errors[1].path(),
            errors[1].message(),
            errors[1].code(),
            errors[1].source()
        ),
        ("not/requested", "m", None, None)
    );
    assert_eq!(
        (
            errors[2].path(),
            errors[2].message(),
            errors[2].code(),
            errors[2].source()
        ),
        ("p", "m", Some(""), Some(""))
    );
}

#[tokio::test]
async fn strict_error_json_rejects_invalid_late_part() {
    let mut too_deep = br#"{"path":"p","message":"m","extra":"#.to_vec();
    too_deep.extend(std::iter::repeat_n(b'[', 256));
    too_deep.push(b'0');
    too_deep.extend(std::iter::repeat_n(b']', 256));
    too_deep.push(b'}');
    let cases: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"[]".to_vec(),
        b"null".to_vec(),
        br#"{"message":"m"}"#.to_vec(),
        br#"{"path":"p"}"#.to_vec(),
        br#"{"path":null,"message":"m"}"#.to_vec(),
        br#"{"path":2,"message":"m"}"#.to_vec(),
        br#"{"path":"p","message":false}"#.to_vec(),
        br#"{"path":"p","message":"m","code":1}"#.to_vec(),
        br#"{"path":"p","message":"m","source":[]}"#.to_vec(),
        br#"{"path":"p","path":"q","message":"m"}"#.to_vec(),
        br#"{"path":"p","message":"m","extra":{"a":1,"a":2}}"#.to_vec(),
        br#"{"path":"p","message":"m","extra":NaN}"#.to_vec(),
        br#"{"path":"p","message":"m","extra":Infinity}"#.to_vec(),
        br#"{"path":"p","message":"m"} trailing"#.to_vec(),
        b"\xef\xbb\xbf{\"path\":\"p\",\"message\":\"m\"}".to_vec(),
        b"{\"path\":\"p\",\"message\":\"\xff\"}".to_vec(),
        br#"{"path":"p","message":"m",}"#.to_vec(),
        too_deep,
    ];
    for case in cases {
        let body = multipart("B", &[(FILE, b"previous result"), (ERROR, &case)]);
        assert!(
            matches!(read_body(body).await, Err(Error::InvalidResponse)),
            "JSON: {case:?}"
        );
    }
}

#[tokio::test]
async fn all_parts_count_including_ignored_and_duplicate_names() {
    for count in [256, 257] {
        let parts: Vec<(&[u8], &[u8])> = (0..count)
            .map(|i| {
                if i % 2 == 0 {
                    (UNKNOWN, b"ignored".as_slice())
                } else {
                    (FILE, b"replacement".as_slice())
                }
            })
            .collect();
        let result = read_body(multipart("B", &parts)).await;
        if count == 256 {
            let result = result.unwrap();
            assert_eq!(result.files().len(), 1);
            assert_eq!(result.files()[0].path(), "x");
            assert_eq!(result.files()[0].expose_bytes(), b"replacement");
            assert!(result.errors().is_empty());
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
    // A response consisting only of ignored parts must not bypass the same cap.
    let ignored = vec![(UNKNOWN, b"".as_slice()); 257];
    assert!(matches!(
        read_body(multipart("B", &ignored)).await,
        Err(Error::ResponseTooLarge)
    ));
}

#[tokio::test]
async fn part_limit_precedes_projection_errors() {
    const MISSING_FILENAME: &[u8] = b"Content-Disposition: form-data; name=\"file\"";
    for count in [256, 257] {
        let mut parts = vec![(UNKNOWN, b"".as_slice()); count];
        parts[0] = (MISSING_FILENAME, b"".as_slice());
        let result = read_body(multipart("B", &parts)).await;
        if count == 256 {
            assert!(matches!(result, Err(Error::InvalidResponse)));
        } else {
            assert!(matches!(result, Err(Error::ResponseTooLarge)));
        }
    }
}

#[tokio::test]
async fn boundary_media_validation_and_adversarial_lookalikes() {
    for media in [
        "text/plain; boundary=B",
        "multipart/form-data",
        "multipart/form-data; boundary=",
        "multipart/form-data; boundary=B; BOUNDARY=B",
        "multipart/form-data; boundary=\"bad boundary\"",
        "multipart/form-data; boundary=\"unterminated",
        "multipart/form-data; boundary=B; x",
        "multipart/form-data; boundary=B; x=1; X=2",
        "multipart/form-data; boundary=\"é\"",
        "multipart/form-data; boundary=\"bad@boundary\"",
    ] {
        assert!(
            matches!(
                read_response(media, b"--B--\r\n".to_vec()).await,
                Err(Error::InvalidResponse)
            ),
            "media: {media}"
        );
    }
    let long_boundary = format!("multipart/form-data; boundary={}", "a".repeat(71));
    assert!(matches!(
        read_response(&long_boundary, b"--B--".to_vec()).await,
        Err(Error::InvalidResponse)
    ));
    let boundary = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut payload = Vec::new();
    for _ in 0..3000 {
        payload.extend_from_slice(
            b"\r\n--aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaX",
        );
    }
    let body = multipart(boundary, &[(FILE, &payload)]);
    let result = read_response(&format!("multipart/form-data; boundary={boundary}"), body)
        .await
        .unwrap();
    assert_eq!(result.files()[0].expose_bytes(), payload);
}
