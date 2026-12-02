//! ID-aware process-log framing tests. Registered by the integration lane.
use crate::sse_decoder::{SseDecodeError, SseDecoder, SseMessage};

type Message = (String, String, Option<String>);
type Output = (Vec<Message>, Option<SseDecodeError>);

fn tuple(m: SseMessage) -> Message {
    (m.event, m.data, m.id)
}

fn run(input: &[u8], cuts: &[usize], ids: bool) -> Output {
    let mut decoder = if ids {
        SseDecoder::with_ids()
    } else {
        SseDecoder::new()
    };
    let mut messages = Vec::new();
    let mut start = 0;
    for end in cuts.iter().copied().chain(std::iter::once(input.len())) {
        assert!(end >= start && end <= input.len());
        let mut pos = start;
        while pos < end {
            match decoder.feed(&input[pos..end]) {
                Ok((n, message)) => {
                    assert!(n <= end - pos);
                    assert!(n > 0 || message.is_some());
                    pos += n;
                    if let Some(m) = message {
                        messages.push(tuple(m));
                    }
                }
                Err(e) => {
                    assert!(matches!(decoder.feed(b"x"), Err(SseDecodeError::Finished)));
                    assert!(matches!(decoder.finish(), Err(SseDecodeError::Finished)));
                    assert_eq!(decoder.test_metrics().1, 0);
                    assert!(!decoder.test_metrics().2);
                    return (messages, Some(e));
                }
            }
        }
        start = end;
    }
    match decoder.finish() {
        Ok(Some(m)) => messages.push(tuple(m)),
        Ok(None) => {}
        Err(e) => return (messages, Some(e)),
    }
    assert_eq!(decoder.test_metrics().1, 0);
    assert!(!decoder.test_metrics().2);
    assert!(matches!(decoder.feed(b""), Err(SseDecodeError::Finished)));
    (messages, None)
}

fn m(event: &str, data: &str, id: Option<&str>) -> Message {
    (event.into(), data.into(), id.map(str::to_owned))
}

fn partitions(input: &[u8], expected: Output, ids: bool) {
    assert_eq!(run(input, &[], ids), expected);
    assert_eq!(
        run(input, &(0..=input.len()).collect::<Vec<_>>(), ids),
        expected
    );
    for n in 0..=input.len() {
        assert_eq!(run(input, &[n], ids), expected, "split {n}");
    }
    for step in [2, 3, 7, 11] {
        assert_eq!(
            run(
                input,
                &(0..input.len()).step_by(step).collect::<Vec<_>>(),
                ids
            ),
            expected
        );
    }
}

#[test]
fn id_rules_and_partitions() {
    let input = b"\xef\xbb\xbfid: old\r\nid:  a:b\revent:\rdata: \xe2\x82\xac\ndata\n: comment\nretry: 2\n\ndata:x\n\nid:discard\n\n: comment\n\ndata:y\n\nid\ndata:z\n\nid: nonempty\nid:\ndata:q\n\nid: \0x\ndata:r\n\n";
    let expected = vec![
        m("", "€\n", Some(" a:b")),
        m("message", "x", None),
        m("message", "y", None),
        m("message", "z", Some("")),
        m("message", "q", Some("")),
        m("message", "r", Some("\0x")),
    ];
    partitions(input, (expected.clone(), None), true);
    let watch = expected.into_iter().map(|(e, d, _)| (e, d, None)).collect();
    partitions(input, (watch, None), false);
    partitions(
        b"id:x\r\ndata:a\r\n\r\nid:y\rdata:b\r\r",
        (
            vec![m("message", "a", Some("x")), m("message", "b", Some("y"))],
            None,
        ),
        true,
    );
    partitions(
        b"\xef\xbb\xbf\ndata:a\n\n\xef\xbb\xbfid:x\ndata:b\n\n",
        (vec![m("message", "a", None), m("message", "b", None)], None),
        true,
    );
}

#[test]
fn strict_utf8_and_fused_cleanup() {
    for field in [
        &b"id:\xff\n\n"[..],
        &b":\xff\n\n"[..],
        &b"unknown:\xff\n\n"[..],
        &b"data:\xff\n\n"[..],
    ] {
        let mut input = b"id:secret\ndata:x\n".to_vec();
        input.extend_from_slice(field);
        partitions(&input, (vec![], Some(SseDecodeError::InvalidUtf8)), true);
    }
    partitions(
        b"id:\xe2\x82\xac\ndata:\xe2\x82\xac\n\n",
        (vec![m("message", "€", Some("€"))], None),
        true,
    );
    partitions(b"id:secret\ndata:x\n\xff", (vec![], None), true);
}

#[test]
fn prefix_counts_cr_lookahead_and_finish() {
    let mut d = SseDecoder::with_ids();
    assert!(matches!(d.feed(b"id:x\ndata:y\r\r"), Ok((13, None))));
    assert!(matches!(d.feed(b""), Ok((0, None))));
    assert!(matches!(d.lookahead(b'\n'), Ok(None)));
    let got = d.lookahead(b'X').unwrap().unwrap().unwrap();
    assert_eq!(tuple(got), m("message", "y", Some("x")));
    assert!(matches!(d.feed(b"X"), Ok((1, None))));
    assert!(matches!(d.finish(), Ok(None)));

    let mut d = SseDecoder::with_ids();
    assert!(matches!(d.feed(b"id:x\ndata:y\r\r"), Ok((13, None))));
    let (n, message) = d.feed(b"data:z\n\n").unwrap();
    assert_eq!(n, 0);
    assert_eq!(tuple(message.unwrap()), m("message", "y", Some("x")));
    let (n, message) = d.feed(b"data:z\n\n").unwrap();
    assert_eq!(n, 8);
    assert_eq!(tuple(message.unwrap()), m("message", "z", None));
    let mut d = SseDecoder::with_ids();
    d.feed(b"id:x\ndata:y\r\r").unwrap();
    assert_eq!(
        tuple(d.finish().unwrap().unwrap()),
        m("message", "y", Some("x"))
    );
    assert!(matches!(d.finish(), Err(SseDecodeError::Finished)));
    partitions(b"id:x\ndata:y\n", (vec![], None), true);
}

#[test]
fn inclusive_raw_cap_and_cr_boundaries() {
    const CAP: usize = 65_536;
    for prefix in [
        &b"id:"[..],
        &b":"[..],
        &b"unknown:"[..],
        &b"\xef\xbb\xbf:"[..],
    ] {
        for size in [CAP - 1, CAP, CAP + 1] {
            let mut input = prefix.to_vec();
            input.resize(size - 2, b'x');
            input.extend_from_slice(b"\n\n");
            let expected = if size > CAP {
                Some(SseDecodeError::FrameTooLarge)
            } else {
                None
            };
            assert_eq!(run(&input, &[size / 2], true), (vec![], expected));
        }
    }
    for size in [CAP - 1, CAP, CAP + 1] {
        let input = vec![b'x'; size];
        assert_eq!(
            run(&input, &[size / 2], true).1,
            if size > CAP {
                Some(SseDecodeError::FrameTooLarge)
            } else {
                None
            }
        );
    }
    let mut input = b"id:x\ndata:y\n:".to_vec();
    input.resize(CAP - 2, b'x');
    input.extend_from_slice(b"\n\r");
    let mut d = SseDecoder::with_ids();
    assert!(matches!(d.feed(&input), Ok((CAP, None))));
    assert!(matches!(d.lookahead(b'\n'), Ok(None)));
    assert!(matches!(d.feed(b"\n"), Err(SseDecodeError::FrameTooLarge)));
    assert_eq!(d.test_metrics().1, 0);
    let mut d = SseDecoder::with_ids();
    d.feed(&input).unwrap();
    assert_eq!(
        tuple(d.lookahead(b'X').unwrap().unwrap().unwrap()),
        m("message", "y", Some("x"))
    );
    let mut d = SseDecoder::with_ids();
    d.feed(&input).unwrap();
    assert_eq!(
        tuple(d.finish().unwrap().unwrap()),
        m("message", "y", Some("x"))
    );
    let mut bom = b"\xef\xbb\xbf\n:".to_vec();
    bom.resize(CAP - 2, b'x');
    bom.extend_from_slice(b"\n\n");
    assert_eq!(run(&bom, &[1, 2, 3, 4], true).1, None);
    bom.insert(5, b'x');
    assert_eq!(run(&bom, &[], true).1, Some(SseDecodeError::FrameTooLarge));
}

#[test]
fn work_memory_and_debug_are_bounded() {
    const CAP: usize = 65_536;
    let mut input = b"id:abcdefghij\n".repeat(4000);
    input.extend_from_slice(b"data:x\n\n");
    let mut d = SseDecoder::with_ids();
    let mut got = None;
    for byte in &input {
        let (n, message) = d.feed(std::slice::from_ref(byte)).unwrap();
        assert_eq!(n, 1);
        if message.is_some() {
            got = message;
        }
        assert!(d.test_metrics().1 <= 4 * CAP);
    }
    assert_eq!(tuple(got.unwrap()), m("message", "x", Some("abcdefghij")));
    assert!(d.test_metrics().0 <= 32 * input.len());
    let mut long = b"id:".to_vec();
    long.extend(std::iter::repeat_n(b'x', 30_000));
    long.extend_from_slice(b"\nid:");
    long.extend(std::iter::repeat_n(b'y', 30_000));
    long.extend_from_slice(b"\ndata:x\n\n");
    let mut d = SseDecoder::with_ids();
    for chunk in long.chunks(7) {
        d.feed(chunk).unwrap();
    }
    assert!(d.test_metrics().0 <= 32 * long.len());
    assert!(d.test_metrics().1 <= 4 * CAP);
    let mut huge = b"id:secret-id\ndata:secret-data\n\n".to_vec();
    let prefix = huge.len();
    huge.resize(2_000_000, b'z');
    let mut d = SseDecoder::with_ids();
    let (n, message) = d.feed(&huge).unwrap();
    assert_eq!(n, prefix);
    let message = message.unwrap();
    assert!(d.test_metrics().0 <= 32 * n);
    assert!(d.test_metrics().1 < 1024);
    let debug = format!("{d:?} {message:?}");
    assert!(!debug.contains("secret-id"));
    assert!(!debug.contains("secret-data"));
    d.feed(b"id:retained-secret\n").unwrap();
    assert!(d.test_metrics().2);
    assert!(!format!("{d:?}").contains("retained-secret"));
    d.finish().unwrap();
    assert_eq!(d.test_metrics().1, 0);
    assert!(!d.test_metrics().2);
}
