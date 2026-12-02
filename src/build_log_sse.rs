//! Incremental, bounded framing for build-log SSE (not filesystem watch SSE).
use crate::Error;
use std::fmt;

const FRAME_LIMIT: usize = 131_072;

pub(crate) struct BuildLogFrame {
    pub(crate) event: String,
    pub(crate) id: Option<String>,
    pub(crate) data: String,
}

impl fmt::Debug for BuildLogFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BuildLogFrame([REDACTED])")
    }
}

pub(crate) struct BuildLogSse {
    line: Vec<u8>,
    size: usize,
    after_cr: bool,
    first_line: bool,
    event: String,
    id: Option<String>,
    data: String,
    has_data: bool,
    // Conservative upper bound for scans, copies and possible reallocations.
    #[cfg(test)]
    work: usize,
}

impl fmt::Debug for BuildLogSse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BuildLogSse([REDACTED])")
    }
}

impl BuildLogSse {
    pub(crate) fn new() -> Self {
        Self {
            line: Vec::new(),
            size: 0,
            after_cr: false,
            first_line: true,
            event: "message".to_owned(),
            id: None,
            data: String::new(),
            has_data: false,
            #[cfg(test)]
            work: 0,
        }
    }

    fn complete_line(&mut self) -> Result<Option<BuildLogFrame>, Error> {
        // UTF-8 validation and finding the colon scan the completed line. No
        // scan is repeated merely because a transport chunk ended.
        #[cfg(test)]
        {
            self.work += 2 * self.line.len() + 8;
        }
        let text = std::str::from_utf8(&self.line).map_err(|_| Error::InvalidResponse)?;
        let text = if self.first_line {
            text.strip_prefix('\u{feff}').unwrap_or(text)
        } else {
            text
        };
        self.first_line = false;
        let mut frame = None;
        if text.is_empty() {
            if self.has_data {
                frame = Some(BuildLogFrame {
                    event: std::mem::replace(&mut self.event, "message".to_owned()),
                    id: self.id.take(),
                    data: std::mem::take(&mut self.data),
                });
            } else {
                if self.id.is_some() {
                    return Err(Error::InvalidResponse);
                }
                self.event.clear();
                self.event.push_str("message");
            }
            self.has_data = false;
            self.size = 0;
        } else {
            let (field, value, colon) = match text.split_once(':') {
                Some((field, value)) => (field, value, true),
                None => (text, "", false),
            };
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => {
                    #[cfg(test)]
                    {
                        self.work += value.len();
                        if value.len() > self.event.capacity() {
                            self.work += self.event.len();
                        }
                    }
                    self.event.clear();
                    self.event.push_str(value);
                }
                "id" => {
                    if !colon || self.id.is_some() {
                        return Err(Error::InvalidResponse);
                    }
                    #[cfg(test)]
                    {
                        self.work += value.len();
                    }
                    self.id = Some(value.to_owned());
                }
                "data" => {
                    #[cfg(test)]
                    {
                        // Reallocation may copy the old contents; the bound
                        // is charged only when the append exceeds capacity.
                        let added = value.len() + usize::from(self.has_data);
                        self.work += added;
                        if added > self.data.capacity() - self.data.len() {
                            self.work += self.data.len();
                        }
                    }
                    if self.has_data {
                        self.data.push('\n');
                    }
                    self.data.push_str(value);
                    self.has_data = true;
                }
                _ => {}
            }
        }
        self.line.clear();
        Ok(frame)
    }

    pub(crate) fn feed(&mut self, input: &[u8]) -> Result<(usize, Option<BuildLogFrame>), Error> {
        for (index, &byte) in input.iter().enumerate() {
            #[cfg(test)]
            {
                self.work += 1;
            }
            if self.after_cr && byte == b'\n' && self.size == 0 {
                self.after_cr = false;
                continue;
            }
            if self.size == FRAME_LIMIT || (byte == b'\r' && self.size == FRAME_LIMIT - 1) {
                return Err(Error::ResponseTooLarge);
            }
            self.size += 1;
            if self.after_cr {
                self.after_cr = false;
                if byte == b'\n' {
                    continue;
                }
            }
            if byte != b'\r' && byte != b'\n' {
                #[cfg(test)]
                {
                    self.work += 1;
                    if self.line.len() == self.line.capacity() {
                        self.work += self.line.len();
                    }
                }
                self.line.push(byte);
                continue;
            }
            self.after_cr = byte == b'\r';
            if let Some(frame) = self.complete_line()? {
                return Ok((index + 1, Some(frame)));
            }
        }
        Ok((input.len(), None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuple(frame: BuildLogFrame) -> (String, Option<String>, String) {
        (frame.event, frame.id, frame.data)
    }

    fn decode_parts(
        input: &[u8],
        boundaries: &[usize],
    ) -> Result<Vec<(String, Option<String>, String)>, Error> {
        let mut decoder = BuildLogSse::new();
        let mut frames = Vec::new();
        let mut start = 0;
        for &end in boundaries.iter().chain(std::iter::once(&input.len())) {
            assert!(start <= end && end <= input.len());
            let mut offset = start;
            while offset < end {
                let (consumed, frame) = decoder.feed(&input[offset..end])?;
                assert!(consumed > 0 && consumed <= end - offset);
                offset += consumed;
                if let Some(frame) = frame {
                    frames.push(tuple(frame));
                }
            }
            start = end;
        }
        assert!(matches!(decoder.feed(&[]), Ok((0, None))));
        Ok(frames)
    }

    fn expected(event: &str, id: Option<&str>, data: &str) -> (String, Option<String>, String) {
        (event.to_owned(), id.map(str::to_owned), data.to_owned())
    }

    #[test]
    fn segmentation_bom_utf8_and_all_line_endings() {
        let input = "\u{feff}event: log\r\nid: c\rdata: café\ndata:  雪\r\n\r\n\u{feff}event: ignored\ndata: tail\r\rdata: last\n\n".as_bytes();
        let want = vec![
            expected("log", Some("c"), "café\n 雪"),
            expected("message", None, "tail"),
            expected("message", None, "last"),
        ];
        assert_eq!(decode_parts(input, &[]).unwrap(), want);
        for split in 0..=input.len() {
            assert_eq!(
                decode_parts(input, &[split]).unwrap(),
                want,
                "split {split}"
            );
        }
        assert_eq!(
            decode_parts(input, &(0..=input.len()).collect::<Vec<_>>()).unwrap(),
            want
        );
        assert_eq!(
            decode_parts(input, &(0..=input.len()).step_by(7).collect::<Vec<_>>()).unwrap(),
            want
        );
    }

    #[test]
    fn blank_cr_dispatches_immediately_and_resubmits_suffix() {
        let mut d = BuildLogSse::new();
        let bytes = b"data: one\r\r\ndata: two\n\n";
        let (n, first) = d.feed(bytes).unwrap();
        assert_eq!(n, b"data: one\r\r".len());
        assert_eq!(tuple(first.unwrap()), expected("message", None, "one"));
        let (n2, second) = d.feed(&bytes[n..]).unwrap();
        assert_eq!(n + n2, bytes.len());
        assert_eq!(tuple(second.unwrap()), expected("message", None, "two"));

        let mut d = BuildLogSse::new();
        assert!(d.feed(b"data: x\r\r").unwrap().1.is_some());
        assert!(matches!(d.feed(b"\n"), Ok((1, None))));
        assert_eq!(d.size, 0);
        assert!(d.feed(b"data:y\r\r").unwrap().1.is_some());
        // A non-LF after a blank CR belongs to the next frame.
        assert!(matches!(d.feed(b"x"), Ok((1, None))));
        assert_eq!(d.size, 1);
    }

    #[test]
    fn field_rules_and_reset() {
        let input = b"event: old\nevent\ndata\ndata:  x:y\ndata:\tq\nid:\n:comment\nData: ignored\n\nevent: stale\n\n\ndata: after\n\nevent: future\nid: \x01\ndata: not json\n\n";
        let want = vec![
            expected("", Some(""), "\n x:y\n\tq"),
            expected("message", None, "after"),
            expected("future", Some("\u{1}"), "not json"),
        ];
        for split in 0..=input.len() {
            assert_eq!(
                decode_parts(input, &[split]).unwrap(),
                want,
                "split {split}"
            );
        }
        let bom_only =
            "\u{feff}\ndata: first\n\n\u{feff}data: ignored\n\ndata: second\n\n".as_bytes();
        assert_eq!(
            decode_parts(bom_only, &[]).unwrap(),
            vec![
                expected("message", None, "first"),
                expected("message", None, "second")
            ]
        );
        assert_eq!(
            decode_parts(b"\ndata:a\n\n", &[]).unwrap(),
            vec![expected("message", None, "a")]
        );
    }

    #[test]
    fn malformed_ids_and_completed_utf8_but_not_eof_residual() {
        for input in [
            b"id\ndata: x\n\n".as_slice(),
            b"id:a\nid:b\ndata:x\n\n",
            b"id:\n\n",
            b"event: future\nid\ndata: x\n\n",
            b"data: \xff\n",
            b": \xff\n",
            b"unknown: \xff\n",
        ] {
            for split in 0..=input.len() {
                assert!(
                    matches!(decode_parts(input, &[split]), Err(Error::InvalidResponse)),
                    "split {split}"
                );
            }
        }
        for input in [
            b"data: \xff".as_slice(),
            b"data: incomplete",
            b"data: nonblank\n",
            b"id: incomplete\n",
        ] {
            assert!(decode_parts(input, &[]).unwrap().is_empty());
        }
        assert_eq!(
            decode_parts(b"data: complete\r\r", &[]).unwrap(),
            vec![expected("message", None, "complete")]
        );
    }

    #[test]
    fn earlier_frame_survives_later_errors_and_huge_suffix() {
        for suffix in [
            b"data: \xff\n".as_slice(),
            b"id:a\nid:b\n",
            &vec![b'x'; FRAME_LIMIT + 1],
        ] {
            let mut input = b"data: good\n\n".to_vec();
            input.extend_from_slice(suffix);
            let mut d = BuildLogSse::new();
            let (n, frame) = d.feed(&input).unwrap();
            assert_eq!(n, b"data: good\n\n".len());
            assert_eq!(tuple(frame.unwrap()), expected("message", None, "good"));
            assert!(d.work < 100);
            assert!(matches!(
                d.feed(&input[n..]),
                Err(Error::InvalidResponse | Error::ResponseTooLarge)
            ));
        }
    }

    #[test]
    fn raw_limits_reserve_cr_lf_and_reset_accounting() {
        // Comment, BOM, unknown field, data and both terminating newlines all count.
        let prefix = "\u{feff}:\nunknown: x\ndata: x\n:".as_bytes();
        for size in [FRAME_LIMIT - 1, FRAME_LIMIT] {
            let mut input = prefix.to_vec();
            input.resize(size - 2, b'a');
            input.extend_from_slice(b"\n\n");
            assert_eq!(input.len(), size);
            assert_eq!(
                decode_parts(&input, &[]).unwrap(),
                vec![expected("message", None, "x")]
            );
        }
        let mut input = prefix.to_vec();
        input.resize(FRAME_LIMIT - 1, b'a');
        input.extend_from_slice(b"\n\n");
        assert!(matches!(
            decode_parts(&input, &[]),
            Err(Error::ResponseTooLarge)
        ));
        let mut d = BuildLogSse::new();
        assert!(d.feed(&vec![b'x'; FRAME_LIMIT - 1]).is_ok());
        assert!(matches!(d.feed(b"\r"), Err(Error::ResponseTooLarge)));
        let mut d = BuildLogSse::new();
        assert!(d.feed(&vec![b'x'; FRAME_LIMIT - 2]).is_ok());
        assert!(matches!(d.feed(b"\r\n"), Ok((2, None))));
        assert_eq!(d.size, FRAME_LIMIT);
        assert!(matches!(d.feed(b"x"), Err(Error::ResponseTooLarge)));
        let mut d = BuildLogSse::new();
        assert!(d.feed(b"data:x\r\r").unwrap().1.is_some());
        let mut input = vec![b'\n'];
        input.extend(std::iter::repeat_n(b'x', FRAME_LIMIT));
        assert!(matches!(d.feed(&input), Ok((n, None)) if n == FRAME_LIMIT + 1));
        assert_eq!(d.size, FRAME_LIMIT);
        assert!(matches!(d.feed(b"x"), Err(Error::ResponseTooLarge)));
        for first in *b"x:" {
            let mut too_big = vec![first];
            too_big.resize(FRAME_LIMIT + 1, b'x');
            assert!(matches!(
                decode_parts(&too_big, &[]),
                Err(Error::ResponseTooLarge)
            ));
        }
        // The crossing byte is rejected before it can cause UTF-8 validation.
        let mut bad = vec![b'x'; FRAME_LIMIT];
        bad[0] = 0xff;
        bad.push(b'\n');
        assert!(matches!(
            decode_parts(&bad, &[]),
            Err(Error::ResponseTooLarge)
        ));
    }

    #[test]
    fn many_empty_frames_and_linear_work() {
        let mut empty = b"event: stale\n\n".repeat(4096);
        empty.extend_from_slice(b"data: yes\n\n");
        assert_eq!(
            decode_parts(&empty, &[]).unwrap(),
            vec![expected("message", None, "yes")]
        );
        let cases = [
            format!("data: {}\n\n", "x".repeat(100_000)),
            format!("{}\n", "data:\n".repeat(15_000)),
            format!("{}data:x\n\n", "event:xxxxxxxx\n".repeat(8000)),
        ];
        for input in cases {
            let mut d = BuildLogSse::new();
            let mut frames = 0;
            for byte in input.as_bytes() {
                let (n, frame) = d.feed(std::slice::from_ref(byte)).unwrap();
                assert_eq!(n, 1);
                frames += usize::from(frame.is_some());
            }
            assert_eq!(frames, 1);
            assert!(
                d.work <= input.len() * 20,
                "{} work for {} bytes",
                d.work,
                input.len()
            );
        }
    }

    #[test]
    fn debug_and_errors_do_not_expose_stream_data() {
        let mut d = BuildLogSse::new();
        d.feed(b"event: sentinel-event\nid: sentinel-id\ndata: sentinel-data\n")
            .unwrap();
        let rendered = format!("{d:?}");
        for secret in ["sentinel-event", "sentinel-id", "sentinel-data"] {
            assert!(!rendered.contains(secret));
        }
        let frame = d.feed(b"\n").unwrap().1.unwrap();
        let rendered = format!("{frame:?}");
        for secret in ["sentinel-event", "sentinel-id", "sentinel-data"] {
            assert!(!rendered.contains(secret));
        }
        let mut d = BuildLogSse::new();
        let error = d
            .feed(b"id: sentinel-id\nid: sentinel-secret\n")
            .unwrap_err();
        assert!(!format!("{error:?} {error}").contains("sentinel"));
    }
}
