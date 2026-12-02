//! Private SSE framing for filesystem watch and process-log follow.
use std::fmt;

const LIMIT: usize = 65_536;

pub(crate) struct SseMessage {
    pub(crate) event: String,
    pub(crate) data: String,
    pub(crate) id: Option<String>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SseDecodeError {
    FrameTooLarge,
    InvalidUtf8,
    Finished,
}
impl fmt::Debug for SseMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SseMessage([REDACTED])")
    }
}
impl fmt::Debug for SseDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FrameTooLarge => "FrameTooLarge",
            Self::InvalidUtf8 => "InvalidUtf8",
            Self::Finished => "Finished",
        })
    }
}
pub(crate) struct SseDecoder {
    line: Vec<u8>,
    event: String,
    data: String,
    id: Option<String>,
    retain_ids: bool,
    has_data: bool,
    first: bool,
    cr: bool,
    count: usize,
    finished: bool,
    // Conservative byte-work upper bounds: each scan/copy, plus existing contents
    // on any potential allocation growth (even if realloc can extend in place).
    // Fixed-cost branches are charged separately.
    #[cfg(test)]
    work: usize,
}
impl fmt::Debug for SseDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SseDecoder([REDACTED])")
    }
}
impl SseDecoder {
    pub(crate) fn new() -> Self {
        Self {
            line: Vec::new(),
            event: String::new(),
            data: String::new(),
            id: None,
            retain_ids: false,
            has_data: false,
            first: true,
            cr: false,
            count: 0,
            finished: false,
            #[cfg(test)]
            work: 0,
        }
    }
    pub(crate) fn with_ids() -> Self {
        Self {
            retain_ids: true,
            ..Self::new()
        }
    }
    #[cfg(test)]
    pub(crate) fn test_metrics(&self) -> (usize, usize, bool) {
        (
            self.work,
            self.line.capacity()
                + self.event.capacity()
                + self.data.capacity()
                + self.id.as_ref().map_or(0, String::capacity),
            self.id.is_some(),
        )
    }
    fn fail(&mut self, error: SseDecodeError) -> SseDecodeError {
        self.line = Vec::new();
        self.event = String::new();
        self.data = String::new();
        self.id = None;
        self.has_data = false;
        self.cr = false;
        self.count = 0;
        self.finished = true;
        error
    }
    fn byte(&mut self) -> Result<(), SseDecodeError> {
        if self.count == LIMIT {
            return Err(self.fail(SseDecodeError::FrameTooLarge));
        }
        self.count += 1;
        #[cfg(test)]
        {
            self.work += 1;
        }
        Ok(())
    }
    fn complete_line(&mut self) -> Result<Option<SseMessage>, SseDecodeError> {
        // UTF-8 validation scans the whole line; field splitting may scan it
        // again. Charge both whole-line upper bounds and fixed prefix/field tests.
        #[cfg(test)]
        {
            self.work += 2 * self.line.len() + 16;
        }
        let raw_empty = self.line.is_empty();
        let line = match std::str::from_utf8(&self.line) {
            Ok(line) => line,
            Err(_) => return Err(self.fail(SseDecodeError::InvalidUtf8)),
        };
        let line = if self.first {
            line.strip_prefix('\u{feff}').unwrap_or(line)
        } else {
            line
        };
        self.first = false;
        let mut result = None;
        if line.is_empty() {
            if self.has_data {
                result = Some(SseMessage {
                    event: if self.event.is_empty() {
                        #[cfg(test)]
                        {
                            self.work += "message".len();
                        }
                        "message".to_string()
                    } else {
                        std::mem::take(&mut self.event)
                    },
                    data: std::mem::take(&mut self.data),
                    id: self.id.take(),
                });
            }
            self.event.clear();
            self.data.clear();
            self.id = None;
            self.has_data = false;
        } else if !line.starts_with(':') {
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                // Store a leading marker so explicit empty event is distinguishable from default.
                "event" => {
                    self.event.clear();
                    self.event.push('\0');
                    // Charge the existing marker if append could reallocate.
                    #[cfg(test)]
                    if self.event.len() + value.len() > self.event.capacity() {
                        self.work += self.event.len();
                    }
                    self.event.push_str(value);
                    #[cfg(test)]
                    {
                        self.work += value.len() + 1;
                    }
                }
                "id" if self.retain_ids => {
                    // Replacing instead of appending keeps duplicate IDs linear.
                    #[cfg(test)]
                    {
                        self.work += value.len();
                    }
                    self.id = Some(value.to_owned());
                }
                "data" => {
                    if self.has_data {
                        #[cfg(test)]
                        if self.data.len() == self.data.capacity() {
                            self.work += self.data.len();
                        }
                        self.data.push('\n');
                        #[cfg(test)]
                        {
                            self.work += 1;
                        }
                    }
                    #[cfg(test)]
                    if self.data.len() + value.len() > self.data.capacity() {
                        self.work += self.data.len();
                    }
                    self.data.push_str(value);
                    self.has_data = true;
                    #[cfg(test)]
                    {
                        self.work += value.len();
                    }
                }
                _ => {}
            }
        }
        self.line.clear();
        if raw_empty {
            self.count = 0;
        }
        if let Some(ref mut message) = result {
            if message.event.starts_with('\0') {
                #[cfg(test)]
                {
                    self.work += message.event.len() - 1;
                } // shift after marker removal
                message.event.remove(0);
            }
        }
        Ok(result)
    }
    pub(crate) fn feed(
        &mut self,
        input: &[u8],
    ) -> Result<(usize, Option<SseMessage>), SseDecodeError> {
        if self.finished {
            return Err(SseDecodeError::Finished);
        }
        let mut consumed = 0;
        while consumed < input.len() {
            #[cfg(test)]
            {
                self.work += 1;
            } // input inspection, including CR lookahead
            let b = input[consumed];
            if self.cr {
                if b == b'\n' {
                    self.byte()?;
                    consumed += 1;
                }
                self.cr = false;
                if let Some(message) = self.complete_line()? {
                    return Ok((consumed, Some(message)));
                }
                if b == b'\n' {
                    continue;
                }
            }
            self.byte()?;
            consumed += 1;
            match b {
                b'\r' => self.cr = true,
                b'\n' => {
                    if let Some(message) = self.complete_line()? {
                        return Ok((consumed, Some(message)));
                    }
                }
                _ => {
                    #[cfg(test)]
                    if self.line.len() == self.line.capacity() {
                        self.work += self.line.len();
                    }
                    self.line.push(b);
                    #[cfg(test)]
                    {
                        self.work += 1;
                    }
                }
            }
        }
        Ok((consumed, None))
    }
    pub(crate) fn lookahead(
        &mut self,
        byte: u8,
    ) -> Result<Option<Option<SseMessage>>, SseDecodeError> {
        if self.finished {
            return Err(SseDecodeError::Finished);
        }
        if self.cr && byte != b'\n' {
            self.cr = false;
            return self.complete_line().map(Some);
        }
        Ok(None)
    }
    pub(crate) fn finish(&mut self) -> Result<Option<SseMessage>, SseDecodeError> {
        if self.finished {
            return Err(SseDecodeError::Finished);
        }
        let result = if self.cr {
            self.cr = false;
            self.complete_line()?
        } else {
            None
        };
        self.finished = true;
        self.line = Vec::new();
        self.event = String::new();
        self.data = String::new();
        self.id = None;
        self.has_data = false;
        self.count = 0;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Output = (Vec<(String, String)>, Option<SseDecodeError>);
    fn run(input: &[u8], cuts: &[usize]) -> Output {
        let mut decoder = SseDecoder::new();
        let mut messages = Vec::new();
        let mut start = 0;
        for end in cuts.iter().copied().chain(std::iter::once(input.len())) {
            let mut pos = start;
            while pos < end {
                match decoder.feed(&input[pos..end]) {
                    Ok((n, message)) => {
                        assert!(n > 0 || message.is_some());
                        pos += n;
                        if let Some(m) = message {
                            messages.push((m.event, m.data));
                        }
                    }
                    Err(e) => {
                        assert!(matches!(decoder.feed(b"x"), Err(SseDecodeError::Finished)));
                        assert!(matches!(decoder.finish(), Err(SseDecodeError::Finished)));
                        assert_eq!(
                            decoder.line.capacity()
                                + decoder.event.capacity()
                                + decoder.data.capacity(),
                            0
                        );
                        return (messages, Some(e));
                    }
                }
            }
            start = end;
        }
        match decoder.finish() {
            Ok(message) => {
                if let Some(m) = message {
                    messages.push((m.event, m.data));
                }
            }
            Err(e) => return (messages, Some(e)),
        }
        assert!(matches!(decoder.finish(), Err(SseDecodeError::Finished)));
        assert!(matches!(decoder.feed(b""), Err(SseDecodeError::Finished)));
        (messages, None)
    }
    fn partitions(input: &[u8], expected: Output) {
        assert_eq!(run(input, &[]), expected);
        assert_eq!(run(input, &(0..=input.len()).collect::<Vec<_>>()), expected);
        for n in 0..=input.len() {
            assert_eq!(run(input, &[n]), expected, "split {n}");
        }
        for step in [2, 3, 7, 11] {
            assert_eq!(
                run(input, &(0..input.len()).step_by(step).collect::<Vec<_>>()),
                expected
            );
        }
    }
    fn msg(event: &str, data: &str) -> (String, String) {
        (event.into(), data.into())
    }

    #[test]
    fn field_rules_and_partitions() {
        let bytes = b"\xef\xbb\xbfevent: ignored\n\nevent: first\r\nevent:\rdata:  a:b\rdata:\tq\ndata\n: comment\nid: 42\nretry: 2\nData: nope\nunknown: x\n\ndata:x\n\n";
        partitions(
            bytes,
            (vec![msg("", " a:b\n\tq\n"), msg("message", "x")], None),
        );
        partitions(
            b"event:secret\n\ndata\n\n",
            (vec![msg("message", "")], None),
        );
        partitions(
            b"data:\n\ndata\n\n",
            (vec![msg("message", ""), msg("message", "")], None),
        );
        partitions(b"data: \xe2\x82\xac\n\n", (vec![msg("message", "€")], None));
    }
    #[test]
    fn bom_blank_and_eof() {
        partitions(
            b"\xef\xbb\xbf\ndata:yes\n\n",
            (vec![msg("message", "yes")], None),
        );
        partitions(
            b"\xef\xbb\xbf\xef\xbb\xbfdata:no\n\ndata:yes\n\n",
            (vec![msg("message", "yes")], None),
        );
        partitions(
            b"\n\xef\xbb\xbfdata:no\n\ndata:yes\n\n",
            (vec![msg("message", "yes")], None),
        );
        partitions(b"data:x\r\r", (vec![msg("message", "x")], None));
        partitions(b"data:x\r", (vec![], None));
        partitions(b"data:x\n", (vec![], None));
        partitions(b"data:x", (vec![], None));
        partitions(b"data:x\n\xff", (vec![], None));
    }
    #[test]
    fn invalid_lines_and_failure() {
        for input in [
            &b"data:\xff\n\n"[..],
            &b":\xff\n\n"[..],
            &b"id:\xff\n\n"[..],
            &b"\xff\rX"[..],
        ] {
            partitions(input, (vec![], Some(SseDecodeError::InvalidUtf8)));
        }
        partitions(
            b"data:ok\n\ndata:bad\n:\xff\n\n",
            (
                vec![msg("message", "ok")],
                Some(SseDecodeError::InvalidUtf8),
            ),
        );
    }
    #[test]
    fn prefix_empty_cr_and_large_suffix() {
        let mut d = SseDecoder::new();
        for _ in 0..3 {
            assert!(matches!(d.feed(b""), Ok((0, None))));
        }
        assert!(matches!(d.feed(b"data:x\r\r"), Ok((8, None))));
        assert!(matches!(d.feed(b""), Ok((0, None))));
        let (n, m) = d.feed(b"data:y\n\n").unwrap();
        assert_eq!(n, 0);
        assert_eq!(m.unwrap().data, "x");
        let (n, m) = d.feed(b"data:y\n\n").unwrap();
        assert_eq!(n, 8);
        assert_eq!(m.unwrap().data, "y");
        let mut d = SseDecoder::new();
        let mut huge = b"data:x\n\n".to_vec();
        huge.resize(2_000_000, b'z');
        let (n, m) = d.feed(&huge).unwrap();
        assert_eq!(n, 8);
        assert_eq!(m.unwrap().data, "x");
        assert!(d.work <= 32 * n);
        assert!(d.line.capacity() + d.data.capacity() + d.event.capacity() < 1024);
    }
    #[test]
    fn raw_boundaries_and_reset() {
        for prefix in [
            &b":"[..],
            &b"unknown:"[..],
            &b"id:"[..],
            &b"retry:"[..],
            &b"\xef\xbb\xbf:"[..],
        ] {
            for size in [65_535, 65_536, 65_537] {
                let mut frame = prefix.to_vec();
                frame.resize(size - 2, b'x');
                frame.extend_from_slice(b"\n\n");
                let expected = if size > LIMIT {
                    Some(SseDecodeError::FrameTooLarge)
                } else {
                    None
                };
                assert_eq!(run(&frame, &[]), (vec![], expected));
                assert_eq!(run(&frame, &[size / 2]), (vec![], expected));
            }
        }
        for size in [65_535, 65_536, 65_537] {
            let input = vec![b'x'; size];
            assert_eq!(
                run(&input, &[]).1,
                if size > LIMIT {
                    Some(SseDecodeError::FrameTooLarge)
                } else {
                    None
                }
            );
        }
        let mut frame = b":".to_vec();
        frame.resize(LIMIT - 3, b'x');
        frame.extend_from_slice(b"\n\r\n");
        assert_eq!(run(&frame, &[]).1, None);
        frame.insert(1, b'x');
        assert_eq!(run(&frame, &[]).1, Some(SseDecodeError::FrameTooLarge));
        let mut frame = b":".to_vec();
        frame.resize(LIMIT - 2, b'x');
        frame.extend_from_slice(b"\n\r");
        assert_eq!(run(&frame, &[]).1, None);
        frame.push(b'\n');
        assert_eq!(run(&frame, &[LIMIT]).1, Some(SseDecodeError::FrameTooLarge));
        *frame.last_mut().unwrap() = b'd';
        frame.extend_from_slice(b"ata:y\n\n");
        assert_eq!(run(&frame, &[LIMIT]), (vec![msg("message", "y")], None));
        let mut stream = b":x\n\n".repeat(20_000);
        stream.extend_from_slice(b"data:ok\n\n");
        assert_eq!(run(&stream, &[]), (vec![msg("message", "ok")], None));
        let mut competing = vec![b'x'; LIMIT];
        competing[LIMIT - 1] = 0xff;
        competing.push(b'\n');
        assert_eq!(run(&competing, &[]).1, Some(SseDecodeError::FrameTooLarge));
    }
    #[test]
    fn bom_accounting_and_long_single_byte_line() {
        // The BOM-only first line resets parser metadata, but not raw frame count.
        let mut input = b"\xef\xbb\xbf\n:".to_vec();
        input.resize(LIMIT - 2, b'x');
        input.extend_from_slice(b"\n\n");
        assert_eq!(run(&input, &[1, 2, 3, 4]), (vec![], None));
        input.insert(5, b'x');
        assert_eq!(run(&input, &[]).1, Some(SseDecodeError::FrameTooLarge));
        let mut decoder = SseDecoder::new();
        let mut input = b"data:".to_vec();
        input.resize(LIMIT - 2, b'x');
        input.extend_from_slice(b"\n\n");
        let mut result = None;
        for b in &input {
            let (n, message) = decoder.feed(std::slice::from_ref(b)).unwrap();
            assert_eq!(n, 1);
            if message.is_some() {
                result = message;
            }
        }
        let result = result.unwrap();
        assert_eq!(result.event, "message");
        assert_eq!(result.data, "x".repeat(LIMIT - 7));
        assert!(decoder.work <= 32 * input.len());
    }
    #[test]
    fn long_event_shift_and_work_accounting() {
        let mut input = b"event:".to_vec();
        input.extend(std::iter::repeat_n(b'z', 60_000));
        input.extend_from_slice(b"\ndata:x\n\n");
        let mut d = SseDecoder::new();
        let (n, message) = d.feed(&input).unwrap();
        let message = message.unwrap();
        assert_eq!(n, input.len());
        assert_eq!(message.event, "z".repeat(60_000));
        assert_eq!(message.data, "x");
        // At least input inspection, line input copy, UTF-8 and field scans,
        // event-value append, and the event-marker shift must be charged.
        assert!(d.work >= 6 * 60_000);
        assert!(d.work <= 32 * input.len());
    }
    #[test]
    fn linear_work_bounded_storage_and_redaction() {
        let mut input = b"data:x\n".repeat(3000);
        input.extend_from_slice(&b"event:z\n".repeat(3000));
        input.push(b'\n');
        let mut d = SseDecoder::new();
        let mut output = None;
        for byte in &input {
            let (n, m) = d.feed(std::slice::from_ref(byte)).unwrap();
            assert_eq!(n, 1);
            if m.is_some() {
                output = m;
            }
        }
        let m = output.unwrap();
        assert_eq!(m.event, "z");
        assert_eq!(m.data, vec!["x"; 3000].join("\n"));
        // Conservative charges include scans, append copies, possible growth
        // relocation, marker shifts and constant per-line branch work.
        assert!(d.work <= 32 * input.len());
        for _ in 0..1000 {
            assert!(matches!(d.feed(b":ignored\n\n"), Ok((10, None))));
            assert!(d.line.capacity() + d.event.capacity() + d.data.capacity() < 4 * LIMIT);
        }
        let mut d = SseDecoder::new();
        d.feed(b"event:secret-event\ndata:secret-data\n:secret-bytes")
            .unwrap();
        let debug = format!(
            "{d:?} {:?} {:?}",
            SseMessage {
                event: "secret-event".into(),
                data: "secret-data".into(),
                id: Some("secret-id".into())
            },
            SseDecodeError::FrameTooLarge
        );
        for secret in [
            "secret-event",
            "secret-data",
            "secret-bytes",
            "secret-id",
            "65536",
        ] {
            assert!(!debug.contains(secret));
        }
    }
}
