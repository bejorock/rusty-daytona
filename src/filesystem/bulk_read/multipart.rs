use super::*;
use memchr::{memchr, memmem};
use std::collections::{HashMap, HashSet};

fn invalid<T>() -> Result<T, Error> {
    Err(Error::InvalidResponse)
}
fn token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}
fn trim(mut b: &[u8]) -> &[u8] {
    while b.first().is_some_and(|c| matches!(c, b' ' | b'\t')) {
        b = &b[1..];
    }
    while b.last().is_some_and(|c| matches!(c, b' ' | b'\t')) {
        b = &b[..b.len() - 1];
    }
    b
}

fn trim_start(mut b: &[u8]) -> &[u8] {
    while b.first().is_some_and(|c| matches!(c, b' ' | b'\t')) {
        b = &b[1..];
    }
    b
}

struct Parameter {
    name: Vec<u8>,
    value: Vec<u8>,
    quoted: bool,
}
// Parse strict semicolon-separated MIME parameters, preserving raw Latin-1 bytes.
fn parameters(mut input: &[u8], disposition: bool) -> Result<Vec<Parameter>, Error> {
    let mut result = Vec::new();
    let mut names = HashSet::new();
    loop {
        input = trim_start(input);
        if input.is_empty() {
            return Ok(result);
        }
        if input[0] != b';' {
            return invalid();
        }
        input = trim_start(&input[1..]);
        let n = input.iter().take_while(|&&c| token(c)).count();
        if n == 0 {
            return invalid();
        }
        let name: Vec<u8> = input[..n].iter().map(u8::to_ascii_lowercase).collect();
        if !names.insert(name.clone()) {
            return invalid();
        }
        input = trim_start(&input[n..]);
        if input.first() != Some(&b'=') {
            return invalid();
        }
        input = trim_start(&input[1..]);
        let quoted = input.first() == Some(&b'"');
        let value;
        if quoted {
            input = &input[1..];
            let mut out = Vec::new();
            let mut end = None;
            let mut i = 0;
            while i < input.len() {
                let c = input[i];
                if c == b'"' {
                    end = Some(i + 1);
                    break;
                }
                if c == b'\\' {
                    i += 1;
                    let Some(&escaped) = input.get(i) else {
                        return invalid();
                    };
                    if (disposition && !matches!(escaped, b'\\' | b'"'))
                        || escaped < 32
                        || escaped == 127
                    {
                        return invalid();
                    }
                    out.push(escaped);
                } else {
                    if c < 32 || c == 127 {
                        return invalid();
                    }
                    out.push(c);
                }
                i += 1;
            }
            let Some(end) = end else {
                return invalid();
            };
            input = &input[end..];
            value = out;
        } else {
            let n = input.iter().take_while(|&&c| token(c)).count();
            if n == 0 {
                return invalid();
            }
            value = input[..n].to_vec();
            input = &input[n..];
        }
        result.push(Parameter {
            name,
            value,
            quoted,
        });
    }
}

pub(super) fn boundary(input: &[u8]) -> Result<Vec<u8>, Error> {
    let n = input.iter().position(|&c| c == b';').unwrap_or(input.len());
    if !trim(&input[..n]).eq_ignore_ascii_case(b"multipart/form-data") {
        return invalid();
    }
    let params = parameters(&input[n..], false)?;
    let Some(p) = params.iter().find(|p| p.name == b"boundary") else {
        return invalid();
    };
    if p.value.is_empty()
        || p.value.len() > 70
        || !p
            .value
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || b"'()+_,-./:=?".contains(&c))
    {
        return invalid();
    }
    Ok(p.value.clone())
}

fn disposition(headers: &[u8]) -> Result<Vec<Parameter>, Error> {
    let mut names = HashSet::new();
    let mut found = None;
    let mut lines = headers.split(|&c| c == b'\n').peekable();
    while let Some(line) = lines.next() {
        let line = if lines.peek().is_some() {
            line.strip_suffix(b"\r").ok_or(Error::InvalidResponse)?
        } else {
            line
        };
        let Some(colon) = memchr(b':', line) else {
            return invalid();
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&c| token(c)) {
            return invalid();
        }
        let key: Vec<u8> = name.iter().map(u8::to_ascii_lowercase).collect();
        if !names.insert(key.clone()) {
            return invalid();
        }
        let value = trim(&line[colon + 1..]);
        if value.iter().any(|c| matches!(c, 0 | b'\r' | b'\n')) {
            return invalid();
        }
        if key == b"content-disposition" {
            let n = value.iter().position(|&c| c == b';').unwrap_or(value.len());
            if !trim(&value[..n]).eq_ignore_ascii_case(b"form-data") {
                return invalid();
            }
            found = Some(parameters(&value[n..], true)?);
        }
    }
    let Some(params) = found else {
        return invalid();
    };
    if !params.iter().any(|p| p.name == b"name" && p.quoted) {
        return invalid();
    }
    Ok(params)
}
fn filename(params: &[Parameter]) -> Result<String, Error> {
    if let Some(p) = params.iter().find(|p| p.name == b"filename*") {
        if p.quoted {
            return invalid();
        }
        let Some(prefix) = p.value.get(..7) else {
            return invalid();
        };
        if !prefix.eq_ignore_ascii_case(b"utf-8''") {
            return invalid();
        }
        let mut decoded = Vec::new();
        let mut rest = &p.value[7..];
        while let Some((&c, tail)) = rest.split_first() {
            if c == b'%' {
                if tail.len() < 2 {
                    return invalid();
                }
                let hex = |c: u8| match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    b'A'..=b'F' => Some(c - b'A' + 10),
                    _ => None,
                };
                let (Some(a), Some(b)) = (hex(tail[0]), hex(tail[1])) else {
                    return invalid();
                };
                decoded.push(a * 16 + b);
                rest = &tail[2..];
            } else {
                if !(c.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&c)) {
                    return invalid();
                }
                decoded.push(c);
                rest = tail;
            }
        }
        return String::from_utf8(decoded).map_err(|_| Error::InvalidResponse);
    }
    let Some(p) = params.iter().find(|p| p.name == b"filename" && p.quoted) else {
        return invalid();
    };
    Ok(p.value.iter().map(|&c| char::from(c)).collect())
}
fn error_part(body: &[u8]) -> Result<BulkReadError, Error> {
    let Value::Object(mut object) = JsonParser::parse(body)? else {
        return invalid();
    };
    let path = take_string(&mut object, "path")?;
    let message = take_string(&mut object, "message")?;
    fn optional(
        object: &mut serde_json::Map<String, Value>,
        key: &str,
    ) -> Result<Option<String>, Error> {
        match object.remove(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            _ => invalid(),
        }
    }
    let code = optional(&mut object, "code")?;
    let source = optional(&mut object, "source")?;
    Ok(BulkReadError {
        path,
        message,
        code,
        source,
    })
}

pub(super) fn parse(body: &[u8], boundary: &[u8]) -> Result<BulkReadResult, Error> {
    let mut opening = b"--".to_vec();
    opening.extend_from_slice(boundary);
    let Some(mut rest) = body.strip_prefix(opening.as_slice()) else {
        return invalid();
    };
    let mut marker = b"\r\n".to_vec();
    marker.extend_from_slice(&opening);
    let finder = memmem::Finder::new(&marker);
    // Frame and count every part before parsing headers or projecting any data.
    // Only borrowed slices are retained, bounded by the part limit.
    let mut frames = Vec::new();
    loop {
        if let Some(tail) = rest.strip_prefix(b"--") {
            if !tail.is_empty() && tail != b"\r\n" {
                return invalid();
            }
            break;
        }
        let Some(after_open) = rest.strip_prefix(b"\r\n") else {
            return invalid();
        };
        if frames.len() == 256 {
            return Err(Error::ResponseTooLarge);
        }
        let mut scan = 0;
        let pos = loop {
            let Some(offset) = finder.find(&after_open[scan..]) else {
                return invalid();
            };
            let pos = scan + offset;
            let suffix = &after_open[pos + marker.len()..];
            if suffix.starts_with(b"\r\n") || suffix.starts_with(b"--") {
                break pos;
            }
            scan = pos + 1;
        };
        frames.push(&after_open[..pos]);
        rest = &after_open[pos + marker.len()..];
    }

    let header_end = memmem::Finder::new(b"\r\n\r\n");
    let mut result = BulkReadResult {
        files: Vec::new(),
        errors: Vec::new(),
    };
    let mut indices = HashMap::<String, usize>::new();
    for frame in frames {
        let Some(end) = header_end.find(frame) else {
            return invalid();
        };
        let headers = &frame[..end];
        // All line separators must be CRLF, not bare LF.
        if headers
            .iter()
            .enumerate()
            .any(|(i, &b)| b == b'\n' && (i == 0 || headers[i - 1] != b'\r'))
        {
            return invalid();
        }
        let params = disposition(headers)?;
        let data = &frame[end + 4..];
        let name = &params
            .iter()
            .find(|p| p.name == b"name")
            .ok_or(Error::InvalidResponse)?
            .value;
        if name == b"file" {
            let path = filename(&params)?;
            if let Some(&i) = indices.get(&path) {
                result.files[i].bytes = data.to_vec();
            } else {
                indices.insert(path.clone(), result.files.len());
                result.files.push(BulkReadFile {
                    path,
                    bytes: data.to_vec(),
                });
            }
        } else if name == b"error" {
            result.errors.push(error_part(data)?);
        }
    }
    Ok(result)
}
