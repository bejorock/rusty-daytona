use super::*;
use std::io::{Seek, SeekFrom, Write};

fn synthetic(data: &[u8]) -> File {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(data).unwrap();
    file.rewind().unwrap();
    file
}

#[derive(Debug)]
struct Entry {
    name: String,
    kind: u8,
    mode: u32,
    data: Vec<u8>,
}

// Independent minimal tar reader: validate checksums and parse PAX records.
fn decode(bytes: &[u8]) -> Vec<Entry> {
    assert_eq!(bytes.len() % 10_240, 0);
    let number = |s: &[u8]| {
        let text = std::str::from_utf8(s).unwrap().trim_matches(['\0', ' ']);
        usize::from_str_radix(text, 8).unwrap()
    };
    let mut pos = 0;
    let mut path = None;
    let mut entries = Vec::new();
    loop {
        let h = &bytes[pos..pos + 512];
        if h.iter().all(|&b| b == 0) {
            assert!(bytes[pos..].iter().all(|&b| b == 0));
            assert!(bytes.len() - pos >= 1024);
            break;
        }
        let checksum: usize = h
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    b as usize
                }
            })
            .sum();
        assert_eq!(number(&h[148..156]), checksum);
        assert_eq!(&h[257..265], b"ustar\x0000");
        assert_eq!(number(&h[108..116]), 0);
        assert_eq!(number(&h[116..124]), 0);
        assert_eq!(number(&h[136..148]), 0);
        assert!(h[265..329].iter().all(|&b| b == 0));
        let name = std::str::from_utf8(&h[..h[..100].iter().position(|&b| b == 0).unwrap_or(100)])
            .unwrap();
        let size = number(&h[124..136]);
        let start = pos + 512;
        let data = &bytes[start..start + size];
        let end = start + size.div_ceil(512) * 512;
        assert!(bytes[start + size..end].iter().all(|&b| b == 0));
        if h[156] == b'x' {
            assert_eq!(name, "././@PaxHeader");
            let text = std::str::from_utf8(data).unwrap();
            let (len, record) = text.split_once(' ').unwrap();
            assert_eq!(len.parse::<usize>().unwrap(), data.len());
            path = Some(
                record
                    .strip_prefix("path=")
                    .unwrap()
                    .strip_suffix('\n')
                    .unwrap()
                    .to_owned(),
            );
        } else {
            entries.push(Entry {
                name: path.take().unwrap_or_else(|| name.to_owned()),
                kind: h[156],
                mode: number(&h[100..108]) as u32,
                data: data.to_vec(),
            });
        }
        pos = end;
    }
    entries
}

#[test]
fn tar_framing_modes_and_binary_padding() {
    let make = || {
        let mut tar = Tar::new();
        tar.directory("a/", 0o17777).unwrap();
        for size in [0, 511, 512, 513] {
            let data = vec![0xa5; size];
            tar.file(&format!("a/f{size}"), 0o6754, &mut synthetic(&data))
                .unwrap();
        }
        tar.finish().unwrap()
    };
    let a = make();
    assert_eq!(a, make());
    let entries = decode(&a);
    assert_eq!(entries.len(), 5);
    assert_eq!(
        (&*entries[0].name, entries[0].kind, entries[0].mode),
        ("a/", b'5', 0o7777)
    );
    for (entry, size) in entries[1..].iter().zip([0, 511, 512, 513]) {
        assert_eq!(entry.name, format!("a/f{size}"));
        assert_eq!(entry.kind, b'0');
        assert_eq!(entry.mode, 0o6754);
        assert_eq!(entry.data, vec![0xa5; size]);
    }
}

#[test]
fn tar_pax_long_unicode_and_digit_boundaries() {
    let names = [
        "a".repeat(100),
        "b".repeat(101),
        format!("{}/{}", "p".repeat(90), "q".repeat(90)),
        "é".repeat(48),
        "é".repeat(49),
        "é".repeat(498),
    ];
    let mut tar = Tar::new();
    for name in &names {
        tar.file(name, 0o600, &mut synthetic(b"data\0")).unwrap();
    }
    let bytes = tar.finish().unwrap();
    let decoded = decode(&bytes);
    assert_eq!(decoded.len(), names.len());
    for (entry, name) in decoded.iter().zip(names) {
        assert_eq!(entry.name, name);
        assert_eq!(entry.data, b"data\0");
    }
    assert_eq!(&bytes[..100], b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
}

#[test]
fn tar_serialized_cap_and_no_read_on_rejection() {
    let mut file = synthetic(b"");
    let max_output = LIMIT / RECORD * RECORD;
    let max_file = max_output - 3 * BLOCK;
    file.set_len(max_file as u64).unwrap();
    let mut tar = Tar::new();
    tar.file("data", 0o644, &mut file).unwrap();
    assert_eq!(tar.finish().unwrap().len(), max_output);
    file.set_len((max_file + BLOCK) as u64).unwrap();
    file.rewind().unwrap();
    let mut tar = Tar::new();
    assert_eq!(
        tar.file("data", 0o644, &mut file),
        Err(Error::ResponseTooLarge)
    );
    assert_eq!(file.stream_position().unwrap(), 0);
    assert_eq!(aligned(usize::MAX, BLOCK), Err(Error::ResponseTooLarge));
    assert_eq!(archive_size(usize::MAX), Err(Error::ResponseTooLarge));
}

#[test]
fn tar_pax_overhead_counts_toward_cap() {
    let max_output = LIMIT / RECORD * RECORD;
    let mut file = synthetic(b"");
    file.set_len((max_output - 3 * BLOCK) as u64).unwrap();
    let mut tar = Tar::new();
    assert_eq!(
        tar.file(&"x".repeat(101), 0o600, &mut file),
        Err(Error::ResponseTooLarge)
    );
    assert_eq!(file.stream_position().unwrap(), 0);
}

#[test]
fn tar_rejects_invalid_names_and_nonregular_files() {
    let mut tar = Tar::new();
    for name in [
        "",
        "/absolute",
        "..",
        "a/../b",
        "a//b",
        "a/./b",
        "a/",
        "a\\b",
        "a\nb",
        "a\rb",
        "a\0b",
    ] {
        assert_eq!(
            tar.file(name, 0, &mut synthetic(b"")),
            Err(Error::InvalidConfig)
        );
    }
    for name in ["", "x", "/", "x//", "../"] {
        assert_eq!(tar.directory(name, 0), Err(Error::InvalidConfig));
    }
    assert!(tar.directory(&format!("{}/", "x".repeat(4096)), 0).is_ok());
    assert_eq!(
        tar.directory(&format!("{}/", "x".repeat(4097)), 0),
        Err(Error::ResponseTooLarge)
    );
    let root = tempfile::tempdir().unwrap();
    let mut dir = File::open(root.path()).unwrap();
    assert_eq!(tar.file("folder", 0, &mut dir), Err(Error::InvalidConfig));
}

#[test]
fn tar_local_read_error_is_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret-name");
    let mut file = File::create(&path).unwrap();
    file.write_all(b"secret contents").unwrap();
    let err = Tar::new().file("secret-name", 0, &mut file).unwrap_err();
    assert_eq!(err, Error::Transport);
    assert!(!format!("{err} {err:?}").contains("secret"));
}

#[test]
fn tar_short_read_is_redacted_transport() {
    let mut file = synthetic(b"secret contents");
    file.seek(SeekFrom::End(0)).unwrap();
    let err = Tar::new().file("secret-name", 0, &mut file).unwrap_err();
    assert_eq!(err, Error::Transport);
    for text in [format!("{err}"), format!("{err:?}")] {
        assert!(!text.contains("secret"));
    }
}
