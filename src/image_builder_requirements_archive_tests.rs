//! Inspect the packed bytes directly; no archive extraction or package execution.
use super::ImageBuilder;
use std::fs;
use std::os::unix::fs::MetadataExt;

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    name: String,
    kind: u8,
    data: Vec<u8>,
}

// This fixture uses short ASCII names, so no PAX extension is expected. Validate
// each header, payload boundary, padding and the entire terminating record.
fn entries(archive: &[u8]) -> Vec<Entry> {
    fn octal(field: &[u8]) -> usize {
        usize::from_str_radix(
            std::str::from_utf8(field)
                .unwrap()
                .trim_matches(['\0', ' ']),
            8,
        )
        .unwrap()
    }
    assert_eq!(archive.len() % 10_240, 0);
    let mut result = Vec::new();
    let mut offset = 0;
    loop {
        assert!(offset + 512 <= archive.len());
        let header = &archive[offset..offset + 512];
        if header.iter().all(|b| *b == 0) {
            assert!(archive.len() - offset >= 1024);
            assert!(archive[offset..].iter().all(|b| *b == 0));
            break;
        }
        assert_eq!(&header[257..265], b"ustar\x0000");
        let checksum: usize = header
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    *b as usize
                }
            })
            .sum();
        assert_eq!(octal(&header[148..156]), checksum);
        assert!(matches!(header[156], b'0' | b'5'));
        let name_end = header[..100].iter().position(|b| *b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&header[..name_end]).unwrap().to_owned();
        let size = octal(&header[124..136]);
        let start = offset + 512;
        let padded_end = start + size.div_ceil(512) * 512;
        assert!(padded_end <= archive.len());
        assert!(archive[start + size..padded_end].iter().all(|b| *b == 0));
        result.push(Entry {
            name,
            kind: header[156],
            data: archive[start..start + size].to_vec(),
        });
        offset = padded_end;
    }
    result
}

#[test]
fn repeated_requirements_pack_exact_bytes_and_read_at_pack_time() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("deps.bin");
    fs::write(&source, b"old declaration-time contents").unwrap();
    let identity = fs::metadata(&source).unwrap();
    let builder = ImageBuilder::from_registry("alpine")
        .unwrap()
        .pip_install_from_requirements(&source)
        .unwrap()
        .run_commands(&["echo middle"])
        .unwrap()
        .pip_install_from_requirements(&source)
        .unwrap();

    // Truncate/write the same inode: declarations bind identity, not contents.
    let payload = b"\0\xff-r missing.txt\n--index-url https://example.invalid/\n\x80";
    fs::write(&source, payload).unwrap();
    let after = fs::metadata(&source).unwrap();
    assert_eq!((identity.dev(), identity.ino()), (after.dev(), after.ino()));
    let expected_dockerfile = b"FROM alpine\nCOPY [\".daytona-context/1/deps.bin\", \"/.requirements.txt\"]\nRUN python -m pip install -r /.requirements.txt\nRUN echo middle\nCOPY [\".daytona-context/2/deps.bin\", \"/.requirements.txt\"]\nRUN python -m pip install -r /.requirements.txt\n";
    let archive = builder.pack_local_context().unwrap();
    assert_eq!(
        entries(&archive),
        vec![
            Entry {
                name: ".daytona-context/".into(),
                kind: b'5',
                data: vec![]
            },
            Entry {
                name: ".daytona-context/1/".into(),
                kind: b'5',
                data: vec![]
            },
            Entry {
                name: ".daytona-context/1/deps.bin".into(),
                kind: b'0',
                data: payload.to_vec()
            },
            Entry {
                name: ".daytona-context/2/".into(),
                kind: b'5',
                data: vec![]
            },
            Entry {
                name: ".daytona-context/2/deps.bin".into(),
                kind: b'0',
                data: payload.to_vec()
            },
            Entry {
                name: "Dockerfile".into(),
                kind: b'0',
                data: expected_dockerfile.to_vec()
            },
        ]
    );
}

#[test]
fn replacing_declared_file_with_different_inode_fails_pack() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("deps.bin");
    let retained = temp.path().join("retained.bin");
    fs::write(&source, b"original").unwrap();
    let identity = fs::metadata(&source).unwrap();
    let builder = ImageBuilder::from_registry("alpine")
        .unwrap()
        .pip_install_from_requirements(&source)
        .unwrap();
    fs::rename(&source, &retained).unwrap();
    fs::write(&source, b"replacement").unwrap();
    let replacement = fs::metadata(&source).unwrap();
    assert_ne!(
        (identity.dev(), identity.ino()),
        (replacement.dev(), replacement.ino())
    );
    assert_eq!(fs::read(&retained).unwrap(), b"original");
    assert!(builder.pack_local_context().is_err());
}
