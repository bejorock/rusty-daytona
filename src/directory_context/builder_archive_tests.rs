//! Public builder archive fixtures; no external archive tools or extraction.
use crate::{Error, ImageBuilder};
use std::fs;
use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    name: String,
    mode: u32,
    data: Vec<u8>,
}

fn entries(bytes: &[u8]) -> Vec<Entry> {
    assert_eq!(bytes.len() % 10_240, 0);
    let mut result = Vec::new();
    let mut offset = 0;
    let mut pax_name = None;
    while bytes[offset..offset + 512].iter().any(|b| *b != 0) {
        let h = &bytes[offset..offset + 512];
        let end = h[..100].iter().position(|b| *b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&h[..end]).unwrap().to_owned();
        let octal = |slice: &[u8]| {
            usize::from_str_radix(
                std::str::from_utf8(slice)
                    .unwrap()
                    .trim_matches(['\0', ' ']),
                8,
            )
            .unwrap()
        };
        let size = octal(&h[124..136]);
        let mode = octal(&h[100..108]) as u32;
        offset += 512;
        let data = bytes[offset..offset + size].to_vec();
        offset += size.div_ceil(512) * 512;
        if h[156] == b'x' {
            let record = std::str::from_utf8(&data).unwrap();
            let (_, path) = record.split_once(" path=").unwrap();
            pax_name = Some(path.strip_suffix('\n').unwrap().to_owned());
        } else {
            assert!(matches!(h[156], b'0' | b'5'));
            result.push(Entry {
                name: pax_name.take().unwrap_or(name),
                mode,
                data,
            });
        }
    }
    assert!(bytes[offset..].iter().all(|b| *b == 0));
    result
}

fn builder() -> ImageBuilder {
    ImageBuilder::from_registry("alpine").unwrap()
}

#[test]
fn builder_archive_zero_and_mixed_sorted_modes_pax_and_repeat() {
    let empty = builder();
    let empty_entries = entries(&empty.pack_local_context().unwrap());
    assert_eq!(
        empty_entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        [".daytona-context/", "Dockerfile"]
    );
    assert_eq!(empty_entries[0].mode, 0o755);
    assert_eq!(empty_entries[1].mode, 0o644);
    assert_eq!(empty_entries[1].data, empty.to_dockerfile().as_bytes());

    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("dollar$雪");
    fs::write(&file, b"payload").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    let dir = temp.path().join("tree");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    let long = "雪".repeat(40);
    fs::write(dir.join(&long), b"long").unwrap();
    let mut image = builder().add_local_file(&file, "/dest/").unwrap();
    for _ in 0..10 {
        image = image.add_local_dir(&dir, "/tree").unwrap();
    }
    let first = image.pack_local_context().unwrap();
    assert_eq!(first, image.pack_local_context().unwrap());
    let all = entries(&first);
    let mut expected = vec![
        Entry {
            name: ".daytona-context/".into(),
            mode: 0o755,
            data: vec![],
        },
        Entry {
            name: ".daytona-context/1/".into(),
            mode: 0o755,
            data: vec![],
        },
        Entry {
            name: ".daytona-context/1/file".into(),
            mode: 0o640,
            data: b"payload".to_vec(),
        },
    ];
    let file_mode = fs::metadata(dir.join(&long)).unwrap().permissions().mode() & 0o7777;
    for index in 2..=11 {
        expected.push(Entry {
            name: format!(".daytona-context/{index}/"),
            mode: 0o750,
            data: vec![],
        });
        expected.push(Entry {
            name: format!(".daytona-context/{index}/{long}"),
            mode: file_mode,
            data: b"long".to_vec(),
        });
    }
    expected.push(Entry {
        name: "Dockerfile".into(),
        mode: 0o644,
        data: image.to_dockerfile().into_bytes(),
    });
    expected.sort_unstable_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    assert_eq!(all, expected);
    assert!(image.to_dockerfile().contains("dollar\\\\$雪"));
}

#[test]
fn builder_archive_independent_controls_nested_controls_and_excluded_links() {
    let temp = tempfile::tempdir().unwrap();
    let a = temp.path().join("a");
    let b = temp.path().join("b");
    for dir in [&a, &b] {
        fs::create_dir(dir).unwrap();
        fs::write(dir.join("a"), b"a").unwrap();
        fs::write(dir.join("b"), b"b").unwrap();
        fs::create_dir(dir.join("nested")).unwrap();
        fs::write(dir.join("nested/.dockerignore"), b"ordinary").unwrap();
        symlink("does-not-exist", dir.join("link")).unwrap();
    }
    fs::write(a.join(".dockerignore"), b"a\nlink\n").unwrap();
    fs::write(b.join(".dockerignore"), b"b\nlink\n").unwrap();
    let image = builder()
        .add_local_dir(&a, "/a")
        .unwrap()
        .add_local_dir(&b, "/b")
        .unwrap();
    let archive = image.pack_local_context().unwrap();
    let all = entries(&archive);
    let names: Vec<_> = all.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&".daytona-context/1/b"));
    assert!(!names.contains(&".daytona-context/1/a"));
    assert!(names.contains(&".daytona-context/2/a"));
    assert!(!names.contains(&".daytona-context/2/b"));
    assert!(names.contains(&".daytona-context/1/nested/.dockerignore"));
    assert!(!names.contains(&".daytona-context/1/.dockerignore"));
    assert!(!names.contains(&".daytona-context/2/.dockerignore"));
    fs::write(a.join(".dockerignore"), b"a\n").unwrap();
    assert!(matches!(
        image.pack_local_context(),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn builder_archive_missing_replacement_and_total_size_fail_without_partial() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("data");
    fs::write(&path, b"secret").unwrap();
    let image = builder().add_local_file(&path, "/x").unwrap();
    fs::remove_file(&path).unwrap();
    let err = image.pack_local_context().unwrap_err();
    assert!(matches!(err, Error::Transport));
    assert!(!format!("{err:?} {err}").contains("secret"));
    // Keep the old inode alive so replacement is guaranteed different.
    fs::write(&path, b"new").unwrap();
    let replacement_image = builder().add_local_file(&path, "/x").unwrap();
    fs::rename(&path, temp.path().join("old")).unwrap();
    fs::write(&path, b"replacement").unwrap();
    assert!(matches!(
        replacement_image.pack_local_context(),
        Err(Error::Transport)
    ));
    let large = temp.path().join("large");
    let file = fs::File::create(&large).unwrap();
    file.set_len(16_777_216).unwrap();
    let oversized = builder().add_local_file(&large, "/large").unwrap();
    assert!(matches!(
        oversized.pack_local_context(),
        Err(Error::ResponseTooLarge)
    ));
    assert_eq!(fs::metadata(large).unwrap().len(), 16_777_216);
}

#[test]
fn builder_archive_aggregate_inspected_includes_filtered_entries() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("tree");
    fs::create_dir(&root).unwrap();
    // 2047 files and the control itself, twice: exactly 4096 inspected.
    fs::write(root.join(".dockerignore"), b"*\n").unwrap();
    for i in 0..2047 {
        fs::write(root.join(format!("f{i:04}")), b"").unwrap();
    }
    let image = builder()
        .add_local_dir(&root, "/a")
        .unwrap()
        .add_local_dir(&root, "/b")
        .unwrap();
    let archive = image.pack_local_context().unwrap();
    assert_eq!(entries(&archive).len(), 4);
    fs::write(root.join("extra"), b"").unwrap();
    assert!(matches!(
        image.pack_local_context(),
        Err(Error::ResponseTooLarge)
    ));
}

#[test]
fn builder_archive_nonregular_control_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("tree");
    fs::create_dir(&root).unwrap();
    symlink("absent", root.join(".dockerignore")).unwrap();
    let image = builder().add_local_dir(&root, "/a").unwrap();
    assert!(matches!(
        image.pack_local_context(),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn builder_archive_generated_bytes_share_file_framing_and_limits() {
    use super::Tar;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("source");
    let payload = vec![b'x'; 1025];
    fs::write(&path, &payload).unwrap();
    let mut file = fs::File::open(path).unwrap();
    let mut from_file = Tar::new();
    from_file.file("雪", 0o644, &mut file).unwrap();
    let mut from_bytes = Tar::new();
    from_bytes.bytes("雪", 0o644, &payload).unwrap();
    assert_eq!(from_file.finish().unwrap(), from_bytes.finish().unwrap());
    let mut too_large = Tar::new();
    assert!(matches!(
        too_large.bytes("name", 0o644, &vec![0; 16_777_216]),
        Err(Error::ResponseTooLarge)
    ));
}

#[test]
fn builder_archive_combined_tar_inclusive_framing_boundary() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("data");
    let file = fs::File::create(&path).unwrap();
    // Two synthetic directories, file header, Dockerfile header + one data
    // block, and two closing blocks. Output is padded to 10,240-byte records.
    let max_output = 16_777_216 / 10_240 * 10_240;
    let max_payload = max_output - 7 * 512;
    file.set_len(max_payload as u64).unwrap();
    let image = builder().add_local_file(&path, "/x").unwrap();
    let archive = image.pack_local_context().unwrap();
    assert_eq!(archive.len(), max_output);
    let all = entries(&archive);
    assert_eq!(all.len(), 4);
    assert_eq!(all[2].name, ".daytona-context/1/data");
    assert_eq!(all[2].data.len(), max_payload);
    assert!(all[2].data.iter().all(|b| *b == 0));
    file.set_len((max_payload + 1) as u64).unwrap();
    assert!(matches!(
        image.pack_local_context(),
        Err(Error::ResponseTooLarge)
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), (max_payload + 1) as u64);
}

#[test]
fn builder_archive_selected_and_excluded_fifo() {
    use std::os::unix::ffi::OsStrExt;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("tree");
    fs::create_dir(&dir).unwrap();
    let fifo = dir.join("pipe");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: name is a valid NUL-terminated path in the isolated tempdir.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    fs::write(dir.join(".dockerignore"), b"pipe\n").unwrap();
    let image = builder().add_local_dir(&dir, "/x").unwrap();
    let archive = image.pack_local_context().unwrap();
    assert_eq!(
        entries(&archive)
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        [".daytona-context/", ".daytona-context/1/", "Dockerfile"]
    );
    fs::write(dir.join(".dockerignore"), b"").unwrap();
    assert!(matches!(
        image.pack_local_context(),
        Err(Error::InvalidConfig)
    ));
    assert!(fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
}

#[test]
fn builder_archive_prefixed_member_path_limit() {
    use std::os::fd::{AsRawFd, FromRawFd};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("tree");
    fs::create_dir(&root).unwrap();
    let mut parent = fs::File::open(&root).unwrap();
    let part = "a".repeat(240);
    let prefix = ".daytona-context/1/";
    let mut relative = String::new();
    // Descriptor-relative creation bypasses the host's full-path limit without
    // bypassing the builder's own member-path and depth checks.
    for _ in 0..16 {
        let c = std::ffi::CString::new(part.as_str()).unwrap();
        // SAFETY: valid owned directory descriptor and NUL-terminated name.
        assert_eq!(
            unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o700) },
            0
        );
        // SAFETY: same valid descriptor/name; successful result is newly owned.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0);
        // SAFETY: fd is a newly opened descriptor, owned exactly once.
        parent = unsafe { fs::File::from_raw_fd(fd) };
        relative.push_str(&part);
        relative.push('/');
    }
    let leaf = "b".repeat(4096 - prefix.len() - relative.len());
    assert!(leaf.len() < 255);
    let c = std::ffi::CString::new(leaf.as_str()).unwrap();
    // SAFETY: valid descriptor and name; create only inside the isolated tree.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
            0o600,
        )
    };
    assert!(fd >= 0);
    // SAFETY: fd is newly opened and is owned exactly once.
    drop(unsafe { fs::File::from_raw_fd(fd) });
    relative.push_str(&leaf);
    assert_eq!(prefix.len() + relative.len(), 4096);
    let image = builder().add_local_dir(&root, "/x").unwrap();
    let archive = image.pack_local_context().unwrap();
    let expected = format!("{prefix}{relative}");
    assert!(entries(&archive)
        .iter()
        .any(|e| e.name == expected && e.data.is_empty()));
    let longer = std::ffi::CString::new(format!("{leaf}x")).unwrap();
    // SAFETY: valid descriptor and NUL-terminated names within isolated tree.
    assert_eq!(
        unsafe {
            libc::renameat(
                parent.as_raw_fd(),
                c.as_ptr(),
                parent.as_raw_fd(),
                longer.as_ptr(),
            )
        },
        0
    );
    assert!(matches!(
        image.pack_local_context(),
        Err(Error::ResponseTooLarge)
    ));
    // SAFETY: fstatat writes valid stat storage on success; do not follow links.
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    assert_eq!(
        unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                longer.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        },
        0
    );
}
