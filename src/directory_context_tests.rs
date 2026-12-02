//! Synthetic local-only integration tests of the directory pack orchestrator.
use super::*;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::symlink;
use tempfile::TempDir;

fn fixture() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("Dockerfile"), b"FROM scratch\n").unwrap();
    dir
}

// Independent simple USTAR entry reader, for short ASCII fixture paths.
fn members(tar: &[u8]) -> Vec<(String, Vec<u8>)> {
    assert_eq!(tar.len() % 10_240, 0);
    let mut result = Vec::new();
    let mut at = 0;
    while tar[at..at + 512].iter().any(|b| *b != 0) {
        let header = &tar[at..at + 512];
        let end = header[..100].iter().position(|b| *b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&header[..end]).unwrap().to_owned();
        let size_field = std::str::from_utf8(&header[124..136])
            .unwrap()
            .trim_matches(['\0', ' ']);
        let size = usize::from_str_radix(size_field, 8).unwrap();
        at += 512;
        let data = tar[at..at + size].to_vec();
        at += size.div_ceil(512) * 512;
        assert!(matches!(header[156], b'0' | b'5' | 0));
        result.push((name, data));
    }
    assert!(tar[at..].iter().all(|b| *b == 0));
    result
}

fn names(tar: &[u8]) -> Vec<String> {
    members(tar).into_iter().map(|(name, _)| name).collect()
}

#[test]
fn pack_preflight_and_redacted_errors() {
    let d = fixture();
    for bad in [
        "",
        "/Dockerfile",
        "../Dockerfile",
        "a/../x",
        "./x",
        "a//b",
        "a/",
        "x\\y",
        "x\ny",
        "x\ry",
        "x\0y",
    ] {
        let error =
            pack_image_build_context(&d.path().join("absent-private-path"), bad).unwrap_err();
        assert!(matches!(error, Error::InvalidConfig));
        assert!(!format!("{error:?} {error}").contains("absent-private-path"));
    }
    assert!(matches!(
        pack_image_build_context(&d.path().join("Dockerfile"), "Dockerfile"),
        Err(Error::InvalidConfig)
    ));
    symlink(d.path(), d.path().join("root-link")).unwrap();
    assert!(matches!(
        pack_image_build_context(&d.path().join("root-link"), "Dockerfile"),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        pack_image_build_context(d.path(), "missing"),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn pack_order_content_and_repeat_without_runtime() {
    let d = fixture();
    fs::create_dir(d.path().join("a")).unwrap();
    fs::write(d.path().join("a/z"), b"z").unwrap();
    fs::write(d.path().join("a-"), b"dash").unwrap();
    let first = pack_image_build_context(d.path(), "Dockerfile").unwrap();
    let second = pack_image_build_context(d.path(), "Dockerfile").unwrap();
    assert_eq!(first, second);
    assert_eq!(
        members(&first),
        vec![
            ("Dockerfile".into(), b"FROM scratch\n".to_vec()),
            ("a-".into(), b"dash".to_vec()),
            ("a/".into(), vec![]),
            ("a/z".into(), b"z".to_vec())
        ]
    );
}

#[test]
fn pack_controls_precedence_empty_and_forced_ancestors() {
    let d = fixture();
    fs::write(d.path().join(".dockerignore"), b"*\n").unwrap();
    fs::write(d.path().join("keep"), b"visible").unwrap();
    fs::write(d.path().join("Dockerfile.dockerignore"), b"").unwrap();
    let archive = pack_image_build_context(d.path(), "Dockerfile").unwrap();
    assert!(names(&archive).contains(&"keep".to_string()));
    fs::write(d.path().join("Dockerfile.dockerignore"), b"*\n").unwrap();
    let archive = pack_image_build_context(d.path(), "Dockerfile").unwrap();
    assert_eq!(
        names(&archive),
        vec![".dockerignore", "Dockerfile", "Dockerfile.dockerignore"]
    );
    fs::remove_file(d.path().join("Dockerfile.dockerignore")).unwrap();
    let archive = pack_image_build_context(d.path(), "Dockerfile").unwrap();
    assert_eq!(names(&archive), vec![".dockerignore", "Dockerfile"]);

    fs::create_dir(d.path().join("nested")).unwrap();
    fs::write(d.path().join("nested/Build"), b"FROM scratch").unwrap();
    fs::write(d.path().join("nested/sibling"), b"must not be forced").unwrap();
    fs::write(d.path().join(".dockerignore"), b"nested\n").unwrap();
    let archive = pack_image_build_context(d.path(), "nested/Build").unwrap();
    let list = names(&archive);
    assert!(list.contains(&"nested/".to_string()));
    assert!(list.contains(&"nested/Build".to_string()));
    assert!(!list.contains(&"nested/sibling".to_string()));
}

#[test]
fn pack_reinclude_and_prune_ignored_specials() {
    let d = fixture();
    fs::create_dir(d.path().join("skip")).unwrap();
    symlink("/definitely-not-opened", d.path().join("skip/link")).unwrap();
    fs::write(d.path().join(".dockerignore"), b"skip\n").unwrap();
    assert!(
        !names(&pack_image_build_context(d.path(), "Dockerfile").unwrap())
            .contains(&"skip/".to_string())
    );
    fs::write(d.path().join("skip/visible"), b"ok").unwrap();
    fs::write(d.path().join("skip/hidden"), b"no").unwrap();
    fs::write(d.path().join(".dockerignore"), b"skip\n!skip/visible\n").unwrap();
    let list = names(&pack_image_build_context(d.path(), "Dockerfile").unwrap());
    assert!(list.contains(&"skip/".to_string()));
    assert!(list.contains(&"skip/visible".to_string()));
    assert!(!list.contains(&"skip/hidden".to_string()));
    assert!(!list.contains(&"skip/link".to_string()));
}

#[test]
fn pack_rejects_bad_controls_symlinks_and_selected_names() {
    let d = fixture();
    fs::write(d.path().join(".dockerignore"), b"valid\n").unwrap();
    symlink(".dockerignore", d.path().join("Dockerfile.dockerignore")).unwrap();
    assert!(matches!(
        pack_image_build_context(d.path(), "Dockerfile"),
        Err(Error::InvalidConfig)
    ));
    fs::remove_file(d.path().join("Dockerfile.dockerignore")).unwrap();
    fs::write(d.path().join("Dockerfile.dockerignore"), b"[a-]\n").unwrap();
    assert!(matches!(
        pack_image_build_context(d.path(), "Dockerfile"),
        Err(Error::InvalidConfig)
    ));
    fs::remove_file(d.path().join("Dockerfile.dockerignore")).unwrap();
    symlink("Dockerfile", d.path().join("selected")).unwrap();
    assert!(matches!(
        pack_image_build_context(d.path(), "Dockerfile"),
        Err(Error::InvalidConfig)
    ));
    fs::remove_file(d.path().join("selected")).unwrap();
    fs::write(d.path().join("bad\\name"), b"x").unwrap();
    assert!(matches!(
        pack_image_build_context(d.path(), "Dockerfile"),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn pack_classes_escapes_reinclude_and_control_precedence() {
    let d = fixture();
    // A valid fallback would exclude everything except the forced files.
    fs::write(d.path().join(".dockerignore"), b"*\n").unwrap();
    fs::write(
        d.path().join("Dockerfile.dockerignore"),
        b"tree[ab]\n!tree[ab]/keep\\[1\\].txt\nfile[0-2]\\?.txt\n\\#secret\n\\!secret\n**/log[ab]\\.txt\nDockerfile\n.dockerignore\nDockerfile.dockerignore\n",
    )
    .unwrap();
    for dir in ["treea", "treeb", "nested"] {
        fs::create_dir(d.path().join(dir)).unwrap();
    }
    for name in [
        "treea/keep[1].txt",
        "treea/hidden",
        "treeb/hidden",
        "file0?.txt",
        "file2?.txt",
        "file3?.txt",
        "#secret",
        "!secret",
        "loga.txt",
        "logc.txt",
        "nested/logb.txt",
        "nested/logc.txt",
    ] {
        fs::write(d.path().join(name), name.as_bytes()).unwrap();
    }
    // Even while descending for a possible reinclude, excluded special entries
    // must not become members or be opened as file content.
    symlink("/not-opened", d.path().join("treea/link")).unwrap();
    symlink("/not-opened", d.path().join("treeb/link")).unwrap();

    let archive = pack_image_build_context(d.path(), "Dockerfile").unwrap();
    assert_eq!(
        members(&archive),
        vec![
            (".dockerignore".into(), b"*\n".to_vec()),
            ("Dockerfile".into(), b"FROM scratch\n".to_vec()),
            (
                "Dockerfile.dockerignore".into(),
                b"tree[ab]\n!tree[ab]/keep\\[1\\].txt\nfile[0-2]\\?.txt\n\\#secret\n\\!secret\n**/log[ab]\\.txt\nDockerfile\n.dockerignore\nDockerfile.dockerignore\n".to_vec(),
            ),
            ("file3?.txt".into(), b"file3?.txt".to_vec()),
            ("logc.txt".into(), b"logc.txt".to_vec()),
            ("nested/".into(), vec![]),
            ("nested/logc.txt".into(), b"nested/logc.txt".to_vec()),
            ("treea/".into(), vec![]),
            ("treea/keep[1].txt".into(), b"treea/keep[1].txt".to_vec()),
        ]
    );

    fs::remove_file(d.path().join("Dockerfile.dockerignore")).unwrap();
    assert_eq!(
        names(&pack_image_build_context(d.path(), "Dockerfile").unwrap()),
        vec![".dockerignore", "Dockerfile"]
    );
}

#[test]
fn pack_invalid_preferred_grammar_never_uses_valid_fallback() {
    let d = fixture();
    fs::write(d.path().join(".dockerignore"), b"*\n").unwrap();
    fs::write(d.path().join("Dockerfile.dockerignore"), b"secret-[z-a]\n").unwrap();
    let result = pack_image_build_context(d.path(), "Dockerfile");
    let error = result.unwrap_err(); // No partial archive is returned.
    assert_eq!(error, Error::InvalidConfig);
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains("secret"));
    assert!(!rendered.contains(d.path().to_str().unwrap()));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn pack_class_ignored_directory_and_special_are_pruned_before_open() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let d = fixture();
    fs::create_dir(d.path().join("pruned")).unwrap();
    symlink("/not-opened", d.path().join("pruned/link")).unwrap();
    symlink("/not-opened", d.path().join("special7")).unwrap();
    fs::write(d.path().join("keep"), b"keep").unwrap();
    fs::write(d.path().join(".dockerignore"), b"prun[e]d\nspecial[0-9]\n").unwrap();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let capture = seen.clone();
    source::set_operation_hook(Some(Box::new(move |op, name| {
        capture.borrow_mut().push((op.to_owned(), name.to_owned()));
        if (op == "child" && name == "pruned") || (op == "file" && name == "special7") {
            return Err(Error::Transport);
        }
        Ok(())
    })));
    let result = pack_image_build_context(d.path(), "Dockerfile");
    source::set_operation_hook(None);
    assert_eq!(
        names(&result.unwrap()),
        vec![".dockerignore", "Dockerfile", "keep"]
    );
    assert!(!seen
        .borrow()
        .iter()
        .any(|(op, name)| (op == "child" && name == "pruned")
            || (op == "file" && name == "special7")));
}

#[test]
fn pack_non_utf8_and_unsafe_dockerfile_components() {
    let d = fixture();
    let invalid_name = d.path().join(std::ffi::OsString::from_vec(vec![0xff]));
    match fs::write(&invalid_name, b"x") {
        Ok(()) => {
            assert!(matches!(
                pack_image_build_context(d.path(), "Dockerfile"),
                Err(Error::InvalidConfig)
            ));
            fs::remove_file(&invalid_name).unwrap();
        }
        Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => {
            assert_eq!(
                source::decode_entry_name(&[0xff]),
                Err(Error::InvalidConfig)
            );
        }
        Err(error) => panic!("unexpected synthetic filename creation error: {error}"),
    }
    fs::create_dir(d.path().join("real")).unwrap();
    fs::write(d.path().join("real/Build"), b"x").unwrap();
    symlink("real", d.path().join("link")).unwrap();
    assert!(matches!(
        pack_image_build_context(d.path(), "link/Build"),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn pack_ignore_byte_limit_and_depth() {
    let d = fixture();
    fs::write(d.path().join(".dockerignore"), vec![b'#'; 65_536]).unwrap();
    assert!(pack_image_build_context(d.path(), "Dockerfile").is_ok());
    fs::write(d.path().join(".dockerignore"), vec![b'#'; 65_537]).unwrap();
    assert!(matches!(
        pack_image_build_context(d.path(), "Dockerfile"),
        Err(Error::ResponseTooLarge)
    ));
    fs::remove_file(d.path().join(".dockerignore")).unwrap();
    let mut path = d.path().to_path_buf();
    for _ in 0..32 {
        path.push("x");
        fs::create_dir(&path).unwrap();
    }
    assert!(pack_image_build_context(d.path(), "Dockerfile").is_ok());
    fs::write(path.join("x"), b"").unwrap();
    assert!(matches!(
        pack_image_build_context(d.path(), "Dockerfile"),
        Err(Error::ResponseTooLarge)
    ));
}

#[test]
fn pack_counts_ignored_entries_and_limits_archive() {
    let d = fixture();
    fs::write(d.path().join(".dockerignore"), b"*\n").unwrap();
    for i in 0..4094 {
        fs::write(d.path().join(format!("f{i:04}")), b"").unwrap();
    }
    assert!(pack_image_build_context(d.path(), "Dockerfile").is_ok());
    fs::write(d.path().join("extra"), b"").unwrap();
    assert!(matches!(
        pack_image_build_context(d.path(), "Dockerfile"),
        Err(Error::ResponseTooLarge)
    ));
    let e = fixture();
    let big = fs::File::create(e.path().join("big")).unwrap();
    big.set_len(16_777_216).unwrap();
    assert!(matches!(
        pack_image_build_context(e.path(), "Dockerfile"),
        Err(Error::ResponseTooLarge)
    ));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn pack_pruning_and_excluded_file_do_not_open() {
    use std::cell::RefCell;
    use std::rc::Rc;
    let d = fixture();
    fs::create_dir(d.path().join("pruned")).unwrap();
    fs::write(d.path().join("hidden"), b"private").unwrap();
    fs::write(d.path().join(".dockerignore"), b"pruned\nhidden\n").unwrap();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let capture = seen.clone();
    source::set_operation_hook(Some(Box::new(move |op, name| {
        capture.borrow_mut().push((op.to_owned(), name.to_owned()));
        if (op == "child" && name == "pruned") || (op == "file" && name == "hidden") {
            return Err(Error::Transport);
        }
        Ok(())
    })));
    let result = pack_image_build_context(d.path(), "Dockerfile");
    source::set_operation_hook(None);
    assert!(result.is_ok());
    assert!(!seen.borrow().iter().any(
        |(op, name)| (op == "child" && name == "pruned") || (op == "file" && name == "hidden")
    ));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn pack_preferred_control_read_failure_never_falls_back() {
    let d = fixture();
    fs::write(d.path().join(".dockerignore"), b"").unwrap();
    fs::write(d.path().join("Dockerfile.dockerignore"), b"").unwrap();
    source::set_operation_hook(Some(Box::new(|op, name| {
        if op == "file" && name == "Dockerfile.dockerignore" {
            Err(Error::Transport)
        } else {
            Ok(())
        }
    })));
    let result = pack_image_build_context(d.path(), "Dockerfile");
    source::set_operation_hook(None);
    assert_eq!(result, Err(Error::Transport));
}

#[test]
fn pack_detects_selected_file_replaced_after_walk() {
    let d = fixture();
    fs::write(d.path().join("chosen"), b"first").unwrap();
    fs::write(d.path().join("replacement"), b"second").unwrap();
    let result = pack_with_hook(d.path(), "Dockerfile", || {
        fs::rename(d.path().join("replacement"), d.path().join("chosen")).unwrap();
    });
    assert_eq!(result, Err(Error::Transport));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn pack_detects_directory_replaced_after_kind() {
    let d = fixture();
    fs::create_dir(d.path().join("chosen")).unwrap();
    let path = d.path().join("chosen");
    source::set_operation_hook(Some(Box::new(move |op, name| {
        if op == "child" && name == "chosen" {
            fs::remove_dir(&path).unwrap();
            symlink("Dockerfile", &path).unwrap();
        }
        Ok(())
    })));
    let result = pack_image_build_context(d.path(), "Dockerfile");
    source::set_operation_hook(None);
    assert_eq!(result, Err(Error::Transport));
}

#[test]
fn pack_directory_path_inclusive_boundary() {
    let d = fixture();
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    let mut dir = fs::File::open(d.path()).unwrap();
    let component = CString::new("x".repeat(240)).unwrap();
    let mut parent = None;
    for i in 0..17 {
        if i == 16 {
            parent = Some(dir.try_clone().unwrap());
        }
        // SAFETY: valid directory fd and NUL-terminated synthetic component.
        assert_eq!(
            unsafe { libc::mkdirat(dir.as_raw_fd(), component.as_ptr(), 0o700) },
            0
        );
        // SAFETY: valid directory fd and component; owned returned descriptor.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                component.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0);
        // SAFETY: openat returned a fresh owned descriptor.
        dir = unsafe { fs::File::from_raw_fd(fd) };
    }
    assert!(pack_image_build_context(d.path(), "Dockerfile").is_ok());
    let extra = CString::new("x".repeat(241)).unwrap();
    let parent = parent.unwrap();
    // SAFETY: parent is held; both names are valid single components.
    assert_eq!(
        unsafe {
            libc::renameat(
                parent.as_raw_fd(),
                component.as_ptr(),
                parent.as_raw_fd(),
                extra.as_ptr(),
            )
        },
        0
    );
    assert_eq!(
        pack_image_build_context(d.path(), "Dockerfile"),
        Err(Error::ResponseTooLarge)
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn pack_local_io_failure_returns_no_partial_archive() {
    let d = fixture();
    fs::write(d.path().join("z-secret-name"), b"secret data").unwrap();
    source::set_operation_hook(Some(Box::new(|op, name| {
        if op == "file" && name == "z-secret-name" {
            Err(Error::Transport)
        } else {
            Ok(())
        }
    })));
    let result = pack_image_build_context(d.path(), "Dockerfile");
    source::set_operation_hook(None);
    let err = result.unwrap_err();
    assert_eq!(err, Error::Transport);
    assert!(!format!("{err} {err:?}").contains("secret"));
}

#[test]
fn pack_class_match_work_exhaustion_returns_no_archive() {
    let d = fixture();
    // Every name ends in z, so all 256 rules are evaluated for every file.
    // The 180-byte names keep this below the entry and path limits while
    // driving the shared matcher past its 16,777,216-work-unit limit.
    fs::write(d.path().join(".dockerignore"), "*[abc]\n".repeat(256)).unwrap();
    for i in 0..80 {
        let name = format!("{i:03}{}z", "x".repeat(176));
        fs::write(d.path().join(name), b"").unwrap();
    }
    assert_eq!(
        pack_image_build_context(d.path(), "Dockerfile"),
        Err(Error::ResponseTooLarge)
    );
}
