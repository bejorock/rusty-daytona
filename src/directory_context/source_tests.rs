use super::{Directory, Error, Kind};
use std::ffi::{CString, OsString};
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;

#[test]
fn source_list_is_repeatable_bounded_and_does_not_drop_hidden_names() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join(".hidden"), b"a").unwrap();
    fs::write(root.path().join("ignored"), b"b").unwrap();
    let dir = Directory::open_root(root.path()).unwrap();
    assert_eq!(dir.test_readdir_error().unwrap_err(), Error::Transport);
    assert_eq!(dir.entries(0).unwrap_err(), Error::ResponseTooLarge);
    assert_eq!(dir.entries(1).unwrap_err(), Error::ResponseTooLarge);
    for _ in 0..3 {
        let mut names = dir.entries(2).unwrap();
        names.sort();
        assert_eq!(names, [".hidden", "ignored"]);
    }
    let empty = tempfile::tempdir().unwrap();
    assert!(Directory::open_root(empty.path())
        .unwrap()
        .entries(0)
        .unwrap()
        .is_empty());
}

#[test]
fn source_invalid_utf8_is_not_silently_skipped() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(OsString::from_vec(vec![0xff]));
    match fs::write(&path, b"") {
        Ok(()) => {
            let dir = Directory::open_root(root.path()).unwrap();
            assert_eq!(dir.entries(1).unwrap_err(), Error::InvalidConfig);
        }
        Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => {
            assert_eq!(super::decode_entry_name(&[0xff]), Err(Error::InvalidConfig));
        }
        Err(error) => panic!("unexpected synthetic filename creation error: {error}"),
    }
}

#[test]
fn source_component_validation_and_absence() {
    let root = tempfile::tempdir().unwrap();
    let dir = Directory::open_root(root.path()).unwrap();
    for name in ["", ".", "..", "a/b", "a\0b"] {
        assert!(matches!(dir.child(name), Err(Error::InvalidConfig)));
        assert!(matches!(dir.file(name), Err(Error::InvalidConfig)));
        assert_eq!(dir.kind(name), Err(Error::InvalidConfig));
    }
    assert!(matches!(dir.file("missing"), Ok(None)));
    assert_eq!(dir.kind("missing"), Err(Error::Transport));
}

#[test]
fn source_modes_types_and_file_contents() {
    let root = tempfile::tempdir().unwrap();
    let sub = root.path().join("sub");
    fs::create_dir(&sub).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o751)).unwrap();
    let path = sub.join("file");
    fs::write(&path, b"synthetic").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let dir = Directory::open_root(root.path()).unwrap();
    assert_eq!(dir.kind("sub").unwrap(), Kind::Directory);
    let child = dir.child("sub").unwrap();
    assert_eq!(child.mode().unwrap(), 0o751);
    assert_eq!(child.kind("file").unwrap(), Kind::File);
    let (mut file, mode) = child.file("file").unwrap().unwrap();
    assert_eq!(mode, 0o640);
    let mut content = String::new();
    file.read_to_string(&mut content).unwrap();
    assert_eq!(content, "synthetic");
    assert!(matches!(dir.file("sub"), Err(Error::InvalidConfig)));
    assert!(matches!(child.child("file"), Err(Error::InvalidConfig)));
}

#[test]
fn source_rejects_root_final_symlink_even_with_trailing_slashes_or_dot() {
    let fixture = tempfile::tempdir().unwrap();
    let real = fixture.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = fixture.path().join("link");
    symlink(&real, &link).unwrap();
    for root in [link.clone(), link.join(""), link.join("."), link.join("./")] {
        assert!(matches!(
            Directory::open_root(&root),
            Err(Error::InvalidConfig)
        ));
    }
    let file = fixture.path().join("file");
    fs::write(&file, b"").unwrap();
    assert!(matches!(
        Directory::open_root(&file),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        Directory::open_root(&fixture.path().join("missing")),
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        Directory::open_root(std::path::Path::new("")),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn source_symlinks_fifos_and_sockets_are_other_never_opened() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("file"), b"x").unwrap();
    fs::create_dir(root.path().join("sub")).unwrap();
    symlink("file", root.path().join("filelink")).unwrap();
    symlink("sub", root.path().join("dirlink")).unwrap();
    symlink("missing", root.path().join("dangling")).unwrap();
    let fifo = CString::new(root.path().join("fifo").as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: valid C string and fixture path; no outside-tree operations.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let _socket = UnixListener::bind(root.path().join("socket")).unwrap();
    let dir = Directory::open_root(root.path()).unwrap();
    for name in ["filelink", "dirlink", "dangling", "fifo", "socket"] {
        assert_eq!(dir.kind(name).unwrap(), Kind::Other);
        assert!(matches!(dir.file(name), Err(Error::InvalidConfig)));
        assert!(matches!(dir.child(name), Err(Error::InvalidConfig)));
    }
}

#[test]
fn source_detects_file_and_directory_substitution_after_stat() {
    let root = tempfile::tempdir().unwrap();
    let dir = Directory::open_root(root.path()).unwrap();
    fs::write(root.path().join("file"), b"old").unwrap();
    fs::write(root.path().join("other"), b"new").unwrap();
    let result = dir.test_replace_file("file", || {
        fs::rename(root.path().join("other"), root.path().join("file")).unwrap();
    });
    assert_eq!(result, Err(Error::Transport));
    fs::create_dir(root.path().join("sub")).unwrap();
    fs::create_dir(root.path().join("otherdir")).unwrap();
    let result = dir.test_replace_child("sub", || {
        fs::rename(root.path().join("sub"), root.path().join("old")).unwrap();
        fs::rename(root.path().join("otherdir"), root.path().join("sub")).unwrap();
    });
    assert_eq!(result, Err(Error::Transport));
    let result = dir.test_replace_file("file", || {
        fs::remove_file(root.path().join("file")).unwrap();
        symlink("old", root.path().join("file")).unwrap();
    });
    assert_eq!(result, Err(Error::Transport));
}

#[test]
fn source_errors_do_not_disclose_fixture_names() {
    let root = tempfile::tempdir().unwrap();
    let secret = "synthetic-secret-source-name";
    symlink("missing", root.path().join(secret)).unwrap();
    let dir = Directory::open_root(root.path()).unwrap();
    for error in [
        dir.file(secret).unwrap_err(),
        dir.entries(0).unwrap_err(),
        dir.kind("missing").unwrap_err(),
    ] {
        assert!(!format!("{error} {error:?}").contains(secret));
        assert!(!format!("{error} {error:?}").contains(root.path().to_str().unwrap()));
    }
}
