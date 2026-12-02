use super::{archive_path, LocalSource};
use crate::Error;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

fn invalid(path: &Path, directory: bool) {
    assert!(matches!(
        LocalSource::new(path, directory),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn builder_source_basename_and_archive_fallback() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join(" café ");
    fs::write(&path, b"hello").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let source = LocalSource::new(&path, false).unwrap();
    assert_eq!(source.basename(), " café ");
    assert!(!source.is_directory());
    let (mut file, mode) = source.open_file().unwrap();
    assert_eq!(mode, 0o640);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"hello");
    assert_eq!(
        archive_path(1, source.basename(), false),
        ".daytona-context/1/ café "
    );
    assert_eq!(archive_path(2, "ignored", true), ".daytona-context/2");
    for name in [
        "a$b", "a\\b", "a*b", "a?b", "a[b", "a]b", "a'b", "a\"b", "a\nb", "a\u{7f}b", "a\u{85}b",
    ] {
        assert_eq!(archive_path(12, name, false), ".daytona-context/12/file");
    }
}

#[test]
fn builder_source_invalid_inputs_and_kind() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file");
    fs::write(&file, b"").unwrap();
    for p in [
        Path::new(""),
        Path::new(" "),
        Path::new("~"),
        Path::new("~/x"),
        Path::new("/"),
        Path::new("."),
        Path::new("foo/../bar"),
        Path::new("x\0y"),
    ] {
        invalid(p, false);
    }
    invalid(&PathBuf::from(OsString::from_vec(vec![0xff])), false);
    invalid(&root.path().join("missing"), false);
    invalid(&file, true);
    invalid(root.path(), false);
    assert!(matches!(
        LocalSource::new(Path::new(&"x".repeat(4097)), false),
        Err(Error::ResponseTooLarge)
    ));
    assert!(matches!(
        LocalSource::new(Path::new(&format!("{}/x", "a/".repeat(32))), false),
        Err(Error::InvalidConfig) | Err(Error::ResponseTooLarge)
    ));
}

#[test]
fn builder_source_final_links_and_specials_are_refused() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("real");
    fs::create_dir(&directory).unwrap();
    let link = root.path().join("secret-link");
    symlink(&directory, &link).unwrap();
    for spelling in [link.clone(), link.join(""), link.join("."), link.join("./")] {
        invalid(&spelling, true);
        invalid(&spelling, false);
    }
    let socket = root.path().join("socket");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    invalid(&socket, false);
    invalid(&socket, true);
    let error = match LocalSource::new(&link, true) {
        Err(error) => error,
        Ok(_) => panic!("link accepted"),
    };
    assert!(!format!("{error:?} {error}").contains("secret-link"));
}

#[test]
fn builder_source_replacement_and_ancestor_swap_fail_closed() {
    let root = tempfile::tempdir().unwrap();
    let ancestor = root.path().join("ancestor");
    fs::create_dir(&ancestor).unwrap();
    let file = ancestor.join("file");
    fs::write(&file, b"first").unwrap();
    let old = LocalSource::new(&file, false).unwrap();
    // Rename keeps the old inode alive, avoiding immediate inode reuse.
    fs::rename(&file, ancestor.join("old")).unwrap();
    fs::write(&file, b"second").unwrap();
    assert!(matches!(old.open_file(), Err(Error::Transport)));
    let fresh = LocalSource::new(&file, false).unwrap();
    let dir = LocalSource::new(&ancestor, true).unwrap();
    fs::rename(&ancestor, root.path().join("old-ancestor")).unwrap();
    fs::create_dir(&ancestor).unwrap();
    fs::write(ancestor.join("file"), b"replacement").unwrap();
    assert!(matches!(fresh.open_file(), Err(Error::Transport)));
    assert!(matches!(dir.open_directory(), Err(Error::Transport)));
    assert!(matches!(dir.open_file(), Err(Error::Transport)));
    assert!(matches!(fresh.open_directory(), Err(Error::Transport)));
}

#[test]
fn builder_source_parent_alias_is_resolved_once() {
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("first");
    let second = root.path().join("second");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    fs::write(first.join("file"), b"first").unwrap();
    fs::write(second.join("file"), b"second").unwrap();
    let alias = root.path().join("alias");
    symlink(&first, &alias).unwrap();
    let source = LocalSource::new(&alias.join("file"), false).unwrap();
    fs::remove_file(&alias).unwrap();
    symlink(&second, &alias).unwrap();
    let (mut file, _) = source.open_file().unwrap();
    let mut text = String::new();
    file.read_to_string(&mut text).unwrap();
    assert_eq!(text, "first");
}

#[test]
fn builder_source_relative_path_uses_current_cwd_without_changing_it() {
    let cwd = std::env::current_dir().unwrap();
    let root = tempfile::tempdir_in(&cwd).unwrap();
    let path = root.path().join("file");
    fs::write(&path, b"relative").unwrap();
    let relative = path.strip_prefix(&cwd).unwrap();
    let source = LocalSource::new(relative, false).unwrap();
    let (mut file, _) = source.open_file().unwrap();
    let mut text = String::new();
    file.read_to_string(&mut text).unwrap();
    assert_eq!(text, "relative");
}

#[test]
fn builder_source_absolute_depth_limit() {
    let root = tempfile::tempdir().unwrap();
    let mut path = fs::canonicalize(root.path()).unwrap();
    let mut depth = path
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count();
    while depth < 31 {
        path.push("d");
        fs::create_dir(&path).unwrap();
        depth += 1;
    }
    let file = path.join("file");
    fs::write(&file, b"").unwrap();
    assert!(LocalSource::new(&file, false).is_ok());
    let dir = path.join("sub");
    fs::create_dir(&dir).unwrap();
    assert!(matches!(
        LocalSource::new(&dir.join("file"), false),
        Err(Error::ResponseTooLarge)
    ));
}

#[test]
fn builder_source_given_and_retained_byte_limits_are_inclusive() {
    // Synthetic components avoid host PATH_MAX and NAME_MAX, while exercising
    // the same checks used before and after parent canonicalization.
    let given = "é".repeat(2048);
    assert_eq!(given.len(), 4096);
    assert!(super::validate_given_length(&given).is_ok());
    assert!(matches!(
        super::validate_given_length(&(given + "x")),
        Err(Error::ResponseTooLarge)
    ));
    let absolute = format!("/{}", "a".repeat(4095));
    assert_eq!(absolute.len(), 4096);
    assert!(super::validate_retained_path(Path::new(&absolute)).is_ok());
    assert!(matches!(
        super::validate_retained_path(Path::new(&(absolute + "x"))),
        Err(Error::ResponseTooLarge)
    ));
}
