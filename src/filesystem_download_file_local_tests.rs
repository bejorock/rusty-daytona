#![cfg(unix)]
//! Local commit and blocking-worker tests for slice 041; HTTP policy is tested separately.
use super::{
    download_file::{commit_with_ops, CommitOps, Stage},
    Error, PreparedFilesystem,
};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Write},
    os::unix::{
        ffi::OsStringExt,
        fs::{symlink, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Barrier},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
    time::timeout,
};

fn entries(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}
fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}
fn redacted(error: &Error, secrets: &[&str]) {
    assert!(matches!(error, Error::InvalidConfig));
    let text = format!("{error} {error:?} {:?}", std::error::Error::source(error));
    for secret in secrets {
        assert!(!text.contains(secret), "leaked secret");
    }
}
#[derive(Default)]
struct Hooks {
    fail: Option<Stage>,
    cleanup_fail: bool,
    stages: Vec<Stage>,
    stage_path: Option<PathBuf>,
    short: bool,
    interrupted: bool,
    zero: bool,
    write_error: bool,
    writes: usize,
}
impl CommitOps for Hooks {
    fn stage(&mut self, stage: Stage, path: &Path) -> io::Result<()> {
        self.stages.push(stage);
        if stage == Stage::Write {
            self.stage_path = Some(path.to_owned());
        }
        if self.fail == Some(stage) || (stage == Stage::Cleanup && self.cleanup_fail) {
            return Err(io::Error::other("secret injected failure"));
        }
        Ok(())
    }
    fn write(&mut self, file: &mut File, bytes: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        if self.interrupted {
            self.interrupted = false;
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.write_error {
            return Err(io::Error::other("secret injected write failure"));
        }
        if self.zero {
            return Ok(0);
        }
        if self.short {
            file.write(&bytes[..bytes.len().min(2)])
        } else {
            file.write(bytes)
        }
    }
}

#[test]
fn successful_commits_are_private_preserve_regular_modes_and_clean_staging() {
    let dir = tempfile::tempdir().unwrap();
    let existing = dir.path().join("existing");
    fs::write(&existing, b"old").unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o7640)).unwrap();
    let mut hooks = Hooks::default();
    commit_with_ops(&existing, b"\0\xffnew", &mut hooks).unwrap();
    assert_eq!(fs::read(&existing).unwrap(), b"\0\xffnew");
    assert_eq!(mode(&existing), 0o640);
    assert_eq!(
        hooks.stages,
        [
            Stage::Inspect,
            Stage::Create,
            Stage::Write,
            Stage::Mode,
            Stage::Close,
            Stage::Rename
        ]
    );
    assert!(!hooks.stage_path.unwrap().exists());
    let new = dir.path().join("new");
    commit_with_ops(&new, b"", &mut Hooks::default()).unwrap();
    assert_eq!(fs::read(&new).unwrap(), b"");
    assert_eq!(mode(&new) & !0o600, 0);
    assert_eq!(
        entries(dir.path()),
        [OsString::from("existing"), OsString::from("new")]
    );
}

#[test]
fn failures_at_every_stage_preserve_destination_and_cleanup() {
    for failure in [
        Stage::Inspect,
        Stage::Create,
        Stage::Write,
        Stage::Mode,
        Stage::Close,
        Stage::Rename,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret-local-path");
        fs::write(&path, b"old-secret-content").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let mut hooks = Hooks {
            fail: Some(failure),
            ..Hooks::default()
        };
        let err = commit_with_ops(&path, b"secret-new-content", &mut hooks).unwrap_err();
        redacted(
            &err,
            &[
                "secret-local-path",
                "secret-new-content",
                "secret injected failure",
            ],
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            b"old-secret-content",
            "{failure:?}"
        );
        assert_eq!(mode(&path), 0o640);
        assert_eq!(entries(dir.path()), [OsString::from("secret-local-path")]);
        assert!(!hooks.stages.contains(&Stage::Rename) || failure == Stage::Rename);
        assert_eq!(
            hooks.stages.contains(&Stage::Cleanup),
            !matches!(failure, Stage::Inspect | Stage::Create)
        );
    }
}

#[test]
fn failed_cleanup_leaves_only_owned_orphan_and_fixture_removes_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dest");
    fs::write(&path, b"original").unwrap();
    let mut hooks = Hooks {
        fail: Some(Stage::Rename),
        cleanup_fail: true,
        ..Hooks::default()
    };
    redacted(
        &commit_with_ops(&path, b"new", &mut hooks).unwrap_err(),
        &["secret injected failure"],
    );
    let orphan = hooks.stage_path.unwrap();
    assert_eq!(orphan.parent(), Some(dir.path()));
    assert!(orphan
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with(".daytona-dl-"));
    assert_eq!(fs::read(&orphan).unwrap(), b"new");
    assert_eq!(fs::read(&path).unwrap(), b"original");
    assert_eq!(entries(dir.path()).len(), 2);
    fs::remove_file(orphan).unwrap();
    assert_eq!(entries(dir.path()), [OsString::from("dest")]);
}

#[test]
fn interrupted_and_short_writes_retry_and_zero_write_fails() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dest");
    let mut hooks = Hooks {
        short: true,
        interrupted: true,
        ..Hooks::default()
    };
    commit_with_ops(&path, b"abcdefgh", &mut hooks).unwrap();
    assert_eq!(hooks.writes, 5);
    assert_eq!(fs::read(&path).unwrap(), b"abcdefgh");
    let mut hooks = Hooks {
        zero: true,
        ..Hooks::default()
    };
    assert!(matches!(
        commit_with_ops(&path, b"new", &mut hooks),
        Err(Error::InvalidConfig)
    ));
    assert_eq!(fs::read(&path).unwrap(), b"abcdefgh");
    assert!(hooks.stages.contains(&Stage::Cleanup));
    let mut hooks = Hooks {
        write_error: true,
        ..Hooks::default()
    };
    redacted(
        &commit_with_ops(&path, b"new", &mut hooks).unwrap_err(),
        &["secret injected write failure"],
    );
    assert_eq!(fs::read(&path).unwrap(), b"abcdefgh");
    assert!(hooks.stages.contains(&Stage::Cleanup));
    assert_eq!(entries(dir.path()), [OsString::from("dest")]);
}

#[test]
fn nonregular_and_invalid_paths_are_rejected_without_touching_targets() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("victim");
    fs::write(&victim, b"victim").unwrap();
    let link = dir.path().join("link");
    symlink(&victim, &link).unwrap();
    let dangling = dir.path().join("dangling");
    symlink(dir.path().join("absent"), &dangling).unwrap();
    let subdir = dir.path().join("directory");
    fs::create_dir(&subdir).unwrap();
    let socket = dir.path().join("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    let fifo = dir.path().join("fifo");
    assert!(std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let before = entries(dir.path());
    for path in [
        &link,
        &dangling,
        &subdir,
        &socket,
        &fifo,
        &dir.path().join("missing/child"),
        &dir.path().join("."),
        &dir.path().join(".."),
        &dir.path().join("directory/"),
    ] {
        let mut hooks = Hooks::default();
        assert!(
            matches!(
                commit_with_ops(path, b"new", &mut hooks),
                Err(Error::InvalidConfig)
            ),
            "{path:?}"
        );
        assert!(!hooks.stages.contains(&Stage::Write));
        assert_eq!(entries(dir.path()), before);
    }
    assert_eq!(fs::read(&victim).unwrap(), b"victim");
    assert_eq!(fs::read_link(&link).unwrap(), victim);
    assert!(!dir.path().join("absent").exists());
}

#[test]
fn non_utf8_destination_and_parent_symlink_work() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    let parent_link = dir.path().join("parent-link");
    symlink(&real, &parent_link).unwrap();
    commit_with_ops(
        &parent_link.join("normal"),
        b"parent",
        &mut Hooks::default(),
    )
    .unwrap();
    assert_eq!(fs::read(real.join("normal")).unwrap(), b"parent");
    fs::remove_file(real.join("normal")).unwrap();
    let name = OsString::from_vec(b"name-\xff".to_vec());
    // Some Unix filesystems reject non-UTF-8 names. Probe only our own fixture.
    let probe = real.join(&name);
    match File::create(&probe) {
        Ok(file) => {
            drop(file);
            fs::remove_file(&probe).unwrap();
        }
        Err(error)
            if error.kind() == io::ErrorKind::InvalidInput
                || error.raw_os_error() == Some(libc::EILSEQ) =>
        {
            return
        }
        Err(error) => panic!("non-UTF-8 probe failed unexpectedly: {error}"),
    }
    commit_with_ops(&parent_link.join(&name), b"bytes", &mut Hooks::default()).unwrap();
    assert_eq!(fs::read(real.join(&name)).unwrap(), b"bytes");
    assert_eq!(entries(&real), [name]);
}

// Force tempfile's actual candidate to be the prefix alone. This tests the
// same Builder::tempfile_in path as production, including exclusive open,
// without depending on its random name generator or mutating global state.
#[test]
fn occupied_staging_candidate_fails_without_following_symlink() {
    struct Collision(Hooks);
    impl CommitOps for Collision {
        fn staging_random_len(&self) -> Option<usize> {
            Some(0)
        }
        fn stage(&mut self, stage: Stage, path: &Path) -> io::Result<()> {
            self.0.stage(stage, path)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("victim");
    fs::write(&victim, b"victim bytes").unwrap();
    let planted = dir.path().join(".daytona-dl-");
    let dest = dir.path().join("destination");
    // A successful control proves that this setting selects the exact path
    // which will be occupied for the following commit.
    let mut control = Collision(Hooks::default());
    commit_with_ops(&dest, b"control", &mut control).unwrap();
    assert_eq!(control.0.stage_path.as_deref(), Some(planted.as_path()));
    fs::write(&dest, b"original").unwrap();
    symlink(&victim, &planted).unwrap();
    let mut ops = Collision(Hooks::default());
    assert!(matches!(
        commit_with_ops(&dest, b"replacement", &mut ops),
        Err(Error::InvalidConfig)
    ));
    assert_eq!(ops.0.stages, [Stage::Inspect, Stage::Create]);
    assert_eq!(fs::read(&victim).unwrap(), b"victim bytes");
    assert_eq!(fs::read_link(&planted).unwrap(), victim);
    assert_eq!(fs::read(&dest).unwrap(), b"original");
    assert_eq!(entries(dir.path()).len(), 3);
}

struct Rendezvous {
    barrier: Arc<Barrier>,
    tx: mpsc::Sender<PathBuf>,
}
impl CommitOps for Rendezvous {
    fn stage(&mut self, stage: Stage, path: &Path) -> io::Result<()> {
        if stage == Stage::Write {
            self.tx.send(path.to_owned()).unwrap();
            self.barrier.wait();
        }
        Ok(())
    }
}
#[test]
fn simultaneous_stages_are_distinct_private_with_unrelated_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("victim");
    fs::write(&victim, b"victim").unwrap();
    let planted = dir.path().join(".daytona-dl-planted");
    symlink(&victim, &planted).unwrap();
    let barrier = Arc::new(Barrier::new(3));
    let (tx, rx) = mpsc::channel();
    let mut workers = Vec::new();
    for i in 0..2 {
        let path = dir.path().join(format!("out{i}"));
        let mut ops = Rendezvous {
            barrier: barrier.clone(),
            tx: tx.clone(),
        };
        workers.push(std::thread::spawn(move || {
            commit_with_ops(&path, b"payload", &mut ops)
        }));
    }
    let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let second = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_ne!(first, second);
    for path in [&first, &second] {
        assert_eq!(path.parent(), Some(dir.path()));
        assert!(path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(".daytona-dl-"));
        assert!(fs::symlink_metadata(path).unwrap().file_type().is_file());
        assert_eq!(mode(path) & !0o600, 0);
    }
    barrier.wait();
    for worker in workers {
        worker.join().unwrap().unwrap();
    }
    assert!(!first.exists() && !second.exists());
    assert_eq!(fs::read(&victim).unwrap(), b"victim");
    assert_eq!(fs::read_link(&planted).unwrap(), victim);
    assert_eq!(entries(dir.path()).len(), 4);
}

async fn serve_once(listener: TcpListener, body: &'static [u8]) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).await.unwrap();
        data.push(byte[0]);
    }
    let header = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(header.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn dropped_future_after_worker_spawn_still_commits_without_blocking_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dest");
    fs::write(&path, b"old").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fs = PreparedFilesystem {
        endpoint: format!("http://{}/base", listener.local_addr().unwrap()),
        token: "secret-token".into(),
        expires_at: "expiry".into(),
    };
    let server = tokio::spawn(serve_once(listener, b"new"));
    let (started_tx, started_rx) = oneshot::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (done_tx, done_rx) = oneshot::channel();
    let target = path.clone();
    let task = tokio::spawn(async move {
        fs.download_file_inner(
            "/remote",
            &target,
            10,
            Duration::from_secs(5),
            true,
            move |path, bytes| {
                started_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                let result = commit_with_ops(&path, &bytes, &mut Hooks::default());
                done_tx.send(()).unwrap();
                result
            },
        )
        .await
    });
    timeout(Duration::from_secs(5), started_rx)
        .await
        .unwrap()
        .unwrap();
    // This timer runs on the sole runtime thread while the worker is blocked.
    timeout(
        Duration::from_secs(1),
        tokio::time::sleep(Duration::from_millis(10)),
    )
    .await
    .unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"old");
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    release_tx.send(()).unwrap();
    timeout(Duration::from_secs(5), done_rx)
        .await
        .unwrap()
        .unwrap();
    server.await.unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new");
    assert_eq!(entries(dir.path()), [OsString::from("dest")]);
}

#[tokio::test]
async fn public_local_failure_is_redacted_after_successful_response() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret-local-destination");
    fs::create_dir(&path).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fs = PreparedFilesystem {
        endpoint: format!("http://{}/secret-endpoint", listener.local_addr().unwrap()),
        token: "secret-token".into(),
        expires_at: "expiry".into(),
    };
    let server = tokio::spawn(serve_once(listener, b"secret-body"));
    let error = fs
        .download_file("/secret-remote-path", &path, 32)
        .await
        .unwrap_err();
    redacted(
        &error,
        &[
            "secret-local-destination",
            "secret-endpoint",
            "secret-token",
            "secret-body",
            "secret-remote-path",
        ],
    );
    server.await.unwrap();
    assert!(path.is_dir());
    assert_eq!(
        entries(dir.path()),
        [OsString::from("secret-local-destination")]
    );
}

#[tokio::test]
async fn worker_panic_is_sanitized_join_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret-local");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fs = PreparedFilesystem {
        endpoint: format!("http://{}/base", listener.local_addr().unwrap()),
        token: "secret-token".into(),
        expires_at: "expiry".into(),
    };
    let server = tokio::spawn(serve_once(listener, b"body"));
    let error = fs
        .download_file_inner(
            "/remote",
            &path,
            32,
            Duration::from_secs(5),
            true,
            |_, _| -> Result<(), Error> { panic!("fixture worker panic") },
        )
        .await
        .unwrap_err();
    redacted(
        &error,
        &["fixture worker panic", "secret-local", "secret-token"],
    );
    server.await.unwrap();
    assert!(entries(dir.path()).is_empty());
}
