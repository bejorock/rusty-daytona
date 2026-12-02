//! Local I/O and worker tests for slice 040. Wire-specific cases live separately.
use super::*;
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{net::TcpListener, time::timeout};

const CAP: usize = 1_048_576;
static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let base = std::env::temp_dir();
        loop {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("daytona-040-{}-{id}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot create private fixture: {e}"),
            }
        }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).expect("remove fixture");
    }
}
fn fs(endpoint: String) -> PreparedFilesystem {
    PreparedFilesystem {
        endpoint,
        token: "local-test-secret-token".into(),
        expires_at: "expiry".into(),
    }
}
async fn listener() -> (TcpListener, PreparedFilesystem) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let f = fs(format!(
        "http://{}/local-test-secret-endpoint",
        l.local_addr().unwrap()
    ));
    (l, f)
}
async fn no_request(l: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(100), l.accept())
            .await
            .is_err(),
        "unexpected HTTP request"
    );
}
fn assert_redacted(error: &Error, secrets: &[&str]) {
    assert!(matches!(error, Error::InvalidConfig));
    let text = format!("{error:?} {error} {:?}", std::error::Error::source(error));
    for secret in secrets {
        assert!(!text.contains(secret), "error leaked a secret");
    }
}

#[tokio::test]
async fn invalid_remote_first_poll_never_runs_worker_or_http() {
    let (l, f) = listener().await;
    let called = Arc::new(AtomicBool::new(false));
    let flag = called.clone();
    let result = f
        .upload_file_inner(
            Path::new("local-test-secret-missing"),
            "local-test-secret-remote",
            false,
            Duration::from_secs(1),
            move |_| {
                flag.store(true, Ordering::SeqCst);
                Err(Error::InvalidConfig)
            },
        )
        .await;
    assert_redacted(
        &result.unwrap_err(),
        &[
            "local-test-secret-missing",
            "local-test-secret-remote",
            "local-test-secret-token",
            "local-test-secret-endpoint",
        ],
    );
    assert!(!called.load(Ordering::SeqCst));
    no_request(&l).await;
}

#[tokio::test]
async fn local_missing_directory_oversize_and_worker_failure_are_sanitized() {
    let fixture = Fixture::new();
    let (l, f) = listener().await;
    let large = fixture.path("local-test-secret-large");
    std::fs::write(&large, vec![b'x'; CAP + 1]).unwrap();
    for p in [
        fixture.path("local-test-secret-missing"),
        fixture.0.clone(),
        large,
    ] {
        let err = f
            .upload_file(&p, "/local-test-secret-remote", false)
            .await
            .unwrap_err();
        assert_redacted(
            &err,
            &[
                p.to_string_lossy().as_ref(),
                "local-test-secret-remote",
                "local-test-secret-token",
                "local-test-secret-endpoint",
            ],
        );
    }
    let err = f
        .upload_file_inner(
            Path::new("local-test-secret-worker"),
            "/local-test-secret-remote",
            false,
            Duration::from_secs(1),
            |_| -> Result<Vec<u8>, Error> { panic!("worker failure") },
        )
        .await
        .unwrap_err();
    assert_redacted(
        &err,
        &[
            "local-test-secret-worker",
            "local-test-secret-remote",
            "local-test-secret-token",
            "local-test-secret-endpoint",
        ],
    );
    no_request(&l).await;
}

#[cfg(unix)]
mod unix {
    use super::super::upload_file::{
        read_bounded, read_local_with_hook, read_local_with_metadata, LocalStage,
    };
    use super::*;
    use std::{
        os::unix::{
            ffi::OsStringExt,
            fs::{symlink, OpenOptionsExt},
            io::AsRawFd,
        },
        sync::mpsc,
    };

    fn read(path: &Path) -> Result<Vec<u8>, Error> {
        read_local_with_hook(path, |_, _| Ok(()))
    }
    fn mkfifo(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a valid NUL-terminated path and remains alive during the call.
        let rc = unsafe { libc::mkfifo(name.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo: {}", io::Error::last_os_error());
    }
    // flock is used only by the test to observe lifetime of the opened file description.
    fn lock(file: &std::fs::File) -> io::Result<()> {
        // SAFETY: fd is valid for the duration of this call; flock does not retain pointers.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[test]
    fn regular_boundaries_non_utf8_and_followed_symlinks() {
        let dir = Fixture::new();
        let p = dir.path("local.txt");
        for content in [vec![], vec![0, 255, 13, 10], vec![0xa5; CAP]] {
            std::fs::write(&p, &content).unwrap();
            assert_eq!(read(&p).unwrap(), content);
        }
        std::fs::write(&p, vec![0; CAP + 1]).unwrap();
        assert!(matches!(read(&p), Err(Error::InvalidConfig)));
        std::fs::write(&p, b"symlink content").unwrap();
        let non_utf8 = dir
            .0
            .join(std::ffi::OsString::from_vec(b"name-\xff".to_vec()));
        match symlink(&p, &non_utf8) {
            Ok(()) => assert_eq!(read(&non_utf8).unwrap(), b"symlink content"),
            // Some native filesystems (notably APFS) reject non-UTF-8 names.
            Err(e) if e.raw_os_error() == Some(libc::EILSEQ) => {}
            Err(e) => panic!("cannot create non-UTF-8 fixture: {e}"),
        }
        let ancestor = dir.path("ancestor");
        symlink(&dir.0, &ancestor).unwrap();
        assert_eq!(
            read(&ancestor.join("local.txt")).unwrap(),
            b"symlink content"
        );
    }

    struct Spy {
        remaining: usize,
        requests: Vec<usize>,
        returned: usize,
        interrupt: bool,
        fail: bool,
    }
    impl Read for Spy {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.requests.push(buf.len());
            if self.interrupt {
                self.interrupt = false;
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.fail {
                return Err(io::Error::other("secret-read-error"));
            }
            let n = self.remaining.min(buf.len());
            buf[..n].fill(0x5a);
            self.remaining -= n;
            self.returned += n;
            Ok(n)
        }
    }
    #[test]
    fn bounded_reader_never_probes_past_cap_and_retries_interrupts() {
        let mut spy = Spy {
            remaining: CAP + 99,
            requests: vec![],
            returned: 0,
            interrupt: false,
            fail: false,
        };
        assert_eq!(read_bounded(&mut spy).unwrap(), vec![0x5a; CAP]);
        assert_eq!(spy.returned, CAP);
        assert_eq!(spy.requests.iter().sum::<usize>(), CAP);
        assert_eq!(spy.remaining, 99);
        let mut spy = Spy {
            remaining: 3,
            requests: vec![],
            returned: 0,
            interrupt: true,
            fail: false,
        };
        assert_eq!(read_bounded(&mut spy).unwrap(), vec![0x5a; 3]);
        assert_eq!(spy.requests[0], spy.requests[1]);
        let mut failed = Spy {
            remaining: 3,
            requests: vec![],
            returned: 0,
            interrupt: false,
            fail: true,
        };
        assert!(read_bounded(&mut failed).is_err());
    }

    #[test]
    fn final_handle_metadata_detects_late_growth_and_closes_on_errors() {
        let dir = Fixture::new();
        let p = dir.path("growth");
        std::fs::write(&p, b"payload").unwrap();
        let observer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&p)
            .unwrap();
        let result = read_local_with_hook(&p, |stage, file| {
            if matches!(stage, LocalStage::Opened) {
                lock(file.unwrap())?;
            }
            if matches!(stage, LocalStage::ReadComplete) {
                observer.set_len((CAP + 1) as u64)?;
            }
            Ok(())
        });
        assert!(matches!(result, Err(Error::InvalidConfig)));
        lock(&observer).expect("worker handle must close after post-read failure");
        drop(observer);
        std::fs::write(&p, b"payload").unwrap();
        for fail in [false, true] {
            let observer = std::fs::File::open(&p).unwrap();
            let result = read_local_with_hook(&p, |stage, file| {
                if matches!(stage, LocalStage::Opened) {
                    lock(file.unwrap())?;
                }
                if fail && matches!(stage, LocalStage::ReadComplete) {
                    return Err(io::Error::other("secret-hook-error"));
                }
                Ok(())
            });
            assert_eq!(result.is_err(), fail);
            lock(&observer).expect("worker handle must close on success and hook failure");
        }
        // A later growth or a grow-and-shrink between fstats is deliberately not detectable.
    }

    #[tokio::test]
    async fn open_failure_after_precheck_is_sanitized_and_sends_no_request() {
        let dir = Fixture::new();
        let path = dir.path("local-test-secret-source");
        let moved = dir.path("moved");
        std::fs::write(&path, b"local-test-secret-contents").unwrap();
        let (l, f) = listener().await;
        let reached = Arc::new(AtomicBool::new(false));
        let worker_reached = reached.clone();
        let err = f
            .upload_file_inner(
                &path,
                "/local-test-secret-remote",
                false,
                Duration::from_secs(1),
                move |p| {
                    read_local_with_hook(&p, |stage, _| {
                        if matches!(stage, LocalStage::PreOpen) {
                            std::fs::rename(&p, &moved)?;
                            worker_reached.store(true, Ordering::SeqCst);
                        }
                        Ok(())
                    })
                },
            )
            .await
            .unwrap_err();
        assert!(reached.load(Ordering::SeqCst));
        assert_redacted(
            &err,
            &[
                path.to_str().unwrap(),
                "local-test-secret-remote",
                "local-test-secret-contents",
                "local-test-secret-token",
                "local-test-secret-endpoint",
            ],
        );
        no_request(&l).await;
    }

    #[tokio::test]
    async fn worker_read_and_handle_metadata_failures_close_and_send_no_request() {
        for failure in 0..3 {
            let dir = Fixture::new();
            let path = dir.path("local-test-secret-source");
            std::fs::write(&path, b"local-test-secret-contents").unwrap();
            let observer = std::fs::File::open(&path).unwrap();
            let (l, f) = listener().await;
            let reached = Arc::new(AtomicBool::new(false));
            let worker_reached = reached.clone();
            let err = f
                .upload_file_inner(
                    &path,
                    "/local-test-secret-remote",
                    false,
                    Duration::from_secs(1),
                    move |p| {
                        let mut calls = 0;
                        read_local_with_metadata(
                            &p,
                            |stage, file| {
                                if matches!(stage, LocalStage::Opened) {
                                    let file = file.unwrap();
                                    if failure == 0 {
                                        // A write-only regular file passes fstat but its actual read fails.
                                        *file = std::fs::OpenOptions::new().write(true).open(&p)?;
                                    }
                                    lock(file)?;
                                }
                                Ok(())
                            },
                            |file| {
                                calls += 1;
                                if (failure == 1 && calls == 1) || (failure == 2 && calls == 2) {
                                    worker_reached.store(true, Ordering::SeqCst);
                                    return Err(io::Error::other(
                                        "local-test-secret-metadata-error",
                                    ));
                                }
                                let result = file.metadata();
                                if failure == 0 && calls == 1 {
                                    worker_reached.store(true, Ordering::SeqCst);
                                }
                                result
                            },
                        )
                    },
                )
                .await
                .unwrap_err();
            assert!(reached.load(Ordering::SeqCst));
            assert_redacted(
                &err,
                &[
                    path.to_str().unwrap(),
                    "local-test-secret-remote",
                    "local-test-secret-contents",
                    "local-test-secret-token",
                    "local-test-secret-endpoint",
                    "local-test-secret-metadata-error",
                ],
            );
            lock(&observer).expect("worker-owned handle closes on I/O failure");
            no_request(&l).await;
        }
    }

    #[test]
    fn opened_handle_not_path_is_authoritative_for_replacement_and_symlink() {
        let dir = Fixture::new();
        let p = dir.path("source");
        let other = dir.path("other");
        std::fs::write(&p, b"original").unwrap();
        std::fs::write(&other, b"replacement").unwrap();
        let result = read_local_with_hook(&p, |stage, _| {
            if matches!(stage, LocalStage::Opened) {
                std::fs::remove_file(&p)?;
                symlink(&other, &p)?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(result, b"original");
        assert_eq!(read(&p).unwrap(), b"replacement");
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, b"original").unwrap();
        assert_eq!(
            read_local_with_hook(&p, |stage, _| {
                if matches!(stage, LocalStage::PreOpen) {
                    std::fs::remove_file(&p)?;
                    symlink(&other, &p)?;
                }
                Ok(())
            })
            .unwrap(),
            b"replacement"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_and_preopen_fifo_are_rejected_without_waiting_or_http() {
        let dir = Fixture::new();
        let p = dir.path("source");
        let fifo = dir.path("fifo");
        mkfifo(&fifo);
        let (l, f) = listener().await;
        let err = timeout(
            Duration::from_secs(2),
            f.upload_file(&fifo, "/remote", false),
        )
        .await
        .expect("direct FIFO must not block")
        .unwrap_err();
        assert!(matches!(err, Error::InvalidConfig));
        std::fs::write(&p, b"regular").unwrap();
        let (stage_tx, stage_rx) = mpsc::channel();
        let worker_p = p.clone();
        let worker_fifo = fifo.clone();
        let mut task = tokio::spawn(async move {
            f.upload_file_inner(
                &worker_p,
                "/remote",
                false,
                Duration::from_secs(1),
                move |path| {
                    read_local_with_hook(&path, |stage, _| {
                        match stage {
                            LocalStage::PreOpen => std::fs::rename(&worker_fifo, &path)?,
                            LocalStage::Opened => {
                                stage_tx.send("opened").unwrap();
                            }
                            LocalStage::ReadComplete => {
                                stage_tx.send("read").unwrap();
                            }
                        }
                        Ok(())
                    })
                },
            )
            .await
        });
        let result = timeout(Duration::from_secs(2), &mut task).await;
        if result.is_err() {
            // Rescue a broken blocking open before reporting failure, so no worker leaks.
            let rescue = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&p)
                .unwrap();
            let _ = timeout(Duration::from_secs(2), &mut task).await;
            drop(rescue);
            panic!("FIFO replacement blocked in open");
        }
        assert!(matches!(
            result.unwrap().unwrap(),
            Err(Error::InvalidConfig)
        ));
        assert_eq!(stage_rx.try_iter().collect::<Vec<_>>(), vec!["opened"]);
        no_request(&l).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_blocked_worker_future_never_sends_http_and_closes_handle() {
        let dir = Fixture::new();
        let p = dir.path("source");
        std::fs::write(&p, b"local-test-secret-contents").unwrap();
        let observer = std::fs::File::open(&p).unwrap();
        let (l, f) = listener().await;
        let (opened_tx, opened_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            f.upload_file_inner(&p, "/remote", false, Duration::from_secs(1), move |path| {
                let mut opened_tx = Some(opened_tx);
                let result = read_local_with_hook(&path, |stage, file| {
                    if matches!(stage, LocalStage::Opened) {
                        lock(file.unwrap())?;
                        opened_tx.take().unwrap().send(()).unwrap();
                        release_rx
                            .recv_timeout(Duration::from_secs(3))
                            .map_err(io::Error::other)?;
                    }
                    Ok(())
                });
                let _ = done_tx.send(());
                result
            })
            .await
        });
        timeout(Duration::from_secs(2), opened_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(lock(&observer).is_err(), "worker holds handle lock");
        // This asynchronous timer completes while the blocking worker waits.
        timeout(
            Duration::from_secs(1),
            tokio::time::sleep(Duration::from_millis(10)),
        )
        .await
        .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        release_tx.send(()).unwrap();
        timeout(Duration::from_secs(2), done_rx)
            .await
            .unwrap()
            .unwrap();
        lock(&observer).expect("worker eventually closes handle");
        no_request(&l).await;
    }
}

#[cfg(not(unix))]
#[tokio::test]
async fn unsupported_platform_fails_closed_without_open_or_http() {
    let dir = Fixture::new();
    let p = dir.path("regular");
    std::fs::write(&p, b"content").unwrap();
    let (l, f) = listener().await;
    assert!(matches!(
        f.upload_file(&p, "/remote", false).await,
        Err(Error::InvalidConfig)
    ));
    assert_eq!(std::fs::read(&p).unwrap(), b"content");
    no_request(&l).await;
}
