use super::{Error, PreparedFilesystem, TIMEOUT};
use std::path::{Path, PathBuf};
use std::time::Duration;

impl PreparedFilesystem {
    /// Download one bounded response and atomically replace a local file on Unix.
    ///
    /// The complete response is buffered before any local I/O. The local worker
    /// is not deadline-bounded and may commit after this future is dropped.
    /// Existing regular files retain ordinary mode bits; new files are private.
    /// Final symlinks and other nonregular entries are rejected. Parent symlinks
    /// are followed, so a trustworthy parent is required; this is not confinement
    /// or protection against concurrent directory changes. No fsync, durability,
    /// progress, streaming, retry, refresh or explicit cancellation is provided.
    /// Non-Unix targets fail closed. Remote authorization and content consistency
    /// are not verified.
    pub async fn download_file(
        &self,
        remote_path: &str,
        local_path: &Path,
        max_bytes: usize,
    ) -> Result<(), Error> {
        self.download_file_inner(
            remote_path,
            local_path,
            max_bytes,
            TIMEOUT,
            cfg!(unix),
            commit,
        )
        .await
    }

    // The platform decision, deadline and worker are private test seams. The
    // worker is invoked only after the entire response has been accepted.
    pub(super) async fn download_file_inner<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        max_bytes: usize,
        timeout: Duration,
        supported: bool,
        worker: F,
    ) -> Result<(), Error>
    where
        F: FnOnce(PathBuf, Vec<u8>) -> Result<(), Error> + Send + 'static,
    {
        #[cfg(test)]
        super::trace_validation("download path");
        if !remote_path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        #[cfg(test)]
        super::trace_validation("download limit");
        if !(1..=1_048_576).contains(&max_bytes) {
            return Err(Error::InvalidConfig);
        }
        if !supported || !cfg!(unix) {
            return Err(Error::InvalidConfig);
        }
        let bytes = self
            .read_bytes_inner(remote_path, max_bytes, timeout)
            .await?
            .0;
        let path = local_path.to_owned();
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::InvalidConfig)?;
        let task = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.spawn_blocking(move || worker(path, bytes))
        }))
        .map_err(|_| Error::InvalidConfig)?;
        task.await.map_err(|_| Error::InvalidConfig)?
    }
}

#[cfg(not(unix))]
fn commit(_path: PathBuf, _bytes: Vec<u8>) -> Result<(), Error> {
    Err(Error::InvalidConfig)
}

#[cfg(unix)]
fn commit(path: PathBuf, bytes: Vec<u8>) -> Result<(), Error> {
    commit_with_ops(&path, &bytes, &mut RealOps)
}

// Hooks execute only on the blocking worker; tests can inject stage errors,
// barriers, and partial/interrupted writes without modifying shared globals.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stage {
    Inspect,
    Create,
    Write,
    Mode,
    Close,
    Rename,
    Cleanup,
}

#[cfg(unix)]
pub(super) trait CommitOps {
    // A zero-length suffix makes the exact tempfile candidate deterministic in
    // the collision test. Production always uses tempfile's random default.
    #[cfg(test)]
    fn staging_random_len(&self) -> Option<usize> {
        None
    }
    fn stage(&mut self, _stage: Stage, _path: &Path) -> std::io::Result<()> {
        Ok(())
    }
    fn write(&mut self, file: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<usize> {
        std::io::Write::write(file, bytes)
    }
}

#[cfg(unix)]
struct RealOps;
#[cfg(unix)]
impl CommitOps for RealOps {}

#[cfg(unix)]
pub(super) fn commit_with_ops<O: CommitOps>(
    path: &Path,
    bytes: &[u8],
    ops: &mut O,
) -> Result<(), Error> {
    use std::io::{self, ErrorKind};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let mut run = || -> io::Result<()> {
        // file_name() strips terminal separators and `.`. Reject those shapes
        // rather than inspecting one entry and renaming to a different spelling.
        let raw = path.as_os_str().as_bytes();
        let last = raw.rsplit(|&b| b == b'/').next().unwrap_or_default();
        if last.is_empty() || last == b"." || last == b".." || path.file_name().is_none() {
            return Err(io::Error::other("invalid destination"));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ops.stage(Stage::Inspect, path)?;
        let mode = match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_file() => {
                Some(metadata.permissions().mode() & 0o777)
            }
            Ok(_) => return Err(io::Error::other("invalid destination type")),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        ops.stage(Stage::Create, parent)?;
        let mut builder = tempfile::Builder::new();
        builder.prefix(".daytona-dl-");
        #[cfg(test)]
        if let Some(len) = ops.staging_random_len() {
            builder.rand_bytes(len);
        }
        let staged = builder.tempfile_in(parent)?;
        let (mut file, staged_path) = staged.into_parts();
        let result = (|| -> io::Result<()> {
            ops.stage(Stage::Write, &staged_path)?;
            let mut remaining = bytes;
            while !remaining.is_empty() {
                match ops.write(&mut file, remaining) {
                    Ok(0) => return Err(io::Error::from(ErrorKind::WriteZero)),
                    Ok(n) if n <= remaining.len() => remaining = &remaining[n..],
                    Ok(_) => return Err(io::Error::other("invalid write count")),
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
            if let Some(mode) = mode {
                ops.stage(Stage::Mode, &staged_path)?;
                file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            }
            Ok(())
        })();
        // Close exactly once, including on write/mode failure, before any rename.
        let close_hook = ops.stage(Stage::Close, &staged_path);
        use std::os::fd::IntoRawFd;
        let fd = file.into_raw_fd();
        // SAFETY: into_raw_fd transfers this uniquely owned descriptor; close is
        // called once, and the descriptor is not used or closed again, even on EINTR.
        let close_result = if unsafe { libc::close(fd) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        };
        let result = result.and(close_hook).and(close_result);
        let result = match result {
            Ok(()) => match ops.stage(Stage::Rename, &staged_path) {
                Ok(()) => match staged_path.persist(path) {
                    Ok(()) => return Ok(()),
                    Err(error) => (error.error, error.path),
                },
                Err(error) => (error, staged_path),
            },
            Err(error) => (error, staged_path),
        };
        let (error, staged_path) = result;
        if ops.stage(Stage::Cleanup, &staged_path).is_ok() {
            // close reports unlink failures. Either way the original operation
            // fails; TempPath deliberately does not retry a failed explicit close.
            let _ = staged_path.close();
        } else {
            // A simulated cleanup failure represents an orphan, rather than
            // letting TempPath's Drop mask it with a successful second unlink.
            let mut staged_path = staged_path;
            staged_path.disable_cleanup(true);
        }
        Err(error)
    };
    run().map_err(|_| Error::InvalidConfig)
}
