use super::{Error, PreparedFilesystem, TIMEOUT};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
const MAX_LOCAL_BYTES: usize = 1_048_576;

impl PreparedFilesystem {
    /// Upload a bounded local regular file using the existing byte-write request.
    ///
    /// Local I/O runs on a blocking worker and is not covered by the 60-second
    /// HTTP deadline. Dropping this future does not stop an in-flight local
    /// syscall; the worker never sends HTTP. Symlinks are followed, and this is
    /// neither confinement nor a consistent snapshot. On unsupported platforms
    /// this fails closed. The remote filename and inferred MIME are used instead
    /// of Python's local filename and octet-stream; streaming, progress, retry and
    /// cancellation signals are not provided. HTTP failures or cancellation can
    /// follow remote changes; acknowledgement does not prove atomicity or durability.
    pub async fn upload_file(
        &self,
        local_path: &Path,
        remote_path: &str,
        atomic: bool,
    ) -> Result<(), Error> {
        self.upload_file_inner(local_path, remote_path, atomic, TIMEOUT, read_local)
            .await
    }

    // The worker and HTTP timeout are injectable for deterministic local tests.
    pub(super) async fn upload_file_inner<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        atomic: bool,
        timeout: Duration,
        worker: F,
    ) -> Result<(), Error>
    where
        F: FnOnce(PathBuf) -> Result<Vec<u8>, Error> + Send + 'static,
    {
        if !remote_path.starts_with('/') {
            return Err(Error::InvalidConfig);
        }
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::InvalidConfig)?;
        let path = local_path.to_owned();
        let task = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.spawn_blocking(move || worker(path))
        }))
        .map_err(|_| Error::InvalidConfig)?;
        let bytes = task.await.map_err(|_| Error::InvalidConfig)??;
        self.write_bytes_with_atomic_inner(remote_path, &bytes, atomic, timeout)
            .await
    }
}

#[cfg(unix)]
#[derive(Clone, Copy)]
pub(super) enum LocalStage {
    PreOpen,
    Opened,
    ReadComplete,
}

#[cfg(unix)]
fn read_local(path: PathBuf) -> Result<Vec<u8>, Error> {
    read_local_with_hook(&path, |_, _| Ok(()))
}

#[cfg(not(unix))]
fn read_local(_path: PathBuf) -> Result<Vec<u8>, Error> {
    Err(Error::InvalidConfig)
}

// Hooks execute on the worker. PreOpen runs after followed path metadata;
// Opened runs before handle metadata; ReadComplete runs before the final fstat.
#[cfg(unix)]
pub(super) fn read_local_with_hook<F>(path: &Path, hook: F) -> Result<Vec<u8>, Error>
where
    F: FnMut(LocalStage, Option<&mut std::fs::File>) -> std::io::Result<()>,
{
    read_local_with_metadata(path, hook, std::fs::File::metadata)
}

// The metadata operation is injectable so worker-level I/O failure paths can be
// tested without invalidating a File's owned descriptor or relying on OS races.
#[cfg(unix)]
pub(super) fn read_local_with_metadata<F, M>(
    path: &Path,
    mut hook: F,
    mut metadata: M,
) -> Result<Vec<u8>, Error>
where
    F: FnMut(LocalStage, Option<&mut std::fs::File>) -> std::io::Result<()>,
    M: FnMut(&std::fs::File) -> std::io::Result<std::fs::Metadata>,
{
    use std::os::unix::fs::OpenOptionsExt;

    let mut run = || -> std::io::Result<Vec<u8>> {
        if !std::fs::metadata(path)?.is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        hook(LocalStage::PreOpen, None)?;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        hook(LocalStage::Opened, Some(&mut file))?;
        let initial_metadata = metadata(&file)?;
        if !initial_metadata.is_file() || initial_metadata.len() > MAX_LOCAL_BYTES as u64 {
            return Err(std::io::Error::other("invalid local file"));
        }
        let bytes = read_bounded(&mut file)?;
        hook(LocalStage::ReadComplete, Some(&mut file))?;
        if metadata(&file)?.len() > MAX_LOCAL_BYTES as u64 {
            return Err(std::io::Error::other("local file too large"));
        }
        Ok(bytes)
    };
    run().map_err(|_| Error::InvalidConfig)
}

#[cfg(unix)]
pub(super) fn read_bounded<R: std::io::Read>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 65_536];
    while bytes.len() < MAX_LOCAL_BYTES {
        let remaining = MAX_LOCAL_BYTES - bytes.len();
        let len = remaining.min(buffer.len());
        match reader.read(&mut buffer[..len]) {
            Ok(0) => break,
            Ok(n) => bytes.extend_from_slice(&buffer[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(bytes)
}
