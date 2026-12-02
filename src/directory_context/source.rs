//! Descriptor-relative, no-follow source access for local contexts.
//!
//! This is not a snapshot or a sandbox. In particular mounts, hardlinks and
//! hostile concurrent mutation remain outside the guarantee; even nonblocking
//! opens do not bound arbitrary filesystem or device latency.

use crate::Error;
use std::fs::File;
use std::path::Path;

// Shared by readdir and synthetic invalid-byte tests on filesystems that reject
// creating non-UTF-8 names (for example, some macOS filesystems).
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
pub(super) fn decode_entry_name(name: &[u8]) -> Result<&str, Error> {
    std::str::from_utf8(name).map_err(|_| Error::InvalidConfig)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Directory,
    File,
    Other,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use super::{decode_entry_name, Error, File, Kind, Path};
    use std::ffi::{CStr, CString, OsStr};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;

    #[cfg(test)]
    type OperationHook = Box<dyn Fn(&str, &str) -> Result<(), Error>>;

    #[cfg(test)]
    thread_local! {
        static OP_HOOK: std::cell::RefCell<Option<OperationHook>> = const { std::cell::RefCell::new(None) };
    }

    #[cfg(test)]
    pub(crate) fn set_operation_hook(hook: Option<OperationHook>) {
        OP_HOOK.with(|slot| *slot.borrow_mut() = hook);
    }

    #[cfg(test)]
    fn operation(op: &str, name: &str) -> Result<(), Error> {
        OP_HOOK.with(|slot| match &*slot.borrow() {
            Some(hook) => hook(op, name),
            None => Ok(()),
        })
    }

    pub(crate) struct Directory {
        fd: File,
    }

    fn component(name: &str) -> Result<CString, Error> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(Error::InvalidConfig);
        }
        CString::new(name).map_err(|_| Error::InvalidConfig)
    }

    fn is_type(stat: &libc::stat, kind: libc::mode_t) -> bool {
        stat.st_mode & libc::S_IFMT == kind
    }

    fn descriptor_stat(fd: RawFd) -> Result<libc::stat, Error> {
        // SAFETY: stat is initialized by fstat on success and fd is borrowed.
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
            return Err(Error::Transport);
        }
        // SAFETY: fstat succeeded.
        Ok(unsafe { stat.assume_init() })
    }

    fn entry_stat(fd: RawFd, name: &CStr) -> Result<Option<libc::stat>, Error> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fd is borrowed, name is NUL-terminated and stat is writable.
        if unsafe {
            libc::fstatat(
                fd,
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                Ok(None)
            } else {
                Err(Error::Transport)
            };
        }
        // SAFETY: fstatat succeeded.
        Ok(Some(unsafe { stat.assume_init() }))
    }

    fn same_identity(before: &libc::stat, after: &libc::stat) -> bool {
        before.st_dev == after.st_dev && before.st_ino == after.st_ino
    }

    fn open_relative(fd: RawFd, name: &CStr, flags: libc::c_int) -> Result<File, Error> {
        // SAFETY: borrowed directory fd and valid C string; returned fd is owned.
        let raw = unsafe { libc::openat(fd, name.as_ptr(), flags) };
        if raw < 0 {
            return Err(Error::Transport);
        }
        // SAFETY: openat returned a fresh owned descriptor.
        Ok(unsafe { File::from_raw_fd(raw) })
    }

    const COMMON_FLAGS: libc::c_int =
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;

    impl Directory {
        pub(crate) fn open_root(root: &Path) -> Result<Self, Error> {
            // Strip trailing slashes and `/.` so that O_NOFOLLOW applies to the
            // effective final entry instead of a kernel-followed intermediate.
            let mut bytes = root.as_os_str().as_bytes();
            if bytes.is_empty() {
                return Err(Error::InvalidConfig);
            }
            loop {
                while bytes.len() > 1 && bytes.last() == Some(&b'/') {
                    bytes = &bytes[..bytes.len() - 1];
                }
                if bytes.len() >= 2 && bytes.ends_with(b"/.") {
                    bytes = &bytes[..bytes.len() - 2];
                    if bytes.is_empty() {
                        bytes = b"/";
                    }
                } else {
                    break;
                }
            }
            let path = CString::new(OsStr::from_bytes(bytes).as_bytes())
                .map_err(|_| Error::InvalidConfig)?;
            // SAFETY: valid C string; returned descriptor is owned.
            let raw = unsafe { libc::open(path.as_ptr(), COMMON_FLAGS | libc::O_DIRECTORY) };
            if raw < 0 {
                return match io::Error::last_os_error().raw_os_error() {
                    Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP) => Err(Error::InvalidConfig),
                    _ => Err(Error::Transport),
                };
            }
            // SAFETY: open returned a fresh descriptor.
            let fd = unsafe { File::from_raw_fd(raw) };
            if !is_type(&descriptor_stat(fd.as_raw_fd())?, libc::S_IFDIR) {
                return Err(Error::InvalidConfig);
            }
            Ok(Self { fd })
        }

        pub(crate) fn entries(&self, remaining: usize) -> Result<Vec<String>, Error> {
            #[cfg(test)]
            operation("entries", "")?;
            self.entries_with(remaining, |stream| {
                // SAFETY: entries_with provides a valid DIR pointer.
                unsafe { libc::readdir(stream) }
            })
        }

        #[cfg(test)]
        pub(crate) fn test_readdir_error(&self) -> Result<Vec<String>, Error> {
            self.entries_with(1, |_| {
                // SAFETY: errno is thread-local.
                unsafe { *errno_location() = libc::EIO };
                std::ptr::null_mut()
            })
        }

        fn entries_with(
            &self,
            remaining: usize,
            mut read: impl FnMut(*mut libc::DIR) -> *mut libc::dirent,
        ) -> Result<Vec<String>, Error> {
            // Opening "." gives an independent open file description; dup would
            // share the directory offset and break repeated listings.
            let dot = c_dot();
            let stream_fd =
                open_relative(self.fd.as_raw_fd(), dot, COMMON_FLAGS | libc::O_DIRECTORY)?;
            use std::os::fd::IntoRawFd;
            let raw = stream_fd.into_raw_fd();
            // SAFETY: raw is an owned directory descriptor; fdopendir takes it on success.
            let ptr = unsafe { libc::fdopendir(raw) };
            if ptr.is_null() {
                // SAFETY: fdopendir failed and ownership remains ours.
                unsafe { libc::close(raw) };
                return Err(Error::Transport);
            }
            let stream = Stream(ptr);
            let mut names = Vec::new();
            loop {
                // SAFETY: errno is thread-local and stream owns a valid DIR.
                unsafe { *errno_location() = 0 };
                let entry = read(stream.0);
                if entry.is_null() {
                    // SAFETY: errno is thread-local.
                    return if unsafe { *errno_location() } == 0 {
                        Ok(names)
                    } else {
                        Err(Error::Transport)
                    };
                }
                // SAFETY: readdir returns a valid NUL-terminated d_name until next call.
                let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                if names.len() == remaining {
                    return Err(Error::ResponseTooLarge);
                }
                let name = decode_entry_name(name)?;
                names.push(name.to_owned());
            }
        }

        pub(crate) fn child(&self, name: &str) -> Result<Self, Error> {
            #[cfg(test)]
            operation("child", name)?;
            let name = component(name)?;
            let before = entry_stat(self.fd.as_raw_fd(), &name)?.ok_or(Error::InvalidConfig)?;
            if !is_type(&before, libc::S_IFDIR) {
                return Err(Error::InvalidConfig);
            }
            self.child_checked(&name, &before)
        }

        #[cfg(test)]
        pub(crate) fn test_replace_child(
            &self,
            name: &str,
            replace: impl FnOnce(),
        ) -> Result<(), Error> {
            let name = component(name)?;
            let before = entry_stat(self.fd.as_raw_fd(), &name)?.ok_or(Error::Transport)?;
            replace();
            self.child_checked(&name, &before).map(|_| ())
        }

        fn child_checked(&self, name: &CStr, before: &libc::stat) -> Result<Self, Error> {
            let fd = open_relative(self.fd.as_raw_fd(), name, COMMON_FLAGS | libc::O_DIRECTORY)?;
            let after = descriptor_stat(fd.as_raw_fd())?;
            if !is_type(&after, libc::S_IFDIR) || !same_identity(before, &after) {
                return Err(Error::Transport);
            }
            Ok(Self { fd })
        }

        #[allow(clippy::unnecessary_cast)] // mode_t differs across supported targets.
        pub(crate) fn mode(&self) -> Result<u32, Error> {
            Ok(descriptor_stat(self.fd.as_raw_fd())?.st_mode as u32 & 0o7777)
        }

        pub(crate) fn kind(&self, name: &str) -> Result<Kind, Error> {
            let name = component(name)?;
            let stat = entry_stat(self.fd.as_raw_fd(), &name)?.ok_or(Error::Transport)?;
            Ok(if is_type(&stat, libc::S_IFDIR) {
                Kind::Directory
            } else if is_type(&stat, libc::S_IFREG) {
                Kind::File
            } else {
                Kind::Other
            })
        }

        pub(crate) fn directory_identity(&self) -> Result<(u64, u64), Error> {
            use std::os::unix::fs::MetadataExt;
            let metadata = self.fd.metadata().map_err(|_| Error::Transport)?;
            if !metadata.is_dir() {
                return Err(Error::Transport);
            }
            Ok((metadata.dev(), metadata.ino()))
        }

        pub(crate) fn identity(&self, name: &str) -> Result<(u64, u64), Error> {
            let name = component(name)?;
            let stat = entry_stat(self.fd.as_raw_fd(), &name)?.ok_or(Error::Transport)?;
            if !is_type(&stat, libc::S_IFREG) {
                return Err(Error::Transport);
            }
            #[allow(clippy::unnecessary_cast)]
            Ok((stat.st_dev as u64, stat.st_ino as u64))
        }

        pub(crate) fn file(&self, name: &str) -> Result<Option<(File, u32)>, Error> {
            #[cfg(test)]
            operation("file", name)?;
            let name = component(name)?;
            let Some(before) = entry_stat(self.fd.as_raw_fd(), &name)? else {
                return Ok(None);
            };
            if !is_type(&before, libc::S_IFREG) {
                return Err(Error::InvalidConfig);
            }
            self.file_checked(&name, &before).map(Some)
        }

        #[cfg(test)]
        pub(crate) fn test_replace_file(
            &self,
            name: &str,
            replace: impl FnOnce(),
        ) -> Result<(), Error> {
            let name = component(name)?;
            let before = entry_stat(self.fd.as_raw_fd(), &name)?.ok_or(Error::Transport)?;
            replace();
            self.file_checked(&name, &before).map(|_| ())
        }

        #[allow(clippy::unnecessary_cast)] // mode_t differs across supported targets.
        fn file_checked(&self, name: &CStr, before: &libc::stat) -> Result<(File, u32), Error> {
            let fd = open_relative(self.fd.as_raw_fd(), name, COMMON_FLAGS)?;
            let after = descriptor_stat(fd.as_raw_fd())?;
            if !is_type(&after, libc::S_IFREG) || !same_identity(before, &after) {
                return Err(Error::Transport);
            }
            Ok((fd, after.st_mode as u32 & 0o7777))
        }
    }

    fn c_dot() -> &'static CStr {
        c"."
    }

    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: stream is the unique owner of a successful fdopendir.
            unsafe { libc::closedir(self.0) };
        }
    }

    #[cfg(target_os = "linux")]
    unsafe fn errno_location() -> *mut libc::c_int {
        libc::__errno_location()
    }
    #[cfg(target_os = "macos")]
    unsafe fn errno_location() -> *mut libc::c_int {
        libc::__error()
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) use imp::set_operation_hook;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) use imp::Directory;

// Fail closed on other Unix targets rather than silently replacing descriptor
// traversal with ambient paths. Their errno/readdir ABIs have not been audited.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) struct Directory;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl Directory {
    pub(super) fn open_root(_: &Path) -> Result<Self, Error> {
        Err(Error::InvalidConfig)
    }
    pub(super) fn entries(&self, _: usize) -> Result<Vec<String>, Error> {
        Err(Error::InvalidConfig)
    }
    pub(super) fn child(&self, _: &str) -> Result<Self, Error> {
        Err(Error::InvalidConfig)
    }
    pub(super) fn mode(&self) -> Result<u32, Error> {
        Err(Error::InvalidConfig)
    }
    pub(super) fn kind(&self, _: &str) -> Result<Kind, Error> {
        Err(Error::InvalidConfig)
    }
    pub(super) fn directory_identity(&self) -> Result<(u64, u64), Error> {
        Err(Error::InvalidConfig)
    }
    pub(super) fn identity(&self, _: &str) -> Result<(u64, u64), Error> {
        Err(Error::InvalidConfig)
    }
    pub(super) fn file(&self, _: &str) -> Result<Option<(File, u32)>, Error> {
        Err(Error::InvalidConfig)
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[path = "source_tests.rs"]
mod tests;
