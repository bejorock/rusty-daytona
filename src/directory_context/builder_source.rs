//! Metadata-only local COPY sources. Descriptor-relative reopening binds a
//! declaration to an identity, but is not a snapshot or a containment proof.

use super::source::Directory;
use crate::{python_strip, Error};
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const MAX_PATH: usize = 4096;
const MAX_DEPTH: usize = 32;

#[derive(Clone)]
pub(crate) struct LocalSource {
    parent: PathBuf,
    basename: String,
    directory: bool,
    identity: (u64, u64),
}

fn validate_given_length(given: &str) -> Result<(), Error> {
    if given.len() > MAX_PATH {
        return Err(Error::ResponseTooLarge);
    }
    Ok(())
}

fn validate_retained_path(absolute: &Path) -> Result<(), Error> {
    let absolute_text = absolute.to_str().ok_or(Error::InvalidConfig)?;
    if absolute_text.len() > MAX_PATH
        || absolute
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .count()
            > MAX_DEPTH
    {
        return Err(Error::ResponseTooLarge);
    }
    Ok(())
}

// Resolve only the parent alias. Removing trailing slash and dot components
// before splitting ensures that a final symlink cannot be followed by the OS.
fn split_path(path: &Path) -> Result<(PathBuf, String), Error> {
    let given = path.to_str().ok_or(Error::InvalidConfig)?;
    validate_given_length(given)?;
    if python_strip(given).is_empty()
        || given.contains('\0')
        || given == "~"
        || given.starts_with("~/")
    {
        return Err(Error::InvalidConfig);
    }
    // Inspect raw components: Path::components normalizes interior dot entries.
    let mut parts = Vec::new();
    for part in given.split('/') {
        match part {
            "" | "." => (),
            ".." => return Err(Error::InvalidConfig),
            _ => parts.push(part),
        }
    }
    let basename = parts.pop().ok_or(Error::InvalidConfig)?.to_owned();
    let mut parent = if path.is_absolute() {
        PathBuf::from("/")
    } else {
        PathBuf::from(".")
    };
    for part in parts {
        parent.push(part);
    }
    let parent = std::fs::canonicalize(parent).map_err(|error| match error.raw_os_error() {
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP) => Error::InvalidConfig,
        _ => Error::Transport,
    })?;
    let absolute = parent.join(&basename);
    validate_retained_path(&absolute)?;
    Ok((parent, basename))
}

fn open_parent(parent: &Path) -> Result<Directory, Error> {
    let mut directory = Directory::open_root(Path::new("/"))?;
    for component in parent.components() {
        match component {
            Component::RootDir => (),
            Component::Normal(name) => {
                directory = directory.child(name.to_str().ok_or(Error::InvalidConfig)?)?;
            }
            _ => return Err(Error::InvalidConfig),
        }
    }
    Ok(directory)
}

fn file_identity(file: &File) -> Result<(u64, u64), Error> {
    let metadata = file.metadata().map_err(|_| Error::Transport)?;
    if !metadata.is_file() {
        return Err(Error::Transport);
    }
    Ok((metadata.dev(), metadata.ino()))
}

impl LocalSource {
    pub(crate) fn new(path: &Path, directory: bool) -> Result<Self, Error> {
        let (parent, basename) = split_path(path)?;
        let parent_handle = open_parent(&parent)?;
        let identity = if directory {
            parent_handle.child(&basename)?.directory_identity()?
        } else {
            let (file, _) = parent_handle.file(&basename)?.ok_or(Error::InvalidConfig)?;
            file_identity(&file)?
        };
        Ok(Self {
            parent,
            basename,
            directory,
            identity,
        })
    }

    pub(crate) fn basename(&self) -> &str {
        &self.basename
    }

    pub(crate) fn is_directory(&self) -> bool {
        self.directory
    }

    pub(crate) fn open_file(&self) -> Result<(File, u32), Error> {
        if self.directory {
            return Err(Error::Transport);
        }
        let parent = open_parent(&self.parent).map_err(|_| Error::Transport)?;
        let (file, mode) = parent
            .file(&self.basename)
            .map_err(|_| Error::Transport)?
            .ok_or(Error::Transport)?;
        if file_identity(&file)? != self.identity {
            return Err(Error::Transport);
        }
        Ok((file, mode))
    }

    pub(crate) fn open_directory(&self) -> Result<Directory, Error> {
        if !self.directory {
            return Err(Error::Transport);
        }
        let parent = open_parent(&self.parent).map_err(|_| Error::Transport)?;
        let directory = parent.child(&self.basename).map_err(|_| Error::Transport)?;
        if directory
            .directory_identity()
            .map_err(|_| Error::Transport)?
            != self.identity
        {
            return Err(Error::Transport);
        }
        Ok(directory)
    }
}

pub(crate) fn archive_path(index: usize, basename: &str, directory: bool) -> String {
    let prefix = format!(".daytona-context/{index}");
    if directory {
        return prefix;
    }
    let safe = !basename.chars().any(|c| {
        matches!(c, '$' | '\\' | '*' | '?' | '[' | ']' | '\'' | '"')
            || c < ' '
            || ('\u{7f}'..='\u{9f}').contains(&c)
    });
    format!("{prefix}/{}", if safe { basename } else { "file" })
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[path = "builder_source_tests.rs"]
mod tests;
