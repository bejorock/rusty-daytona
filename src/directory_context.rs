//! Bounded, synchronous local directory context packing (Unix only).
//!
//! The caller must trust and inspect the source tree. Descriptor-relative access
//! prevents following links below the root, but does not provide a snapshot,
//! chroot, mount/hardlink containment, or a guarantee against hostile mutation.
//! Filesystem calls may block. No network or temporary archive is used.

use crate::Error;
use bytes::Bytes;
use std::io::Read;
use std::path::Path;

pub(crate) mod builder_archive;
pub(crate) mod builder_source;
mod ignore;
mod source;
mod tar;

#[cfg(test)]
#[path = "directory_context_tests.rs"]
mod tests;

const MAX_ENTRIES: usize = 4096;
const MAX_DEPTH: usize = 32;
const MAX_PATH: usize = 4096;
const MAX_IGNORE: u64 = 65_536;

fn validate_dockerfile(path: &str) -> Result<(), Error> {
    if path.is_empty()
        || path
            .bytes()
            .any(|b| matches!(b, b'\0' | b'\\' | b'\r' | b'\n'))
        || path
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(Error::InvalidConfig);
    }
    if path.len() > MAX_PATH || path.split('/').count() > MAX_DEPTH {
        return Err(Error::ResponseTooLarge);
    }
    Ok(())
}

// Only validated relative paths, assembled from one-component directory entries,
// reach this helper. Each opened directory is anchored to its predecessor.
fn parent_dir(
    root: &source::Directory,
    rel: &str,
) -> Result<(Option<source::Directory>, String), Error> {
    let mut parts = rel.rsplitn(2, '/');
    let name = parts.next().ok_or(Error::InvalidConfig)?.to_owned();
    let mut current: Option<source::Directory> = None;
    if let Some(parent) = parts.next() {
        for component in parent.split('/') {
            current = Some(match &current {
                Some(dir) => dir.child(component)?,
                None => root.child(component)?,
            });
        }
    }
    Ok((current, name))
}

fn open_file(root: &source::Directory, rel: &str) -> Result<Option<(std::fs::File, u32)>, Error> {
    let (parent, name) = parent_dir(root, rel)?;
    parent.as_ref().unwrap_or(root).file(&name)
}

fn read_control(root: &source::Directory, rel: &str) -> Result<Option<Vec<u8>>, Error> {
    let Some((mut file, _)) = open_file(root, rel)? else {
        return Ok(None);
    };
    let size = file.metadata().map_err(|_| Error::Transport)?.len();
    if size > MAX_IGNORE {
        return Err(Error::ResponseTooLarge);
    }
    let mut raw = vec![0; size as usize];
    file.read_exact(&mut raw).map_err(|_| Error::Transport)?;
    let mut extra = [0];
    if file.read(&mut extra).map_err(|_| Error::Transport)? != 0 {
        return Err(Error::Transport);
    }
    Ok(Some(raw))
}

struct Member {
    // Directory names contain the slash used in final byte ordering.
    name: String,
    directory_mode: Option<u32>,
    identity: Option<(u64, u64)>,
}

struct Walk {
    matcher: ignore::Ignore,
    forced: Vec<String>,
    inspected: usize,
    omit_root_control: bool,
    members: Vec<Member>,
}

impl Walk {
    fn forced(&self, rel: &str) -> bool {
        self.forced.iter().any(|item| item == rel)
    }

    fn forced_ancestor(&self, rel: &str) -> bool {
        self.forced.iter().any(|item| {
            item.strip_prefix(rel)
                .is_some_and(|suffix| suffix.starts_with('/'))
        })
    }

    fn add(
        &mut self,
        name: String,
        directory_mode: Option<u32>,
        identity: Option<(u64, u64)>,
    ) -> Result<(), Error> {
        if name.bytes().any(|b| matches!(b, b'\\' | b'\r' | b'\n')) {
            return Err(Error::InvalidConfig);
        }
        self.members.push(Member {
            name,
            directory_mode,
            identity,
        });
        Ok(())
    }

    // Returns whether this subtree contained a selected member. Excluded
    // ancestors are restored only on that condition, never their siblings.
    fn visit(
        &mut self,
        dir: &source::Directory,
        prefix: &str,
        depth: usize,
        parent: &[bool],
    ) -> Result<bool, Error> {
        let mut names = dir.entries(MAX_ENTRIES - self.inspected)?;
        self.inspected += names.len();
        names.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let mut selected_any = false;
        for name in names {
            if self.omit_root_control && prefix.is_empty() && name == ".dockerignore" {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if depth + 1 > MAX_DEPTH || rel.len() > MAX_PATH {
                return Err(Error::ResponseTooLarge);
            }
            let (excluded, state) = self.matcher.classify(&rel, parent)?;
            let selected = !excluded || self.forced(&rel);
            let descend =
                selected || self.forced_ancestor(&rel) || self.matcher.may_reinclude(&rel);
            if !selected && !descend {
                continue;
            }
            match dir.kind(&name)? {
                source::Kind::Directory => {
                    let child = dir.child(&name).map_err(|error| match error {
                        Error::InvalidConfig => Error::Transport,
                        other => other,
                    })?;
                    let child_selected = self.visit(&child, &rel, depth + 1, &state)?;
                    if selected || child_selected {
                        self.add(format!("{rel}/"), Some(child.mode()?), None)?;
                        selected_any = true;
                    }
                }
                source::Kind::File if selected => {
                    let identity = dir.identity(&name)?;
                    self.add(rel, None, Some(identity))?;
                    selected_any = true;
                }
                source::Kind::Other if selected => return Err(Error::InvalidConfig),
                _ => {}
            }
        }
        Ok(selected_any)
    }
}

/// Pack an explicitly supplied directory into a deterministic in-memory tar.
///
/// This is a partial Python v2 directory-context subset: canonical relative
/// Dockerfile paths only, no symlink members, bounded inputs, and only the
/// supported dockerignore grammar. No home expansion or network calls occur.
/// The source must be trusted: descriptor anchoring is not a snapshot or a
/// containment guarantee for mounts, hardlinks, or hostile concurrent changes.
#[cfg(unix)]
pub fn pack_image_build_context(root: &Path, dockerfile: &str) -> Result<Bytes, Error> {
    pack_with_hook(root, dockerfile, || {})
}

fn pack_with_hook(
    root: &Path,
    dockerfile: &str,
    after_walk: impl FnOnce(),
) -> Result<Bytes, Error> {
    use std::os::unix::fs::MetadataExt;
    validate_dockerfile(dockerfile)?;
    let root = source::Directory::open_root(root)?;
    if open_file(&root, dockerfile)?.is_none() {
        return Err(Error::InvalidConfig);
    }
    let preferred = format!("{dockerfile}.dockerignore");
    let chosen = match read_control(&root, &preferred)? {
        Some(raw) => Some((preferred, raw)),
        None => read_control(&root, ".dockerignore")?.map(|raw| (".dockerignore".to_owned(), raw)),
    };
    let required_control = chosen.as_ref().map(|(name, _)| name.clone());
    let (matcher, forced) = match chosen {
        Some((name, raw)) => (
            ignore::Ignore::parse(&raw)?,
            vec![dockerfile.to_owned(), name, ".dockerignore".to_owned()],
        ),
        None => (ignore::Ignore::parse(&[])?, Vec::new()),
    };
    let mut walk = Walk {
        matcher,
        forced,
        inspected: 0,
        omit_root_control: false,
        members: Vec::new(),
    };
    walk.visit(&root, "", 0, &[])?;
    if !walk
        .members
        .iter()
        .any(|member| member.name == dockerfile && member.directory_mode.is_none())
        || required_control.as_ref().is_some_and(|control| {
            !walk
                .members
                .iter()
                .any(|member| member.name == *control && member.directory_mode.is_none())
        })
    {
        return Err(Error::Transport);
    }
    after_walk();
    walk.members
        .sort_unstable_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    let mut archive = tar::Tar::new();
    for member in walk.members {
        if let Some(mode) = member.directory_mode {
            archive.directory(&member.name, mode)?;
        } else {
            let reopened = open_file(&root, &member.name).map_err(|error| match error {
                Error::InvalidConfig => Error::Transport,
                other => other,
            })?;
            let (mut file, mode) = reopened.ok_or(Error::Transport)?;
            let metadata = file.metadata().map_err(|_| Error::Transport)?;
            if Some((metadata.dev(), metadata.ino())) != member.identity {
                return Err(Error::Transport);
            }
            archive.file(&member.name, mode, &mut file)?;
        }
    }
    archive.finish()
}
