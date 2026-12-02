//! In-memory archive for metadata-bound builder sources. The caller must trust
//! and inspect the source tree; this is not a snapshot or containment proof.
//! Each of at most 64 ignore matchers has its own bounded work budget.

use super::{
    builder_source::{archive_path, LocalSource},
    ignore, open_file, read_control,
    tar::Tar,
    Walk,
};
use crate::Error;
use bytes::Bytes;
use std::os::unix::fs::MetadataExt;

pub(crate) fn pack(dockerfile: &str, sources: &[LocalSource]) -> Result<Bytes, Error> {
    if sources.len() > 64 {
        return Err(Error::ResponseTooLarge);
    }
    let mut archive = Tar::new();
    archive.directory(".daytona-context/", 0o755)?;
    // Sorting slash-terminated bucket names, rather than numeric indices or
    // unsuffixed numbers, is required by global archive byte ordering.
    let mut buckets: Vec<_> = sources
        .iter()
        .enumerate()
        .map(|(i, source)| {
            (
                format!("{}/", archive_path(i + 1, source.basename(), true)),
                i + 1,
                source,
            )
        })
        .collect();
    buckets.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut inspected = 0;
    for (bucket, index, source) in buckets {
        if !source.is_directory() {
            archive.directory(&bucket, 0o755)?;
            let (mut file, mode) = source.open_file()?;
            let name = archive_path(index, source.basename(), false);
            archive.file(&name, mode, &mut file)?;
            continue;
        }
        let root = source.open_directory()?;
        let matcher =
            ignore::Ignore::parse(&read_control(&root, ".dockerignore")?.unwrap_or_default())?;
        let mut walk = Walk {
            matcher,
            forced: Vec::new(),
            inspected,
            omit_root_control: true,
            members: Vec::new(),
        };
        walk.visit(&root, "", 0, &[])?;
        inspected = walk.inspected;
        archive.directory(&bucket, root.mode()?)?;
        walk.members
            .sort_unstable_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        for member in walk.members {
            let name = format!("{bucket}{}", member.name);
            if name.len() > super::MAX_PATH {
                return Err(Error::ResponseTooLarge);
            }
            if let Some(mode) = member.directory_mode {
                archive.directory(&name, mode)?;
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
                archive.file(&name, mode, &mut file)?;
            }
        }
    }
    archive.bytes("Dockerfile", 0o644, dockerfile.as_bytes())?;
    archive.finish()
}

#[cfg(test)]
#[path = "builder_archive_tests.rs"]
mod tests;
