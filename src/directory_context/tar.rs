//! Bounded deterministic USTAR/PAX serialization of already-selected entries.
//! This module does not open paths, provide a filesystem snapshot, or contain
//! hardlinks/mounts. The caller must trust and inspect the source tree.
use std::fs::File;
use std::io::Read;

use bytes::Bytes;

use crate::Error;

const BLOCK: usize = 512;
const RECORD: usize = 10_240;
const LIMIT: usize = 16_777_216;
const PATH_LIMIT: usize = 4096;

pub(super) struct Tar {
    output: Vec<u8>,
}

enum Data<'a> {
    Directory,
    File(&'a mut File),
    Bytes(&'a [u8]),
}

fn aligned(n: usize, multiple: usize) -> Result<usize, Error> {
    n.checked_add(multiple - 1)
        .map(|n| n / multiple * multiple)
        .ok_or(Error::ResponseTooLarge)
}

fn archive_size(n: usize) -> Result<usize, Error> {
    let end = n.checked_add(2 * BLOCK).ok_or(Error::ResponseTooLarge)?;
    let size = aligned(end, RECORD)?;
    if size > LIMIT {
        return Err(Error::ResponseTooLarge);
    }
    Ok(size)
}

fn validate_name(name: &str, directory: bool) -> Result<(), Error> {
    let path = if directory {
        name.strip_suffix('/').ok_or(Error::InvalidConfig)?
    } else {
        name
    };
    if path.len() > PATH_LIMIT {
        return Err(Error::ResponseTooLarge);
    }
    if path.is_empty()
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || path.bytes().any(|b| matches!(b, 0 | b'\\' | b'\r' | b'\n'))
    {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}

fn octal(field: &mut [u8], value: u64) -> Result<(), Error> {
    let value = format!("{value:o}");
    if value.len() >= field.len() {
        return Err(Error::ResponseTooLarge);
    }
    field.fill(b'0');
    let start = field.len() - 1 - value.len();
    field[start..start + value.len()].copy_from_slice(value.as_bytes());
    field[field.len() - 1] = 0;
    Ok(())
}

fn header(name: &str, mode: u32, size: usize, kind: u8) -> Result<[u8; BLOCK], Error> {
    let mut h = [0u8; BLOCK];
    h[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut h[100..108], u64::from(mode & 0o7777))?;
    octal(&mut h[108..116], 0)?;
    octal(&mut h[116..124], 0)?;
    octal(&mut h[124..136], size as u64)?;
    octal(&mut h[136..148], 0)?;
    h[148..156].fill(b' ');
    h[156] = kind;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    octal(&mut h[148..156], sum)?;
    Ok(h)
}

fn pax_record(name: &str) -> Result<Vec<u8>, Error> {
    // The decimal length includes itself and the separating space.
    let base = name.len().checked_add(7).ok_or(Error::ResponseTooLarge)?; // ' path=' + '\n'
    let mut length = base.checked_add(1).ok_or(Error::ResponseTooLarge)?;
    loop {
        let next = base
            .checked_add(length.to_string().len())
            .ok_or(Error::ResponseTooLarge)?;
        if next == length {
            break;
        }
        length = next;
    }
    Ok(format!("{length} path={name}\n").into_bytes())
}

impl Tar {
    pub(super) fn new() -> Tar {
        Tar { output: Vec::new() }
    }

    pub(super) fn file(&mut self, name: &str, mode: u32, file: &mut File) -> Result<(), Error> {
        validate_name(name, false)?;
        let metadata = file.metadata().map_err(|_| Error::Transport)?;
        if !metadata.is_file() {
            return Err(Error::InvalidConfig);
        }
        let size = usize::try_from(metadata.len()).map_err(|_| Error::ResponseTooLarge)?;
        self.entry(name, mode, size, Data::File(file))
    }

    pub(super) fn bytes(&mut self, name: &str, mode: u32, bytes: &[u8]) -> Result<(), Error> {
        validate_name(name, false)?;
        self.entry(name, mode, bytes.len(), Data::Bytes(bytes))
    }

    pub(super) fn directory(&mut self, name: &str, mode: u32) -> Result<(), Error> {
        validate_name(name, true)?;
        self.entry(name, mode, 0, Data::Directory)
    }

    fn entry(&mut self, name: &str, mode: u32, size: usize, data: Data<'_>) -> Result<(), Error> {
        let pax = if name.len() > 100 || !name.is_ascii() {
            Some(pax_record(name)?)
        } else {
            None
        };
        let pax_size = match &pax {
            Some(record) => BLOCK
                .checked_add(aligned(record.len(), BLOCK)?)
                .ok_or(Error::ResponseTooLarge)?,
            None => 0,
        };
        let data_size = aligned(size, BLOCK)?;
        let end = self
            .output
            .len()
            .checked_add(pax_size)
            .and_then(|n| n.checked_add(BLOCK))
            .and_then(|n| n.checked_add(data_size))
            .ok_or(Error::ResponseTooLarge)?;
        archive_size(end)?; // Include end blocks and record padding before reading.
        let member_name = if pax.is_some() { "PaxFile" } else { name };
        let member = header(
            member_name,
            mode,
            size,
            if matches!(data, Data::Directory) {
                b'5'
            } else {
                b'0'
            },
        )?;
        if let Some(record) = pax {
            self.output
                .extend_from_slice(&header("././@PaxHeader", 0, record.len(), b'x')?);
            self.output.extend_from_slice(&record);
            let padded = aligned(self.output.len(), BLOCK)?;
            self.output.resize(padded, 0);
        }
        self.output.extend_from_slice(&member);
        match data {
            Data::File(file) => {
                let start = self.output.len();
                self.output.resize(start + size, 0);
                file.read_exact(&mut self.output[start..start + size])
                    .map_err(|_| Error::Transport)?;
            }
            Data::Bytes(bytes) => self.output.extend_from_slice(bytes),
            Data::Directory => {}
        }
        self.output.resize(end, 0);
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<Bytes, Error> {
        let size = archive_size(self.output.len())?;
        self.output.resize(size, 0);
        Ok(Bytes::from(self.output))
    }
}

#[cfg(test)]
#[path = "tar_tests.rs"]
mod tests;
