// SPDX-License-Identifier: Apache-2.0
//! A card kept in one file: the internal and the external flash of the Trussed
//! platform, one after the other.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::Path;
use std::rc::Rc;

use generic_array::typenum::{U8, U512};
use littlefs2::driver::Storage;
use littlefs2_core::{Error, Result};
use trussed::virt::{StorageConfig, StoreConfig};

const BLOCK: usize = 512;
const BLOCKS: usize = 128;
/// One of the two filesystems.
const PART: usize = BLOCK * BLOCKS;

struct Part {
    file: Rc<File>,
    start: u64,
}

impl Part {
    /// Where `offset..offset + len` of this filesystem lies in the file.
    fn at(&self, offset: usize, len: usize) -> Result<u64> {
        if offset + len > PART {
            return Err(Error::NO_SPACE);
        }
        Ok(self.start + offset as u64)
    }

    /// Written and on disk: a card that lost a write is a card that lost a key.
    fn store(&self, offset: usize, data: &[u8]) -> Result<usize> {
        let at = self.at(offset, data.len())?;
        self.file
            .write_all_at(data, at)
            .and_then(|()| self.file.sync_data())
            .map_err(|_| Error::IO)?;
        Ok(data.len())
    }
}

impl Storage for Part {
    const READ_SIZE: usize = 16;
    const WRITE_SIZE: usize = 16;
    const BLOCK_SIZE: usize = BLOCK;
    const BLOCK_COUNT: usize = BLOCKS;
    const BLOCK_CYCLES: isize = -1;

    type CACHE_SIZE = U512;
    type LOOKAHEAD_SIZE = U8;

    fn read(&mut self, offset: usize, buffer: &mut [u8]) -> Result<usize> {
        let at = self.at(offset, buffer.len())?;
        self.file
            .read_exact_at(buffer, at)
            .map_err(|_| Error::IO)?;
        Ok(buffer.len())
    }

    fn write(&mut self, offset: usize, data: &[u8]) -> Result<usize> {
        self.store(offset, data)
    }

    fn erase(&mut self, offset: usize, len: usize) -> Result<usize> {
        self.store(offset, &vec![0xFF; len])
    }
}

/// Where the card keeps its keys and objects: the file `card`, or RAM.
pub(crate) fn config(card: Option<&Path>) -> std::result::Result<StoreConfig<'static>, String> {
    let mut store = StoreConfig::ram();
    let Some(path) = card else {
        return Ok(store);
    };
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(fail)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(fail)?;
    let new = match file.metadata().map_err(fail)?.len() {
        0 => true,
        len if len == 2 * PART as u64 => false,
        len => return Err(format!("{}: not a card ({len} bytes)", path.display())),
    };
    if new {
        file.set_len(2 * PART as u64).map_err(fail)?;
    }
    let file = Rc::new(file);
    let part = |start: usize| StorageConfig {
        storage: Box::new(Part {
            file: Rc::clone(&file),
            start: start as u64,
        }),
        format: new,
    };
    store.internal = part(0);
    store.external = part(PART);
    Ok(store)
}
