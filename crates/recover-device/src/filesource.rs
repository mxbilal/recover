//! A disk image file as a [`BlockSource`] — the default thing to scan.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use crate::imaging::BlockSource;

/// Sector-dump image file (as produced by `recover image` or ddrescue).
pub struct ImageFileSource {
    file: File,
    size: u64,
    sector: u32,
}

impl ImageFileSource {
    /// `sector` is the logical sector size of the ORIGINAL device the image
    /// was taken from (512 unless the user says otherwise).
    pub fn open(path: &Path, sector: u32) -> io::Result<Self> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        Ok(Self { file, size, sector })
    }
}

impl BlockSource for ImageFileSource {
    fn size_bytes(&self) -> u64 {
        self.size
    }

    fn sector_size(&self) -> u32 {
        self.sector
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)
    }
}
