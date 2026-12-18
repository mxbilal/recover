//! Filesystem-independent view of a recoverable file, so the CLI (and the
//! future GUI) treat NTFS, FAT32 and exFAT identically.

use std::io;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Data lived inside the filesystem metadata itself, fully intact.
    Resident,
    /// No cluster of the file is currently allocated to anything else.
    Good,
    /// Some clusters have been reallocated; percent likely overwritten.
    PartlyOverwritten,
    /// Could not judge (bitmap unavailable, metadata incomplete, ...).
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileEntry {
    /// Stable identifier used to select the file for restore. NTFS: MFT
    /// record number; FAT/exFAT: byte offset of the directory entry.
    pub id: u64,
    pub deleted: bool,
    pub is_dir: bool,
    pub name: String,
    /// Reconstructed path ("docs/report.pdf"); a leading "?/" marks a broken
    /// or unknowable parent chain.
    pub path: String,
    pub size: u64,
    /// FILETIME: 100 ns ticks since 1601-01-01 UTC (0 = unknown).
    pub created: u64,
    pub modified: u64,
    pub confidence: Confidence,
    /// 0-100: share of this file's clusters now allocated to something else.
    pub overwritten_pct: u8,
    /// Filesystem-specific caveats, e.g. "attribute list: may be partial".
    pub notes: Vec<String>,
}

/// A filesystem opened for recovery: list what is (or was) on it, then
/// extract by id. Implementations are strictly read-only on the source.
pub trait Volume {
    fn fs_name(&self) -> &'static str;
    fn list_files(&mut self, progress: &mut dyn FnMut(u64, u64)) -> io::Result<Vec<FileEntry>>;
    fn extract_to(&mut self, id: u64, write: &mut dyn io::Write) -> io::Result<u64>;
}

/// DOS date+time (FAT, exFAT) -> FILETIME. Date: bits 15-9 year-1980,
/// 8-5 month, 4-0 day. Time: bits 15-11 hour, 10-5 minute, 4-0 seconds/2.
pub fn dos_to_filetime(date: u16, time: u16) -> u64 {
    let (y, mo, d) = ((date >> 9) as i64 + 1980, ((date >> 5) & 0xF) as i64, (date & 0x1F) as i64);
    let (h, mi, s) = ((time >> 11) as u64, ((time >> 5) & 0x3F) as u64, ((time & 0x1F) as u64) * 2);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 59 {
        return 0;
    }
    // days_from_civil (Howard Hinnant's algorithm), era-based.
    let y_adj = if mo <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_civil = era * 146_097 + doe - 719_468; // days since 1970-01-01
    let days_1601 = days_civil + 134_774;
    if days_1601 < 0 {
        return 0;
    }
    ((days_1601 as u64) * 86_400 + h * 3600 + mi * 60 + s) * 10_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_epoch_conversions() {
        // 1980-01-01 00:00:00 -> days 1601..1980 = 138426
        assert_eq!(dos_to_filetime(0x0021, 0), 138_426 * 86_400 * 10_000_000);
        // 2024-01-01 12:30:10 (doc'd FILETIME for the date + 45010 s)
        let date = ((2024 - 1980) << 9 | (1 << 5) | 1) as u16;
        let time = (12 << 11 | 30 << 5 | 5) as u16;
        assert_eq!(dos_to_filetime(date, time), 133_485_408_000_000_000 + 45_010 * 10_000_000);
        // Hostile: month 0 / day 0, month 15
        assert_eq!(dos_to_filetime(0, 0), 0);
        assert_eq!(dos_to_filetime((15 << 5) | 1, 0), 0);
    }
}
