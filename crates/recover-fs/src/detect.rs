//! Filesystem identification from a boot sector.
//!
//! All input is hostile: a "boot sector" can be garbage, a partial copy, or
//! crafted. Detection requires structural plausibility, not just magic
//! strings (the FAT32 spec itself says the `FAT32` label at offset 82 must
//! not be relied on).

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FsType {
    Ntfs,
    Fat32,
    /// FAT12/FAT16 (reported, not yet supported for recovery).
    Fat16,
    ExFat,
    Unknown,
}

impl FsType {
    pub fn as_str(self) -> &'static str {
        match self {
            FsType::Ntfs => "NTFS",
            FsType::Fat32 => "FAT32",
            FsType::Fat16 => "FAT12/16",
            FsType::ExFat => "exFAT",
            FsType::Unknown => "unknown",
        }
    }
}

#[inline]
fn u16_le(b: &[u8], off: usize) -> u16 {
    // Callers guarantee b.len() >= 512; offsets are compile-time constants.
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn has_boot_signature(b: &[u8]) -> bool {
    b.len() >= 512 && b[510] == 0x55 && b[511] == 0xAA
}

fn plausible_bps(v: u16) -> bool {
    (512..=4096).contains(&v) && v.is_power_of_two()
}

fn plausible_spc(v: u8) -> bool {
    v >= 1 && v.is_power_of_two() // 1..=128; >128 can't be a power of two in u8
}

/// Identify the filesystem whose volume starts at this sector.
/// `sector` must be at least 512 bytes (extra bytes are ignored).
pub fn detect_fs(sector: &[u8]) -> FsType {
    if sector.len() < 512 {
        return FsType::Unknown;
    }

    // exFAT: OEM "EXFAT   " at 3, and the old BPB area (11..64) MustBeZero
    // per the Microsoft exFAT spec — a strong structural check.
    if &sector[3..11] == b"EXFAT   " && sector[11..64].iter().all(|&b| b == 0) {
        return FsType::ExFat;
    }

    // NTFS: OEM "NTFS    " at 3 plus plausible BPB.
    if &sector[3..11] == b"NTFS    "
        && has_boot_signature(sector)
        && plausible_bps(u16_le(sector, 11))
    {
        return FsType::Ntfs;
    }

    // FAT family: jump byte, plausible BPB geometry.
    let jump_ok = matches!(sector[0], 0xEB | 0xE9);
    if jump_ok
        && has_boot_signature(sector)
        && plausible_bps(u16_le(sector, 11))
        && plausible_spc(sector[13])
        && u16_le(sector, 14) > 0
    // reserved sectors
    {
        let root_entries = u16_le(sector, 17);
        let fat_sz16 = u16_le(sector, 22);
        let fat_sz32 = u32_le(sector, 36);
        let total16 = u16_le(sector, 19);
        let total32 = u32_le(sector, 32);
        if root_entries == 0 && fat_sz16 == 0 && fat_sz32 != 0 && (total16 == 0 && total32 != 0) {
            return FsType::Fat32;
        }
        if root_entries != 0 && fat_sz16 != 0 {
            return FsType::Fat16;
        }
    }

    FsType::Unknown
}

/// FAT32 volume label from the boot sector (BS_VolLab at offset 71,
/// 11 bytes, space padded; "NO NAME    " means unset). Cosmetic only.
pub fn fat32_label(sector: &[u8]) -> Option<String> {
    if sector.len() < 512 || detect_fs(sector) != FsType::Fat32 {
        return None;
    }
    let raw = &sector[71..82];
    if !raw.iter().all(|&b| (0x20..0x7F).contains(&b)) {
        return None;
    }
    let s = String::from_utf8_lossy(raw).trim_end().to_string();
    if s.is_empty() || s == "NO NAME" {
        None
    } else {
        Some(s)
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Minimal plausible FAT32 boot sector for tests.
    pub fn fat32_boot(label: &[u8; 11]) -> Vec<u8> {
        let mut s = vec![0u8; 512];
        s[0] = 0xEB;
        s[1] = 0x58;
        s[2] = 0x90;
        s[3..11].copy_from_slice(b"MSDOS5.0");
        s[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes/sector
        s[13] = 8; // sectors/cluster
        s[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved
        s[16] = 2; // num FATs
        // root entries (17) = 0, fat_sz16 (22) = 0, total16 (19) = 0 already
        s[32..36].copy_from_slice(&62500000u32.to_le_bytes()); // total32
        // FAT large enough for the ~7.8M clusters this geometry implies.
        s[36..40].copy_from_slice(&61084u32.to_le_bytes()); // fat_sz32
        s[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
        s[71..82].copy_from_slice(label);
        s[82..90].copy_from_slice(b"FAT32   ");
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }

    pub fn ntfs_boot() -> Vec<u8> {
        let mut s = vec![0u8; 512];
        s[0] = 0xEB;
        s[1] = 0x52;
        s[2] = 0x90;
        s[3..11].copy_from_slice(b"NTFS    ");
        s[11..13].copy_from_slice(&512u16.to_le_bytes());
        s[13] = 8;
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }

    pub fn exfat_boot() -> Vec<u8> {
        let mut s = vec![0u8; 512];
        s[0] = 0xEB;
        s[1] = 0x76;
        s[2] = 0x90;
        s[3..11].copy_from_slice(b"EXFAT   ");
        // 11..64 stays zero (MustBeZero)
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn detects_each_fs() {
        assert_eq!(detect_fs(&fat32_boot(b"MY USB     ")), FsType::Fat32);
        assert_eq!(detect_fs(&ntfs_boot()), FsType::Ntfs);
        assert_eq!(detect_fs(&exfat_boot()), FsType::ExFat);
    }

    #[test]
    fn label_extraction() {
        assert_eq!(fat32_label(&fat32_boot(b"MY USB     ")).as_deref(), Some("MY USB"));
        assert_eq!(fat32_label(&fat32_boot(b"NO NAME    ")), None);
    }

    #[test]
    fn garbage_is_unknown() {
        assert_eq!(detect_fs(&[0u8; 512]), FsType::Unknown);
        assert_eq!(detect_fs(&[0xFFu8; 512]), FsType::Unknown);
        assert_eq!(detect_fs(b"short"), FsType::Unknown);
        // Magic string alone must not be enough.
        let mut fake = vec![0u8; 512];
        fake[3..11].copy_from_slice(b"NTFS    ");
        assert_eq!(detect_fs(&fake), FsType::Unknown, "no 55AA/BPB -> no NTFS");
        // exFAT magic with non-zero MustBeZero area is rejected.
        let mut fake2 = vec![0u8; 512];
        fake2[3..11].copy_from_slice(b"EXFAT   ");
        fake2[20] = 1;
        fake2[510] = 0x55;
        fake2[511] = 0xAA;
        assert_eq!(detect_fs(&fake2), FsType::Unknown);
    }

    #[test]
    fn fat16_reported_not_confused_with_fat32() {
        let mut s = fat32_boot(b"NO NAME    ");
        // Make it FAT16-shaped: root entries + fat_sz16 set, fat_sz32 zero.
        s[17..19].copy_from_slice(&512u16.to_le_bytes());
        s[22..24].copy_from_slice(&200u16.to_le_bytes());
        s[36..40].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(detect_fs(&s), FsType::Fat16);
    }
}
