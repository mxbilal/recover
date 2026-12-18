//! FAT 32-byte directory entries: 8.3 short entries and VFAT long-filename
//! (LFN) entries. One file = zero or more LFN entries (last name part
//! FIRST on disk) immediately followed by its short entry.

use crate::entry::dos_to_filetime;

pub const ATTR_LFN: u8 = 0x0F;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;

#[derive(Debug, Clone)]
pub enum DirEntry {
    /// First byte 0x00: no entry here or after (in an undamaged directory).
    End,
    /// Long-filename entry: 13 UTF-16 units of one name part.
    Lfn { part: [u16; 13] },
    Short(ShortEntry),
    /// Volume label / invalid / kept for alignment.
    Skip,
}

#[derive(Debug, Clone)]
pub struct ShortEntry {
    pub deleted: bool,
    /// Decoded 8.3 name. For deleted entries the first character was
    /// destroyed by the 0xE5 marker and shows as '_'.
    pub name: String,
    pub is_dir: bool,
    pub first_cluster: u32,
    pub size: u32,
    pub created: u64,
    pub modified: u64,
    /// "." or ".." self/parent links.
    pub is_dot: bool,
}

/// Parse one 32-byte raw entry.
pub fn parse_dir_entry(e: &[u8]) -> DirEntry {
    if e.len() < 32 {
        return DirEntry::Skip;
    }
    let first = e[0];
    if first == 0x00 {
        return DirEntry::End;
    }
    let attr = e[11];
    if attr == ATTR_LFN {
        // LFN layout: seq@0, name1 u16[5]@1, attr@11, type@12, cksum@13,
        // name2 u16[6]@14, cluster(0)@26, name3 u16[2]@28.
        let mut part = [0u16; 13];
        for (i, off) in (1..11).step_by(2).enumerate() {
            part[i] = u16::from_le_bytes([e[off], e[off + 1]]);
        }
        for (i, off) in (14..26).step_by(2).enumerate() {
            part[5 + i] = u16::from_le_bytes([e[off], e[off + 1]]);
        }
        for (i, off) in (28..32).step_by(2).enumerate() {
            part[11 + i] = u16::from_le_bytes([e[off], e[off + 1]]);
        }
        return DirEntry::Lfn { part };
    }
    if attr & ATTR_VOLUME_ID != 0 {
        return DirEntry::Skip;
    }
    let deleted = first == 0xE5;

    // 8.3 name: bytes 0-7 base (space padded), 8-10 extension. 0x05 is an
    // escape for a real leading 0xE5. NT flags@12: bit3 = base lowercase,
    // bit4 = extension lowercase.
    let nt = e[12];
    let decode = |bytes: &[u8], lower: bool| -> String {
        let mut s = String::new();
        for &b in bytes {
            let c = match b {
                0x05 => 0xE5u8 as char,
                0x20..=0x7E => b as char,
                _ => '_', // OEM codepage char we can't map safely
            };
            s.push(if lower { c.to_ascii_lowercase() } else { c });
        }
        s.trim_end_matches([' ', '_']).trim_end().to_string()
    };
    let mut base = decode(&e[0..8], nt & 0x08 != 0);
    let ext = decode(&e[8..11], nt & 0x10 != 0);
    if deleted {
        // First character was overwritten by the delete marker.
        base = format!("_{}", base.get(1..).unwrap_or(""));
    }
    let is_dot = base == "." || base == "..";
    let name = if ext.is_empty() { base } else { format!("{base}.{ext}") };
    if name.is_empty() {
        return DirEntry::Skip;
    }

    let hi = u16::from_le_bytes([e[20], e[21]]) as u32;
    let lo = u16::from_le_bytes([e[26], e[27]]) as u32;
    DirEntry::Short(ShortEntry {
        deleted,
        name,
        is_dir: attr & ATTR_DIRECTORY != 0,
        first_cluster: (hi << 16) | lo,
        size: u32::from_le_bytes([e[28], e[29], e[30], e[31]]),
        created: dos_to_filetime(
            u16::from_le_bytes([e[16], e[17]]),
            u16::from_le_bytes([e[14], e[15]]),
        ),
        modified: dos_to_filetime(
            u16::from_le_bytes([e[24], e[25]]),
            u16::from_le_bytes([e[22], e[23]]),
        ),
        is_dot,
    })
}

/// Assemble a long name from LFN parts in PHYSICAL (on-disk) order, i.e.
/// last part first. Returns None if there were no parts.
pub fn assemble_lfn(parts: &[[u16; 13]]) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let mut units: Vec<u16> = Vec::with_capacity(parts.len() * 13);
    for part in parts.iter().rev() {
        units.extend_from_slice(part);
    }
    // Name ends at the first 0x0000; 0xFFFF is padding.
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    units.truncate(end);
    if units.is_empty() || units.len() > 255 {
        return None;
    }
    let name = String::from_utf16_lossy(&units);
    let cleaned: String = name.chars().filter(|c| (*c as u32) >= 0x20).collect();
    if cleaned.is_empty() { None } else { Some(cleaned) }
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Build a short 8.3 entry.
    pub fn short_entry(
        name83: &[u8; 11],
        attr: u8,
        first_cluster: u32,
        size: u32,
        deleted: bool,
    ) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0..11].copy_from_slice(name83);
        if deleted {
            e[0] = 0xE5;
        }
        e[11] = attr;
        e[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
        e[26..28].copy_from_slice(&(first_cluster as u16).to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        // Modified: 2024-05-06 12:00:00
        let date = ((2024u16 - 1980) << 9 | 5 << 5 | 6).to_le_bytes();
        let time = (12u16 << 11).to_le_bytes();
        e[22..24].copy_from_slice(&time);
        e[24..26].copy_from_slice(&date);
        e
    }

    /// Build the LFN entries for `name` (physical order: last part first).
    pub fn lfn_entries(name: &str, deleted: bool) -> Vec<[u8; 32]> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let nparts = units.len().div_ceil(13);
        let mut out = Vec::new();
        for i in (0..nparts).rev() {
            let mut e = [0u8; 32];
            e[0] = (i + 1) as u8 | if i + 1 == nparts { 0x40 } else { 0 };
            if deleted {
                e[0] = 0xE5;
            }
            e[11] = 0x0F;
            let mut part = [0xFFFFu16; 13];
            for (j, slot) in part.iter_mut().enumerate() {
                let idx = i * 13 + j;
                match idx.cmp(&units.len()) {
                    std::cmp::Ordering::Less => *slot = units[idx],
                    std::cmp::Ordering::Equal => *slot = 0,
                    std::cmp::Ordering::Greater => {}
                }
            }
            for (j, u) in part[..5].iter().enumerate() {
                e[1 + j * 2..3 + j * 2].copy_from_slice(&u.to_le_bytes());
            }
            for (j, u) in part[5..11].iter().enumerate() {
                e[14 + j * 2..16 + j * 2].copy_from_slice(&u.to_le_bytes());
            }
            for (j, u) in part[11..13].iter().enumerate() {
                e[28 + j * 2..30 + j * 2].copy_from_slice(&u.to_le_bytes());
            }
            out.push(e);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{lfn_entries, short_entry};
    use super::*;

    #[test]
    fn short_entry_decodes() {
        let e = short_entry(b"README  TXT", 0x20, 0x12345, 1000, false);
        let DirEntry::Short(s) = parse_dir_entry(&e) else { panic!("short") };
        assert_eq!(s.name, "README.TXT");
        assert_eq!(s.first_cluster, 0x12345);
        assert_eq!(s.size, 1000);
        assert!(!s.deleted);
        assert!(s.modified > 0);
    }

    #[test]
    fn deleted_entry_marks_lost_first_char() {
        let e = short_entry(b"PHOTO   JPG", 0x20, 50, 123, true);
        let DirEntry::Short(s) = parse_dir_entry(&e) else { panic!("short") };
        assert!(s.deleted);
        assert_eq!(s.name, "_HOTO.JPG");
    }

    #[test]
    fn lfn_roundtrip_including_deleted() {
        for deleted in [false, true] {
            let entries = lfn_entries("Vacation Photo 2024 ümlaut.jpeg", deleted);
            let mut parts = Vec::new();
            for e in &entries {
                let DirEntry::Lfn { part } = parse_dir_entry(e) else { panic!("lfn") };
                parts.push(part);
            }
            // Physical order (last part first) assembles correctly either way:
            // deletion only touches the sequence byte we don't rely on.
            assert_eq!(assemble_lfn(&parts).as_deref(), Some("Vacation Photo 2024 ümlaut.jpeg"));
        }
    }

    #[test]
    fn hostile_entries_skipped() {
        assert!(matches!(parse_dir_entry(&[0u8; 32]), DirEntry::End));
        assert!(matches!(parse_dir_entry(&[0u8; 10]), DirEntry::Skip));
        let mut vol = [0x41u8; 32];
        vol[11] = 0x08; // volume label
        assert!(matches!(parse_dir_entry(&vol), DirEntry::Skip));
        assert_eq!(assemble_lfn(&[]), None);
        // All-padding LFN -> empty name -> None.
        assert_eq!(assemble_lfn(&[[0u16; 13]]), None);
    }
}
