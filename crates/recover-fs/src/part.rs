//! Partition table parsing: MBR (with extended/EBR chains) and GPT (with
//! CRC validation and backup-header fallback).
//!
//! Pure parsing lives here; sector *reading* (following EBR chains, loading
//! GPT entry arrays) is in `scan.rs`. Everything is bounds-checked and
//! fuel-limited: a crafted table cannot loop us or make us allocate big.

use serde::Serialize;

#[inline]
fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

#[inline]
fn u64_le(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

// ---------------------------------------------------------------- MBR ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MbrEntry {
    /// Slot 0-3 in the table (logical partitions number from 4 upward).
    pub index: u32,
    pub part_type: u8,
    /// In sectors, absolute from disk start.
    pub start_lba: u64,
    pub sectors: u64,
}

impl MbrEntry {
    pub fn is_extended(&self) -> bool {
        matches!(self.part_type, 0x05 | 0x0F | 0x85)
    }

    pub fn type_name(&self) -> &'static str {
        match self.part_type {
            0x01 | 0x04 | 0x06 | 0x0E => "FAT12/16",
            0x0B | 0x0C => "FAT32",
            0x05 | 0x0F | 0x85 => "extended",
            0x07 => "NTFS/exFAT", // also HPFS; the boot sector disambiguates
            0x82 => "Linux swap",
            0x83 => "Linux",
            0xEE => "GPT protective",
            0xEF => "EFI system",
            _ => "other",
        }
    }
}

/// Parse the 4 primary slots of an MBR/EBR sector. `base` is added to each
/// entry's start (0 for the MBR itself; EBR entries are relative).
/// Returns None if the sector lacks the 55AA signature.
pub fn parse_mbr_entries(sector: &[u8], base: u64) -> Option<Vec<MbrEntry>> {
    if sector.len() < 512 || sector[510] != 0x55 || sector[511] != 0xAA {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..4u32 {
        let off = 446 + i as usize * 16;
        let part_type = sector[off + 4];
        let start = u32_le(sector, off + 8)? as u64;
        let sectors = u32_le(sector, off + 12)? as u64;
        if part_type == 0 || sectors == 0 {
            continue;
        }
        out.push(MbrEntry {
            index: i,
            part_type,
            start_lba: base.saturating_add(start),
            sectors,
        });
    }
    Some(out)
}

/// True when this MBR is a GPT protective MBR (single 0xEE entry).
pub fn is_protective_mbr(entries: &[MbrEntry]) -> bool {
    entries.iter().any(|e| e.part_type == 0xEE)
}

// ---------------------------------------------------------------- GPT ----

pub const GPT_SIG: &[u8; 8] = b"EFI PART";
/// Caps against crafted headers: entries and entry size.
pub const GPT_MAX_ENTRIES: u32 = 1024;
pub const GPT_MAX_ENTRY_SIZE: u32 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptHeader {
    pub current_lba: u64,
    pub backup_lba: u64,
    pub first_usable: u64,
    pub last_usable: u64,
    pub entries_lba: u64,
    pub num_entries: u32,
    pub entry_size: u32,
    pub entries_crc: u32,
    /// Header CRC verified OK.
    pub crc_ok: bool,
}

/// Parse and CRC-check a GPT header sector.
pub fn parse_gpt_header(sector: &[u8]) -> Option<GptHeader> {
    if sector.len() < 92 || &sector[0..8] != GPT_SIG {
        return None;
    }
    let header_size = u32_le(sector, 12)?;
    if !(92..=512).contains(&header_size) || sector.len() < header_size as usize {
        return None;
    }
    let stored_crc = u32_le(sector, 16)?;
    // CRC is over header_size bytes with the CRC field zeroed.
    let mut tmp = sector[..header_size as usize].to_vec();
    tmp[16..20].fill(0);
    let crc_ok = crc32fast::hash(&tmp) == stored_crc;

    let num_entries = u32_le(sector, 80)?;
    let entry_size = u32_le(sector, 84)?;
    if num_entries > GPT_MAX_ENTRIES || !(128..=GPT_MAX_ENTRY_SIZE).contains(&entry_size) {
        return None;
    }
    Some(GptHeader {
        current_lba: u64_le(sector, 24)?,
        backup_lba: u64_le(sector, 32)?,
        first_usable: u64_le(sector, 40)?,
        last_usable: u64_le(sector, 48)?,
        entries_lba: u64_le(sector, 72)?,
        num_entries,
        entry_size,
        entries_crc: u32_le(sector, 88)?,
        crc_ok,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GptEntry {
    pub index: u32,
    /// Type GUID in canonical text form, e.g. "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7".
    pub type_guid: String,
    pub first_lba: u64,
    pub last_lba: u64,
    /// UTF-16 partition name, lossily decoded, trimmed.
    pub name: String,
}

impl GptEntry {
    pub fn sectors(&self) -> u64 {
        self.last_lba.saturating_sub(self.first_lba) + 1
    }

    pub fn type_name(&self) -> &'static str {
        match self.type_guid.as_str() {
            "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Basic data",
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI system",
            "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "MS reserved",
            "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows RE",
            "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux",
            _ => "other",
        }
    }
}

/// GUIDs store the first three fields little-endian on disk.
fn format_guid(b: &[u8]) -> Option<String> {
    if b.len() < 16 {
        return None;
    }
    Some(format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32_le(b, 0)?,
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

/// Parse a GPT entry array (already read from disk). Verifies the entries
/// CRC from the header; a mismatch is reported as a warning by the caller,
/// not a parse failure (we still try to salvage entries — this is a recovery
/// tool).
pub fn parse_gpt_entries(data: &[u8], hdr: &GptHeader) -> (Vec<GptEntry>, bool) {
    let want = hdr.num_entries as usize * hdr.entry_size as usize;
    let data = &data[..want.min(data.len())];
    let crc_ok = crc32fast::hash(data) == hdr.entries_crc;

    let mut out = Vec::new();
    for i in 0..hdr.num_entries {
        let off = i as usize * hdr.entry_size as usize;
        let Some(e) = data.get(off..off + 128) else { break };
        if e[..16].iter().all(|&b| b == 0) {
            continue; // unused slot
        }
        let (Some(type_guid), Some(first), Some(last)) =
            (format_guid(&e[..16]), u64_le(e, 32), u64_le(e, 40))
        else {
            continue;
        };
        if last < first {
            continue; // nonsense range in a crafted/corrupt entry
        }
        let name_utf16: Vec<u16> = e[56..128]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        out.push(GptEntry {
            index: i,
            type_guid,
            first_lba: first,
            last_lba: last,
            name: String::from_utf16_lossy(&name_utf16).trim().to_string(),
        });
    }
    (out, crc_ok)
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Build an MBR sector with the given (type, start, sectors) slots.
    pub fn mbr(parts: &[(u8, u32, u32)]) -> Vec<u8> {
        let mut s = vec![0u8; 512];
        for (i, &(t, start, len)) in parts.iter().enumerate().take(4) {
            let off = 446 + i * 16;
            s[off + 4] = t;
            s[off + 8..off + 12].copy_from_slice(&start.to_le_bytes());
            s[off + 12..off + 16].copy_from_slice(&len.to_le_bytes());
        }
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }

    /// Build a GPT header sector + matching entry array.
    pub fn gpt(entries: &[(u128, u64, u64, &str)]) -> (Vec<u8>, Vec<u8>) {
        let entry_size = 128usize;
        let num = entries.len().max(1);
        let mut arr = vec![0u8; num * entry_size];
        for (i, &(type_guid_be, first, last, name)) in entries.iter().enumerate() {
            let off = i * entry_size;
            // Store a GUID whose mixed-endian decoding we can predict: write
            // the first three fields LE from the BE u128's top bytes.
            let bytes = type_guid_be.to_be_bytes();
            arr[off..off + 4].copy_from_slice(&[bytes[3], bytes[2], bytes[1], bytes[0]]);
            arr[off + 4..off + 6].copy_from_slice(&[bytes[5], bytes[4]]);
            arr[off + 6..off + 8].copy_from_slice(&[bytes[7], bytes[6]]);
            arr[off + 8..off + 16].copy_from_slice(&bytes[8..16]);
            arr[off + 32..off + 40].copy_from_slice(&first.to_le_bytes());
            arr[off + 40..off + 48].copy_from_slice(&last.to_le_bytes());
            for (j, u) in name.encode_utf16().take(36).enumerate() {
                arr[off + 56 + j * 2..off + 58 + j * 2].copy_from_slice(&u.to_le_bytes());
            }
        }
        let mut hdr = vec![0u8; 512];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[8..12].copy_from_slice(&0x00010000u32.to_le_bytes()); // rev 1.0
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes()); // header size
        hdr[24..32].copy_from_slice(&1u64.to_le_bytes()); // current LBA
        hdr[32..40].copy_from_slice(&999u64.to_le_bytes()); // backup LBA
        hdr[40..48].copy_from_slice(&34u64.to_le_bytes()); // first usable
        hdr[48..56].copy_from_slice(&966u64.to_le_bytes()); // last usable
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // entries LBA
        hdr[80..84].copy_from_slice(&(num as u32).to_le_bytes());
        hdr[84..88].copy_from_slice(&(entry_size as u32).to_le_bytes());
        hdr[88..92].copy_from_slice(&crc32fast::hash(&arr).to_le_bytes());
        // header CRC last, over 92 bytes with field zeroed
        let crc = crc32fast::hash(&hdr[..92]);
        hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        (hdr, arr)
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    /// Microsoft basic data GUID as a big-endian u128 for the test builder.
    pub(crate) const BASIC_DATA: u128 = 0xEBD0A0A2_B9E5_4433_87C0_68B6B72699C7;

    #[test]
    fn mbr_basic() {
        let s = mbr(&[(0x0C, 2048, 1000000), (0x07, 1002048, 500000)]);
        let e = parse_mbr_entries(&s, 0).expect("valid MBR");
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].part_type, 0x0C);
        assert_eq!(e[0].start_lba, 2048);
        assert_eq!(e[1].type_name(), "NTFS/exFAT");
        assert!(!is_protective_mbr(&e));
    }

    #[test]
    fn mbr_no_signature_is_none() {
        let mut s = mbr(&[(0x0C, 2048, 1000)]);
        s[510] = 0;
        assert!(parse_mbr_entries(&s, 0).is_none());
    }

    #[test]
    fn mbr_protective_detected() {
        let s = mbr(&[(0xEE, 1, 0xFFFFFFFF)]);
        let e = parse_mbr_entries(&s, 0).expect("valid");
        assert!(is_protective_mbr(&e));
    }

    #[test]
    fn gpt_roundtrip() {
        let (hdr_s, arr) = gpt(&[(BASIC_DATA, 2048, 204800, "Basic data partition")]);
        let hdr = parse_gpt_header(&hdr_s).expect("header parses");
        assert!(hdr.crc_ok);
        let (entries, crc_ok) = parse_gpt_entries(&arr, &hdr);
        assert!(crc_ok);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].type_guid, "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7");
        assert_eq!(entries[0].type_name(), "Basic data");
        assert_eq!(entries[0].first_lba, 2048);
        assert_eq!(entries[0].name, "Basic data partition");
    }

    #[test]
    fn gpt_bad_header_crc_flagged_not_fatal() {
        let (mut hdr_s, _) = gpt(&[(BASIC_DATA, 2048, 4096, "x")]);
        hdr_s[40] ^= 0xFF; // corrupt a field after CRC was computed
        let hdr = parse_gpt_header(&hdr_s).expect("still parses");
        assert!(!hdr.crc_ok);
    }

    #[test]
    fn gpt_hostile_entry_counts_rejected() {
        let (mut hdr_s, _) = gpt(&[(BASIC_DATA, 2048, 4096, "x")]);
        hdr_s[80..84].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_gpt_header(&hdr_s).is_none());
    }

    #[test]
    fn gpt_reversed_range_skipped() {
        let (hdr_s, arr) = gpt(&[(BASIC_DATA, 5000, 100, "bad")]);
        let hdr = parse_gpt_header(&hdr_s).expect("parses");
        let (entries, _) = parse_gpt_entries(&arr, &hdr);
        assert!(entries.is_empty());
    }
}
