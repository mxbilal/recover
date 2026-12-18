//! Scan a block source: find the partition layout and identify filesystems.

use std::collections::HashSet;
use std::io;

use recover_device::BlockSource;
use serde::Serialize;

use crate::detect::{detect_fs, fat32_label, FsType};
use crate::part::{
    is_protective_mbr, parse_gpt_entries, parse_gpt_header, parse_mbr_entries, GptHeader,
    GPT_MAX_ENTRIES, GPT_MAX_ENTRY_SIZE,
};

/// Fuel limit for EBR (logical partition) chains.
const MAX_EBRS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TableType {
    Gpt,
    Mbr,
    /// Volume starts at sector 0 with no partition table (USB sticks and SD
    /// cards are often formatted this way).
    Superfloppy,
    None,
}

#[derive(Debug, Clone, Serialize)]
pub struct Volume {
    /// Display index ("partition 1", ...).
    pub index: u32,
    pub offset_bytes: u64,
    pub size_bytes: u64,
    pub fs: FsType,
    pub fs_name: &'static str,
    /// Partition-table type description (MBR type byte / GPT type GUID name).
    pub table_type: String,
    /// GPT partition name or FAT volume label, when cheaply available.
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub source_size: u64,
    pub table: TableType,
    pub volumes: Vec<Volume>,
    /// Human-readable oddities: clamped partitions, bad CRCs, etc.
    pub warnings: Vec<String>,
}

fn read_sector(src: &mut dyn BlockSource, lba: u64, sector: u64) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; sector.max(512) as usize];
    src.read_at(lba * sector, &mut buf)?;
    Ok(buf)
}

/// Identify the filesystem at `offset` (best effort: unreadable -> Unknown).
fn fs_at(src: &mut dyn BlockSource, offset: u64, warnings: &mut Vec<String>) -> (FsType, Option<String>) {
    let mut buf = vec![0u8; 512];
    if offset + 512 > src.size_bytes() {
        return (FsType::Unknown, None);
    }
    if let Err(e) = src.read_at(offset, &mut buf) {
        warnings.push(format!("could not read boot sector at 0x{offset:X}: {e}"));
        return (FsType::Unknown, None);
    }
    (detect_fs(&buf), fat32_label(&buf))
}

/// Clamp a partition to the source and warn when it sticks out (truncated or
/// partial images are everyday inputs for a recovery tool).
fn clamp(offset: u64, size: u64, total: u64, what: &str, warnings: &mut Vec<String>) -> Option<(u64, u64)> {
    if offset >= total {
        warnings.push(format!("{what} starts past the end of the source; ignored"));
        return None;
    }
    if offset.saturating_add(size) > total {
        warnings.push(format!(
            "{what} extends past the end of the source (truncated image?); clamped"
        ));
        return Some((offset, total - offset));
    }
    Some((offset, size))
}

pub fn scan(src: &mut dyn BlockSource) -> io::Result<ScanReport> {
    let total = src.size_bytes();
    let sector = src.sector_size().max(512) as u64;
    let mut warnings = Vec::new();
    let mut volumes = Vec::new();

    if total < 512 {
        return Ok(ScanReport {
            source_size: total,
            table: TableType::None,
            volumes,
            warnings: vec!["source smaller than one sector".into()],
        });
    }

    let sector0 = read_sector(src, 0, sector)?;

    // 1. Superfloppy: a filesystem begins directly at sector 0.
    let fs0 = detect_fs(&sector0);
    if fs0 != FsType::Unknown {
        let label = fat32_label(&sector0);
        volumes.push(Volume {
            index: 1,
            offset_bytes: 0,
            size_bytes: total,
            fs: fs0,
            fs_name: fs0.as_str(),
            table_type: "whole device".into(),
            label,
        });
        return Ok(ScanReport {
            source_size: total,
            table: TableType::Superfloppy,
            volumes,
            warnings,
        });
    }

    // 2. MBR (possibly protective -> GPT).
    let Some(mbr_entries) = parse_mbr_entries(&sector0, 0) else {
        warnings.push(
            "no partition table or known filesystem found at sector 0 \
             (carving still works on such sources)"
                .into(),
        );
        return Ok(ScanReport {
            source_size: total,
            table: TableType::None,
            volumes,
            warnings,
        });
    };

    if is_protective_mbr(&mbr_entries) {
        // --- GPT, primary then backup header ---
        let hdr = match read_sector(src, 1, sector).ok().as_deref().and_then(parse_gpt_header) {
            Some(h) if h.crc_ok => Some(h),
            primary => {
                if primary.is_some() {
                    warnings.push("primary GPT header CRC bad; trying backup".into());
                } else {
                    warnings.push("primary GPT header unreadable; trying backup".into());
                }
                let backup_lba = total / sector - 1;
                match read_sector(src, backup_lba, sector).ok().as_deref().and_then(parse_gpt_header)
                {
                    Some(b) if b.crc_ok => Some(b),
                    _ => {
                        // Last resort: use the primary even with a bad CRC.
                        warnings.push("backup GPT header also bad".into());
                        primary
                    }
                }
            }
        };

        let Some(hdr) = hdr else {
            warnings.push("protective MBR present but no usable GPT header".into());
            return Ok(ScanReport {
                source_size: total,
                table: TableType::Gpt,
                volumes,
                warnings,
            });
        };

        let entries = load_gpt_entries(src, &hdr, sector, &mut warnings)?;
        let mut idx = 1u32;
        for e in entries {
            let Some((off, size)) = clamp(
                e.first_lba * sector,
                e.sectors() * sector,
                total,
                &format!("GPT partition {}", e.index + 1),
                &mut warnings,
            ) else {
                continue;
            };
            let (fs, label) = fs_at(src, off, &mut warnings);
            volumes.push(Volume {
                index: idx,
                offset_bytes: off,
                size_bytes: size,
                fs,
                fs_name: fs.as_str(),
                table_type: e.type_name().to_string(),
                label: if e.name.is_empty() { label } else { Some(e.name.clone()) },
            });
            idx += 1;
        }
        return Ok(ScanReport {
            source_size: total,
            table: TableType::Gpt,
            volumes,
            warnings,
        });
    }

    // --- plain MBR, with EBR chains for extended partitions ---
    let mut idx = 1u32;
    let mut logical_queue: Vec<u64> = Vec::new(); // extended partition starts
    for e in &mbr_entries {
        if e.is_extended() {
            logical_queue.push(e.start_lba);
            continue;
        }
        let Some((off, size)) = clamp(
            e.start_lba * sector,
            e.sectors * sector,
            total,
            &format!("MBR partition {}", e.index + 1),
            &mut warnings,
        ) else {
            continue;
        };
        let (fs, label) = fs_at(src, off, &mut warnings);
        volumes.push(Volume {
            index: idx,
            offset_bytes: off,
            size_bytes: size,
            fs,
            fs_name: fs.as_str(),
            table_type: e.type_name().to_string(),
            label,
        });
        idx += 1;
    }

    // Walk each extended partition's EBR chain (fuel + cycle guarded).
    for ext_start in logical_queue {
        let mut seen: HashSet<u64> = HashSet::new();
        let mut ebr_lba = ext_start;
        for _ in 0..MAX_EBRS {
            if !seen.insert(ebr_lba) {
                warnings.push("EBR chain loops; stopped".into());
                break;
            }
            if ebr_lba * sector >= total {
                warnings.push("EBR past end of source; stopped".into());
                break;
            }
            let Ok(ebr) = read_sector(src, ebr_lba, sector) else {
                warnings.push(format!("EBR at LBA {ebr_lba} unreadable; stopped"));
                break;
            };
            let Some(entries) = parse_mbr_entries(&ebr, 0) else {
                warnings.push(format!("EBR at LBA {ebr_lba} invalid; stopped"));
                break;
            };
            // Slot 0: the logical partition, relative to THIS EBR.
            if let Some(part) = entries.iter().find(|e| !e.is_extended()) {
                let abs = ebr_lba.saturating_add(part.start_lba);
                if let Some((off, size)) = clamp(
                    abs * sector,
                    part.sectors * sector,
                    total,
                    &format!("logical partition {idx}"),
                    &mut warnings,
                ) {
                    let (fs, label) = fs_at(src, off, &mut warnings);
                    volumes.push(Volume {
                        index: idx,
                        offset_bytes: off,
                        size_bytes: size,
                        fs,
                        fs_name: fs.as_str(),
                        table_type: part.type_name().to_string(),
                        label,
                    });
                    idx += 1;
                }
            }
            // Slot 1: next EBR, relative to the EXTENDED PARTITION start.
            match entries.iter().find(|e| e.is_extended()) {
                Some(next) => ebr_lba = ext_start.saturating_add(next.start_lba),
                None => break,
            }
        }
    }

    Ok(ScanReport {
        source_size: total,
        table: TableType::Mbr,
        volumes,
        warnings,
    })
}

fn load_gpt_entries(
    src: &mut dyn BlockSource,
    hdr: &GptHeader,
    sector: u64,
    warnings: &mut Vec<String>,
) -> io::Result<Vec<crate::part::GptEntry>> {
    // Caps make this at most GPT_MAX_ENTRIES * GPT_MAX_ENTRY_SIZE = 4 MiB,
    // and parse_gpt_header already enforced them.
    let bytes = (hdr.num_entries as usize * hdr.entry_size as usize)
        .min(GPT_MAX_ENTRIES as usize * GPT_MAX_ENTRY_SIZE as usize);
    // Round up to whole sectors for aligned sources.
    let span = bytes.div_ceil(sector as usize) * sector as usize;
    let mut buf = vec![0u8; span];
    let off = hdr.entries_lba * sector;
    if off + span as u64 > src.size_bytes() {
        warnings.push("GPT entry array past end of source".into());
        return Ok(Vec::new());
    }
    src.read_at(off, &mut buf)?;
    let (entries, crc_ok) = parse_gpt_entries(&buf[..bytes], hdr);
    if !crc_ok {
        warnings.push("GPT entry array CRC mismatch; entries may be stale or damaged".into());
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::testutil::{exfat_boot, fat32_boot, ntfs_boot};
    use crate::part::testutil::{gpt, mbr};

    /// In-memory BlockSource.
    struct Mem(Vec<u8>);
    impl BlockSource for Mem {
        fn size_bytes(&self) -> u64 {
            self.0.len() as u64
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let o = offset as usize;
            if o + buf.len() > self.0.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
            buf.copy_from_slice(&self.0[o..o + buf.len()]);
            Ok(())
        }
    }

    fn disk(sectors: usize) -> Vec<u8> {
        vec![0u8; sectors * 512]
    }

    fn put(disk: &mut [u8], lba: usize, data: &[u8]) {
        disk[lba * 512..lba * 512 + data.len()].copy_from_slice(data);
    }

    #[test]
    fn superfloppy_fat32() {
        let mut d = disk(100);
        put(&mut d, 0, &fat32_boot(b"MY USB     "));
        let r = scan(&mut Mem(d)).unwrap();
        assert_eq!(r.table, TableType::Superfloppy);
        assert_eq!(r.volumes.len(), 1);
        assert_eq!(r.volumes[0].fs, FsType::Fat32);
        assert_eq!(r.volumes[0].label.as_deref(), Some("MY USB"));
    }

    #[test]
    fn mbr_with_two_filesystems() {
        let mut d = disk(4000);
        put(&mut d, 0, &mbr(&[(0x0C, 100, 1000), (0x07, 2000, 1500)]));
        put(&mut d, 100, &fat32_boot(b"NO NAME    "));
        put(&mut d, 2000, &ntfs_boot());
        let r = scan(&mut Mem(d)).unwrap();
        assert_eq!(r.table, TableType::Mbr);
        assert_eq!(r.volumes.len(), 2);
        assert_eq!(r.volumes[0].fs, FsType::Fat32);
        assert_eq!(r.volumes[0].offset_bytes, 100 * 512);
        assert_eq!(r.volumes[1].fs, FsType::Ntfs);
    }

    #[test]
    fn mbr_partition_clamped_when_image_truncated() {
        let mut d = disk(1000);
        put(&mut d, 0, &mbr(&[(0x07, 100, 100000)])); // sticks way out
        put(&mut d, 100, &ntfs_boot());
        let r = scan(&mut Mem(d)).unwrap();
        assert_eq!(r.volumes.len(), 1);
        assert_eq!(r.volumes[0].size_bytes, (1000 - 100) * 512);
        assert!(!r.warnings.is_empty());
    }

    #[test]
    fn gpt_disk() {
        let mut d = disk(1000);
        put(&mut d, 0, &mbr(&[(0xEE, 1, 999)]));
        let (hdr, arr) = gpt(&[(
            0xEBD0A0A2_B9E5_4433_87C0_68B6B72699C7u128,
            128,
            900,
            "Data",
        )]);
        put(&mut d, 1, &hdr);
        put(&mut d, 2, &arr);
        put(&mut d, 128, &exfat_boot());
        let r = scan(&mut Mem(d)).unwrap();
        assert_eq!(r.table, TableType::Gpt);
        assert_eq!(r.volumes.len(), 1);
        assert_eq!(r.volumes[0].fs, FsType::ExFat);
        assert_eq!(r.volumes[0].table_type, "Basic data");
        assert_eq!(r.volumes[0].label.as_deref(), Some("Data"));
    }

    #[test]
    fn gpt_bad_primary_uses_backup() {
        let mut d = disk(1000);
        put(&mut d, 0, &mbr(&[(0xEE, 1, 999)]));
        let (hdr, arr) = gpt(&[(
            0xEBD0A0A2_B9E5_4433_87C0_68B6B72699C7u128,
            128,
            900,
            "Data",
        )]);
        // Corrupt primary header; put good copy at the last LBA (999).
        let mut bad = hdr.clone();
        bad[50] ^= 0xFF;
        put(&mut d, 1, &bad);
        put(&mut d, 999, &hdr);
        put(&mut d, 2, &arr);
        put(&mut d, 128, &exfat_boot());
        let r = scan(&mut Mem(d)).unwrap();
        assert_eq!(r.volumes.len(), 1, "recovered via backup header");
        assert!(r.warnings.iter().any(|w| w.contains("backup")));
    }

    #[test]
    fn extended_partition_chain() {
        let mut d = disk(5000);
        // Primary FAT32 + extended at 1000 holding two logical partitions.
        put(&mut d, 0, &mbr(&[(0x0C, 100, 500), (0x0F, 1000, 3000)]));
        put(&mut d, 100, &fat32_boot(b"NO NAME    "));
        // EBR 1 at LBA 1000: logical at +10 (abs 1010), next EBR at +1000 (abs 2000).
        put(&mut d, 1000, &mbr(&[(0x07, 10, 500), (0x05, 1000, 1000)]));
        put(&mut d, 1010, &ntfs_boot());
        // EBR 2 at LBA 2000: logical at +10 (abs 2010), end of chain.
        put(&mut d, 2000, &mbr(&[(0x0C, 10, 500)]));
        put(&mut d, 2010, &fat32_boot(b"LOGICAL2   "));
        let r = scan(&mut Mem(d)).unwrap();
        assert_eq!(r.volumes.len(), 3);
        assert_eq!(r.volumes[1].fs, FsType::Ntfs);
        assert_eq!(r.volumes[1].offset_bytes, 1010 * 512);
        assert_eq!(r.volumes[2].label.as_deref(), Some("LOGICAL2"));
    }

    #[test]
    fn ebr_cycle_is_stopped() {
        let mut d = disk(5000);
        put(&mut d, 0, &mbr(&[(0x0F, 1000, 3000)]));
        // EBR points back to itself.
        put(&mut d, 1000, &mbr(&[(0x07, 10, 100), (0x05, 0, 1000)]));
        put(&mut d, 1010, &ntfs_boot());
        let r = scan(&mut Mem(d)).unwrap();
        assert_eq!(r.volumes.len(), 1); // got the logical partition once
        assert!(r.warnings.iter().any(|w| w.contains("loops")));
    }

    #[test]
    fn empty_source_and_garbage() {
        let r = scan(&mut Mem(vec![0u8; 100])).unwrap();
        assert_eq!(r.table, TableType::None);
        let r2 = scan(&mut Mem(disk(100))).unwrap();
        assert_eq!(r2.table, TableType::None);
        assert!(r2.volumes.is_empty());
    }
}
