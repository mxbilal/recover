//! A synthetic exFAT volume built byte-by-byte, then recovered from.
//! Exercises: boot -> entry sets (file/stream/name) -> deleted sets ->
//! allocation-bitmap confidence -> NoFatChain and FAT-chain extraction.

use std::io;

use recover_device::BlockSource;

use super::boot::testutil::boot;
use super::volume::ExfatVolume;
use crate::entry::{Confidence, Volume};

// Geometry from boot::testutil: 512 B sectors & clusters, FAT at sector 24,
// heap at sector 64, cluster_count 1000, root at cluster 4.
const FAT_START: usize = 24 * 512;
const HEAP_START: usize = 64 * 512;
const CS: usize = 512;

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

// ---- entry-set builders ---------------------------------------------------

/// File entry (0x85 active / 0x05 deleted).
fn file_entry(secondaries: u8, is_dir: bool, deleted: bool) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0] = if deleted { 0x05 } else { 0x85 };
    e[1] = secondaries;
    e[4..6].copy_from_slice(&(if is_dir { 0x10u16 } else { 0x20 }).to_le_bytes());
    // Timestamps: 2024-05-06 12:00:00 -> date high half, time low half.
    let date = ((2024u32 - 1980) << 9 | 5 << 5 | 6) << 16;
    let time = 12u32 << 11;
    e[8..12].copy_from_slice(&(date | time).to_le_bytes()); // created
    e[12..16].copy_from_slice(&(date | time).to_le_bytes()); // modified
    e
}

/// Stream extension (0xC0 active / 0x40 deleted).
fn stream_entry(no_fat_chain: bool, name_len: u8, first: u32, size: u64, deleted: bool) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0] = if deleted { 0x40 } else { 0xC0 };
    e[1] = 0x01 | if no_fat_chain { 0x02 } else { 0x00 };
    e[3] = name_len;
    e[8..16].copy_from_slice(&size.to_le_bytes()); // valid data length
    e[20..24].copy_from_slice(&first.to_le_bytes());
    e[24..32].copy_from_slice(&size.to_le_bytes()); // data length
    e
}

/// File-name entries (0xC1 active / 0x41 deleted), 15 UTF-16 units each.
fn name_entries(name: &str, deleted: bool) -> Vec<[u8; 32]> {
    let units: Vec<u16> = name.encode_utf16().collect();
    units
        .chunks(15)
        .map(|chunk| {
            let mut e = [0u8; 32];
            e[0] = if deleted { 0x41 } else { 0xC1 };
            for (i, u) in chunk.iter().enumerate() {
                e[2 + i * 2..4 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
            e
        })
        .collect()
}

fn file_set(name: &str, is_dir: bool, no_fat_chain: bool, first: u32, size: u64, deleted: bool) -> Vec<u8> {
    let names = name_entries(name, deleted);
    let mut out = Vec::new();
    out.extend_from_slice(&file_entry(1 + names.len() as u8, is_dir, deleted));
    out.extend_from_slice(&stream_entry(
        no_fat_chain,
        name.encode_utf16().count() as u8,
        first,
        size,
        deleted,
    ));
    for n in names {
        out.extend_from_slice(&n);
    }
    out
}

fn build_volume() -> Vec<u8> {
    // Heap: 1000 clusters of 512 B after sector 64.
    let mut disk = vec![0u8; HEAP_START + 1000 * CS];
    let b = boot(1000, 4);
    disk[..512].copy_from_slice(&b);

    let set_fat = |disk: &mut Vec<u8>, cluster: u32, value: u32| {
        let o = FAT_START + cluster as usize * 4;
        disk[o..o + 4].copy_from_slice(&value.to_le_bytes());
    };
    let put_cluster = |disk: &mut Vec<u8>, cluster: u32, data: &[u8]| {
        let o = HEAP_START + (cluster as usize - 2) * CS;
        disk[o..o + data.len()].copy_from_slice(data);
    };

    const EOC: u32 = 0xFFFF_FFFF;
    set_fat(&mut disk, 2, EOC); // bitmap
    set_fat(&mut disk, 4, EOC); // root (single cluster)
    set_fat(&mut disk, 10, 12); // frag.dat: 10 -> 12
    set_fat(&mut disk, 12, EOC);

    // Allocation bitmap (cluster 2): 1000 bits = 125 bytes. Bit 0 = cluster 2.
    let mut bm = [0u8; 125];
    let mut mark = |c: u32| bm[((c - 2) / 8) as usize] |= 1 << ((c - 2) % 8);
    for c in [2u32, 4, 5, 10, 12, 30] {
        mark(c); // 30 = one reused cluster of the deleted gone.bin
    }
    put_cluster(&mut disk, 2, &bm);

    // Root directory (cluster 4): bitmap entry + three sets.
    let mut root = Vec::new();
    let mut bitmap_entry = [0u8; 32];
    bitmap_entry[0] = 0x81;
    bitmap_entry[20..24].copy_from_slice(&2u32.to_le_bytes());
    bitmap_entry[24..32].copy_from_slice(&125u64.to_le_bytes());
    root.extend_from_slice(&bitmap_entry);
    root.extend_from_slice(&file_set("pics", true, true, 5, 512, false));
    root.extend_from_slice(&file_set("gone.bin", false, true, 29, 1400, true));
    root.extend_from_slice(&file_set("frag.dat", false, false, 10, 1024, false));
    put_cluster(&mut disk, 4, &root);

    // pics directory (cluster 5, NoFatChain): one deleted long-named photo.
    let pics = file_set("Holiday Photo 2024.jpg", false, true, 60, 700, true);
    put_cluster(&mut disk, 5, &pics);

    // Data: frag.dat at 10 and 12; photo at 60-61; gone.bin at 29-31.
    put_cluster(&mut disk, 10, &[b'X'; 512]);
    put_cluster(&mut disk, 12, &[b'Y'; 512]);
    let mut photo = [0u8; 512];
    photo[..4].copy_from_slice(b"\xFF\xD8\xFF\xE0");
    put_cluster(&mut disk, 60, &photo);
    put_cluster(&mut disk, 61, &[b'P'; 512]);
    disk
}

#[test]
fn lists_deleted_sets_with_full_names_and_bitmap_confidence() {
    let mut mem = Mem(build_volume());
    let mut vol = ExfatVolume::open(&mut mem, 0).expect("opens");
    let files = vol.list_files(&mut |_, _| {}).expect("lists");
    let by_name = |n: &str| {
        files
            .iter()
            .find(|f| f.name == n)
            .unwrap_or_else(|| panic!("{n} in {:?}", files.iter().map(|f| &f.name).collect::<Vec<_>>()))
    };

    let pics = by_name("pics");
    assert!(pics.is_dir && !pics.deleted);

    // exFAT keeps the WHOLE name on delete (no 0xE5 mutilation).
    let gone = by_name("gone.bin");
    assert!(gone.deleted);
    assert_eq!(gone.size, 1400);
    assert_eq!(gone.confidence, Confidence::PartlyOverwritten);
    assert_eq!(gone.overwritten_pct, 33, "1 of 3 clusters reused");
    assert!(gone.modified > 0);

    let photo = by_name("Holiday Photo 2024.jpg");
    assert!(photo.deleted);
    assert_eq!(photo.path, "pics/Holiday Photo 2024.jpg");
    assert_eq!(photo.confidence, Confidence::Good);

    let frag = by_name("frag.dat");
    assert!(!frag.deleted);
}

#[test]
fn extracts_nofatchain_deleted_and_chained_active() {
    let mut mem = Mem(build_volume());
    let mut vol = ExfatVolume::open(&mut mem, 0).expect("opens");
    let files = vol.list_files(&mut |_, _| {}).expect("lists");
    let id = |n: &str| files.iter().find(|f| f.name == n).expect(n).id;

    // Active fragmented file: FAT chain followed.
    let mut frag = Vec::new();
    let n = vol.extract_to(id("frag.dat"), &mut frag).expect("active");
    assert_eq!(n, 1024);
    assert!(frag[..512].iter().all(|&b| b == b'X'));
    assert!(frag[512..].iter().all(|&b| b == b'Y'));

    // Deleted contiguous file: exact size, right content.
    let mut photo = Vec::new();
    vol.extract_to(id("Holiday Photo 2024.jpg"), &mut photo).expect("deleted");
    assert_eq!(photo.len(), 700);
    assert_eq!(&photo[..4], b"\xFF\xD8\xFF\xE0");
    assert!(photo[512..700].iter().all(|&b| b == b'P'));
}

#[test]
fn hostile_volumes_do_not_panic() {
    let mut mem = Mem(vec![0u8; 1 << 20]);
    assert!(ExfatVolume::open(&mut mem, 0).is_err());

    // Truncated/dangling entry set (file entry claiming 5 secondaries that
    // never arrive) must be skipped, not looped on.
    let mut disk = build_volume();
    let o = HEAP_START + 2 * CS; // root cluster 4
    let dangling = file_entry(5, false, true);
    // Overwrite the final set in root with a dangling one.
    let root_len = 32 + 3 * 32 * 3; // bitmap + three 3-entry sets
    disk[o + root_len - 96..o + root_len - 64].copy_from_slice(&dangling);
    let mut mem = Mem(disk);
    let mut vol = ExfatVolume::open(&mut mem, 0).expect("opens");
    let files = vol.list_files(&mut |_, _| {}).expect("tolerates dangling set");
    assert!(files.iter().any(|f| f.name == "gone.bin"), "earlier sets still found");
}
