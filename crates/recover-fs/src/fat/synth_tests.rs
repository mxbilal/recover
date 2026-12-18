//! A synthetic FAT32 volume built byte-by-byte, then recovered from.
//! Exercises: BPB -> FAT chains -> LFN assembly -> deleted entries ->
//! contiguity heuristic -> FAT-based overwrite confidence -> extraction.

use std::io;

use recover_device::BlockSource;

use super::dir::testutil::{lfn_entries, short_entry};
use super::volume::FatVolume;
use crate::entry::{Confidence, Volume};

// Geometry: 512 B sectors, 1 sector/cluster, 1 reserved, 1 FAT of 32
// sectors (4096 entries), 4096 sectors total -> clusters 2..4065.
const SECTORS: u64 = 4096;
const CS: usize = 512;
const FAT_START: usize = 512; // byte offset (reserved = 1 sector)
const DATA_START: usize = 33 * 512; // 1 reserved + 32 FAT sectors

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

fn boot_sector() -> [u8; 512] {
    let mut s = [0u8; 512];
    s[0] = 0xEB;
    s[1] = 0x58;
    s[2] = 0x90;
    s[11..13].copy_from_slice(&512u16.to_le_bytes());
    s[13] = 1; // sectors/cluster
    s[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved
    s[16] = 1; // one FAT
    s[32..36].copy_from_slice(&(SECTORS as u32).to_le_bytes());
    s[36..40].copy_from_slice(&32u32.to_le_bytes()); // FAT size in sectors
    s[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
    s[510] = 0x55;
    s[511] = 0xAA;
    s
}

fn build_volume() -> Vec<u8> {
    let mut disk = vec![0u8; (SECTORS * 512) as usize];
    disk[..512].copy_from_slice(&boot_sector());

    let set_fat = |disk: &mut Vec<u8>, cluster: u32, value: u32| {
        let o = FAT_START + cluster as usize * 4;
        disk[o..o + 4].copy_from_slice(&value.to_le_bytes());
    };
    let put_cluster = |disk: &mut Vec<u8>, cluster: u32, data: &[u8]| {
        let o = DATA_START + (cluster as usize - 2) * CS;
        disk[o..o + data.len()].copy_from_slice(data);
    };

    const EOC: u32 = 0x0FFF_FFFF;
    set_fat(&mut disk, 0, 0x0FFF_FFF8);
    set_fat(&mut disk, 1, EOC);
    // Root directory: clusters 2 -> 5 (fragmented on purpose).
    set_fat(&mut disk, 2, 5);
    set_fat(&mut disk, 5, EOC);
    // docs directory: cluster 3.
    set_fat(&mut disk, 3, EOC);
    // Active fragmented file span.txt: 10 -> 11.
    set_fat(&mut disk, 10, 11);
    set_fat(&mut disk, 11, EOC);
    // Deleted report.pdf assumed at 30..34; cluster 31 was reused.
    set_fat(&mut disk, 31, 0x0123);

    // Root cluster 2: volume label, DOCS dir, deleted "Vacation Photo.jpg".
    let mut root1 = Vec::new();
    let mut label = short_entry(b"MYUSB      ", 0x08, 0, 0, false);
    label[11] = 0x08;
    root1.extend_from_slice(&label);
    root1.extend_from_slice(&short_entry(b"DOCS       ", 0x10, 3, 0, false));
    for e in lfn_entries("Vacation Photo.jpg", true) {
        root1.extend_from_slice(&e);
    }
    root1.extend_from_slice(&short_entry(b"VACAT~1 JPG", 0x20, 20, 1000, true));
    // Fill the rest of the cluster with label (skipped) entries: a 0x00
    // entry would legitimately END the directory, and the directory must
    // continue into its second cluster (5) for this test.
    while root1.len() < CS {
        root1.extend_from_slice(&label);
    }
    put_cluster(&mut disk, 2, &root1);

    // Root continuation cluster 5: active span.txt (fragmented data).
    let mut root2 = Vec::new();
    root2.extend_from_slice(&short_entry(b"SPAN    TXT", 0x20, 10, 600, false));
    put_cluster(&mut disk, 5, &root2);

    // docs cluster 3: dot entries, deleted report.pdf, deleted dir old.
    let mut docs = Vec::new();
    docs.extend_from_slice(&short_entry(b".          ", 0x10, 3, 0, false));
    docs.extend_from_slice(&short_entry(b"..         ", 0x10, 2, 0, false));
    for e in lfn_entries("report.pdf", true) {
        docs.extend_from_slice(&e);
    }
    docs.extend_from_slice(&short_entry(b"REPORT  PDF", 0x20, 30, 2048, true));
    for e in lfn_entries("old", true) {
        docs.extend_from_slice(&e);
    }
    docs.extend_from_slice(&short_entry(b"OLD        ", 0x10, 40, 0, true));
    put_cluster(&mut disk, 3, &docs);

    // Deleted dir old (cluster 40): one deleted file secret.txt.
    let mut old = Vec::new();
    for e in lfn_entries("secret.txt", true) {
        old.extend_from_slice(&e);
    }
    old.extend_from_slice(&short_entry(b"SECRET  TXT", 0x20, 50, 11, true));
    put_cluster(&mut disk, 40, &old);

    // File data.
    put_cluster(&mut disk, 10, &[b'A'; 512]);
    put_cluster(&mut disk, 11, &[b'B'; 512]);
    put_cluster(&mut disk, 20, &{
        let mut d = [0u8; 512];
        d[..4].copy_from_slice(b"\xFF\xD8\xFF\xE0"); // JPEG magic
        d
    });
    put_cluster(&mut disk, 50, b"hello world");
    disk
}

#[test]
fn lists_deleted_files_with_lfn_names_paths_and_confidence() {
    let mut mem = Mem(build_volume());
    let mut vol = FatVolume::open(&mut mem, 0).expect("opens");
    let files = vol.list_files(&mut |_, _| {}).expect("lists");
    let by_name = |n: &str| {
        files
            .iter()
            .find(|f| f.name == n)
            .unwrap_or_else(|| panic!("{n} in {:?}", files.iter().map(|f| &f.name).collect::<Vec<_>>()))
    };

    let docs = by_name("DOCS");
    assert!(docs.is_dir && !docs.deleted);

    let span = by_name("SPAN.TXT");
    assert!(!span.deleted);
    assert_eq!(span.size, 600);

    let vac = by_name("Vacation Photo.jpg");
    assert!(vac.deleted);
    assert_eq!(vac.path, "Vacation Photo.jpg");
    assert_eq!(vac.confidence, Confidence::Good, "clusters still free");
    assert!(vac.modified > 0, "DOS timestamp decoded");

    let rep = by_name("report.pdf");
    assert!(rep.deleted);
    assert_eq!(rep.path, "DOCS/report.pdf");
    assert_eq!(rep.confidence, Confidence::PartlyOverwritten);
    assert_eq!(rep.overwritten_pct, 25, "1 of 4 clusters reused");

    // File inside a DELETED directory, found via the contiguity heuristic.
    let secret = by_name("secret.txt");
    assert!(secret.deleted);
    assert_eq!(secret.path, "DOCS/old/secret.txt");
}

#[test]
fn extracts_active_fragmented_and_deleted_contiguous() {
    let mut mem = Mem(build_volume());
    let mut vol = FatVolume::open(&mut mem, 0).expect("opens");
    let files = vol.list_files(&mut |_, _| {}).expect("lists");
    let id = |n: &str| files.iter().find(|f| f.name == n).expect(n).id;

    // Active file: FAT chain followed across fragmentation.
    let mut out = Vec::new();
    let n = vol.extract_to(id("SPAN.TXT"), &mut out).expect("active extract");
    assert_eq!(n, 600);
    assert!(out[..512].iter().all(|&b| b == b'A'));
    assert!(out[512..600].iter().all(|&b| b == b'B'));

    // Deleted file: contiguous read, exact size, correct magic.
    let mut jpg = Vec::new();
    vol.extract_to(id("Vacation Photo.jpg"), &mut jpg).expect("deleted extract");
    assert_eq!(jpg.len(), 1000);
    assert_eq!(&jpg[..4], b"\xFF\xD8\xFF\xE0");

    let mut secret = Vec::new();
    vol.extract_to(id("secret.txt"), &mut secret).expect("nested deleted extract");
    assert_eq!(secret, b"hello world");
}

#[test]
fn hostile_volumes_do_not_panic() {
    // Garbage source.
    let mut mem = Mem(vec![0u8; 1 << 20]);
    assert!(FatVolume::open(&mut mem, 0).is_err());

    // FAT chain loop: 10 -> 11 -> 10 must terminate.
    let mut disk = build_volume();
    let o = FAT_START + 11 * 4;
    disk[o..o + 4].copy_from_slice(&10u32.to_le_bytes());
    let mut mem = Mem(disk);
    let mut vol = FatVolume::open(&mut mem, 0).expect("opens");
    let files = vol.list_files(&mut |_, _| {}).expect("loop tolerated");
    let id = files.iter().find(|f| f.name == "SPAN.TXT").expect("listed").id;
    let mut out = Vec::new();
    // 600 bytes wanted but the looped chain yields 2 clusters; this must
    // finish (not spin) — content is whatever the loop produced.
    let _ = vol.extract_to(id, &mut out);
}
