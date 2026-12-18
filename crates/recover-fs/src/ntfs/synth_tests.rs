//! A tiny synthetic NTFS volume built byte-by-byte, then recovered from.
//! This exercises the full chain: boot -> $MFT bootstrap -> fixups ->
//! attributes -> data runs -> paths -> $Bitmap confidence -> extraction.

use std::io;

use recover_device::BlockSource;

use super::boot::testutil::boot;
use super::record::apply_fixups;
use super::volume::NtfsVolume;
use crate::entry::Confidence;

// Volume geometry: 512 B sectors, 1 sector/cluster, 1024 B records.
const SECTORS: u64 = 4096;
const CLUSTER: u64 = 512;
const REC: usize = 1024;
const MFT_LCN: u64 = 100;
const MFT_CLUSTERS: u64 = 64; // 32 records
const BITMAP_LCN: u64 = 200;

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

// ---- attribute builders -------------------------------------------------

fn attr_header(attr_type: u32, non_resident: bool, body: &[u8]) -> Vec<u8> {
    let header_len = if non_resident { 64 } else { 24 };
    let mut len = header_len + body.len();
    len = len.div_ceil(8) * 8;
    let mut a = vec![0u8; len];
    a[0..4].copy_from_slice(&attr_type.to_le_bytes());
    a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    a[8] = non_resident as u8;
    a[header_len..header_len + body.len()].copy_from_slice(body);
    a
}

fn resident_attr(attr_type: u32, value: &[u8]) -> Vec<u8> {
    let mut a = attr_header(attr_type, false, value);
    a[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    a[20..22].copy_from_slice(&24u16.to_le_bytes()); // value offset
    a
}

fn nonresident_data(runlist: &[u8], clusters: u64, real_size: u64) -> Vec<u8> {
    let mut a = attr_header(0x80, true, runlist);
    a[16..24].copy_from_slice(&0u64.to_le_bytes()); // start VCN
    a[24..32].copy_from_slice(&(clusters - 1).to_le_bytes()); // end VCN
    a[32..34].copy_from_slice(&64u16.to_le_bytes()); // runs offset
    a[40..48].copy_from_slice(&(clusters * CLUSTER).to_le_bytes()); // alloc
    a[48..56].copy_from_slice(&real_size.to_le_bytes()); // real
    a[56..64].copy_from_slice(&real_size.to_le_bytes()); // initialized
    a
}

fn std_info(created: u64, modified: u64) -> Vec<u8> {
    let mut v = vec![0u8; 48];
    v[0..8].copy_from_slice(&created.to_le_bytes());
    v[8..16].copy_from_slice(&modified.to_le_bytes());
    resident_attr(0x10, &v)
}

fn file_name(parent: u64, parent_seq: u16, name: &str, namespace: u8, real_size: u64) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut v = vec![0u8; 66 + units.len() * 2];
    let parent_ref = parent | ((parent_seq as u64) << 48);
    v[0..8].copy_from_slice(&parent_ref.to_le_bytes());
    v[48..56].copy_from_slice(&real_size.to_le_bytes());
    v[64] = units.len() as u8;
    v[65] = namespace;
    for (i, u) in units.iter().enumerate() {
        v[66 + i * 2..68 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    resident_attr(0x30, &v)
}

// ---- record builder -----------------------------------------------------

/// Assemble a FILE record with proper fixups (USN 0xBEEF).
fn make_record(record_no: u64, seq: u16, in_use: bool, is_dir: bool, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut r = vec![0u8; REC];
    r[0..4].copy_from_slice(b"FILE");
    r[4..6].copy_from_slice(&0x30u16.to_le_bytes()); // USA offset
    r[6..8].copy_from_slice(&3u16.to_le_bytes()); // USA count (1 USN + 2)
    r[0x10..0x12].copy_from_slice(&seq.to_le_bytes());
    let mut flags = 0u16;
    if in_use {
        flags |= 0x01;
    }
    if is_dir {
        flags |= 0x02;
    }
    r[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    r[0x1C..0x20].copy_from_slice(&(REC as u32).to_le_bytes()); // alloc size
    r[0x2C..0x30].copy_from_slice(&(record_no as u32).to_le_bytes());

    let mut pos = 0x38; // after USA (0x30 + 6, aligned to 8)
    for a in attrs {
        r[pos..pos + a.len()].copy_from_slice(a);
        pos += a.len();
    }
    r[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    pos += 8;
    r[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes()); // attrs offset
    r[0x18..0x1C].copy_from_slice(&(pos as u32).to_le_bytes()); // used size

    // Fixups: stash the true last-2-bytes of each 512-byte stride in the
    // USA, then write the USN there (what NTFS does on write).
    let usn = 0xBEEFu16.to_le_bytes();
    r[0x30..0x32].copy_from_slice(&usn);
    for stride in 0..2 {
        let end = (stride + 1) * 512;
        let save = [r[end - 2], r[end - 1]];
        r[0x32 + stride * 2..0x34 + stride * 2].copy_from_slice(&save);
        r[end - 2] = usn[0];
        r[end - 1] = usn[1];
    }
    r
}

/// Build the whole volume. Returns (bytes, expectations...).
fn build_volume() -> Vec<u8> {
    let mut disk = vec![0u8; (SECTORS * 512) as usize];

    // Boot sector.
    let b = boot(SECTORS, MFT_LCN);
    disk[..512].copy_from_slice(&b);

    let put_cluster = |disk: &mut Vec<u8>, lcn: u64, data: &[u8]| {
        let o = (lcn * CLUSTER) as usize;
        disk[o..o + data.len()].copy_from_slice(data);
    };
    let put_record = |disk: &mut Vec<u8>, n: u64, rec: &[u8]| {
        let o = ((MFT_LCN + n * 2) * CLUSTER) as usize;
        disk[o..o + REC].copy_from_slice(rec);
    };

    // Record 0: $MFT itself. Its $DATA runs define where all records live:
    // 64 clusters at LCN 100 -> runlist: header 0x11, len 0x40, offset 0x64.
    let mft_data = nonresident_data(&[0x11, 0x40, 0x64, 0x00], MFT_CLUSTERS, MFT_CLUSTERS * CLUSTER);
    let r0 = make_record(0, 1, true, false, &[std_info(0, 0), file_name(5, 1, "$MFT", 3, 0), mft_data]);
    put_record(&mut disk, 0, &r0);

    // Record 5: root directory.
    let r5 = make_record(5, 5, true, true, &[std_info(0, 0), file_name(5, 5, ".", 3, 0)]);
    put_record(&mut disk, 5, &r5);

    // Record 6: $Bitmap — 1 cluster at LCN 200 (4096 bits = whole volume).
    // LCN 0xC8 has the top bit set, so it needs TWO offset bytes (deltas are
    // signed; a 1-byte 0xC8 would mean -56).
    let bitmap_data = nonresident_data(&[0x21, 0x01, 0xC8, 0x00, 0x00], 1, 512);
    let r6 = make_record(6, 1, true, false, &[std_info(0, 0), file_name(5, 5, "$Bitmap", 3, 0), bitmap_data]);
    put_record(&mut disk, 6, &r6);

    // Bitmap contents: mark boot/MFT/bitmap areas allocated, plus LCNs
    // 400-401 (half of gone.doc's clusters -> 50% overwritten).
    let mut bm = vec![0u8; 512];
    let mut mark = |lcn: u64| bm[(lcn / 8) as usize] |= 1 << (lcn % 8);
    for l in 0..2 {
        mark(l);
    }
    for l in MFT_LCN..MFT_LCN + MFT_CLUSTERS {
        mark(l);
    }
    mark(BITMAP_LCN);
    mark(400);
    mark(401);
    put_cluster(&mut disk, BITMAP_LCN, &bm);

    // Record 24: directory "docs" in root, in use.
    let r24 = make_record(24, 1, true, true, &[std_info(0, 0), file_name(5, 5, "docs", 3, 0)]);
    put_record(&mut disk, 24, &r24);

    // Record 25: active file docs/keep.txt, resident "hello world".
    let r25 = make_record(
        25,
        1,
        true,
        false,
        &[std_info(100, 200), file_name(24, 1, "keep.txt", 1, 11), resident_attr(0x80, b"hello world")],
    );
    put_record(&mut disk, 25, &r25);

    // Record 26: DELETED docs/secret.txt, resident "top secret data".
    let r26 = make_record(
        26,
        7,
        false,
        false,
        &[std_info(111, 222), file_name(24, 1, "secret.txt", 1, 15), resident_attr(0x80, b"top secret data")],
    );
    put_record(&mut disk, 26, &r26);

    // Record 27: DELETED big.bin in root: 4 clusters at LCN 300, then a
    // 2-cluster sparse run, then 2 clusters at LCN 310; real size 3900.
    // Runlist: 11 04 2C(=300=0x12C? no: one byte 0x2C is 44) ...
    // LCN 300 = 0x12C needs 2 offset bytes: header 0x21 len 0x04 off 2C 01.
    // Sparse: 0x01 0x02. Then LCN 310 = +10 from 300: header 0x11 02 0A.
    let runlist = [0x21, 0x04, 0x2C, 0x01, 0x01, 0x02, 0x11, 0x02, 0x0A, 0x00];
    let r27 = make_record(
        27,
        2,
        false,
        false,
        &[std_info(0, 0), file_name(5, 5, "big.bin", 1, 3900), nonresident_data(&runlist, 8, 3900)],
    );
    put_record(&mut disk, 27, &r27);
    // Pattern data for big.bin: clusters 300-303 = 'A'..'D', 310-311 = 'X','Y'.
    for (i, lcn) in (300u64..304).enumerate() {
        put_cluster(&mut disk, lcn, &[b'A' + i as u8; 512]);
    }
    put_cluster(&mut disk, 310, &[b'X'; 512]);
    put_cluster(&mut disk, 311, &[b'Y'; 512]);

    // Record 28: DELETED gone.doc, 4 clusters at LCN 400 (2 reallocated).
    let r28 = make_record(
        28,
        3,
        false,
        false,
        &[std_info(0, 0), file_name(5, 5, "gone.doc", 1, 2048), nonresident_data(&[0x21, 0x04, 0x90, 0x01, 0x00], 4, 2048)],
    );
    put_record(&mut disk, 28, &r28);

    // Record 29: DELETED orphan.txt with a nonexistent parent (999).
    let r29 = make_record(
        29,
        4,
        false,
        false,
        &[std_info(0, 0), file_name(999, 9, "orphan.txt", 1, 5), resident_attr(0x80, b"hello")],
    );
    put_record(&mut disk, 29, &r29);

    disk
}

#[test]
fn fixup_application_works_and_detects_torn_records() {
    let disk = build_volume();
    let o = (MFT_LCN * CLUSTER) as usize;
    let mut rec = disk[o..o + REC].to_vec();
    assert!(apply_fixups(&mut rec, 512), "valid fixups apply");
    // Torn record: sector tail doesn't match the USN.
    let mut torn = disk[o..o + REC].to_vec();
    torn[511] ^= 0xFF;
    assert!(!apply_fixups(&mut torn, 512));
}

#[test]
fn lists_deleted_files_with_names_paths_and_confidence() {
    let mut mem = Mem(build_volume());
    let mut vol = NtfsVolume::open(&mut mem, 0).expect("volume opens");
    let files = vol.list_files(&mut |_, _| {}).expect("lists");

    let by_name = |n: &str| files.iter().find(|f| f.name == n).unwrap_or_else(|| panic!("{n} found"));

    let keep = by_name("keep.txt");
    assert!(!keep.deleted);
    assert_eq!(keep.path, "docs/keep.txt");
    assert_eq!(keep.size, 11);

    let secret = by_name("secret.txt");
    assert!(secret.deleted);
    assert_eq!(secret.path, "docs/secret.txt");
    assert_eq!(secret.confidence, Confidence::Resident);
    assert_eq!(secret.created, 111);
    assert_eq!(secret.modified, 222);

    let big = by_name("big.bin");
    assert!(big.deleted);
    assert_eq!(big.path, "big.bin");
    assert_eq!(big.size, 3900);
    assert_eq!(big.confidence, Confidence::Good, "no cluster reallocated");

    let gone = by_name("gone.doc");
    assert_eq!(gone.confidence, Confidence::PartlyOverwritten);
    assert_eq!(gone.overwritten_pct, 50);

    let orphan = by_name("orphan.txt");
    assert!(orphan.path.starts_with("?/"), "broken parent chain is marked: {}", orphan.path);
}

#[test]
fn extracts_resident_and_nonresident_data_exactly() {
    let mut mem = Mem(build_volume());
    let mut vol = NtfsVolume::open(&mut mem, 0).expect("volume opens");

    let mut out = Vec::new();
    vol.extract_record(26, &mut out).expect("resident extract");
    assert_eq!(out, b"top secret data");

    let mut big = Vec::new();
    let n = vol.extract_record(27, &mut big).expect("non-resident extract");
    assert_eq!(n, 3900);
    assert_eq!(big.len(), 3900);
    // Clusters: A,B,C,D then 1024 zeros (sparse), then X, then 316 bytes of Y.
    assert!(big[..512].iter().all(|&b| b == b'A'));
    assert!(big[1536..2048].iter().all(|&b| b == b'D'));
    assert!(big[2048..3072].iter().all(|&b| b == 0), "sparse run reads as zeros");
    assert!(big[3072..3584].iter().all(|&b| b == b'X'));
    assert!(big[3584..3900].iter().all(|&b| b == b'Y'));
}

#[test]
fn volume_at_partition_offset() {
    // Same volume, shifted 1 MiB into the source (like a real partition).
    let vol_bytes = build_volume();
    let mut disk = vec![0u8; (1 << 20) + vol_bytes.len()];
    disk[(1 << 20)..].copy_from_slice(&vol_bytes);
    let mut mem = Mem(disk);
    let mut vol = NtfsVolume::open(&mut mem, 1 << 20).expect("opens at offset");
    let files = vol.list_files(&mut |_, _| {}).expect("lists");
    assert!(files.iter().any(|f| f.name == "secret.txt"));
}

#[test]
fn hostile_volume_does_not_panic() {
    // Garbage after a valid boot sector: $MFT record is junk.
    let mut disk = vec![0u8; (SECTORS * 512) as usize];
    disk[..512].copy_from_slice(&boot(SECTORS, MFT_LCN));
    let mut mem = Mem(disk);
    assert!(NtfsVolume::open(&mut mem, 0).is_err(), "corrupt $MFT refused cleanly");
}
