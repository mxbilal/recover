//! MFT FILE record parsing: fixup application, header, attributes.

use super::runs::{decode_runs, Run};

pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTR_FILE_NAME: u32 = 0x30;
pub const ATTR_DATA: u32 = 0x80;
const ATTR_END: u32 = 0xFFFF_FFFF;

/// Fuel: attributes in one record.
const MAX_ATTRS: usize = 64;

#[inline]
fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
#[inline]
fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
#[inline]
fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// Apply update-sequence fixups IN PLACE.
///
/// The record header names the Update Sequence Array: entry 0 is the Update
/// Sequence Number (USN); entries 1..count are the true last-two-bytes of
/// each sector-sized stride. On disk, every stride ends with the USN instead
/// (that's how NTFS detects torn writes). We verify and swap back. A
/// mismatch means the record is torn or fake -> parse failure.
pub fn apply_fixups(record: &mut [u8], sector_size: usize) -> bool {
    let Some(usa_off) = u16_at(record, 4).map(|v| v as usize) else { return false };
    let Some(usa_count) = u16_at(record, 6).map(|v| v as usize) else { return false };
    if usa_count < 2 || sector_size == 0 {
        return false;
    }
    let strides = usa_count - 1;
    if record.len() < strides * sector_size || usa_off + usa_count * 2 > record.len() {
        return false;
    }
    let usn = [record[usa_off], record[usa_off + 1]];
    for i in 0..strides {
        let end = (i + 1) * sector_size;
        if record[end - 2] != usn[0] || record[end - 1] != usn[1] {
            return false;
        }
        let fix = usa_off + 2 * (i + 1);
        record[end - 2] = record[fix];
        record[end - 1] = record[fix + 1];
    }
    true
}

/// FILETIME (100 ns ticks since 1601-01-01 UTC).
pub type FileTime = u64;

#[derive(Debug, Clone, Default)]
pub struct FileNameAttr {
    pub parent_record: u64,
    pub parent_seq: u16,
    pub name: String,
    /// 0 POSIX, 1 Win32, 2 DOS, 3 Win32+DOS. Prefer Win32 over DOS.
    pub namespace: u8,
    pub real_size: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedRecord {
    pub record_no: u64,
    pub sequence: u16,
    pub in_use: bool,
    pub is_dir: bool,
    pub std_created: FileTime,
    pub std_modified: FileTime,
    pub best_name: Option<FileNameAttr>,
    /// Unnamed $DATA: resident bytes...
    pub resident_data: Option<Vec<u8>>,
    /// ...or non-resident runs with the real (byte) size.
    pub data_runs: Vec<Run>,
    pub data_size: u64,
    /// Record has an $ATTRIBUTE_LIST (attributes live in extension records
    /// we don't follow yet) -> recovery may be partial.
    pub has_attr_list: bool,
    /// Named $DATA streams (ADS) seen.
    pub ads_count: u32,
    /// This is an extension record of another (base) record.
    pub is_extension: bool,
}

/// Parse one FILE record. Takes `&mut` because fixups are applied in place
/// (no per-record copy); on any corruption the record is rejected whole.
pub fn parse_record(
    record: &mut [u8],
    record_no: u64,
    sector_size: usize,
    total_clusters: u64,
) -> Option<ParsedRecord> {
    if record.get(0..4)? != b"FILE" {
        return None; // "BAAD" or garbage
    }
    if !apply_fixups(record, sector_size) {
        return None;
    }
    let record: &[u8] = record;

    let sequence = u16_at(record, 0x10)?;
    let attrs_off = u16_at(record, 0x14)? as usize;
    let flags = u16_at(record, 0x16)?;
    let used_size = u32_at(record, 0x18)? as usize;
    let base_ref = u64_at(record, 0x20)?;
    if attrs_off < 0x30 || attrs_off >= record.len() {
        return None;
    }
    let used = used_size.min(record.len());

    let mut out = ParsedRecord {
        record_no,
        sequence,
        in_use: flags & 0x01 != 0,
        is_dir: flags & 0x02 != 0,
        is_extension: (base_ref & 0xFFFF_FFFF_FFFF) != 0,
        ..Default::default()
    };

    let mut pos = attrs_off;
    for _ in 0..MAX_ATTRS {
        let attr_type = match u32_at(record, pos) {
            Some(t) => t,
            None => break,
        };
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = u32_at(record, pos + 4)? as usize;
        // Attribute length must advance and stay inside the used area —
        // otherwise a crafted record loops or walks off the end.
        if attr_len < 24 || attr_len % 8 != 0 || pos + attr_len > used {
            break;
        }
        let attr = &record[pos..pos + attr_len];
        let non_resident = attr[8] != 0;
        let name_len = attr[9] as usize; // attribute (stream) name, not filename

        match (attr_type, non_resident) {
            (ATTR_STANDARD_INFORMATION, false) => {
                if let Some(v) = resident_value(attr) {
                    out.std_created = u64_at(v, 0).unwrap_or(0);
                    out.std_modified = u64_at(v, 8).unwrap_or(0);
                }
            }
            (ATTR_ATTRIBUTE_LIST, _) => out.has_attr_list = true,
            (ATTR_FILE_NAME, false) => {
                if let Some(v) = resident_value(attr) {
                    if let Some(fna) = parse_file_name(v) {
                        // Prefer Win32 (1) / Win32+DOS (3) over DOS-only (2).
                        let better = match &out.best_name {
                            None => true,
                            Some(cur) => cur.namespace == 2 && fna.namespace != 2,
                        };
                        if better {
                            out.best_name = Some(fna);
                        }
                    }
                }
            }
            (ATTR_DATA, false) => {
                if name_len != 0 {
                    out.ads_count += 1;
                } else if let Some(v) = resident_value(attr) {
                    out.data_size = v.len() as u64;
                    out.resident_data = Some(v.to_vec()); // bounded by record size
                }
            }
            (ATTR_DATA, true) => {
                if name_len != 0 {
                    out.ads_count += 1;
                } else {
                    let runs_off = u16_at(attr, 32)? as usize;
                    let real_size = u64_at(attr, 48).unwrap_or(0);
                    if runs_off < attr.len() {
                        if let Some((runs, _)) = decode_runs(&attr[runs_off..], total_clusters) {
                            out.data_runs = runs;
                            out.data_size = real_size;
                        }
                    }
                }
            }
            _ => {}
        }
        pos += attr_len;
    }

    Some(out)
}

/// Resident attribute value slice (bounds-checked).
fn resident_value(attr: &[u8]) -> Option<&[u8]> {
    let len = u32_at(attr, 16)? as usize;
    let off = u16_at(attr, 20)? as usize;
    attr.get(off..off.checked_add(len)?)
}

/// $FILE_NAME value: parent ref @0, times @8..40, alloc @40, real @48,
/// flags @56, name_len @64, namespace @65, UTF-16 name @66.
fn parse_file_name(v: &[u8]) -> Option<FileNameAttr> {
    let parent = u64_at(v, 0)?;
    let name_len = *v.get(64)? as usize;
    let namespace = *v.get(65)?;
    let name_bytes = v.get(66..66 + name_len * 2)?;
    let units: Vec<u16> = name_bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let name = String::from_utf16_lossy(&units);
    if name.is_empty() {
        return None;
    }
    Some(FileNameAttr {
        parent_record: parent & 0xFFFF_FFFF_FFFF,
        parent_seq: (parent >> 48) as u16,
        name,
        namespace,
        real_size: u64_at(v, 48).unwrap_or(0),
    })
}
