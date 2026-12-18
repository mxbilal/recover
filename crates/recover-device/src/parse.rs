//! Pure parsers for the byte buffers Windows IOCTLs return.
//!
//! Everything here operates on `&[u8]` with no OS calls, so these functions
//! are unit-testable on any platform and fuzzable. Buffers are treated as
//! hostile input: every access is bounds-checked and a parse failure returns
//! `None` instead of panicking.

use serde::Serialize;

#[inline]
fn u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    // try_into() cannot fail here (slice is exactly 4 bytes), but we avoid
    // unwrap() as a blanket rule for code paths touching device data.
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

#[inline]
fn i64_le(buf: &[u8], off: usize) -> Option<i64> {
    let b = buf.get(off..off + 8)?;
    Some(i64::from_le_bytes(b.try_into().ok()?))
}

/// STORAGE_BUS_TYPE, reduced to what the UI needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BusType {
    Scsi,
    Atapi,
    Ata,
    Firewire,
    Usb,
    Raid,
    Iscsi,
    Sas,
    Sata,
    Sd,
    Mmc,
    Virtual,
    FileBackedVirtual,
    StorageSpaces,
    Nvme,
    Ufs,
    Unknown,
}

impl BusType {
    /// Raw values per the STORAGE_BUS_TYPE enumeration (winioctl.h).
    pub fn from_raw(v: u32) -> Self {
        match v {
            1 => Self::Scsi,
            2 => Self::Atapi,
            3 => Self::Ata,
            4 => Self::Firewire,
            7 => Self::Usb,
            8 => Self::Raid,
            9 => Self::Iscsi,
            10 => Self::Sas,
            11 => Self::Sata,
            12 => Self::Sd,
            13 => Self::Mmc,
            14 => Self::Virtual,
            15 => Self::FileBackedVirtual,
            16 => Self::StorageSpaces,
            17 => Self::Nvme,
            19 => Self::Ufs,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scsi => "SCSI",
            Self::Atapi => "ATAPI",
            Self::Ata => "ATA",
            Self::Firewire => "FireWire",
            Self::Usb => "USB",
            Self::Raid => "RAID",
            Self::Iscsi => "iSCSI",
            Self::Sas => "SAS",
            Self::Sata => "SATA",
            Self::Sd => "SD",
            Self::Mmc => "MMC",
            Self::Virtual => "Virtual",
            Self::FileBackedVirtual => "VHD",
            Self::StorageSpaces => "Spaces",
            Self::Nvme => "NVMe",
            Self::Ufs => "UFS",
            Self::Unknown => "Unknown",
        }
    }

    /// External/removable-friendly judgement: USB and SD/MMC devices are
    /// treated as external regardless of the RemovableMedia flag, because
    /// many USB enclosures report RemovableMedia = FALSE.
    pub fn is_external_bus(self) -> bool {
        matches!(self, Self::Usb | Self::Sd | Self::Mmc | Self::Firewire)
    }
}

/// Parsed STORAGE_DEVICE_DESCRIPTOR (fixed header is 36 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceDescriptor {
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub revision: Option<String>,
    pub serial: Option<String>,
    pub bus_type: BusType,
    pub removable: bool,
}

/// Read the NUL-terminated ASCII string the descriptor points at.
/// Per the docs, offset 0 means "field absent"; strings are often
/// space-padded, so trim. A missing terminator or out-of-range offset
/// yields None (hostile-input rule).
fn cstr_at(buf: &[u8], off: u32) -> Option<String> {
    if off == 0 {
        return None;
    }
    let s = buf.get(off as usize..)?;
    let end = s.iter().position(|&b| b == 0)?;
    let t = String::from_utf8_lossy(&s[..end]).trim().to_string();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

/// Parse the output buffer of IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty).
///
/// Field offsets per winioctl.h STORAGE_DEVICE_DESCRIPTOR:
/// Version@0 Size@4 DeviceType@8 DeviceTypeModifier@9 RemovableMedia@10
/// CommandQueueing@11 VendorIdOffset@12 ProductIdOffset@16
/// ProductRevisionOffset@20 SerialNumberOffset@24 BusType@28 RawPropertiesLength@32
pub fn parse_device_descriptor(buf: &[u8]) -> Option<DeviceDescriptor> {
    if buf.len() < 36 {
        return None;
    }
    Some(DeviceDescriptor {
        vendor: cstr_at(buf, u32_le(buf, 12)?),
        product: cstr_at(buf, u32_le(buf, 16)?),
        revision: cstr_at(buf, u32_le(buf, 20)?),
        serial: cstr_at(buf, u32_le(buf, 24)?),
        bus_type: BusType::from_raw(u32_le(buf, 28)?),
        removable: buf[10] != 0,
    })
}

/// One extent of a volume on a physical disk (DISK_EXTENT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskExtent {
    pub disk_number: u32,
    pub starting_offset: u64,
    pub extent_length: u64,
}

/// Parse VOLUME_DISK_EXTENTS: NumberOfDiskExtents@0 (u32), 4 bytes padding,
/// then DISK_EXTENT[] of 24 bytes each (DiskNumber@+0 u32, pad, offset@+8 i64,
/// length@+16 i64). Count is capped at 256 — more extents than that in a
/// consumer volume means a corrupt or hostile buffer.
pub fn parse_volume_disk_extents(buf: &[u8]) -> Option<Vec<DiskExtent>> {
    let n = u32_le(buf, 0)?;
    if n > 256 {
        return None;
    }
    let mut out = Vec::with_capacity(n as usize);
    for i in 0..n as usize {
        let base = 8 + i * 24;
        let off = i64_le(buf, base + 8)?;
        let len = i64_le(buf, base + 16)?;
        if off < 0 || len < 0 {
            return None;
        }
        out.push(DiskExtent {
            disk_number: u32_le(buf, base)?,
            starting_offset: off as u64,
            extent_length: len as u64,
        });
    }
    Some(out)
}

/// Parse GET_LENGTH_INFORMATION (a single i64 byte length).
pub fn parse_length_info(buf: &[u8]) -> Option<u64> {
    let v = i64_le(buf, 0)?;
    if v < 0 {
        None
    } else {
        Some(v as u64)
    }
}

/// Parse DISK_GEOMETRY_EX for Geometry.BytesPerSector (offset 20: after
/// Cylinders i64 @0, MediaType @8, TracksPerCylinder @12, SectorsPerTrack @16).
/// Sanity-checked: must be a power of two in 512..=64 KiB, else the buffer is
/// not trusted.
pub fn parse_bytes_per_sector(buf: &[u8]) -> Option<u32> {
    let v = u32_le(buf, 20)?;
    if v >= 512 && v <= 65536 && v.is_power_of_two() {
        Some(v)
    } else {
        None
    }
}

/// Parse DISK_GEOMETRY_EX for DiskSize (byte-exact i64 at offset 24, right
/// after the 24-byte DISK_GEOMETRY). Unlike the CHS fields, DiskSize is
/// trustworthy; it is the fallback when GET_LENGTH_INFO needs more access
/// than a metadata-only handle has.
pub fn parse_geometry_disk_size(buf: &[u8]) -> Option<u64> {
    let v = i64_le(buf, 24)?;
    if v <= 0 {
        None
    } else {
        Some(v as u64)
    }
}

/// Human size like drive labels use (decimal units): 31,914,983,424 -> "31.9 GB".
pub fn format_size(bytes: u64) -> String {
    const UNITS: [(&str, u64); 4] = [
        ("TB", 1_000_000_000_000),
        ("GB", 1_000_000_000),
        ("MB", 1_000_000),
        ("KB", 1_000),
    ];
    for (name, div) in UNITS {
        if bytes >= div {
            return format!("{:.1} {}", bytes as f64 / div as f64, name);
        }
    }
    format!("{} B", bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic STORAGE_DEVICE_DESCRIPTOR buffer.
    fn descriptor(
        removable: u8,
        bus: u32,
        strings: &[(usize, Option<&str>)], // (field offset slot 12/16/20/24, value)
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 36];
        buf[10] = removable;
        buf[28..32].copy_from_slice(&bus.to_le_bytes());
        let mut tail: Vec<u8> = Vec::new();
        for &(slot, val) in strings {
            if let Some(s) = val {
                let off = 36 + tail.len();
                buf[slot..slot + 4].copy_from_slice(&(off as u32).to_le_bytes());
                tail.extend_from_slice(s.as_bytes());
                tail.push(0);
            }
        }
        buf.extend_from_slice(&tail);
        buf
    }

    #[test]
    fn descriptor_happy_path() {
        let buf = descriptor(
            1,
            7, // USB
            &[(12, Some("SanDisk ")), (16, Some(" Ultra USB 3.0 ")), (24, Some("4C530001"))],
        );
        let d = parse_device_descriptor(&buf).expect("parses");
        assert_eq!(d.vendor.as_deref(), Some("SanDisk"));
        assert_eq!(d.product.as_deref(), Some("Ultra USB 3.0"));
        assert_eq!(d.serial.as_deref(), Some("4C530001"));
        assert_eq!(d.revision, None);
        assert_eq!(d.bus_type, BusType::Usb);
        assert!(d.removable);
        assert!(d.bus_type.is_external_bus());
    }

    #[test]
    fn descriptor_zero_offsets_mean_absent() {
        let buf = descriptor(0, 11, &[]);
        let d = parse_device_descriptor(&buf).expect("parses");
        assert_eq!(d.vendor, None);
        assert_eq!(d.product, None);
        assert_eq!(d.bus_type, BusType::Sata);
        assert!(!d.removable);
    }

    #[test]
    fn descriptor_hostile_offset_out_of_range() {
        let mut buf = vec![0u8; 36];
        buf[12..16].copy_from_slice(&9999u32.to_le_bytes()); // vendor points past end
        let d = parse_device_descriptor(&buf).expect("header still parses");
        assert_eq!(d.vendor, None); // bad pointer ignored, no panic
    }

    #[test]
    fn descriptor_hostile_unterminated_string() {
        let mut buf = vec![0u8; 36];
        buf[12..16].copy_from_slice(&36u32.to_le_bytes());
        buf.extend_from_slice(b"NOTERM"); // no NUL before end of buffer
        let d = parse_device_descriptor(&buf).expect("header still parses");
        assert_eq!(d.vendor, None);
    }

    #[test]
    fn descriptor_too_short() {
        assert!(parse_device_descriptor(&[0u8; 35]).is_none());
        assert!(parse_device_descriptor(&[]).is_none());
    }

    #[test]
    fn extents_single() {
        let mut buf = vec![0u8; 8 + 24];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[8..12].copy_from_slice(&2u32.to_le_bytes()); // DiskNumber 2
        buf[16..24].copy_from_slice(&1048576i64.to_le_bytes()); // offset 1 MiB
        buf[24..32].copy_from_slice(&512i64.to_le_bytes());
        let e = parse_volume_disk_extents(&buf).expect("parses");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].disk_number, 2);
        assert_eq!(e[0].starting_offset, 1_048_576);
    }

    #[test]
    fn extents_hostile_count() {
        let mut buf = vec![0u8; 8];
        buf[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_volume_disk_extents(&buf).is_none());
    }

    #[test]
    fn extents_truncated_buffer() {
        let mut buf = vec![0u8; 16]; // claims 1 extent but too short
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        assert!(parse_volume_disk_extents(&buf).is_none());
    }

    #[test]
    fn length_info() {
        assert_eq!(parse_length_info(&31_914_983_424i64.to_le_bytes()), Some(31_914_983_424));
        assert_eq!(parse_length_info(&(-1i64).to_le_bytes()), None);
        assert_eq!(parse_length_info(&[0u8; 4]), None);
    }

    #[test]
    fn bytes_per_sector_sanity() {
        let mut buf = vec![0u8; 24];
        buf[20..24].copy_from_slice(&512u32.to_le_bytes());
        assert_eq!(parse_bytes_per_sector(&buf), Some(512));
        buf[20..24].copy_from_slice(&4096u32.to_le_bytes());
        assert_eq!(parse_bytes_per_sector(&buf), Some(4096));
        buf[20..24].copy_from_slice(&513u32.to_le_bytes()); // not a power of two
        assert_eq!(parse_bytes_per_sector(&buf), None);
        buf[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_bytes_per_sector(&buf), None);
    }

    #[test]
    fn geometry_disk_size() {
        let mut buf = vec![0u8; 32];
        buf[24..32].copy_from_slice(&240_057_409_536i64.to_le_bytes());
        assert_eq!(parse_geometry_disk_size(&buf), Some(240_057_409_536));
        buf[24..32].copy_from_slice(&0i64.to_le_bytes());
        assert_eq!(parse_geometry_disk_size(&buf), None);
        assert_eq!(parse_geometry_disk_size(&[0u8; 24]), None);
    }

    #[test]
    fn sizes() {
        assert_eq!(format_size(31_914_983_424), "31.9 GB");
        assert_eq!(format_size(2_000_398_934_016), "2.0 TB");
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(512), "512 B");
    }
}
