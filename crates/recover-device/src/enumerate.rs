//! Drive enumeration via direct IOCTLs (no WMI — a recovery tool must work
//! on a sick system with a minimal dependency surface).

#![cfg(windows)]

use std::collections::BTreeMap;

use serde::Serialize;
use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

use crate::device::ReadOnlyDevice;
use crate::parse::{format_size, BusType};

/// ERROR_ACCESS_DENIED — usually "not elevated".
const ERROR_ACCESS_DENIED: i32 = 5;
/// Highest PhysicalDriveN probed (inclusive-exclusive bound).
const MAX_PHYSICAL_DRIVES: u32 = 64;

/// Everything `recover list` shows about one physical drive.
#[derive(Debug, Clone, Serialize)]
pub struct DiskInfo {
    /// PhysicalDrive index; what `--device N` refers to.
    pub index: u32,
    /// Raw device path, e.g. `\\.\PhysicalDrive2`.
    pub path: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub bus: BusType,
    /// Bus as shown in the UI ("USB", "SATA", "NVMe", "SD", ...).
    pub bus_name: &'static str,
    /// RemovableMedia flag OR an external bus (USB/SD/MMC/FireWire); many USB
    /// enclosures report RemovableMedia = FALSE while clearly being external.
    pub removable: bool,
    pub size_bytes: Option<u64>,
    /// Size as drive labels print it ("31.9 GB").
    pub size_display: Option<String>,
    pub bytes_per_sector: Option<u32>,
    /// Drive letters of volumes living (at least partly) on this disk, "E:".
    pub volumes: Vec<String>,
}

impl DiskInfo {
    /// Vendor + model, falling back to "PhysicalDriveN". Size/bus are their
    /// own fields; callers compose ("SanDisk Ultra (31.9 GB), USB, E:").
    pub fn display_name(&self) -> String {
        match (&self.vendor, &self.model) {
            (Some(v), Some(m)) => format!("{v} {m}"),
            (None, Some(m)) => m.clone(),
            (Some(v), None) => v.clone(),
            (None, None) => format!("PhysicalDrive{}", self.index),
        }
    }
}

/// Result of an enumeration pass.
#[derive(Debug, Serialize)]
pub struct Enumeration {
    pub disks: Vec<DiskInfo>,
    /// Number of PhysicalDriveN paths that refused to open with
    /// ERROR_ACCESS_DENIED. Nonzero with an empty `disks` list means the
    /// process needs elevation.
    pub access_denied: u32,
}

impl Enumeration {
    pub fn needs_elevation_hint(&self) -> bool {
        self.disks.is_empty() && self.access_denied > 0
    }
}

/// Probe `\\.\PhysicalDrive0..63` with metadata-only opens and collect info.
/// Per-field IOCTL failures degrade to `None` rather than dropping the disk:
/// a half-broken USB bridge is exactly the kind of device our users have.
pub fn enumerate_disks() -> Enumeration {
    let letters = volume_letters_by_disk();
    let mut disks = Vec::new();
    let mut access_denied = 0u32;

    for index in 0..MAX_PHYSICAL_DRIVES {
        let path = format!(r"\\.\PhysicalDrive{index}");
        let dev = match ReadOnlyDevice::open_metadata(&path) {
            Ok(d) => d,
            Err(e) => {
                if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
                    access_denied += 1;
                }
                continue; // not present (or not openable)
            }
        };

        let desc = dev.device_descriptor().ok();
        let size = dev.size_bytes().ok();
        let bps = dev.bytes_per_sector().ok();

        let bus = desc.as_ref().map(|d| d.bus_type).unwrap_or(BusType::Unknown);
        disks.push(DiskInfo {
            index,
            path,
            vendor: desc.as_ref().and_then(|d| d.vendor.clone()),
            model: desc.as_ref().and_then(|d| d.product.clone()),
            serial: desc.as_ref().and_then(|d| d.serial.clone()),
            bus,
            bus_name: bus.as_str(),
            removable: desc.as_ref().map(|d| d.removable).unwrap_or(false)
                || bus.is_external_bus(),
            size_bytes: size,
            size_display: size.map(format_size),
            bytes_per_sector: bps,
            volumes: letters.get(&index).cloned().unwrap_or_default(),
        });
    }

    Enumeration {
        disks,
        access_denied,
    }
}

/// Drive letters of volumes living on one physical disk ("E:").
pub fn volumes_on_disk(disk: u32) -> Vec<String> {
    volume_letters_by_disk().remove(&disk).unwrap_or_default()
}

/// Map disk index -> drive letters ("E:") using GetLogicalDrives +
/// IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS per letter. Letters whose volumes
/// can't be opened or queried (network drives, BitLocker-locked, ...) are
/// silently absent — enumeration must never fail because one volume is odd.
fn volume_letters_by_disk() -> BTreeMap<u32, Vec<String>> {
    let mut map: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    // SAFETY: no arguments; returns a bitmask (bit 0 = A:).
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = char::from(b'A' + i as u8);
        let Ok(vol) = ReadOnlyDevice::open_metadata(&format!(r"\\.\{letter}:")) else {
            continue;
        };
        let Ok(extents) = vol.volume_disk_extents() else {
            continue;
        };
        for e in extents {
            map.entry(e.disk_number).or_default().push(format!("{letter}:"));
        }
    }
    map
}
