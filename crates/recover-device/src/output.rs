//! Image-file output helpers: sparse marking and the destination guard.
//!
//! SAFETY RULE: an image is never written to the drive being imaged.
//! [`disks_of_path`] tells the caller which physical disks a destination
//! path lives on so it can refuse before a single byte is written.

#![cfg(windows)]

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, Prefix};

use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::device::ReadOnlyDevice;

/// Mark `file` sparse so skipped/bad ranges occupy no disk space (holes read
/// as zeros). A 4 TB source with 30 GB of data images into ~30 GB.
pub fn make_sparse(file: &File) -> io::Result<()> {
    let mut returned = 0u32;
    // SAFETY: valid file handle from a live &File; no in/out buffers.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as _,
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Physical disk numbers the given path's volume lives on.
///
/// `Ok(None)` means "not determinable" (UNC/network path, exotic mounts) —
/// such destinations are not on a local physical disk we're imaging, so
/// callers may proceed. Errors mean the drive letter exists but could not be
/// queried; callers should treat that as "unknown, refuse if paranoid".
pub fn disks_of_path(path: &Path) -> io::Result<Option<Vec<u32>>> {
    let abs = std::path::absolute(path)?;
    let letter = abs.components().find_map(|c| match c {
        Component::Prefix(p) => match p.kind() {
            Prefix::Disk(l) | Prefix::VerbatimDisk(l) => Some(l as char),
            _ => None,
        },
        _ => None,
    });
    let Some(letter) = letter else {
        return Ok(None); // UNC or other non-letter path
    };
    let vol = ReadOnlyDevice::open_metadata(&format!(r"\\.\{letter}:"))?;
    let extents = vol.volume_disk_extents()?;
    Ok(Some(extents.iter().map(|e| e.disk_number).collect()))
}
