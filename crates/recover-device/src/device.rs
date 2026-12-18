//! Read-only device handles (Windows).
//!
//! SAFETY RULE: there is deliberately no constructor that accepts a write
//! access mask. "The source device is read-only" is enforced by the type
//! system, not by discipline. Each `unsafe` block is a single FFI call; all
//! buffer interpretation happens in the pure, bounds-checked `parse` module.

#![cfg(windows)]

use std::io;

use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE,
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_QUERY_PROPERTY,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::parse::{
    parse_bytes_per_sector, parse_device_descriptor, parse_geometry_disk_size,
    parse_length_info, parse_volume_disk_extents, DeviceDescriptor, DiskExtent,
};

/// ERROR_MORE_DATA: output buffer too small, grow and retry.
const ERROR_MORE_DATA: i32 = 234;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A device handle that can only ever read.
pub struct ReadOnlyDevice {
    handle: HANDLE,
    path: String,
}

impl ReadOnlyDevice {
    /// Open for reading data. Requires elevation; ERROR_ACCESS_DENIED (5)
    /// almost always means "not running as administrator".
    /// `path` is e.g. `\\.\PhysicalDrive2` or `\\.\E:`.
    pub fn open(path: &str) -> io::Result<Self> {
        Self::open_with_access(path, GENERIC_READ, FILE_FLAG_NO_BUFFERING)
    }

    /// Open with dwDesiredAccess = 0: metadata/IOCTL queries only, no data
    /// reads. Per CreateFileW docs this can succeed where a read-open needs
    /// more privilege, and it is all enumeration needs.
    pub fn open_metadata(path: &str) -> io::Result<Self> {
        Self::open_with_access(path, 0, 0)
    }

    /// Private on purpose: `access` is only ever GENERIC_READ or 0. No write
    /// path exists in this crate's public API.
    fn open_with_access(path: &str, access: u32, flags: u32) -> io::Result<Self> {
        let wide = to_wide(path);
        // SAFETY: `wide` is NUL-terminated UTF-16 and outlives the call; all
        // other arguments are plain values per the CreateFileW contract.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                // FILE_SHARE_WRITE is mandatory for volume opens and does not
                // grant us write access — it declares what OTHERS may do.
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            handle,
            path: path.to_string(),
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Raw handle for positioned reads (crate-internal; the public API never
    /// exposes it, so no caller can smuggle it into a write).
    pub(crate) fn raw_handle(&self) -> HANDLE {
        self.handle
    }

    /// DeviceIoControl with an output buffer; returns bytes written.
    fn ioctl(&self, code: u32, input: &[u8], out: &mut [u8]) -> io::Result<u32> {
        let mut returned = 0u32;
        // SAFETY: pointers and lengths come from live slices; the kernel
        // writes at most `out.len()` bytes and reports the count in
        // `returned`.
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                code,
                if input.is_empty() {
                    std::ptr::null()
                } else {
                    input.as_ptr() as *const _
                },
                input.len() as u32,
                out.as_mut_ptr() as *mut _,
                out.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(returned)
    }

    /// Authoritative byte size (IOCTL_DISK_GET_LENGTH_INFO; works on disks
    /// and volumes, incl. SD cards behind USB readers).
    pub fn length_bytes(&self) -> io::Result<u64> {
        let mut out = [0u8; 8];
        let n = self.ioctl(IOCTL_DISK_GET_LENGTH_INFO, &[], &mut out)?;
        parse_length_info(&out[..n as usize])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad GET_LENGTH_INFORMATION"))
    }

    /// Logical bytes per sector (IOCTL_DISK_GET_DRIVE_GEOMETRY_EX; the CHS
    /// fields in the same struct are fabricated — never used).
    pub fn bytes_per_sector(&self) -> io::Result<u32> {
        let mut out = [0u8; 512];
        let n = self.ioctl(IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut out)?;
        parse_bytes_per_sector(&out[..n as usize])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad DISK_GEOMETRY_EX"))
    }

    /// Byte size with graceful degradation: GET_LENGTH_INFO (authoritative,
    /// but needs read access) first, then DISK_GEOMETRY_EX.DiskSize, which a
    /// metadata-only handle can query.
    pub fn size_bytes(&self) -> io::Result<u64> {
        match self.length_bytes() {
            Ok(v) => Ok(v),
            Err(first) => {
                let mut out = [0u8; 512];
                match self.ioctl(IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut out) {
                    Ok(n) => parse_geometry_disk_size(&out[..n as usize]).ok_or(first),
                    Err(_) => Err(first),
                }
            }
        }
    }

    /// Vendor/model/serial/bus/removable via
    /// IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty). Works on a
    /// metadata-only handle.
    pub fn device_descriptor(&self) -> io::Result<DeviceDescriptor> {
        // STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty = 0,
        // QueryType: PropertyStandardQuery = 0, AdditionalParameters: [0] }
        // — twelve zero bytes.
        let query = [0u8; 12];
        let mut out = vec![0u8; 2048];
        let n = self.ioctl(IOCTL_STORAGE_QUERY_PROPERTY, &query, &mut out)?;
        parse_device_descriptor(&out[..n as usize])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad STORAGE_DEVICE_DESCRIPTOR"))
    }

    /// Which physical disk(s) a volume lives on
    /// (IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS). Call on a `\\.\X:` handle.
    /// Grows the buffer on ERROR_MORE_DATA (multi-extent volumes).
    pub fn volume_disk_extents(&self) -> io::Result<Vec<DiskExtent>> {
        let mut size = 8 + 24 * 4;
        loop {
            let mut out = vec![0u8; size];
            match self.ioctl(IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut out) {
                Ok(n) => {
                    return parse_volume_disk_extents(&out[..n as usize]).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "bad VOLUME_DISK_EXTENTS")
                    });
                }
                Err(e) if e.raw_os_error() == Some(ERROR_MORE_DATA) && size < 1 << 20 => {
                    size *= 4;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for ReadOnlyDevice {
    fn drop(&mut self) {
        // SAFETY: handle was returned valid by CreateFileW and is closed once.
        unsafe { CloseHandle(self.handle) };
    }
}
