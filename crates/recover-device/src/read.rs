//! Positioned reads from a raw device, and the imaging `BlockSource` impl.

#![cfg(windows)]

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::io;

use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::device::ReadOnlyDevice;
use crate::imaging::BlockSource;

/// Heap buffer aligned for FILE_FLAG_NO_BUFFERING I/O (4096 covers the
/// physical sector size of every drive we care about; Vec<u8> only guarantees
/// 1-byte alignment, which 4Kn devices reject).
struct AlignedBuf {
    ptr: *mut u8,
    layout: Layout,
}

impl AlignedBuf {
    fn new(len: usize) -> io::Result<Self> {
        let layout = Layout::from_size_align(len.max(4096), 4096)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        // SAFETY: layout has nonzero size and valid alignment.
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(io::Error::new(io::ErrorKind::OutOfMemory, "aligned alloc failed"));
        }
        Ok(Self { ptr, layout })
    }

    fn as_mut_slice(&mut self, len: usize) -> &mut [u8] {
        debug_assert!(len <= self.layout.size());
        // SAFETY: ptr is valid for layout.size() bytes and exclusively ours.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, len) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: allocated with exactly this layout.
        unsafe { dealloc(self.ptr, self.layout) };
    }
}

// SAFETY: AlignedBuf exclusively owns its allocation.
unsafe impl Send for AlignedBuf {}

impl ReadOnlyDevice {
    /// Read exactly `buf.len()` bytes at `offset` via an OVERLAPPED offset
    /// (positioned read; no seek state). `offset`/length must satisfy the
    /// no-buffering alignment rules; `buf` itself may be unaligned — the
    /// caller is expected to pass an aligned buffer for performance, and
    /// [`DeviceSource`] always does.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            let pos = offset + done as u64;
            ov.Anonymous.Anonymous.Offset = (pos & 0xFFFF_FFFF) as u32;
            ov.Anonymous.Anonymous.OffsetHigh = (pos >> 32) as u32;
            let mut got = 0u32;
            // SAFETY: buffer range is valid; OVERLAPPED carries the offset;
            // the handle is synchronous so ReadFile completes before return.
            let ok = unsafe {
                ReadFile(
                    self.raw_handle(),
                    buf.as_mut_ptr().add(done),
                    (buf.len() - done) as u32,
                    &mut got,
                    &mut ov,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if got == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "device returned 0 bytes",
                ));
            }
            done += got as usize;
        }
        Ok(())
    }
}

/// A physical drive opened for imaging: size and sector size are queried
/// once, and all reads go through a 4096-aligned scratch buffer so the
/// no-buffering rules hold whatever buffer the engine hands us.
pub struct DeviceSource {
    dev: ReadOnlyDevice,
    size: u64,
    sector: u32,
    scratch: AlignedBuf,
    scratch_len: usize,
}

impl DeviceSource {
    pub fn open(path: &str, max_chunk: usize) -> io::Result<Self> {
        let dev = ReadOnlyDevice::open(path)?;
        let size = dev.size_bytes()?;
        let sector = dev.bytes_per_sector()?;
        // Room for one chunk plus a sector of alignment slack either side.
        let scratch_len = max_chunk + 2 * sector as usize;
        Ok(Self {
            dev,
            size,
            sector,
            scratch: AlignedBuf::new(scratch_len)?,
            scratch_len,
        })
    }

    pub fn path(&self) -> &str {
        self.dev.path()
    }
}

impl BlockSource for DeviceSource {
    fn size_bytes(&self) -> u64 {
        self.size
    }

    fn sector_size(&self) -> u32 {
        self.sector
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let sector = self.sector as u64;
        // Align the request down/up to sector boundaries (also clamped to the
        // device end), read into the aligned scratch, then copy the slice the
        // caller asked for. Covers resumed mapfiles with odd boundaries too.
        let start = offset - (offset % sector);
        let want_end = offset + buf.len() as u64;
        let end = want_end
            .div_ceil(sector)
            .saturating_mul(sector)
            .min(self.size);
        if want_end > self.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read past end of device",
            ));
        }
        let span = (end - start) as usize;
        if span > self.scratch_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read larger than scratch buffer",
            ));
        }
        let scratch = self.scratch.as_mut_slice(span);
        self.dev.read_exact_at(start, scratch)?;
        let skip = (offset - start) as usize;
        buf.copy_from_slice(&scratch[skip..skip + buf.len()]);
        Ok(())
    }
}
