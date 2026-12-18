//! Read-only raw device access for Windows.
//!
//! SAFETY RULE: this crate must never expose a writable handle to a source
//! device. The only write target it may ever know about is an image file,
//! and that image file must not live on the source device.
//!
//! Layout:
//! - [`parse`] — pure, bounds-checked parsers over `&[u8]` (cross-platform,
//!   unit-tested, fuzzable; all kernel buffers are treated as hostile input)
//! - [`device`] — `ReadOnlyDevice` handle + IOCTL calls (Windows only)
//! - [`enumerate`] — `\\.\PhysicalDriveN` probing and volume mapping

pub mod parse;

#[cfg(windows)]
pub mod device;
#[cfg(windows)]
pub mod enumerate;

pub use parse::{BusType, DeviceDescriptor, DiskExtent};

#[cfg(windows)]
pub use device::ReadOnlyDevice;
#[cfg(windows)]
pub use enumerate::{enumerate_disks, DiskInfo, Enumeration};
