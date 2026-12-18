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

pub mod filesource;
pub mod imaging;
pub mod mapfile;
pub mod parse;

#[cfg(windows)]
pub mod device;
#[cfg(windows)]
pub mod enumerate;
#[cfg(windows)]
pub mod output;
#[cfg(windows)]
pub mod read;

pub use filesource::ImageFileSource;
pub use imaging::{image_to_file, BlockSource, ImageOptions, ImageSummary, Phase, Progress};
pub use mapfile::{RescueMap, Status};
pub use parse::{BusType, DeviceDescriptor, DiskExtent};

#[cfg(windows)]
pub use device::ReadOnlyDevice;
#[cfg(windows)]
pub use enumerate::{enumerate_disks, DiskInfo, Enumeration};
#[cfg(windows)]
pub use output::{disks_of_path, make_sparse};
#[cfg(windows)]
pub use read::DeviceSource;
