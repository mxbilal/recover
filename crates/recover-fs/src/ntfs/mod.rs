//! NTFS: forensic, read-only, deleted-entry-aware.
//!
//! Deletion on NTFS clears one flag bit in the file's MFT record and leaves
//! names, timestamps and the cluster map intact until the record is reused —
//! so recovery is: walk EVERY record, keep the ones whose in-use bit is
//! clear, rebuild their paths, and read their clusters (checking $Bitmap to
//! see which have since been handed to other files).

pub mod boot;
pub mod record;
pub mod runs;
pub mod volume;

pub use boot::NtfsBoot;
pub use volume::{Confidence, NtfsFile, NtfsVolume};

#[cfg(test)]
mod synth_tests;
