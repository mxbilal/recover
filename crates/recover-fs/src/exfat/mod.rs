//! exFAT: forensic, read-only, deleted-entry-aware.
//!
//! exFAT files are described by SETS of 32-byte directory entries: a File
//! entry (0x85), a Stream Extension (0xC0) and one or more File Name
//! entries (0xC1). Deleting clears bit 7 of each entry's type byte
//! (0x85 -> 0x05, ...) and frees the clusters in the allocation bitmap —
//! the NAME SURVIVES COMPLETELY (unlike FAT32), and so do the start
//! cluster and size. Contiguous ("no FAT chain") files, the common case,
//! are fully recoverable until their clusters are reused.

pub mod boot;
pub mod volume;

pub use boot::ExfatBoot;
pub use volume::ExfatVolume;

#[cfg(test)]
mod synth_tests;
