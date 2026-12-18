//! FAT32: forensic, read-only, deleted-entry-aware.
//!
//! Deletion on FAT32 overwrites the directory entry's first byte with 0xE5
//! and zeroes the file's FAT chain (Windows also zeroes the high half of the
//! first-cluster number). Names survive in long-filename entries, the start
//! cluster and size survive in the entry — but the cluster CHAIN is gone, so
//! recovery assumes the file was stored contiguously (usually true) and the
//! FAT is checked to see which clusters have since been reused.

pub mod boot;
pub mod dir;
pub mod volume;

pub use boot::FatBoot;
pub use volume::FatVolume;

#[cfg(test)]
mod synth_tests;
