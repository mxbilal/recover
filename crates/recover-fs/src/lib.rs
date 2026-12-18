//! Forensic filesystem parsers (NTFS, FAT32, exFAT).
//!
//! All on-disk data is hostile input: every field is bounds-checked, no
//! `unwrap()` on disk-derived values, no unbounded allocations, fuel-limited
//! iteration. Implemented from published format documentation only — no GPL
//! code.
//!
//! Milestone 3: partition tables (MBR/EBR, GPT) and filesystem detection.
//! Milestones 4-5 add the NTFS / FAT32 / exFAT deleted-entry parsers.

pub mod detect;
pub mod entry;
pub mod exfat;
pub mod fat;
pub mod ntfs;
pub mod part;
pub mod scan;

pub use detect::FsType;
pub use scan::{scan, ScanReport, TableType, Volume};
