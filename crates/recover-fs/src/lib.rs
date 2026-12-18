//! Forensic filesystem parsers (NTFS, FAT32, exFAT).
//!
//! All on-disk data is hostile input: every field is bounds-checked, no
//! `unwrap()` on disk-derived values, no unbounded allocations, fuzzed.
//! Implemented from published format documentation only — no GPL code.
//!
//! Phase 0: skeleton only. No application code until "GO".
