//! Recovery orchestration. Depends on device/fs/carve crates; never on a UI.
//!
//! Milestone 1: re-exports device enumeration for the CLI. Scan sessions,
//! restore, verification, progress and cancellation arrive with milestones 2+.

pub use recover_device as device;
