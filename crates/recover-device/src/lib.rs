//! Read-only raw device access for Windows.
//!
//! SAFETY RULE: this crate must never expose a writable handle to a source
//! device. The only write target it may ever know about is an image file,
//! and that image file must not live on the source device.
//!
//! Phase 0: skeleton only. No application code until "GO".
