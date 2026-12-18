//! Signature-based file carving: recover files from formatted or destroyed
//! filesystems by scanning raw bytes for known file-format structures.
//!
//! Honesty rules: a carved file's length is either structurally EXACT
//! (walked from the format's own headers) or a bounded, zero-trimmed guess
//! — and the result says which. Fragmented files come out wrong by nature;
//! carving cannot know where the next fragment went.

pub mod engine;
pub mod sigs;
pub mod validate;

pub use engine::{carve, CarveOptions, CarvedFile};

#[cfg(test)]
pub(crate) mod testutil {
    use recover_device::BlockSource;
    use std::io;

    pub struct Mem(pub Vec<u8>);
    impl BlockSource for Mem {
        fn size_bytes(&self) -> u64 {
            self.0.len() as u64
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let o = offset as usize;
            if o + buf.len() > self.0.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
            buf.copy_from_slice(&self.0[o..o + buf.len()]);
            Ok(())
        }
    }
}
