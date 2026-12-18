//! The imaging engine: copy a block source to an image file, skipping and
//! then scraping unreadable areas, resumable via a ddrescue-style mapfile.
//!
//! Algorithm (a simplified form of ddrescue's discipline, from its manual):
//! 1. COPY pass: read large chunks over every non-tried range. A failed
//!    chunk is marked non-scraped and skipped — easy areas first, minimum
//!    stress on a failing drive.
//! 2. SCRAPE pass: re-read every non-scraped range sector by sector; still
//!    unreadable sectors are marked bad.
//! 3. RETRY passes (optional): re-read bad sectors up to `retries` times.
//!
//! The mapfile is flushed periodically after `sync_data`, so a crash, unplug
//! or Ctrl+C never loses more than one checkpoint of progress, and a rerun
//! resumes where it left off. Memory is bounded by one chunk buffer.
//!
//! The engine is generic over [`BlockSource`] so tests inject faulty
//! in-memory devices; it never opens anything writable except the image file
//! the caller hands it.

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::mapfile::{RescueMap, Status};

/// Something we can image: a raw device, or (later) a volume or image file.
pub trait BlockSource {
    /// Total size in bytes.
    fn size_bytes(&self) -> u64;
    /// Read granularity and alignment unit. Reads are aligned multiples of this.
    fn sector_size(&self) -> u32;
    /// Read exactly `buf.len()` bytes at `offset`. `offset` and `buf.len()`
    /// are sector-aligned. An error means "this range is unreadable" — the
    /// engine never retries blindly.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Copying,
    Scraping,
    Retrying,
}

#[derive(Debug, Clone, Copy)]
pub struct Progress {
    pub phase: Phase,
    pub pos: u64,
    pub total: u64,
    pub rescued: u64,
    pub bad: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageSummary {
    pub rescued: u64,
    pub bad: u64,
    /// Bytes not yet attempted/finished (nonzero only when interrupted).
    pub remaining: u64,
    pub interrupted: bool,
}

pub struct ImageOptions {
    /// Copy-pass read size. Clamped to a sector multiple, min one sector.
    pub chunk_size: u32,
    /// Extra passes over bad sectors.
    pub retries: u32,
    /// How often the image is synced and the mapfile checkpointed.
    pub checkpoint_every: Duration,
}

impl Default for ImageOptions {
    fn default() -> Self {
        Self {
            chunk_size: 1 << 20, // 1 MiB
            retries: 0,
            checkpoint_every: Duration::from_secs(15),
        }
    }
}

/// Image `source` into `image`, updating `map` (pass a fresh map, or one
/// loaded from a mapfile to resume). `save_map` persists the mapfile text at
/// each checkpoint; `progress` is called after every read; `cancel` stops the
/// run at the next read boundary with everything checkpointed.
pub fn image_to_file(
    source: &mut dyn BlockSource,
    image: &mut File,
    map: &mut RescueMap,
    opts: &ImageOptions,
    cancel: &AtomicBool,
    save_map: &mut dyn FnMut(&str) -> io::Result<()>,
    progress: &mut dyn FnMut(Progress),
) -> io::Result<ImageSummary> {
    let total = source.size_bytes();
    if map.size() != total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("map size 0x{:X} != source size 0x{:X}", map.size(), total),
        ));
    }
    let sector = source.sector_size().max(1) as u64;
    let chunk = ((opts.chunk_size as u64 / sector).max(1) * sector) as usize;
    let mut buf = vec![0u8; chunk];

    let mut last_checkpoint = Instant::now();
    let mut interrupted = false;

    // Closure-free checkpoint helper (borrow rules make a closure painful here).
    fn checkpoint(
        image: &mut File,
        map: &RescueMap,
        save_map: &mut dyn FnMut(&str) -> io::Result<()>,
        pos: u64,
        phase_char: char,
    ) -> io::Result<()> {
        // Order matters: data must be durable before the map claims it is.
        image.sync_data()?;
        save_map(&map.to_mapfile(pos, phase_char))
    }

    // ---- passes ----
    // (phase, which status we read, what a failure becomes, read unit)
    let mut passes: Vec<(Phase, Status, Status, usize)> = vec![
        (Phase::Copying, Status::NonTried, Status::NonScraped, chunk),
        (Phase::Scraping, Status::NonScraped, Status::Bad, sector as usize),
    ];
    for _ in 0..opts.retries {
        passes.push((Phase::Retrying, Status::Bad, Status::Bad, sector as usize));
    }

    'passes: for (phase, from, on_fail, unit) in passes {
        let phase_char = from.as_char();
        for range in map.in_status(from) {
            let mut pos = range.start;
            while pos < range.end() {
                if cancel.load(Ordering::Relaxed) {
                    interrupted = true;
                    break 'passes;
                }
                let n = (range.end() - pos).min(unit as u64) as usize;
                let dest = &mut buf[..n];
                match source.read_at(pos, dest) {
                    Ok(()) => {
                        image.seek(SeekFrom::Start(pos))?;
                        image.write_all(dest)?;
                        map.mark(pos, n as u64, Status::Rescued);
                    }
                    Err(_) => {
                        // Unreadable: record and move on. Never hammer a
                        // failing drive with immediate retries.
                        map.mark(pos, n as u64, on_fail);
                    }
                }
                pos += n as u64;

                progress(Progress {
                    phase,
                    pos,
                    total,
                    rescued: map.total(Status::Rescued),
                    bad: map.total(Status::Bad),
                });

                if last_checkpoint.elapsed() >= opts.checkpoint_every {
                    checkpoint(image, map, save_map, pos, phase_char)?;
                    last_checkpoint = Instant::now();
                }
            }
        }
    }

    let final_char = if interrupted { '?' } else { '+' };
    checkpoint(image, map, save_map, total, final_char)?;

    let rescued = map.total(Status::Rescued);
    let bad = map.total(Status::Bad);
    Ok(ImageSummary {
        rescued,
        bad,
        remaining: total - rescued - bad,
        interrupted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// In-memory device with injected unreadable sectors.
    struct FaultyDevice {
        data: Vec<u8>,
        sector: u32,
        bad_sectors: Vec<u64>, // sector indices that fail every read
        reads: u32,
    }

    impl BlockSource for FaultyDevice {
        fn size_bytes(&self) -> u64 {
            self.data.len() as u64
        }
        fn sector_size(&self) -> u32 {
            self.sector
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            self.reads += 1;
            let first = offset / self.sector as u64;
            let last = (offset + buf.len() as u64 - 1) / self.sector as u64;
            if self.bad_sectors.iter().any(|&s| s >= first && s <= last) {
                return Err(io::Error::new(io::ErrorKind::Other, "simulated bad sector"));
            }
            buf.copy_from_slice(&self.data[offset as usize..offset as usize + buf.len()]);
            Ok(())
        }
    }

    fn make_device(sectors: u64, bad: &[u64]) -> FaultyDevice {
        let sector = 512u32;
        let mut data = vec![0u8; (sectors * sector as u64) as usize];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 251) as u8; // non-trivial pattern
        }
        FaultyDevice {
            data,
            sector,
            bad_sectors: bad.to_vec(),
            reads: 0,
        }
    }

    fn temp_image(name: &str) -> (std::path::PathBuf, File) {
        let path = std::env::temp_dir().join(format!("recover-test-{name}-{}.img", std::process::id()));
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("temp image");
        (path, file)
    }

    fn run(
        dev: &mut FaultyDevice,
        image: &mut File,
        map: &mut RescueMap,
        cancel: &AtomicBool,
    ) -> (ImageSummary, String) {
        let mut saved = String::new();
        let opts = ImageOptions {
            chunk_size: 2048, // 4 sectors per chunk
            retries: 0,
            checkpoint_every: Duration::from_secs(3600), // only final checkpoint
        };
        let summary = image_to_file(
            dev,
            image,
            map,
            &opts,
            cancel,
            &mut |text| {
                saved = text.to_string();
                Ok(())
            },
            &mut |_| {},
        )
        .expect("engine runs");
        (summary, saved)
    }

    #[test]
    fn clean_device_copies_exactly() {
        let mut dev = make_device(64, &[]);
        let (path, mut image) = temp_image("clean");
        let mut map = RescueMap::new(dev.size_bytes());
        let (summary, _) = run(&mut dev, &mut image, &mut map, &AtomicBool::new(false));

        assert_eq!(summary.rescued, dev.size_bytes());
        assert_eq!(summary.bad, 0);
        assert!(!summary.interrupted);

        let mut out = Vec::new();
        image.seek(SeekFrom::Start(0)).unwrap();
        image.read_to_end(&mut out).unwrap();
        assert_eq!(out, dev.data);
        drop(image);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn bad_sectors_are_isolated_not_whole_chunks() {
        // Sector 5 is bad. Chunk size is 4 sectors, so the copy pass fails
        // chunk [4..8); the scrape pass must rescue sectors 4, 6, 7.
        let mut dev = make_device(64, &[5]);
        let (path, mut image) = temp_image("bad");
        let mut map = RescueMap::new(dev.size_bytes());
        let (summary, mapfile) = run(&mut dev, &mut image, &mut map, &AtomicBool::new(false));

        assert_eq!(summary.bad, 512);
        assert_eq!(summary.rescued, dev.size_bytes() - 512);
        assert!(mapfile.contains('-'), "mapfile records the bad sector");

        // Every good byte matches; the bad sector stays zero in the image.
        let mut out = Vec::new();
        image.seek(SeekFrom::Start(0)).unwrap();
        image.read_to_end(&mut out).unwrap();
        for (i, (&got, &want)) in out.iter().zip(dev.data.iter()).enumerate() {
            let sector = i as u64 / 512;
            if sector == 5 {
                assert_eq!(got, 0, "bad sector byte {i} must be zero-filled");
            } else {
                assert_eq!(got, want, "byte {i} mismatch");
            }
        }
        drop(image);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn cancel_then_resume_completes() {
        let mut dev = make_device(64, &[]);
        let (path, mut image) = temp_image("resume");
        let mut map = RescueMap::new(dev.size_bytes());

        // Cancel immediately: the first chunk may complete, nothing more.
        let cancel = AtomicBool::new(true);
        let (summary, mapfile) = run(&mut dev, &mut image, &mut map, &cancel);
        assert!(summary.interrupted);
        assert!(summary.remaining > 0);

        // Resume from the saved mapfile.
        let mut resumed =
            RescueMap::from_mapfile(&mapfile, Some(dev.size_bytes())).expect("mapfile parses");
        let (summary2, _) = run(&mut dev, &mut image, &mut resumed, &AtomicBool::new(false));
        assert!(!summary2.interrupted);
        assert_eq!(summary2.rescued, dev.size_bytes());

        let mut out = Vec::new();
        image.seek(SeekFrom::Start(0)).unwrap();
        image.read_to_end(&mut out).unwrap();
        assert_eq!(out, dev.data);
        drop(image);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn resume_skips_already_rescued_ranges() {
        let mut dev = make_device(64, &[]);
        let (path, mut image) = temp_image("skip");
        let mut map = RescueMap::new(dev.size_bytes());
        // Pretend the first half is already rescued.
        map.mark(0, dev.size_bytes() / 2, Status::Rescued);
        let (summary, _) = run(&mut dev, &mut image, &mut map, &AtomicBool::new(false));
        assert_eq!(summary.rescued, dev.size_bytes());
        // 32 remaining sectors at 4-sector chunks = 8 reads, no more.
        assert_eq!(dev.reads, 8);
        drop(image);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn map_size_mismatch_is_an_error() {
        let mut dev = make_device(64, &[]);
        let (path, mut image) = temp_image("mismatch");
        let mut map = RescueMap::new(123); // wrong
        let r = image_to_file(
            &mut dev,
            &mut image,
            &mut map,
            &ImageOptions::default(),
            &AtomicBool::new(false),
            &mut |_| Ok(()),
            &mut |_| {},
        );
        assert!(r.is_err());
        drop(image);
        let _ = std::fs::remove_file(path);
    }
}
