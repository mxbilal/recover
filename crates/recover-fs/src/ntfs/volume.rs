//! NTFS volume walker: iterate every MFT record (deleted ones included),
//! rebuild paths, score confidence against $Bitmap, stream file data out.

use std::collections::HashMap;
use std::io;

use recover_device::BlockSource;
use serde::Serialize;

use super::boot::{parse_ntfs_boot, NtfsBoot};
use super::record::{parse_record, ParsedRecord};
use super::runs::{runs_clusters, Run};

/// Root directory is always MFT record 5.
const ROOT_RECORD: u64 = 5;
/// $Bitmap is always MFT record 6.
const BITMAP_RECORD: u64 = 6;
/// Path reconstruction fuel (deeper nesting = corrupt/crafted parent chain).
const MAX_PATH_DEPTH: usize = 64;
/// Load $Bitmap for confidence only up to this size (64 MiB covers ~2 TiB
/// at 4 KiB clusters; bigger volumes skip overwrite detection for now).
const MAX_BITMAP_BYTES: u64 = 64 << 20;
/// MFT iteration cap: 16 M records = 16 GiB of MFT; beyond that is crafted.
const MAX_RECORDS: u64 = 16 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Resident data: lived inside the MFT record itself, fully intact.
    Resident,
    /// No cluster of the file is currently marked allocated.
    Good,
    /// Some clusters have been reallocated; percent likely overwritten.
    PartlyOverwritten,
    /// Could not judge ($Bitmap unavailable, attribute list, ...).
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct NtfsFile {
    pub record: u64,
    pub deleted: bool,
    pub is_dir: bool,
    pub name: String,
    /// Reconstructed path ("docs/report.pdf"); a leading "?/" marks a broken
    /// or reused parent chain (the true location is unknowable).
    pub path: String,
    pub size: u64,
    /// FILETIME 100ns ticks since 1601 (0 = unknown).
    pub created: u64,
    pub modified: u64,
    pub confidence: Confidence,
    /// 0-100: share of this file's clusters now allocated to something else.
    pub overwritten_pct: u8,
    pub has_attr_list: bool,
    pub ads_count: u32,
}

pub struct NtfsVolume<'a> {
    src: &'a mut dyn BlockSource,
    /// Byte offset of the volume (partition start) within the source.
    base: u64,
    pub boot: NtfsBoot,
    /// $MFT's own data runs — the map for reading every other record.
    mft_runs: Vec<Run>,
    mft_bytes: u64,
    /// Allocation bitmap (1 bit per cluster), when small enough to load.
    bitmap: Option<Vec<u8>>,
}

impl<'a> NtfsVolume<'a> {
    /// Open the NTFS volume at `base` bytes into `src`.
    pub fn open(src: &'a mut dyn BlockSource, base: u64) -> io::Result<Self> {
        let mut sector0 = vec![0u8; 512];
        src.read_at(base, &mut sector0)?;
        let boot = parse_ntfs_boot(&sector0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not an NTFS boot sector"))?;

        // Bootstrap: read record 0 ($MFT) from the boot sector's MFT LCN,
        // then use its own $DATA runs as the authoritative MFT map (the MFT
        // itself can be fragmented).
        let rec_size = boot.mft_record_size as usize;
        let mut rec0 = vec![0u8; rec_size];
        src.read_at(base + boot.mft_lcn * boot.cluster_size, &mut rec0)?;
        let parsed0 = parse_record(
            &mut rec0,
            0,
            boot.bytes_per_sector as usize,
            boot.total_clusters,
        )
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "$MFT record 0 is corrupt"))?;

        let (mft_runs, mft_bytes) = if parsed0.data_runs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "$MFT has no data runs",
            ));
        } else {
            let bytes = parsed0.data_size;
            (parsed0.data_runs, bytes)
        };

        let mut vol = Self {
            src,
            base,
            boot,
            mft_runs,
            mft_bytes,
            bitmap: None,
        };
        vol.load_bitmap();
        Ok(vol)
    }

    /// Read `buf` from a run-mapped stream at `offset` (sparse -> zeros).
    fn read_runs(&mut self, runs: &[Run], offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let cs = self.boot.cluster_size;
        let mut done = 0usize;
        while done < buf.len() {
            let want_off = offset + done as u64;
            // Find the run containing want_off.
            let mut run_start = 0u64; // byte offset of current run within stream
            let mut found = None;
            for r in runs {
                let run_len = r.clusters * cs;
                if want_off < run_start + run_len {
                    found = Some((r, want_off - run_start));
                    break;
                }
                run_start += run_len;
            }
            let Some((run, within)) = found else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "read past end of run list",
                ));
            };
            let run_remaining = run.clusters * cs - within;
            let n = ((buf.len() - done) as u64).min(run_remaining) as usize;
            match run.lcn {
                Some(lcn) => {
                    let abs = self.base + lcn * cs + within;
                    self.src.read_at(abs, &mut buf[done..done + n])?;
                }
                None => buf[done..done + n].fill(0),
            }
            done += n;
        }
        Ok(())
    }

    fn load_bitmap(&mut self) {
        let Some(mut rec) = self.read_record(BITMAP_RECORD).ok().flatten() else {
            return;
        };
        let parsed = parse_record(
            &mut rec,
            BITMAP_RECORD,
            self.boot.bytes_per_sector as usize,
            self.boot.total_clusters,
        );
        let Some(p) = parsed else { return };
        if p.data_size == 0 || p.data_size > MAX_BITMAP_BYTES {
            return;
        }
        let mut bm = vec![0u8; p.data_size as usize];
        let runs = p.data_runs.clone();
        if let Some(resident) = p.resident_data {
            let n = bm.len().min(resident.len());
            bm[..n].copy_from_slice(&resident[..n]);
        } else if self.read_runs(&runs, 0, &mut bm).is_err() {
            return;
        }
        self.bitmap = Some(bm);
    }

    fn cluster_allocated(&self, lcn: u64) -> Option<bool> {
        let bm = self.bitmap.as_ref()?;
        let byte = bm.get((lcn / 8) as usize)?;
        Some(byte & (1 << (lcn % 8)) != 0)
    }

    pub fn record_count(&self) -> u64 {
        (self.mft_bytes / self.boot.mft_record_size as u64).min(MAX_RECORDS)
    }

    /// Raw bytes of MFT record `n` (fixups NOT yet applied), or Ok(None)
    /// past the MFT end.
    fn read_record(&mut self, n: u64) -> io::Result<Option<Vec<u8>>> {
        let rs = self.boot.mft_record_size as u64;
        let off = n * rs;
        if off + rs > self.mft_bytes {
            return Ok(None);
        }
        let mut buf = vec![0u8; rs as usize];
        let runs = self.mft_runs.clone();
        self.read_runs(&runs, off, &mut buf)?;
        Ok(Some(buf))
    }

    fn parse_one(&mut self, n: u64) -> io::Result<Option<ParsedRecord>> {
        let Some(mut raw) = self.read_record(n)? else {
            return Ok(None);
        };
        Ok(parse_record(
            &mut raw,
            n,
            self.boot.bytes_per_sector as usize,
            self.boot.total_clusters,
        ))
    }

    /// Walk the whole MFT. Returns the files (and directories) found, with
    /// paths reconstructed and deleted entries scored for overwrite.
    pub fn list_files(&mut self, progress: &mut dyn FnMut(u64, u64)) -> io::Result<Vec<NtfsFile>> {
        let count = self.record_count();
        let mut parsed: Vec<ParsedRecord> = Vec::new();
        // record -> (name, parent, in_use, seq) for path reconstruction.
        let mut dir_index: HashMap<u64, (String, u64, bool, u16)> = HashMap::new();

        for n in 0..count {
            progress(n, count);
            let Some(p) = self.parse_one(n)? else { continue };
            if p.is_extension {
                continue;
            }
            if let Some(name) = &p.best_name {
                if p.is_dir {
                    dir_index.insert(n, (name.name.clone(), name.parent_record, p.in_use, p.sequence));
                }
            }
            // Records 0-23 are filesystem metadata ($MFT, $Bitmap, root, ...):
            // index the directories among them (root!) but don't list them.
            if n < 24 {
                continue;
            }
            if p.best_name.is_some() {
                parsed.push(p);
            }
        }

        let mut out = Vec::with_capacity(parsed.len());
        for p in parsed {
            let name_attr = match &p.best_name {
                Some(a) => a.clone(),
                None => continue,
            };
            let deleted = !p.in_use;
            let (path, chain_ok) = self.build_path(&dir_index, &name_attr);

            // Confidence: resident data is intact by definition; otherwise
            // count how many of the file's clusters are allocated again.
            let (confidence, pct) = if !deleted {
                (Confidence::Good, 0)
            } else if p.resident_data.is_some() {
                (Confidence::Resident, 0)
            } else if p.data_runs.is_empty() {
                (Confidence::Unknown, 0)
            } else if self.bitmap.is_some() {
                let total = runs_clusters(&p.data_runs).max(1);
                let mut realloc = 0u64;
                for r in &p.data_runs {
                    if let Some(lcn) = r.lcn {
                        for c in 0..r.clusters {
                            if self.cluster_allocated(lcn + c) == Some(true) {
                                realloc += 1;
                            }
                        }
                    }
                }
                let pct = ((realloc * 100) / total) as u8;
                if realloc == 0 {
                    (Confidence::Good, 0)
                } else {
                    (Confidence::PartlyOverwritten, pct)
                }
            } else {
                (Confidence::Unknown, 0)
            };

            let size = if p.data_size > 0 {
                p.data_size
            } else {
                name_attr.real_size
            };
            out.push(NtfsFile {
                record: p.record_no,
                deleted,
                is_dir: p.is_dir,
                name: name_attr.name.clone(),
                path: if chain_ok { path } else { format!("?/{path}") },
                size,
                created: p.std_created,
                modified: p.std_modified,
                confidence: if p.has_attr_list { Confidence::Unknown } else { confidence },
                overwritten_pct: pct,
                has_attr_list: p.has_attr_list,
                ads_count: p.ads_count,
            });
        }
        Ok(out)
    }

    /// Parent-chain walk. Returns (path, chain_ok): chain_ok is false when a
    /// parent is missing, reused for something else, or the chain loops.
    fn build_path(
        &self,
        dirs: &HashMap<u64, (String, u64, bool, u16)>,
        name: &super::record::FileNameAttr,
    ) -> (String, bool) {
        let mut parts = vec![name.name.clone()];
        let mut cur = name.parent_record;
        for _ in 0..MAX_PATH_DEPTH {
            if cur == ROOT_RECORD {
                parts.reverse();
                return (parts.join("/"), true);
            }
            match dirs.get(&cur) {
                Some((dname, dparent, _in_use, _seq)) => {
                    if *dparent == cur {
                        break; // self-parent: corrupt chain
                    }
                    parts.push(dname.clone());
                    cur = *dparent;
                }
                None => break, // parent missing or reused
            }
        }
        parts.reverse();
        (parts.join("/"), false)
    }

    /// Stream a file's contents to `write` in bounded chunks. Returns bytes
    /// written. For deleted files this reads whatever the clusters hold NOW
    /// — the caller shows confidence for honesty.
    pub fn extract_to(
        &mut self,
        record_no: u64,
        write: &mut dyn io::Write,
    ) -> io::Result<u64> {
        let p = self
            .parse_one(record_no)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "record out of range"))?;
        if let Some(data) = &p.resident_data {
            write.write_all(data)?;
            return Ok(data.len() as u64);
        }
        if p.data_runs.is_empty() {
            return Ok(0);
        }
        let total = p.data_size.min(runs_clusters(&p.data_runs) * self.boot.cluster_size);
        let runs = p.data_runs.clone();
        let mut buf = vec![0u8; 1 << 20];
        let mut done = 0u64;
        while done < total {
            let n = ((total - done).min(buf.len() as u64)) as usize;
            self.read_runs(&runs, done, &mut buf[..n])?;
            write.write_all(&buf[..n])?;
            done += n as u64;
        }
        Ok(done)
    }
}
