//! FAT32 volume walker: traverse the directory tree (deleted entries
//! included), score deleted files against the FAT, extract data.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;

use recover_device::BlockSource;

use crate::entry::{Confidence, FileEntry, Volume};

use super::boot::{parse_fat32_boot, FatBoot};
use super::dir::{assemble_lfn, parse_dir_entry, DirEntry};

/// End-of-chain marker range (FAT32 entries are 28-bit).
const EOC: u32 = 0x0FFF_FFF8;
/// Fuel limits — a crafted volume must not make us loop or balloon.
const MAX_CHAIN: usize = 1 << 21; // 2M clusters = 8 TiB at 4 KiB
const MAX_DIRS: usize = 100_000;
const MAX_ENTRIES: u64 = 2_000_000;
const MAX_LFN_PARTS: usize = 20;
/// How far to trust the contiguity assumption when reading a DELETED
/// directory's clusters (its FAT chain is gone).
const MAX_DELETED_DIR_CLUSTERS: u32 = 256;

struct Target {
    first_cluster: u32,
    size: u64,
    deleted: bool,
}

pub struct FatVolume<'a> {
    src: &'a mut dyn BlockSource,
    base: u64,
    pub boot: FatBoot,
    targets: HashMap<u64, Target>,
}

impl<'a> FatVolume<'a> {
    pub fn open(src: &'a mut dyn BlockSource, base: u64) -> io::Result<Self> {
        let mut sector0 = vec![0u8; 512];
        src.read_at(base, &mut sector0)?;
        let boot = parse_fat32_boot(&sector0).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "not a FAT32 boot sector")
        })?;
        Ok(Self { src, base, boot, targets: HashMap::new() })
    }

    fn fat_entry(&mut self, cluster: u32) -> io::Result<u32> {
        let mut b = [0u8; 4];
        self.src
            .read_at(self.base + self.boot.fat_offset + cluster as u64 * 4, &mut b)?;
        Ok(u32::from_le_bytes(b) & 0x0FFF_FFFF)
    }

    fn read_cluster(&mut self, cluster: u32, buf: &mut [u8]) -> io::Result<()> {
        let off = self.boot.cluster_offset(cluster).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "cluster out of range")
        })?;
        self.src.read_at(self.base + off, buf)
    }

    /// Follow the FAT chain from `start` (for ACTIVE files/dirs).
    fn chain(&mut self, start: u32) -> io::Result<Vec<u32>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = start;
        while self.boot.cluster_valid(cur) && seen.insert(cur) && out.len() < MAX_CHAIN {
            out.push(cur);
            let next = self.fat_entry(cur)?;
            if next >= EOC {
                break;
            }
            cur = next;
        }
        Ok(out)
    }

    /// Clusters to read for a DELETED directory: its chain is zeroed, so
    /// assume contiguity while the FAT says the clusters are still free.
    fn deleted_dir_clusters(&mut self, start: u32) -> io::Result<Vec<u32>> {
        let mut out = Vec::new();
        for i in 0..MAX_DELETED_DIR_CLUSTERS {
            let c = match start.checked_add(i) {
                Some(c) if self.boot.cluster_valid(c) => c,
                _ => break,
            };
            // First cluster is read even if reused (we want whatever's left);
            // later ones only while still free.
            if i > 0 && self.fat_entry(c)? != 0 {
                break;
            }
            out.push(c);
        }
        Ok(out)
    }

    /// Of the `n` clusters starting at `start`, how many are allocated again?
    /// Reads the FAT in bounded chunks.
    fn count_reallocated(&mut self, start: u32, n: u64) -> io::Result<(u64, u64)> {
        let end = (start as u64 + n).min(2 + self.boot.cluster_count);
        let mut scanned = 0u64;
        let mut allocated = 0u64;
        let mut cur = start as u64;
        let mut buf = vec![0u8; 64 << 10];
        while cur < end {
            let take = ((end - cur) * 4).min(buf.len() as u64) as usize;
            self.src
                .read_at(self.base + self.boot.fat_offset + cur * 4, &mut buf[..take])?;
            for e in buf[..take].chunks_exact(4) {
                let v = u32::from_le_bytes([e[0], e[1], e[2], e[3]]) & 0x0FFF_FFFF;
                scanned += 1;
                if v != 0 {
                    allocated += 1;
                }
            }
            cur += (take / 4) as u64;
        }
        Ok((scanned, allocated))
    }

    fn clusters_for(&self, size: u64) -> u64 {
        size.div_ceil(self.boot.cluster_size).max(1)
    }
}

impl Volume for FatVolume<'_> {
    fn fs_name(&self) -> &'static str {
        "FAT32"
    }

    fn list_files(&mut self, progress: &mut dyn FnMut(u64, u64)) -> io::Result<Vec<FileEntry>> {
        let mut out = Vec::new();
        self.targets.clear();
        let mut queue: VecDeque<(u32, String, bool)> = VecDeque::new();
        let mut visited_dirs = HashSet::new();
        queue.push_back((self.boot.root_cluster, String::new(), false));
        visited_dirs.insert(self.boot.root_cluster);

        let mut entries_seen = 0u64;
        let mut dirs_done = 0usize;
        let cluster_size = self.boot.cluster_size as usize;

        while let Some((dir_cluster, prefix, parent_deleted)) = queue.pop_front() {
            if dirs_done >= MAX_DIRS {
                break;
            }
            dirs_done += 1;
            let clusters = if parent_deleted {
                self.deleted_dir_clusters(dir_cluster)?
            } else {
                self.chain(dir_cluster)?
            };

            let mut lfn_parts: Vec<[u16; 13]> = Vec::new();
            let mut buf = vec![0u8; cluster_size];
            'dir: for c in clusters {
                self.read_cluster(c, &mut buf)?;
                let cluster_off = match self.boot.cluster_offset(c) {
                    Some(o) => o,
                    None => continue,
                };
                for (i, raw) in buf.chunks_exact(32).enumerate() {
                    entries_seen += 1;
                    progress(entries_seen, 0);
                    if entries_seen > MAX_ENTRIES {
                        break 'dir;
                    }
                    match parse_dir_entry(raw) {
                        DirEntry::End => {
                            // In a healthy directory nothing follows; in a
                            // damaged one later clusters are noise anyway.
                            break 'dir;
                        }
                        DirEntry::Lfn { part } => {
                            if lfn_parts.len() < MAX_LFN_PARTS {
                                lfn_parts.push(part);
                            } else {
                                lfn_parts.clear();
                            }
                        }
                        DirEntry::Skip => lfn_parts.clear(),
                        DirEntry::Short(s) => {
                            let lfn = assemble_lfn(&lfn_parts);
                            lfn_parts.clear();
                            if s.is_dot {
                                continue;
                            }
                            let mut notes = Vec::new();
                            let name = match lfn {
                                Some(n) => n,
                                None => {
                                    if s.deleted {
                                        notes.push(
                                            "first character of name lost on delete".to_string(),
                                        );
                                    }
                                    s.name.clone()
                                }
                            };
                            let deleted = s.deleted || parent_deleted;
                            let path =
                                if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                            let id = cluster_off + i as u64 * 32;

                            let (confidence, pct) = if !deleted {
                                (Confidence::Good, 0u8)
                            } else if !s.is_dir && s.size == 0 {
                                (Confidence::Resident, 0) // nothing to lose
                            } else if !self.boot.cluster_valid(s.first_cluster) {
                                notes.push("start cluster lost or invalid".to_string());
                                (Confidence::Unknown, 0)
                            } else {
                                let n = self.clusters_for(s.size as u64);
                                let (scanned, alloc) = self.count_reallocated(s.first_cluster, n)?;
                                if scanned < n {
                                    notes.push("file runs past end of volume".to_string());
                                }
                                if alloc == 0 {
                                    (Confidence::Good, 0)
                                } else {
                                    (
                                        Confidence::PartlyOverwritten,
                                        ((alloc * 100) / scanned.max(1)) as u8,
                                    )
                                }
                            };
                            if deleted && !s.is_dir {
                                notes.push(
                                    "FAT chain destroyed on delete; assuming contiguous".to_string(),
                                );
                            }

                            if s.is_dir
                                && self.boot.cluster_valid(s.first_cluster)
                                && visited_dirs.insert(s.first_cluster)
                                && queue.len() < MAX_DIRS
                            {
                                queue.push_back((s.first_cluster, path.clone(), deleted));
                            }

                            self.targets.insert(
                                id,
                                Target {
                                    first_cluster: s.first_cluster,
                                    size: if s.is_dir { 0 } else { s.size as u64 },
                                    deleted,
                                },
                            );
                            out.push(FileEntry {
                                id,
                                deleted,
                                is_dir: s.is_dir,
                                name,
                                path,
                                size: if s.is_dir { 0 } else { s.size as u64 },
                                created: s.created,
                                modified: s.modified,
                                confidence,
                                overwritten_pct: pct,
                                notes,
                            });
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn extract_to(&mut self, id: u64, write: &mut dyn io::Write) -> io::Result<u64> {
        let (first, size, deleted) = {
            let t = self.targets.get(&id).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "unknown file id (run list first)")
            })?;
            (t.first_cluster, t.size, t.deleted)
        };
        if size == 0 {
            return Ok(0);
        }
        if !self.boot.cluster_valid(first) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "start cluster lost or invalid; data not reachable from metadata",
            ));
        }
        let cs = self.boot.cluster_size;
        let nclusters = self.clusters_for(size);
        // Deleted: FAT chain is gone -> contiguous assumption.
        // Active: follow the real chain.
        let clusters: Vec<u32> = if deleted {
            (0..nclusters)
                .map_while(|i| {
                    let c = first.checked_add(i as u32)?;
                    self.boot.cluster_valid(c).then_some(c)
                })
                .collect()
        } else {
            self.chain(first)?
        };

        let mut buf = vec![0u8; cs as usize];
        let mut done = 0u64;
        for c in clusters {
            if done >= size {
                break;
            }
            self.read_cluster(c, &mut buf)?;
            let n = (size - done).min(cs) as usize;
            write.write_all(&buf[..n])?;
            done += n as u64;
        }
        if done < size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("only {done} of {size} bytes reachable"),
            ));
        }
        Ok(done)
    }
}
