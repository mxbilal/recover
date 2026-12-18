//! exFAT volume walker: directory entry sets (deleted ones included),
//! allocation-bitmap confidence, extraction.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;

use recover_device::BlockSource;

use crate::entry::{dos_to_filetime, Confidence, FileEntry, Volume};

use super::boot::{parse_exfat_boot, ExfatBoot};

/// exFAT FAT terminal values: 0xFFFFFFF7 = bad, 0xFFFFFFFF = end of chain.
const FAT_TERMINAL: u32 = 0xFFFF_FFF7;
const MAX_CHAIN: usize = 1 << 21;
const MAX_DIRS: usize = 100_000;
const MAX_ENTRIES: u64 = 2_000_000;
/// Load the allocation bitmap only up to this size (covers large volumes;
/// 64 MiB of bitmap = 512 M clusters).
const MAX_BITMAP_BYTES: u64 = 64 << 20;

const TYPE_BITMAP: u8 = 0x01;
const TYPE_FILE: u8 = 0x05;
const TYPE_STREAM: u8 = 0x40;
const TYPE_NAME: u8 = 0x41;

struct Target {
    first_cluster: u32,
    size: u64,
    no_fat_chain: bool,
    deleted: bool,
}

pub struct ExfatVolume<'a> {
    src: &'a mut dyn BlockSource,
    base: u64,
    pub boot: ExfatBoot,
    bitmap: Option<Vec<u8>>,
    targets: HashMap<u64, Target>,
}

/// An entry set being assembled while scanning a directory.
#[derive(Default)]
struct PendingSet {
    id: u64,
    deleted: bool,
    is_dir: bool,
    created: u64,
    modified: u64,
    secondaries_left: u8,
    // From the stream extension:
    first_cluster: u32,
    data_len: u64,
    no_fat_chain: bool,
    name_len: u8,
    name_units: Vec<u16>,
    have_stream: bool,
}

impl<'a> ExfatVolume<'a> {
    pub fn open(src: &'a mut dyn BlockSource, base: u64) -> io::Result<Self> {
        let mut sector0 = vec![0u8; 512];
        src.read_at(base, &mut sector0)?;
        let boot = parse_exfat_boot(&sector0).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "not an exFAT boot sector")
        })?;
        let mut vol = Self { src, base, boot, bitmap: None, targets: HashMap::new() };
        vol.load_bitmap()?;
        Ok(vol)
    }

    fn fat_entry(&mut self, cluster: u32) -> io::Result<u32> {
        let mut b = [0u8; 4];
        self.src
            .read_at(self.base + self.boot.fat_offset + cluster as u64 * 4, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_cluster(&mut self, cluster: u32, buf: &mut [u8]) -> io::Result<()> {
        let off = self.boot.cluster_offset(cluster).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "cluster out of range")
        })?;
        self.src.read_at(self.base + off, buf)
    }

    fn chain(&mut self, start: u32) -> io::Result<Vec<u32>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = start;
        while self.boot.cluster_valid(cur) && seen.insert(cur) && out.len() < MAX_CHAIN {
            out.push(cur);
            let next = self.fat_entry(cur)?;
            if next >= FAT_TERMINAL {
                break;
            }
            cur = next;
        }
        Ok(out)
    }

    /// Clusters holding a file/dir of `size` bytes starting at `first`.
    /// NoFatChain means contiguous by definition. With a FAT chain, deleted
    /// entries may have lost it — fall back to contiguity when it's short.
    fn file_clusters(
        &mut self,
        first: u32,
        size: u64,
        no_fat_chain: bool,
        deleted: bool,
    ) -> io::Result<(Vec<u32>, bool)> {
        let n = size.div_ceil(self.boot.cluster_size).max(1).min(MAX_CHAIN as u64) as u32;
        let contiguous = |boot: &ExfatBoot| -> Vec<u32> {
            (0..n)
                .map_while(|i| {
                    let c = first.checked_add(i)?;
                    boot.cluster_valid(c).then_some(c)
                })
                .collect()
        };
        if no_fat_chain {
            return Ok((contiguous(&self.boot), false));
        }
        let ch = self.chain(first)?;
        if (ch.len() as u64) < n as u64 && deleted {
            // Chain destroyed or truncated; contiguity is the best guess.
            return Ok((contiguous(&self.boot), true));
        }
        Ok((ch, false))
    }

    fn load_bitmap(&mut self) -> io::Result<()> {
        // The allocation bitmap is described by a 0x81 entry in the root
        // directory. Scan the root's first chain for it.
        let root = self.boot.root_cluster;
        let cs = self.boot.cluster_size as usize;
        let clusters = self.chain(root)?;
        let mut buf = vec![0u8; cs];
        for c in clusters {
            self.read_cluster(c, &mut buf)?;
            for raw in buf.chunks_exact(32) {
                if raw[0] == 0x00 {
                    return Ok(());
                }
                if raw[0] & 0x7F == TYPE_BITMAP && raw[0] & 0x80 != 0 {
                    let first = u32::from_le_bytes(raw[20..24].try_into().unwrap_or_default());
                    let len = u64::from_le_bytes(raw[24..32].try_into().unwrap_or_default());
                    if len == 0 || len > MAX_BITMAP_BYTES || !self.boot.cluster_valid(first) {
                        return Ok(());
                    }
                    let (clusters, _) = self.file_clusters(first, len, false, false)?;
                    let mut bm = vec![0u8; len as usize];
                    let mut done = 0usize;
                    let mut cbuf = vec![0u8; cs];
                    for bc in clusters {
                        if done >= bm.len() {
                            break;
                        }
                        self.read_cluster(bc, &mut cbuf)?;
                        let n = (bm.len() - done).min(cs);
                        bm[done..done + n].copy_from_slice(&cbuf[..n]);
                        done += n;
                    }
                    self.bitmap = Some(bm);
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Is the cluster currently allocated? Bit 0 of byte 0 = cluster 2.
    fn cluster_allocated(&self, cluster: u32) -> Option<bool> {
        let bm = self.bitmap.as_ref()?;
        let idx = cluster.checked_sub(2)? as usize;
        let byte = bm.get(idx / 8)?;
        Some(byte & (1 << (idx % 8)) != 0)
    }
}

impl Volume for ExfatVolume<'_> {
    fn fs_name(&self) -> &'static str {
        "exFAT"
    }

    fn list_files(&mut self, progress: &mut dyn FnMut(u64, u64)) -> io::Result<Vec<FileEntry>> {
        let mut out = Vec::new();
        self.targets.clear();
        let cs = self.boot.cluster_size as usize;
        let mut queue: VecDeque<(u32, u64, bool, String, bool)> = VecDeque::new();
        // (first_cluster, size, no_fat_chain, path prefix, parent_deleted)
        queue.push_back((self.boot.root_cluster, 0, false, String::new(), false));
        let mut visited = HashSet::new();
        visited.insert(self.boot.root_cluster);

        let mut entries_seen = 0u64;
        let mut dirs_done = 0usize;

        while let Some((dir_first, dir_size, dir_nofat, prefix, parent_deleted)) = queue.pop_front()
        {
            if dirs_done >= MAX_DIRS {
                break;
            }
            dirs_done += 1;
            // Root has no recorded size: read its whole chain.
            let clusters = if dir_size == 0 {
                self.chain(dir_first)?
            } else {
                self.file_clusters(dir_first, dir_size, dir_nofat, parent_deleted)?.0
            };

            let mut set: Option<PendingSet> = None;
            let mut buf = vec![0u8; cs];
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
                    let t = raw[0];
                    if t == 0x00 {
                        break 'dir; // end of directory
                    }
                    let code = t & 0x7F;
                    let in_use = t & 0x80 != 0;
                    match code {
                        TYPE_FILE => {
                            // A new set begins; a dangling previous set is dropped.
                            let attrs = u16::from_le_bytes([raw[4], raw[5]]);
                            let create = u32::from_le_bytes(raw[8..12].try_into().unwrap_or_default());
                            let modif = u32::from_le_bytes(raw[12..16].try_into().unwrap_or_default());
                            set = Some(PendingSet {
                                id: cluster_off + i as u64 * 32,
                                deleted: !in_use || parent_deleted,
                                is_dir: attrs & 0x10 != 0,
                                created: dos_to_filetime((create >> 16) as u16, create as u16),
                                modified: dos_to_filetime((modif >> 16) as u16, modif as u16),
                                secondaries_left: raw[1],
                                ..Default::default()
                            });
                        }
                        TYPE_STREAM => {
                            if let Some(s) = set.as_mut() {
                                if s.secondaries_left > 0 && !s.have_stream {
                                    s.no_fat_chain = raw[1] & 0x02 != 0;
                                    s.name_len = raw[3];
                                    s.first_cluster =
                                        u32::from_le_bytes(raw[20..24].try_into().unwrap_or_default());
                                    s.data_len =
                                        u64::from_le_bytes(raw[24..32].try_into().unwrap_or_default());
                                    s.have_stream = true;
                                    s.secondaries_left -= 1;
                                }
                            }
                        }
                        TYPE_NAME => {
                            if let Some(s) = set.as_mut() {
                                if s.secondaries_left > 0 && s.have_stream {
                                    for ch in raw[2..32].chunks_exact(2) {
                                        s.name_units.push(u16::from_le_bytes([ch[0], ch[1]]));
                                    }
                                    s.secondaries_left -= 1;
                                }
                            }
                        }
                        _ => {
                            set = None; // bitmap/upcase/label or unknown
                            continue;
                        }
                    }

                    // Set complete?
                    let complete = set
                        .as_ref()
                        .is_some_and(|s| s.have_stream && s.secondaries_left == 0 && !s.name_units.is_empty());
                    if !complete {
                        continue;
                    }
                    let s = set.take().unwrap_or_default();
                    let nlen = (s.name_len as usize).min(s.name_units.len());
                    if nlen == 0 {
                        continue;
                    }
                    let name = String::from_utf16_lossy(&s.name_units[..nlen]);
                    let name: String = name.chars().filter(|c| (*c as u32) >= 0x20).collect();
                    if name.is_empty() {
                        continue;
                    }
                    let path =
                        if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };

                    let mut notes = Vec::new();
                    let (confidence, pct) = if !s.deleted {
                        (Confidence::Good, 0u8)
                    } else if s.data_len == 0 {
                        (Confidence::Resident, 0)
                    } else if !self.boot.cluster_valid(s.first_cluster) {
                        notes.push("start cluster lost or invalid".to_string());
                        (Confidence::Unknown, 0)
                    } else {
                        let (clusters, assumed) =
                            self.file_clusters(s.first_cluster, s.data_len, s.no_fat_chain, true)?;
                        if assumed {
                            notes.push("FAT chain lost; assuming contiguous".to_string());
                        }
                        match self.bitmap.as_ref() {
                            None => (Confidence::Unknown, 0),
                            Some(_) => {
                                let mut alloc = 0u64;
                                for &c in &clusters {
                                    if self.cluster_allocated(c) == Some(true) {
                                        alloc += 1;
                                    }
                                }
                                if alloc == 0 {
                                    (Confidence::Good, 0)
                                } else {
                                    (
                                        Confidence::PartlyOverwritten,
                                        ((alloc * 100) / (clusters.len().max(1) as u64)) as u8,
                                    )
                                }
                            }
                        }
                    };

                    if s.is_dir
                        && self.boot.cluster_valid(s.first_cluster)
                        && visited.insert(s.first_cluster)
                        && queue.len() < MAX_DIRS
                    {
                        queue.push_back((
                            s.first_cluster,
                            s.data_len,
                            s.no_fat_chain,
                            path.clone(),
                            s.deleted,
                        ));
                    }

                    self.targets.insert(
                        s.id,
                        Target {
                            first_cluster: s.first_cluster,
                            size: if s.is_dir { 0 } else { s.data_len },
                            no_fat_chain: s.no_fat_chain,
                            deleted: s.deleted,
                        },
                    );
                    out.push(FileEntry {
                        id: s.id,
                        deleted: s.deleted,
                        is_dir: s.is_dir,
                        name,
                        path,
                        size: if s.is_dir { 0 } else { s.data_len },
                        created: s.created,
                        modified: s.modified,
                        confidence,
                        overwritten_pct: pct,
                        notes,
                    });
                }
            }
        }
        Ok(out)
    }

    fn extract_to(&mut self, id: u64, write: &mut dyn io::Write) -> io::Result<u64> {
        let (first, size, no_fat, deleted) = {
            let t = self.targets.get(&id).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "unknown file id (run list first)")
            })?;
            (t.first_cluster, t.size, t.no_fat_chain, t.deleted)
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
        let (clusters, _) = self.file_clusters(first, size, no_fat, deleted)?;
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
