//! FAT32 BPB (BIOS Parameter Block) parsing.

#[derive(Debug, Clone, Copy)]
pub struct FatBoot {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub cluster_size: u64,
    /// Byte offset of the (first) FAT from the volume start.
    pub fat_offset: u64,
    pub fat_bytes: u64,
    /// Byte offset of cluster 2 from the volume start.
    pub data_offset: u64,
    /// Data clusters; valid cluster numbers are 2 .. 2 + cluster_count.
    pub cluster_count: u64,
    pub root_cluster: u32,
    pub total_bytes: u64,
}

impl FatBoot {
    /// Byte offset of a cluster, or None if out of range (hostile input).
    pub fn cluster_offset(&self, cluster: u32) -> Option<u64> {
        if !self.cluster_valid(cluster) {
            return None;
        }
        Some(self.data_offset + (cluster as u64 - 2) * self.cluster_size)
    }
    pub fn cluster_valid(&self, cluster: u32) -> bool {
        cluster >= 2 && (cluster as u64) < 2 + self.cluster_count
    }
}

/// Parse and sanity-check a FAT32 boot sector. All fields hostile.
pub fn parse_fat32_boot(s: &[u8]) -> Option<FatBoot> {
    if s.len() < 512 || s[510] != 0x55 || s[511] != 0xAA {
        return None;
    }
    // Plausible x86 jump — same gate detect.rs uses.
    if !(s[0] == 0xEB || s[0] == 0xE9) {
        return None;
    }
    let bps = u16::from_le_bytes([s[11], s[12]]) as u32;
    let spc = s[13] as u32;
    if !(512..=4096).contains(&bps) || !bps.is_power_of_two() {
        return None;
    }
    if spc == 0 || spc > 128 || !spc.is_power_of_two() {
        return None;
    }
    let reserved = u16::from_le_bytes([s[14], s[15]]) as u64;
    let num_fats = s[16] as u64;
    let root_entries = u16::from_le_bytes([s[17], s[18]]);
    let fat_sz16 = u16::from_le_bytes([s[22], s[23]]);
    let tot16 = u16::from_le_bytes([s[19], s[20]]) as u64;
    let tot32 = u32::from_le_bytes([s[32], s[33], s[34], s[35]]) as u64;
    let fat_sz32 = u32::from_le_bytes([s[36], s[37], s[38], s[39]]) as u64;
    let root_cluster = u32::from_le_bytes([s[44], s[45], s[46], s[47]]);

    // FAT32 signature: no 16-bit FAT size, no fixed root directory.
    if root_entries != 0 || fat_sz16 != 0 || fat_sz32 == 0 || reserved == 0 {
        return None;
    }
    if !(1..=2).contains(&num_fats) {
        return None;
    }
    let total_sectors = if tot32 != 0 { tot32 } else { tot16 };
    let first_data_sector = reserved + num_fats * fat_sz32;
    if total_sectors <= first_data_sector {
        return None;
    }
    let cluster_count = (total_sectors - first_data_sector) / spc as u64;
    if cluster_count == 0 || cluster_count > 0x0FFF_FFF0 {
        return None;
    }
    // The FAT must be able to describe every cluster.
    if fat_sz32 * bps as u64 / 4 < cluster_count + 2 {
        return None;
    }
    let boot = FatBoot {
        bytes_per_sector: bps,
        sectors_per_cluster: spc,
        cluster_size: bps as u64 * spc as u64,
        fat_offset: reserved * bps as u64,
        fat_bytes: fat_sz32 * bps as u64,
        data_offset: first_data_sector * bps as u64,
        cluster_count,
        root_cluster,
        total_bytes: total_sectors * bps as u64,
    };
    if !boot.cluster_valid(root_cluster) {
        return None;
    }
    Some(boot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::testutil::fat32_boot;

    #[test]
    fn parses_detect_testutil_boot() {
        // Shared builder: 512 bps, 8 spc, 32 reserved, 2 FATs of 61084 sectors.
        let b = parse_fat32_boot(&fat32_boot(b"MY USB     ")).expect("parses");
        assert_eq!(b.bytes_per_sector, 512);
        assert_eq!(b.cluster_size, 4096);
        assert_eq!(b.fat_offset, 32 * 512);
        assert_eq!(b.data_offset, (32 + 2 * 61084) * 512);
        assert!(b.cluster_valid(b.root_cluster));
    }

    #[test]
    fn hostile_boots_rejected() {
        assert!(parse_fat32_boot(&[0u8; 512]).is_none());
        let mut s = fat32_boot(b"X          ");
        s[13] = 0; // zero sectors/cluster
        assert!(parse_fat32_boot(&s).is_none());
        let mut s = fat32_boot(b"X          ");
        s[36..40].copy_from_slice(&0u32.to_le_bytes()); // no FAT32 size
        assert!(parse_fat32_boot(&s).is_none());
        let mut s = fat32_boot(b"X          ");
        s[44..48].copy_from_slice(&0x0FFF_FF00u32.to_le_bytes()); // root cluster out of range
        assert!(parse_fat32_boot(&s).is_none());
    }
}
