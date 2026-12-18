//! exFAT boot sector parsing.

#[derive(Debug, Clone, Copy)]
pub struct ExfatBoot {
    pub bytes_per_sector: u32,
    pub cluster_size: u64,
    /// Byte offset of the FAT from the volume start.
    pub fat_offset: u64,
    pub fat_bytes: u64,
    /// Byte offset of cluster 2 (the cluster heap) from the volume start.
    pub heap_offset: u64,
    /// Data clusters; valid cluster numbers are 2 .. 2 + cluster_count.
    pub cluster_count: u32,
    pub root_cluster: u32,
}

impl ExfatBoot {
    pub fn cluster_offset(&self, cluster: u32) -> Option<u64> {
        if !self.cluster_valid(cluster) {
            return None;
        }
        Some(self.heap_offset + (cluster as u64 - 2) * self.cluster_size)
    }
    pub fn cluster_valid(&self, cluster: u32) -> bool {
        cluster >= 2 && cluster.checked_sub(2).is_some_and(|c| c < self.cluster_count)
    }
}

/// Parse and sanity-check an exFAT boot sector. All fields hostile.
pub fn parse_exfat_boot(s: &[u8]) -> Option<ExfatBoot> {
    if s.len() < 512 || &s[3..11] != b"EXFAT   " || s[510] != 0x55 || s[511] != 0xAA {
        return None;
    }
    // MustBeZero region: distinguishes a real exFAT boot sector.
    if s[11..64].iter().any(|&b| b != 0) {
        return None;
    }
    let bps_shift = s[108];
    let spc_shift = s[109];
    if !(9..=12).contains(&bps_shift) {
        return None;
    }
    // Cluster size caps at 32 MiB per the exFAT specification.
    if bps_shift as u32 + spc_shift as u32 > 25 {
        return None;
    }
    let bps = 1u32 << bps_shift;
    let cluster_size = 1u64 << (bps_shift + spc_shift);

    let fat_offset_sec = u32::from_le_bytes(s[80..84].try_into().ok()?) as u64;
    let fat_length_sec = u32::from_le_bytes(s[84..88].try_into().ok()?) as u64;
    let heap_offset_sec = u32::from_le_bytes(s[88..92].try_into().ok()?) as u64;
    let cluster_count = u32::from_le_bytes(s[92..96].try_into().ok()?);
    let root_cluster = u32::from_le_bytes(s[96..100].try_into().ok()?);

    if fat_offset_sec < 24 || fat_length_sec == 0 || heap_offset_sec == 0 || cluster_count == 0 {
        return None;
    }
    // The FAT must be able to describe every cluster.
    if fat_length_sec * bps as u64 / 4 < cluster_count as u64 + 2 {
        return None;
    }
    let boot = ExfatBoot {
        bytes_per_sector: bps,
        cluster_size,
        fat_offset: fat_offset_sec * bps as u64,
        fat_bytes: fat_length_sec * bps as u64,
        heap_offset: heap_offset_sec * bps as u64,
        cluster_count,
        root_cluster,
    };
    if !boot.cluster_valid(root_cluster) {
        return None;
    }
    Some(boot)
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Boot sector for a small test volume: 512 B sectors, 512 B clusters,
    /// FAT at sector 24 (len 8), heap at sector 64.
    pub fn boot(cluster_count: u32, root_cluster: u32) -> Vec<u8> {
        let mut s = vec![0u8; 512];
        s[0] = 0xEB;
        s[1] = 0x76;
        s[2] = 0x90;
        s[3..11].copy_from_slice(b"EXFAT   ");
        s[80..84].copy_from_slice(&24u32.to_le_bytes()); // fat offset (sectors)
        s[84..88].copy_from_slice(&8u32.to_le_bytes()); // fat length (sectors)
        s[88..92].copy_from_slice(&64u32.to_le_bytes()); // heap offset
        s[92..96].copy_from_slice(&cluster_count.to_le_bytes());
        s[96..100].copy_from_slice(&root_cluster.to_le_bytes());
        s[108] = 9; // 512 B sectors
        s[109] = 0; // 1 sector per cluster
        s[110] = 1; // one FAT
        s[510] = 0x55;
        s[511] = 0xAA;
        s
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::boot;
    use super::*;

    #[test]
    fn parses_test_boot() {
        let b = parse_exfat_boot(&boot(1000, 4)).expect("parses");
        assert_eq!(b.cluster_size, 512);
        assert_eq!(b.fat_offset, 24 * 512);
        assert_eq!(b.heap_offset, 64 * 512);
        assert_eq!(b.cluster_offset(2), Some(64 * 512));
    }

    #[test]
    fn hostile_boots_rejected() {
        assert!(parse_exfat_boot(&[0u8; 512]).is_none());
        let mut s = boot(1000, 4);
        s[20] = 1; // MustBeZero violated
        assert!(parse_exfat_boot(&s).is_none());
        let mut s = boot(1000, 4);
        s[108] = 20; // absurd sector size
        assert!(parse_exfat_boot(&s).is_none());
        // Root cluster out of range.
        assert!(parse_exfat_boot(&boot(10, 5000)).is_none());
        // FAT too small for cluster count.
        assert!(parse_exfat_boot(&boot(2_000_000, 4)).is_none());
    }
}
