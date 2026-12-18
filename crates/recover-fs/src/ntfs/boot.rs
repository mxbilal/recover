//! NTFS boot sector (field offsets per the published NTFS documentation,
//! e.g. flatcap linux-ntfs docs; no GPL code).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsBoot {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u64,
    pub cluster_size: u64,
    pub total_sectors: u64,
    pub total_clusters: u64,
    /// LCN of the $MFT start.
    pub mft_lcn: u64,
    pub mft_mirror_lcn: u64,
    /// Size of one MFT FILE record in bytes (1024 or 4096 in practice).
    pub mft_record_size: u32,
}

/// Parse and sanity-check an NTFS boot sector. All fields are hostile.
pub fn parse_ntfs_boot(s: &[u8]) -> Option<NtfsBoot> {
    if s.len() < 512 || &s[3..11] != b"NTFS    " || s[510] != 0x55 || s[511] != 0xAA {
        return None;
    }
    let bps = u16::from_le_bytes([s[11], s[12]]) as u32;
    if !(512..=4096).contains(&bps) || !bps.is_power_of_two() {
        return None;
    }
    // Sectors per cluster: <= 0x80 is a plain count; larger values encode
    // 2^(256 - v) (Windows 10+ huge-cluster volumes).
    let spc_raw = s[13];
    let spc: u64 = if spc_raw == 0 {
        return None;
    } else if spc_raw <= 0x80 {
        if !spc_raw.is_power_of_two() {
            return None;
        }
        spc_raw as u64
    } else {
        let shift = 256u16 - spc_raw as u16; // 0x80 < raw < 256 -> 1..=127
        if shift > 12 {
            return None; // 2^12 sectors/cluster already exceeds Windows' max
        }
        1u64 << shift
    };
    // Windows caps clusters at 2 MiB (NTFS since Win10 1709).
    let cluster_size = bps as u64 * spc;
    if cluster_size > (1 << 21) {
        return None;
    }

    let total_sectors = u64::from_le_bytes(s[0x28..0x30].try_into().ok()?);
    let mft_lcn = u64::from_le_bytes(s[0x30..0x38].try_into().ok()?);
    let mft_mirror_lcn = u64::from_le_bytes(s[0x38..0x40].try_into().ok()?);
    if total_sectors == 0 {
        return None;
    }
    let total_clusters = total_sectors / spc;
    if mft_lcn >= total_clusters {
        return None;
    }

    // Clusters-per-MFT-record is SIGNED: negative v means record size is
    // 2^(-v) bytes (typically 0xF6 -> 1024); positive means v clusters.
    let cpr = s[0x40] as i8;
    let mft_record_size: u64 = if cpr < 0 {
        let shift = -(cpr as i32);
        if !(8..=16).contains(&shift) {
            return None; // 256 B .. 64 KiB window
        }
        1u64 << shift
    } else {
        cpr as u64 * cluster_size
    };
    if !(512..=65536).contains(&mft_record_size) || !mft_record_size.is_power_of_two() {
        return None;
    }

    Some(NtfsBoot {
        bytes_per_sector: bps,
        sectors_per_cluster: spc,
        cluster_size,
        total_sectors,
        total_clusters,
        mft_lcn,
        mft_mirror_lcn,
        mft_record_size: mft_record_size as u32,
    })
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Boot sector for a small test volume: 512 B sectors, 1 sector/cluster,
    /// 1024 B MFT records.
    pub fn boot(total_sectors: u64, mft_lcn: u64) -> Vec<u8> {
        let mut s = vec![0u8; 512];
        s[0] = 0xEB;
        s[1] = 0x52;
        s[2] = 0x90;
        s[3..11].copy_from_slice(b"NTFS    ");
        s[11..13].copy_from_slice(&512u16.to_le_bytes());
        s[13] = 1; // sectors per cluster
        s[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
        s[0x30..0x38].copy_from_slice(&mft_lcn.to_le_bytes());
        s[0x38..0x40].copy_from_slice(&2u64.to_le_bytes());
        s[0x40] = 0xF6u8; // -10 -> 1024-byte records
        s[0x44] = 1;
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
    fn parses_typical_boot() {
        let b = parse_ntfs_boot(&boot(100000, 10)).expect("parses");
        assert_eq!(b.cluster_size, 512);
        assert_eq!(b.mft_record_size, 1024);
        assert_eq!(b.mft_lcn, 10);
        assert_eq!(b.total_clusters, 100000);
    }

    #[test]
    fn huge_cluster_encoding() {
        let mut s = boot(1 << 30, 10);
        s[13] = 0xF0; // 2^(256-240) = 65536 sectors/cluster? no: 2^16 -- implausible
        assert!(parse_ntfs_boot(&s).is_none(), "16 MiB+ clusters rejected");
        s[13] = 0xFD; // 2^3 = 8 sectors/cluster -> 4 KiB clusters
        let b = parse_ntfs_boot(&s).expect("parses");
        assert_eq!(b.cluster_size, 4096);
    }

    #[test]
    fn hostile_boots_rejected() {
        assert!(parse_ntfs_boot(&[0u8; 512]).is_none());
        let mut s = boot(100000, 10);
        s[13] = 3; // non-power-of-two spc
        assert!(parse_ntfs_boot(&s).is_none());
        let mut s = boot(100000, 10);
        s[0x40] = 0x7F; // absurd clusters-per-record
        assert!(parse_ntfs_boot(&s).is_none());
        // $MFT LCN beyond the volume
        assert!(parse_ntfs_boot(&boot(100, 1000)).is_none());
    }
}
