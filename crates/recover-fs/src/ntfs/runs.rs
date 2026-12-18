//! NTFS data-run decoding.
//!
//! A non-resident attribute stores its cluster mapping as a packed run list:
//! each run starts with a header byte whose LOW nibble is the byte-length of
//! the run-length field and HIGH nibble the byte-length of the LCN-delta
//! field (0 = sparse run, no delta bytes). Deltas are SIGNED and relative to
//! the previous run's LCN. A 0x00 header ends the list.
//!
//! Worked example from docs/research/B-filesystems.md: `21 18 34 56 00`
//! -> header 0x21: 1 length byte (0x18 = 24 clusters), 2 offset bytes
//! (0x5634 = LCN 22068). One run: 24 clusters at LCN 22068.

/// One run: `lcn == None` is a sparse run (reads as zeros).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub lcn: Option<u64>,
    pub clusters: u64,
}

/// Fuel: more runs than this in ONE attribute means corrupt/crafted data.
const MAX_RUNS: usize = 100_000;

/// Decode a run list. `total_clusters` bounds every LCN (hostile input).
/// Returns the runs and the number of bytes consumed, or None on corruption.
pub fn decode_runs(data: &[u8], total_clusters: u64) -> Option<(Vec<Run>, usize)> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut lcn: i64 = 0;

    loop {
        let header = *data.get(pos)?;
        if header == 0 {
            pos += 1;
            break;
        }
        if runs.len() >= MAX_RUNS {
            return None;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = (header >> 4) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return None;
        }
        pos += 1;

        // Run length: little-endian unsigned, len_size bytes.
        let len_bytes = data.get(pos..pos + len_size)?;
        let mut clusters = 0u64;
        for (i, &b) in len_bytes.iter().enumerate() {
            clusters |= (b as u64) << (8 * i);
        }
        pos += len_size;
        if clusters == 0 {
            return None;
        }

        if off_size == 0 {
            // Sparse run: allocated no clusters; reads as zeros.
            runs.push(Run { lcn: None, clusters });
            continue;
        }

        // LCN delta: little-endian SIGNED, off_size bytes (sign-extend).
        let off_bytes = data.get(pos..pos + off_size)?;
        let mut delta = 0i64;
        for (i, &b) in off_bytes.iter().enumerate() {
            delta |= (b as i64) << (8 * i);
        }
        let sign_bit = 1i64 << (8 * off_size - 1);
        if delta & sign_bit != 0 {
            delta -= 1i64 << (8 * off_size);
        }
        pos += off_size;

        lcn = lcn.checked_add(delta)?;
        if lcn < 0 || (lcn as u64) >= total_clusters {
            return None;
        }
        let start = lcn as u64;
        if start.checked_add(clusters)? > total_clusters {
            return None;
        }
        runs.push(Run { lcn: Some(start), clusters });
    }
    Some((runs, pos))
}

/// Total clusters covered by a run list.
pub fn runs_clusters(runs: &[Run]) -> u64 {
    runs.iter().map(|r| r.clusters).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worked_example_from_research() {
        let (runs, used) = decode_runs(&[0x21, 0x18, 0x34, 0x56, 0x00], 1 << 32).expect("decodes");
        assert_eq!(used, 5);
        assert_eq!(runs, vec![Run { lcn: Some(0x5634), clusters: 0x18 }]);
    }

    #[test]
    fn fragmented_with_backward_jump() {
        // Run 1: 0x11 01 30 -> 1 cluster at LCN 0x30.
        // Run 2: 0x11 02 D0 -> 2 clusters at LCN 0x30 + (-0x30) = 0: delta
        // 0xD0 sign-extends to -48.
        let (runs, _) = decode_runs(&[0x11, 0x01, 0x30, 0x11, 0x02, 0xD0, 0x00], 1000).expect("ok");
        assert_eq!(
            runs,
            vec![
                Run { lcn: Some(0x30), clusters: 1 },
                Run { lcn: Some(0), clusters: 2 },
            ]
        );
    }

    #[test]
    fn sparse_run() {
        // 0x01 04 -> sparse 4 clusters (offset size 0); then 0x11 01 10.
        let (runs, _) = decode_runs(&[0x01, 0x04, 0x11, 0x01, 0x10, 0x00], 1000).expect("ok");
        assert_eq!(runs[0], Run { lcn: None, clusters: 4 });
        assert_eq!(runs[1], Run { lcn: Some(0x10), clusters: 1 });
    }

    #[test]
    fn hostile_runs_rejected() {
        // LCN past the volume.
        assert!(decode_runs(&[0x21, 0x18, 0x34, 0x56, 0x00], 0x100).is_none());
        // Zero-length run.
        assert!(decode_runs(&[0x11, 0x00, 0x10, 0x00], 1000).is_none());
        // Truncated list (no terminator, runs off the end).
        assert!(decode_runs(&[0x21, 0x18], 1000).is_none());
        // Negative absolute LCN.
        assert!(decode_runs(&[0x11, 0x01, 0xFF, 0x00], 1000).is_none());
        // Run length overflowing past total clusters.
        assert!(decode_runs(&[0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x01, 0x00], 1000).is_none());
    }
}
