//! Rescue map: which byte ranges of the source are rescued, bad, or untried.
//!
//! The on-disk format is GNU ddrescue's mapfile (a plain-text format; we
//! reimplement it from its published documentation), so users can continue a
//! rescue in either tool. Statuses we use:
//!
//! - `?` non-tried
//! - `*` failed big read, not yet scraped ("non-trimmed")
//! - `-` bad sector (scraped and still unreadable)
//! - `+` rescued
//!
//! The model is a sorted, non-overlapping, gap-free list of ranges covering
//! `[0, size)`. Everything here is pure and cross-platform.

use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    NonTried,
    NonScraped,
    Bad,
    Rescued,
}

impl Status {
    pub fn as_char(self) -> char {
        match self {
            Status::NonTried => '?',
            Status::NonScraped => '*',
            Status::Bad => '-',
            Status::Rescued => '+',
        }
    }

    pub fn from_char(c: char) -> Option<Self> {
        match c {
            '?' => Some(Status::NonTried),
            // '/' (non-scraped) and '*' (non-trimmed) both mean "failed big
            // read, retry in smaller units" to us.
            '*' | '/' => Some(Status::NonScraped),
            '-' => Some(Status::Bad),
            '+' => Some(Status::Rescued),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub start: u64,
    pub len: u64,
    pub status: Status,
}

impl Range {
    pub fn end(&self) -> u64 {
        self.start + self.len
    }
}

/// The rescue map for a source of `size` bytes.
#[derive(Debug, Clone)]
pub struct RescueMap {
    size: u64,
    /// Sorted, non-overlapping, contiguous from 0 to size.
    ranges: Vec<Range>,
}

impl RescueMap {
    pub fn new(size: u64) -> Self {
        let ranges = if size == 0 {
            Vec::new()
        } else {
            vec![Range {
                start: 0,
                len: size,
                status: Status::NonTried,
            }]
        };
        Self { size, ranges }
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn ranges(&self) -> &[Range] {
        &self.ranges
    }

    /// Set `status` over `[start, start+len)`, splitting and coalescing as
    /// needed. Out-of-bounds marks are clamped; zero-length marks are no-ops.
    pub fn mark(&mut self, start: u64, len: u64, status: Status) {
        let end = start.saturating_add(len).min(self.size);
        let start = start.min(self.size);
        if start >= end {
            return;
        }

        let mut out: Vec<Range> = Vec::with_capacity(self.ranges.len() + 2);
        for r in &self.ranges {
            if r.end() <= start || r.start >= end {
                out.push(*r);
                continue;
            }
            // Left remainder
            if r.start < start {
                out.push(Range {
                    start: r.start,
                    len: start - r.start,
                    status: r.status,
                });
            }
            // Right remainder
            if r.end() > end {
                out.push(Range {
                    start: end,
                    len: r.end() - end,
                    status: r.status,
                });
            }
        }
        out.push(Range {
            start,
            len: end - start,
            status,
        });
        out.sort_by_key(|r| r.start);

        // Coalesce neighbours with equal status.
        let mut coalesced: Vec<Range> = Vec::with_capacity(out.len());
        for r in out {
            match coalesced.last_mut() {
                Some(last) if last.status == r.status && last.end() == r.start => {
                    last.len += r.len;
                }
                _ => coalesced.push(r),
            }
        }
        self.ranges = coalesced;
    }

    /// Total bytes in the given status.
    pub fn total(&self, status: Status) -> u64 {
        self.ranges
            .iter()
            .filter(|r| r.status == status)
            .map(|r| r.len)
            .sum()
    }

    /// Ranges currently in `status` (snapshot; callers mark as they go).
    pub fn in_status(&self, status: Status) -> Vec<Range> {
        self.ranges
            .iter()
            .copied()
            .filter(|r| r.status == status)
            .collect()
    }

    pub fn is_finished(&self) -> bool {
        self.ranges
            .iter()
            .all(|r| matches!(r.status, Status::Rescued | Status::Bad))
    }

    /// Serialize in ddrescue mapfile format.
    pub fn to_mapfile(&self, current_pos: u64, current_status: char) -> String {
        let mut s = String::new();
        s.push_str("# Mapfile. Created by recover (https://github.com/mxbilal/recover)\n");
        let _ = writeln!(s, "# size 0x{:X}", self.size);
        s.push_str("# current_pos  current_status  current_pass\n");
        let _ = writeln!(s, "0x{current_pos:08X}     {current_status}               1");
        s.push_str("#      pos        size  status\n");
        for r in &self.ranges {
            let _ = writeln!(s, "0x{:08X}  0x{:08X}  {}", r.start, r.len, r.status.as_char());
        }
        s
    }

    /// Parse a mapfile produced by us or by ddrescue. Hostile-input rules:
    /// any malformed, overlapping or out-of-order line fails the whole parse
    /// (resuming from a corrupt map could silently skip data). Gaps are
    /// filled as non-tried. `expected_size`, when known, must match.
    pub fn from_mapfile(text: &str, expected_size: Option<u64>) -> Result<Self, String> {
        fn parse_hex(tok: &str) -> Option<u64> {
            let t = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X"))?;
            u64::from_str_radix(t, 16).ok()
        }

        let mut ranges: Vec<Range> = Vec::new();
        let mut seen_status_line = false;
        let mut declared_size: Option<u64> = None;

        for (ln, line) in text.lines().enumerate() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("# size ") {
                declared_size = parse_hex(rest.trim());
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let toks: Vec<&str> = line.split_whitespace().collect();
            if !seen_status_line {
                // "current_pos current_status [current_pass]" — validate shape, ignore values.
                if toks.len() < 2 || parse_hex(toks[0]).is_none() {
                    return Err(format!("line {}: bad status line", ln + 1));
                }
                seen_status_line = true;
                continue;
            }
            if toks.len() != 3 {
                return Err(format!("line {}: expected 'pos size status'", ln + 1));
            }
            let (Some(pos), Some(len)) = (parse_hex(toks[0]), parse_hex(toks[1])) else {
                return Err(format!("line {}: bad hex", ln + 1));
            };
            let mut chars = toks[2].chars();
            let (Some(c), None) = (chars.next(), chars.next()) else {
                return Err(format!("line {}: bad status", ln + 1));
            };
            let Some(status) = Status::from_char(c) else {
                return Err(format!("line {}: unknown status '{c}'", ln + 1));
            };
            if len == 0 {
                continue;
            }
            if let Some(prev) = ranges.last() {
                if pos < prev.end() {
                    return Err(format!("line {}: overlapping/unsorted range", ln + 1));
                }
            }
            let Some(end) = pos.checked_add(len) else {
                return Err(format!("line {}: range overflows", ln + 1));
            };
            let _ = end;
            ranges.push(Range {
                start: pos,
                len,
                status,
            });
        }

        let size = match (expected_size, declared_size, ranges.last()) {
            (Some(s), Some(d), _) if s != d => {
                return Err(format!("mapfile is for a 0x{d:X}-byte source, device is 0x{s:X}"));
            }
            (Some(s), _, Some(last)) if last.end() > s => {
                return Err("mapfile extends past device size".to_string());
            }
            (Some(s), _, _) => s,
            (None, Some(d), _) => d,
            (None, None, Some(last)) => last.end(),
            (None, None, None) => return Err("empty mapfile".to_string()),
        };

        // Fill gaps (incl. tail) as non-tried, then coalesce via mark().
        let mut map = RescueMap::new(size);
        for r in ranges {
            map.mark(r.start, r.len, r.status);
        }
        Ok(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_split_and_coalesce() {
        let mut m = RescueMap::new(1000);
        m.mark(100, 200, Status::Rescued);
        assert_eq!(m.ranges().len(), 3);
        m.mark(0, 100, Status::Rescued); // coalesces with [100,300)
        assert_eq!(m.ranges().len(), 2);
        assert_eq!(m.ranges()[0], Range { start: 0, len: 300, status: Status::Rescued });
        m.mark(150, 10, Status::Bad); // split the middle
        assert_eq!(m.total(Status::Bad), 10);
        assert_eq!(m.total(Status::Rescued), 290);
        assert_eq!(m.total(Status::NonTried), 700);
    }

    #[test]
    fn mark_clamps_out_of_bounds() {
        let mut m = RescueMap::new(100);
        m.mark(90, u64::MAX, Status::Rescued); // saturates, clamps to size
        assert_eq!(m.total(Status::Rescued), 10);
        m.mark(500, 10, Status::Bad); // fully out of bounds: no-op
        assert_eq!(m.total(Status::Bad), 0);
    }

    #[test]
    fn roundtrip() {
        let mut m = RescueMap::new(1 << 20);
        m.mark(0, 65536, Status::Rescued);
        m.mark(65536, 4096, Status::Bad);
        m.mark(69632, 131072, Status::NonScraped);
        let text = m.to_mapfile(69632, '*');
        let back = RescueMap::from_mapfile(&text, Some(1 << 20)).expect("parses");
        assert_eq!(back.ranges(), m.ranges());
        assert_eq!(back.size(), m.size());
    }

    #[test]
    fn parse_rejects_wrong_size() {
        let m = RescueMap::new(1000);
        let text = m.to_mapfile(0, '?');
        assert!(RescueMap::from_mapfile(&text, Some(2000)).is_err());
    }

    #[test]
    fn parse_rejects_overlap() {
        let text = "0x0 ?\n0x0 0x100 +\n0x50 0x100 -\n";
        assert!(RescueMap::from_mapfile(text, None).is_err());
    }

    #[test]
    fn parse_fills_gaps_as_non_tried() {
        let text = "# size 0x400\n0x0 ?\n0x100 0x100 +\n";
        let m = RescueMap::from_mapfile(text, None).expect("parses");
        assert_eq!(m.size(), 0x400);
        assert_eq!(m.total(Status::Rescued), 0x100);
        assert_eq!(m.total(Status::NonTried), 0x300);
    }

    #[test]
    fn parse_hostile_garbage() {
        assert!(RescueMap::from_mapfile("", None).is_err());
        assert!(RescueMap::from_mapfile("not a mapfile at all", None).is_err());
        assert!(RescueMap::from_mapfile("0x0 ?\n0xFFFFFFFFFFFFFFFF 0xFF +\n", None).is_err());
    }

    #[test]
    fn finished_detection() {
        let mut m = RescueMap::new(100);
        assert!(!m.is_finished());
        m.mark(0, 50, Status::Rescued);
        m.mark(50, 50, Status::Bad);
        assert!(m.is_finished());
    }
}
