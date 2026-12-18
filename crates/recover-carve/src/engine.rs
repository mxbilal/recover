//! The carving engine: one streaming pass over the source, multi-pattern
//! signature search, per-hit validation, and dedup by skipping past every
//! carved file (which is also what keeps an embedded thumbnail from being
//! carved twice).

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use aho_corasick::AhoCorasick;
use recover_device::BlockSource;
use serde::Serialize;

use super::sigs::{signatures, Rule, Sig};
use super::validate::{scan_for, trim_zeros};

#[derive(Debug, Clone, Serialize)]
pub struct CarvedFile {
    pub offset: u64,
    pub len: u64,
    pub format: &'static str,
    pub ext: &'static str,
    /// true: length derived from file structure; false: bounded guess
    /// (capped and zero-trimmed).
    pub exact: bool,
}

pub struct CarveOptions {
    /// Only these format names (empty = all).
    pub formats: Vec<String>,
}

impl Default for CarveOptions {
    fn default() -> Self {
        Self { formats: Vec::new() }
    }
}

/// Minimum carve worth emitting; anything smaller is a false positive.
const MIN_LEN: u64 = 64;
const CHUNK: usize = 8 << 20;
/// Longest pattern (16) + largest pattern_offset (4): hits whose file start
/// falls in the overlap are handled by the next chunk.
const OVERLAP: usize = 64;

/// Scan `src` and call `found` for every validated file. `progress` gets
/// (bytes_scanned, total). Returns the number of files found.
pub fn carve(
    src: &mut dyn BlockSource,
    opts: &CarveOptions,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(u64, u64),
    found: &mut dyn FnMut(&mut dyn BlockSource, &CarvedFile) -> io::Result<()>,
) -> io::Result<u64> {
    let all = signatures();
    let active: Vec<&Sig> = all
        .iter()
        .filter(|s| opts.formats.is_empty() || opts.formats.iter().any(|f| f == s.name))
        .collect();
    if active.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no matching formats"));
    }

    // Build one automaton over every pattern; remember which sig each is.
    let mut patterns: Vec<&[u8]> = Vec::new();
    let mut owner: Vec<usize> = Vec::new();
    for (i, s) in active.iter().enumerate() {
        for p in s.patterns {
            patterns.push(p);
            owner.push(i);
        }
    }
    let ac = AhoCorasick::new(&patterns)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let total = src.size_bytes();
    let mut chunk = vec![0u8; CHUNK];
    let mut prefix = [0u8; 4096];
    let mut pos = 0u64; // chunk start
    let mut resume_at = 0u64; // skip matches before this (inside carved files)
    let mut count = 0u64;

    while pos < total {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let n = ((total - pos) as usize).min(CHUNK);
        src.read_at(pos, &mut chunk[..n])?;
        let is_last = pos + n as u64 >= total;
        // Matches starting in the overlap tail are re-seen by the next chunk.
        let effective = if is_last { n } else { n - OVERLAP };

        for m in ac.find_iter(&chunk[..n]) {
            if m.start() >= effective {
                break;
            }
            let sig = active[owner[m.pattern().as_usize()]];
            let Some(start) = (pos + m.start() as u64).checked_sub(sig.pattern_offset) else {
                continue;
            };
            if start < resume_at {
                continue;
            }
            // Strict check over the first 4 KiB.
            let pn = ((total - start) as usize).min(prefix.len());
            if pn < 16 {
                continue;
            }
            src.read_at(start, &mut prefix[..pn])?;
            if !(sig.check)(&prefix[..pn]) {
                continue;
            }

            let cap_end = (start + sig.max_len).min(total);
            let sized = match &sig.rule {
                Rule::Parse(f) => f(&prefix[..pn]).filter(|(l, _)| start + l <= cap_end + 512),
                Rule::Custom(f) => f(src, start, cap_end)?,
                Rule::Footer { pat, last } => scan_for(src, start + 1, cap_end, pat, *last)?
                    .map(|hit| (hit + pat.len() as u64 - start, true)),
                Rule::Cap => {
                    let len = trim_zeros(src, start, cap_end)?;
                    (len > 0).then_some((len, false))
                }
            };
            let Some((len, exact)) = sized else { continue };
            let len = len.min(total - start);
            if len < MIN_LEN {
                continue;
            }
            let file = CarvedFile { offset: start, len, format: sig.name, ext: sig.ext, exact };
            found(src, &file)?;
            count += 1;
            resume_at = start + len;
        }
        progress(pos + effective as u64, total);
        pos += effective as u64;
    }
    progress(pos.min(total), total);
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::super::testutil::Mem;
    use super::*;

    fn run(disk: Vec<u8>) -> Vec<CarvedFile> {
        let mut mem = Mem(disk);
        let mut out = Vec::new();
        let cancel = AtomicBool::new(false);
        carve(&mut mem, &CarveOptions::default(), &cancel, &mut |_, _| {}, &mut |_, f| {
            out.push(f.clone());
            Ok(())
        })
        .expect("carve");
        out
    }

    /// A structurally valid little JPEG: SOI, APP0, a fake APP1 holding an
    /// ENTIRE embedded jpeg (thumbnail), SOS, entropy bytes, EOI.
    fn mini_jpeg_with_thumbnail() -> Vec<u8> {
        let mut j = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x4A, 0x46];
        // APP1 with an embedded full JPEG inside (the thumbnail trap).
        let thumb = [0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 1, 2, 0xFF, 0xD9];
        let app1_len = (2 + thumb.len()) as u16;
        j.extend_from_slice(&[0xFF, 0xE1]);
        j.extend_from_slice(&app1_len.to_be_bytes());
        j.extend_from_slice(&thumb);
        // SOS, entropy data (with a stuffed FF00 that must not end it), EOI.
        j.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02]);
        j.extend_from_slice(&[0x11, 0xFF, 0x00, 0x22, 0x33]);
        j.extend_from_slice(&[0x55; 100]); // enough entropy to clear MIN_LEN
        j.extend_from_slice(&[0xFF, 0xD9]);
        j
    }

    fn mini_png() -> Vec<u8> {
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        let chunk = |t: &[u8; 4], data: &[u8]| {
            let mut c = (data.len() as u32).to_be_bytes().to_vec();
            c.extend_from_slice(t);
            c.extend_from_slice(data);
            c.extend_from_slice(&[0, 0, 0, 0]); // CRC not validated by carver
            c
        };
        p.extend(chunk(b"IHDR", &[0; 13]));
        p.extend(chunk(b"IDAT", &[7; 100]));
        p.extend(chunk(b"IEND", &[]));
        p
    }

    #[test]
    fn carves_jpeg_skipping_embedded_thumbnail() {
        let jpg = mini_jpeg_with_thumbnail();
        let mut disk = vec![0u8; 8192];
        disk[1000..1000 + jpg.len()].copy_from_slice(&jpg);
        let found = run(disk);
        // Exactly ONE jpeg — the thumbnail inside APP1 must not be carved.
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].format, "jpeg");
        assert_eq!(found[0].offset, 1000);
        assert_eq!(found[0].len, jpg.len() as u64, "stuffed FF00 not mistaken for EOI");
        assert!(found[0].exact);
    }

    #[test]
    fn carves_png_zip_sqlite_pdf_exactly() {
        let png = mini_png();
        let mut disk = vec![0u8; 64 << 10];
        let mut at = 512usize;
        disk[at..at + png.len()].copy_from_slice(&png);
        let png_at = at;
        at = 8192 + 37; // deliberately unaligned

        // ZIP: local header ... EOCD with a 4-byte comment.
        let mut zip = b"PK\x03\x04\x14\x00".to_vec();
        zip.extend_from_slice(&[0u8; 60]);
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 16]);
        zip.extend_from_slice(&4u16.to_le_bytes());
        zip.extend_from_slice(b"hey!");
        disk[at..at + zip.len()].copy_from_slice(&zip);
        let zip_at = at;
        at = 20480;

        // SQLite: 512-byte pages, 3 pages.
        let mut db = b"SQLite format 3\x00".to_vec();
        db.resize(100, 0);
        db[16..18].copy_from_slice(&512u16.to_be_bytes());
        db[28..32].copy_from_slice(&3u32.to_be_bytes());
        disk[at..at + db.len()].copy_from_slice(&db);
        disk[at + 1535] = 0xAB; // last byte of page 3
        let db_at = at;
        at = 30000;

        // PDF with TWO %%EOF (incremental update): must carve to the LAST.
        let pdf =
            b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\ntrailer\n%%EOF\nsome incremental update bytes\n%%EOF\n";
        disk[at..at + pdf.len()].copy_from_slice(pdf);
        let pdf_at = at;

        let found = run(disk);
        let by = |fmt: &str| found.iter().find(|f| f.format == fmt).unwrap_or_else(|| panic!("{fmt} in {found:?}"));
        assert_eq!(by("png").offset, png_at as u64);
        assert_eq!(by("png").len, png.len() as u64);
        assert_eq!(by("zip").offset, zip_at as u64);
        assert_eq!(by("zip").len, zip.len() as u64, "EOCD comment included");
        assert_eq!(by("sqlite").len, 1536);
        assert_eq!(by("sqlite").offset, db_at as u64);
        assert_eq!(by("pdf").offset, pdf_at as u64);
        assert_eq!(by("pdf").len, pdf.len() as u64, "carved to the LAST %%EOF");
        assert_eq!(found.len(), 4);
    }

    #[test]
    fn mp4_box_walk_and_capped_trim() {
        let mut disk = vec![0u8; 32 << 10];
        // MP4: ftyp(16) + moov(24) + mdat(100).
        let mut mp4 = Vec::new();
        // ftyp: size(4) + type+brand(8) + minor version(4) = 16 exactly.
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"ftypisom");
        mp4.extend_from_slice(&[0u8; 4]);
        mp4.extend_from_slice(&24u32.to_be_bytes());
        mp4.extend_from_slice(b"moov");
        mp4.extend_from_slice(&[1u8; 16]);
        mp4.extend_from_slice(&100u32.to_be_bytes());
        mp4.extend_from_slice(b"mdat");
        mp4.extend_from_slice(&[2u8; 92]);
        disk[2048..2048 + mp4.len()].copy_from_slice(&mp4);

        // gzip (cap rule): header + data, then zeros to the end of the disk
        // -> must be trimmed to sector granularity, marked inexact.
        let gz = [0x1F, 0x8B, 0x08, 0x00, 1, 2, 3, 4, 5, 6, 7, 8];
        disk[16384..16384 + gz.len()].copy_from_slice(&gz);

        let found = run(disk);
        let mp4f = found.iter().find(|f| f.format == "mp4").expect("mp4");
        assert_eq!(mp4f.len, 140);
        assert!(mp4f.exact);
        let gzf = found.iter().find(|f| f.format == "gzip").expect("gz");
        assert!(!gzf.exact);
        assert_eq!(gzf.len, 512, "zero-trimmed to one sector");
    }

    #[test]
    fn format_filter_and_hostile_bytes() {
        // 1 MiB of 0xFF then random-ish garbage: no panics, and most of it
        // must NOT carve (FFD8FF appears but jpeg walker rejects).
        let mut disk = vec![0xFFu8; 1 << 20];
        for (i, b) in disk.iter_mut().enumerate() {
            if i % 3 == 0 {
                *b = (i % 251) as u8;
            }
        }
        let _ = run(disk); // must terminate without panic

        // Filter: only png requested -> jpeg body ignored.
        let jpg = mini_jpeg_with_thumbnail();
        let mut disk = vec![0u8; 4096];
        disk[100..100 + jpg.len()].copy_from_slice(&jpg);
        let mut mem = Mem(disk);
        let cancel = AtomicBool::new(false);
        let mut got = 0;
        carve(
            &mut mem,
            &CarveOptions { formats: vec!["png".into()] },
            &cancel,
            &mut |_, _| {},
            &mut |_, _| {
                got += 1;
                Ok(())
            },
        )
        .expect("carve");
        assert_eq!(got, 0);
    }
}
