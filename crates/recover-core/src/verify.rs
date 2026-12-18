//! Verification of recovered files: BLAKE3 hash + lightweight structural
//! validation, so the tool reports what it actually got back instead of
//! pretending every recovery worked.
//!
//! Verdicts: Valid (structure checks out), Suspect (plausible but something
//! is off — missing trailer, half the bytes are zeros), Corrupt (provably
//! damaged, e.g. a PNG chunk whose CRC no longer matches its data — the
//! classic signature of a partly overwritten file).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Valid,
    Suspect,
    Corrupt,
}

#[derive(Debug, Clone, Serialize)]
pub struct Verification {
    pub len: u64,
    pub blake3: String,
    pub verdict: Verdict,
    pub reasons: Vec<String>,
}

/// Hash and structurally validate one recovered file (format from its
/// extension). Streaming; bounded memory.
pub fn verify_file(path: &Path) -> io::Result<Verification> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();

    // One streaming pass: hash + zero-byte census.
    let mut hasher = blake3::Hasher::new();
    let mut zeros = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        zeros += buf[..n].iter().filter(|&&b| b == 0).count() as u64;
    }
    let blake3 = hasher.finalize().to_hex().to_string();

    let mut verdict = Verdict::Valid;
    let mut reasons = Vec::new();
    let raise = |v: Verdict, r: String, verdict: &mut Verdict, reasons: &mut Vec<String>| {
        if v > *verdict {
            *verdict = v;
        }
        reasons.push(r);
    };

    if len == 0 {
        raise(Verdict::Corrupt, "empty file".into(), &mut verdict, &mut reasons);
    } else if zeros == len {
        raise(Verdict::Corrupt, "every byte is zero".into(), &mut verdict, &mut reasons);
    } else if zeros * 2 > len {
        raise(
            Verdict::Suspect,
            format!("{}% zero bytes (likely partly overwritten)", zeros * 100 / len),
            &mut verdict,
            &mut reasons,
        );
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if len > 0 {
        for (v, r) in check_format(&mut f, len, &ext)? {
            raise(v, r, &mut verdict, &mut reasons);
        }
    }
    Ok(Verification { len, blake3, verdict, reasons })
}

fn read_range(f: &mut File, off: u64, n: usize) -> io::Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    f.seek(SeekFrom::Start(off))?;
    f.read_exact(&mut b)?;
    Ok(b)
}

fn check_format(f: &mut File, len: u64, ext: &str) -> io::Result<Vec<(Verdict, String)>> {
    let head = read_range(f, 0, len.min(4096) as usize)?;
    let tail_len = len.min(64 << 10);
    let tail = read_range(f, len - tail_len, tail_len as usize)?;
    let mut out = Vec::new();
    let magic = |m: &[u8]| head.len() >= m.len() && &head[..m.len()] == m;

    match ext {
        "jpg" | "jpeg" => {
            if !magic(b"\xFF\xD8\xFF") {
                out.push((Verdict::Corrupt, "not a JPEG (wrong magic)".into()));
            } else if !tail.windows(2).any(|w| w == b"\xFF\xD9") {
                out.push((Verdict::Suspect, "end-of-image marker missing (truncated)".into()));
            }
        }
        "png" => out.extend(check_png(f, len, &head)?),
        "gif" => {
            if tail.last() != Some(&0x3B) && !tail.windows(2).any(|w| w == b"\x00\x3B") {
                out.push((Verdict::Suspect, "GIF trailer missing (truncated)".into()));
            }
        }
        "zip" | "docx" | "xlsx" | "pptx" => out.extend(check_zip(f, len, &tail)),
        "pdf" => {
            if !magic(b"%PDF-") {
                out.push((Verdict::Corrupt, "not a PDF (wrong magic)".into()));
            } else {
                let w = &tail[tail.len().saturating_sub(1024)..];
                if !w.windows(5).any(|v| v == b"%%EOF") {
                    out.push((Verdict::Suspect, "%%EOF not at end (truncated)".into()));
                }
            }
        }
        "wav" | "avi" | "webp" => {
            if head.len() >= 8 {
                let declared = u32::from_le_bytes(head[4..8].try_into().unwrap_or([0; 4])) as u64 + 8;
                if declared.abs_diff(len) > 8 {
                    out.push((
                        Verdict::Suspect,
                        format!("RIFF declares {declared} bytes, file has {len}"),
                    ));
                }
            }
        }
        "mp4" | "mov" | "m4a" | "heic" | "avif" => out.extend(check_boxes(f, len)?),
        "sqlite" => {
            if head.len() >= 32 {
                let ps_raw = u16::from_be_bytes([head[16], head[17]]);
                let ps = if ps_raw == 1 { 65536 } else { ps_raw as u64 };
                let pages =
                    u32::from_be_bytes(head[28..32].try_into().unwrap_or([0; 4])) as u64;
                if pages > 0 && ps * pages != len {
                    out.push((
                        Verdict::Suspect,
                        format!("header says {} bytes, file has {len}", ps * pages),
                    ));
                }
            }
        }
        "7z" => {
            if head.len() >= 28 {
                let off = u64::from_le_bytes(head[12..20].try_into().unwrap_or([0; 8]));
                let sz = u64::from_le_bytes(head[20..28].try_into().unwrap_or([0; 8]));
                if 32 + off + sz != len {
                    out.push((Verdict::Suspect, "7z header/file size mismatch".into()));
                }
            }
        }
        "gz" => {
            if !magic(b"\x1F\x8B") {
                out.push((Verdict::Corrupt, "not gzip (wrong magic)".into()));
            }
        }
        _ => {}
    }
    Ok(out)
}

/// PNG: walk every chunk and verify its CRC-32 (over type + data). A CRC
/// mismatch means the bytes changed since the file was written — for a
/// recovered file, that means overwritten clusters. The strongest check
/// we have.
fn check_png(f: &mut File, len: u64, head: &[u8]) -> io::Result<Vec<(Verdict, String)>> {
    let mut out = Vec::new();
    if head.len() < 8 || &head[..8] != b"\x89PNG\r\n\x1a\n" {
        out.push((Verdict::Corrupt, "not a PNG (wrong magic)".into()));
        return Ok(out);
    }
    let mut pos = 8u64;
    let mut saw_iend = false;
    for _ in 0..100_000 {
        if pos + 12 > len {
            break;
        }
        let hdr = read_range(f, pos, 8)?;
        let dlen = u32::from_be_bytes(hdr[..4].try_into().unwrap_or([0; 4])) as u64;
        let typ = &hdr[4..8];
        if dlen > (1 << 31) || !typ.iter().all(u8::is_ascii_alphabetic) || pos + 12 + dlen > len {
            out.push((Verdict::Corrupt, "PNG chunk structure broken (truncated)".into()));
            return Ok(out);
        }
        // CRC over type + data, streamed.
        let mut crc = crc32fast::Hasher::new();
        crc.update(typ);
        f.seek(SeekFrom::Start(pos + 8))?;
        let mut remaining = dlen;
        let mut buf = vec![0u8; (1 << 20).min(dlen.max(1) as usize)];
        while remaining > 0 {
            let n = remaining.min(buf.len() as u64) as usize;
            f.read_exact(&mut buf[..n])?;
            crc.update(&buf[..n]);
            remaining -= n as u64;
        }
        let stored = u32::from_be_bytes(
            read_range(f, pos + 8 + dlen, 4)?.try_into().unwrap_or([0; 4]),
        );
        if crc.finalize() != stored {
            out.push((
                Verdict::Corrupt,
                format!(
                    "PNG {} chunk CRC mismatch (data overwritten)",
                    String::from_utf8_lossy(typ)
                ),
            ));
            return Ok(out);
        }
        pos += 12 + dlen;
        if typ == b"IEND" {
            saw_iend = true;
            break;
        }
    }
    if !saw_iend {
        out.push((Verdict::Suspect, "PNG IEND chunk missing (truncated)".into()));
    }
    Ok(out)
}

fn check_zip(f: &mut File, len: u64, tail: &[u8]) -> Vec<(Verdict, String)> {
    // EOCD must live in the last 64 KiB + 22.
    let Some(p) = tail
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
    else {
        return vec![(Verdict::Corrupt, "ZIP end-of-central-directory missing".into())];
    };
    let rec = &tail[p..];
    if rec.len() < 22 {
        return vec![(Verdict::Corrupt, "ZIP EOCD truncated".into())];
    }
    let entries = u16::from_le_bytes([rec[10], rec[11]]);
    let cd_off = u32::from_le_bytes([rec[16], rec[17], rec[18], rec[19]]) as u64;
    let mut out = Vec::new();
    if cd_off >= len {
        out.push((Verdict::Corrupt, "ZIP central directory offset beyond file".into()));
    } else if entries > 0 {
        if let Ok(sig) = read_range(f, cd_off, 4) {
            if sig != b"PK\x01\x02" {
                out.push((
                    Verdict::Suspect,
                    "ZIP central directory not where the EOCD points (shifted or damaged)".into(),
                ));
            }
        }
    }
    out
}

/// ISO-BMFF: top-level boxes must tile the file exactly.
fn check_boxes(f: &mut File, len: u64) -> io::Result<Vec<(Verdict, String)>> {
    let mut pos = 0u64;
    for _ in 0..10_000 {
        if pos == len {
            return Ok(Vec::new());
        }
        if pos + 8 > len {
            break;
        }
        let hdr = read_range(f, pos, 16.min((len - pos) as usize))?;
        if hdr.len() < 8 {
            break;
        }
        let size32 = u32::from_be_bytes(hdr[..4].try_into().unwrap_or([0; 4]));
        let size = match size32 {
            0 => len - pos,
            1 if hdr.len() >= 16 => u64::from_be_bytes(hdr[8..16].try_into().unwrap_or([0; 8])),
            1 => break,
            s => s as u64,
        };
        if size < 8 || pos + size > len {
            break;
        }
        pos += size;
    }
    Ok(vec![(
        Verdict::Suspect,
        "MP4/ISO boxes do not tile the file (truncated or shifted)".into(),
    )])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("recover-verify-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    fn write(name: &str, bytes: &[u8]) -> PathBuf {
        let p = dir().join(name);
        let mut f = File::create(&p).expect("create");
        f.write_all(bytes).expect("write");
        p
    }

    fn png_with_crc() -> Vec<u8> {
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        let chunk = |t: &[u8; 4], data: &[u8]| {
            let mut crc = crc32fast::Hasher::new();
            crc.update(t);
            crc.update(data);
            let mut c = (data.len() as u32).to_be_bytes().to_vec();
            c.extend_from_slice(t);
            c.extend_from_slice(data);
            c.extend_from_slice(&crc.finalize().to_be_bytes());
            c
        };
        p.extend(chunk(b"IHDR", &[1; 13]));
        p.extend(chunk(b"IDAT", &[7; 300]));
        p.extend(chunk(b"IEND", &[]));
        p
    }

    #[test]
    fn valid_png_passes_and_overwritten_png_is_corrupt() {
        let good = write("good.png", &png_with_crc());
        let v = verify_file(&good).expect("verify");
        assert_eq!(v.verdict, Verdict::Valid, "{:?}", v.reasons);
        assert_eq!(v.blake3.len(), 64);

        // Flip one byte of IDAT *data* (chunk starts at 8+25=33; data at 45):
        // exactly what an overwritten cluster does.
        let mut bad = png_with_crc();
        bad[60] ^= 0xFF;
        let badp = write("bad.png", &bad);
        let v = verify_file(&badp).expect("verify");
        assert_eq!(v.verdict, Verdict::Corrupt);
        assert!(v.reasons.iter().any(|r| r.contains("CRC mismatch")), "{:?}", v.reasons);
    }

    #[test]
    fn jpeg_and_zip_and_pdf_checks() {
        let good = write("a.jpg", &[&[0xFF, 0xD8, 0xFF, 0xE0][..], &[1; 100], &[0xFF, 0xD9][..]].concat());
        assert_eq!(verify_file(&good).expect("v").verdict, Verdict::Valid);

        let truncated = write("b.jpg", &[&[0xFF, 0xD8, 0xFF, 0xE0][..], &[1; 100]].concat());
        let v = verify_file(&truncated).expect("v");
        assert_eq!(v.verdict, Verdict::Suspect);

        let not_jpg = write("c.jpg", &[1u8; 64]);
        assert_eq!(verify_file(&not_jpg).expect("v").verdict, Verdict::Corrupt);

        // ZIP: EOCD pointing at a real central-directory header.
        let mut zip = b"PK\x03\x04".to_vec();
        zip.extend_from_slice(&[1u8; 40]);
        let cd_off = zip.len() as u32;
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&[1u8; 42]);
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 4]); // disk numbers
        zip.extend_from_slice(&1u16.to_le_bytes()); // entries on this disk
        zip.extend_from_slice(&1u16.to_le_bytes()); // entries total
        zip.extend_from_slice(&46u32.to_le_bytes()); // cd size
        zip.extend_from_slice(&cd_off.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment len
        let zp = write("d.zip", &zip);
        let v = verify_file(&zp).expect("v");
        assert_eq!(v.verdict, Verdict::Valid, "{:?}", v.reasons);

        let no_eocd = write("e.zip", &[&b"PK\x03\x04"[..], &[1u8; 100]].concat());
        assert_eq!(verify_file(&no_eocd).expect("v").verdict, Verdict::Corrupt);

        let pdf = write("f.pdf", b"%PDF-1.7\nstuff everywhere here\n%%EOF\n");
        assert_eq!(verify_file(&pdf).expect("v").verdict, Verdict::Valid);
    }

    #[test]
    fn zero_heavy_files_are_flagged() {
        let mut half = vec![0u8; 1000];
        half[..300].fill(7);
        // >50% zeros -> suspect (no format check for .bin)
        let p = write("g.bin", &half);
        let v = verify_file(&p).expect("v");
        assert_eq!(v.verdict, Verdict::Suspect);
        assert!(v.reasons[0].contains("zero bytes"), "{:?}", v.reasons);

        let all = write("h.bin", &[0u8; 512]);
        assert_eq!(verify_file(&all).expect("v").verdict, Verdict::Corrupt);
    }

    #[test]
    fn mp4_box_tiling() {
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"ftypisom");
        mp4.extend_from_slice(&[0u8; 4]);
        mp4.extend_from_slice(&20u32.to_be_bytes());
        mp4.extend_from_slice(b"mdat");
        mp4.extend_from_slice(&[3u8; 12]);
        let p = write("i.mp4", &mp4);
        assert_eq!(verify_file(&p).expect("v").verdict, Verdict::Valid);

        let mut cut = mp4.clone();
        cut.truncate(30); // boxes no longer tile
        let p = write("j.mp4", &cut);
        assert_eq!(verify_file(&p).expect("v").verdict, Verdict::Suspect);
    }
}
