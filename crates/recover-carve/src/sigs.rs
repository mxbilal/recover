//! The signature table: how each format is recognized and sized.
//!
//! A signature has: one or more header byte patterns (fed to the
//! multi-pattern scanner), a strict `check` over the first 4 KiB (headers
//! alone are too weak on 4 TB of hostile bytes), and a length rule.
//! Length rules in order of trustworthiness:
//!   Parse  — exact size computed from the header (7z, RIFF, BMP, SQLite)
//!   Custom — structure walked with bounded reads (JPEG segments, PNG
//!            chunks, MP4 boxes, ZIP end-of-directory, PDF %%EOF)
//!   Footer — forward scan for a terminator pattern
//!   Cap    — unknown length: carve to a cap, trim trailing zeros, and say
//!            so (exact = false -> lower confidence in the manifest)

use recover_device::BlockSource;

/// Resolved length: bytes from the header, and whether it is structurally
/// exact (true) or a bounded guess (false).
pub type Sized2 = (u64, bool);

pub type CheckFn = fn(prefix: &[u8]) -> bool;
pub type ParseFn = fn(prefix: &[u8]) -> Option<Sized2>;
pub type CustomFn =
    fn(src: &mut dyn BlockSource, start: u64, cap_end: u64) -> std::io::Result<Option<Sized2>>;

pub enum Rule {
    Parse(ParseFn),
    Custom(CustomFn),
    Footer { pat: &'static [u8], last: bool },
    Cap,
}

pub struct Sig {
    pub name: &'static str,
    pub ext: &'static str,
    /// Byte patterns for the scanner; `pattern_offset` bytes into the file.
    pub patterns: &'static [&'static [u8]],
    /// Where the pattern sits relative to the file start (ftyp boxes: 4).
    pub pattern_offset: u64,
    pub check: CheckFn,
    pub rule: Rule,
    pub max_len: u64,
}

const MB: u64 = 1 << 20;

#[inline]
fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
#[inline]
fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
#[inline]
fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
#[inline]
fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

// ---- Parse rules ----------------------------------------------------------

fn riff_size(prefix: &[u8]) -> Option<Sized2> {
    let len = le32(prefix, 4)? as u64 + 8;
    (len >= 12).then_some((len, true))
}

fn bmp_size(prefix: &[u8]) -> Option<Sized2> {
    let len = le32(prefix, 2)? as u64;
    let data_off = le32(prefix, 10)? as u64;
    // Pixel data starts right after the headers (54 typical, more with a
    // palette) — a huge offset means "BM" + noise, not a bitmap.
    (len >= 26 && (26..=4096).contains(&data_off) && data_off < len).then_some((len, true))
}

fn sevenz_size(prefix: &[u8]) -> Option<Sized2> {
    let next_off = le64(prefix, 12)?;
    let next_size = le64(prefix, 20)?;
    let total = 32u64.checked_add(next_off)?.checked_add(next_size)?;
    Some((total, true))
}

fn sqlite_size(prefix: &[u8]) -> Option<Sized2> {
    let ps_raw = be16(prefix, 16)?;
    let ps: u64 = if ps_raw == 1 {
        65536
    } else if ps_raw >= 512 && ps_raw.is_power_of_two() {
        ps_raw as u64
    } else {
        return None;
    };
    let pages = be32(prefix, 28)? as u64;
    if pages == 0 {
        return None; // pre-3.7 files leave it zero; fall through -> reject
    }
    Some((ps * pages, true))
}

// ---- strict header checks -------------------------------------------------

fn always(_: &[u8]) -> bool {
    true
}

fn jpg_check(p: &[u8]) -> bool {
    matches!(p.get(3), Some(0xC0 | 0xC4 | 0xDB | 0xE0..=0xEF | 0xFE))
}

fn png_check(p: &[u8]) -> bool {
    p.get(12..16) == Some(b"IHDR")
}

fn gif_check(p: &[u8]) -> bool {
    // width/height non-zero
    le32(p, 6).is_some_and(|wh| wh & 0xFFFF != 0 && wh >> 16 != 0)
}

fn webp_check(p: &[u8]) -> bool {
    p.get(8..12) == Some(b"WEBP")
}
fn wav_check(p: &[u8]) -> bool {
    p.get(8..12) == Some(b"WAVE")
}
fn avi_check(p: &[u8]) -> bool {
    p.get(8..12) == Some(b"AVI ")
}

fn tiff_check(p: &[u8]) -> bool {
    // First IFD offset plausible.
    let le = p.get(..4) == Some(b"II\x2A\x00");
    let off = if le { le32(p, 4) } else { be32(p, 4) };
    off.is_some_and(|o| (8..64 * 1024 * 1024).contains(&o))
}

fn psd_check(p: &[u8]) -> bool {
    be16(p, 4).is_some_and(|v| v == 1 || v == 2)
        && be16(p, 12).is_some_and(|ch| (1..=56).contains(&ch))
}

fn gz_check(p: &[u8]) -> bool {
    // deflate method + reserved flag bits clear
    p.get(2) == Some(&0x08) && p.get(3).is_some_and(|f| f & 0xE0 == 0)
}

fn ole2_check(p: &[u8]) -> bool {
    // Sector shift is 9 (512 B) or 12 (4 KiB) in every real compound file.
    p.get(30..32)
        .is_some_and(|b| matches!(u16::from_le_bytes([b[0], b[1]]), 9 | 12))
}

fn mp3_check(p: &[u8]) -> bool {
    matches!(p.get(3), Some(2..=4)) && p.get(5).is_some_and(|f| f & 0x0F == 0)
}

fn ogg_check(p: &[u8]) -> bool {
    p.get(4) == Some(&0)
}

fn bmp_check(p: &[u8]) -> bool {
    // The 4 reserved bytes after the size are always zero in real BMPs —
    // this is what keeps a 2-byte "BM" pattern usable on 4 TB of noise.
    p.get(6..10) == Some(&[0, 0, 0, 0])
}

fn zip_check(p: &[u8]) -> bool {
    // version-needed sane
    p.get(4..6).is_some_and(|v| u16::from_le_bytes([v[0], v[1]]) < 100)
}

fn dwg_check(p: &[u8]) -> bool {
    p.get(4..6).is_some_and(|d| d.iter().all(u8::is_ascii_digit))
}

fn brand(p: &[u8]) -> &[u8] {
    p.get(8..12).unwrap_or(b"")
}
fn ftyp_size_sane(p: &[u8]) -> bool {
    be32(p, 0).is_some_and(|s| (12..=1024).contains(&s) && s % 4 == 0)
}
fn heic_check(p: &[u8]) -> bool {
    ftyp_size_sane(p) && matches!(brand(p), b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1")
}
fn avif_check(p: &[u8]) -> bool {
    ftyp_size_sane(p) && matches!(brand(p), b"avif" | b"avis")
}
fn mov_check(p: &[u8]) -> bool {
    ftyp_size_sane(p) && brand(p) == b"qt  "
}
fn mp4_check(p: &[u8]) -> bool {
    ftyp_size_sane(p)
        && matches!(
            brand(p),
            b"isom" | b"iso2" | b"iso4" | b"iso5" | b"iso6" | b"mp41" | b"mp42" | b"M4A "
                | b"M4V " | b"3gp4" | b"3gp5" | b"3gp6" | b"dash" | b"avc1" | b"mmp4" | b"XAVC"
        )
}

/// The table. Extending it is adding one entry (and a test).
pub fn signatures() -> &'static [Sig] {
    use super::validate::{eml_size, jpeg_size, mp4_boxes_size, pdf_size, png_chunks_size, zip_size};
    static SIGS: &[Sig] = &[
        Sig { name: "jpeg", ext: "jpg", patterns: &[b"\xFF\xD8\xFF"], pattern_offset: 0, check: jpg_check, rule: Rule::Custom(jpeg_size), max_len: 256 * MB },
        Sig { name: "png", ext: "png", patterns: &[b"\x89PNG\r\n\x1a\n"], pattern_offset: 0, check: png_check, rule: Rule::Custom(png_chunks_size), max_len: 256 * MB },
        Sig { name: "gif", ext: "gif", patterns: &[b"GIF87a", b"GIF89a"], pattern_offset: 0, check: gif_check, rule: Rule::Footer { pat: b"\x00\x3B", last: false }, max_len: 64 * MB },
        Sig { name: "webp", ext: "webp", patterns: &[b"RIFF"], pattern_offset: 0, check: webp_check, rule: Rule::Parse(riff_size), max_len: 256 * MB },
        Sig { name: "wav", ext: "wav", patterns: &[b"RIFF"], pattern_offset: 0, check: wav_check, rule: Rule::Parse(riff_size), max_len: 2048 * MB },
        Sig { name: "avi", ext: "avi", patterns: &[b"RIFF"], pattern_offset: 0, check: avi_check, rule: Rule::Parse(riff_size), max_len: 4096 * MB },
        Sig { name: "bmp", ext: "bmp", patterns: &[b"BM"], pattern_offset: 0, check: bmp_check, rule: Rule::Parse(bmp_size), max_len: 256 * MB },
        Sig { name: "tiff", ext: "tif", patterns: &[b"II\x2A\x00", b"MM\x00\x2A"], pattern_offset: 0, check: tiff_check, rule: Rule::Cap, max_len: 256 * MB },
        Sig { name: "heic", ext: "heic", patterns: &[b"ftypheic", b"ftypheix", b"ftyphevc", b"ftypmif1", b"ftypmsf1"], pattern_offset: 4, check: heic_check, rule: Rule::Custom(mp4_boxes_size), max_len: 256 * MB },
        Sig { name: "avif", ext: "avif", patterns: &[b"ftypavif", b"ftypavis"], pattern_offset: 4, check: avif_check, rule: Rule::Custom(mp4_boxes_size), max_len: 256 * MB },
        Sig { name: "mov", ext: "mov", patterns: &[b"ftypqt  "], pattern_offset: 4, check: mov_check, rule: Rule::Custom(mp4_boxes_size), max_len: 8192 * MB },
        Sig { name: "mp4", ext: "mp4", patterns: &[b"ftypisom", b"ftypiso2", b"ftypiso4", b"ftypiso5", b"ftypiso6", b"ftypmp41", b"ftypmp42", b"ftypM4A ", b"ftypM4V ", b"ftyp3gp4", b"ftyp3gp5", b"ftyp3gp6", b"ftypdash", b"ftypavc1", b"ftypmmp4", b"ftypXAVC"], pattern_offset: 4, check: mp4_check, rule: Rule::Custom(mp4_boxes_size), max_len: 8192 * MB },
        Sig { name: "psd", ext: "psd", patterns: &[b"8BPS"], pattern_offset: 0, check: psd_check, rule: Rule::Cap, max_len: 512 * MB },
        Sig { name: "pdf", ext: "pdf", patterns: &[b"%PDF-1.", b"%PDF-2."], pattern_offset: 0, check: always, rule: Rule::Custom(pdf_size), max_len: 256 * MB },
        Sig { name: "zip", ext: "zip", patterns: &[b"PK\x03\x04"], pattern_offset: 0, check: zip_check, rule: Rule::Custom(zip_size), max_len: 1024 * MB },
        Sig { name: "rar", ext: "rar", patterns: &[b"Rar!\x1A\x07\x00", b"Rar!\x1A\x07\x01\x00"], pattern_offset: 0, check: always, rule: Rule::Cap, max_len: 256 * MB },
        Sig { name: "7z", ext: "7z", patterns: &[b"7z\xBC\xAF\x27\x1C"], pattern_offset: 0, check: always, rule: Rule::Parse(sevenz_size), max_len: 4096 * MB },
        Sig { name: "gzip", ext: "gz", patterns: &[b"\x1F\x8B\x08"], pattern_offset: 0, check: gz_check, rule: Rule::Cap, max_len: 256 * MB },
        Sig { name: "ole2", ext: "doc", patterns: &[b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"], pattern_offset: 0, check: ole2_check, rule: Rule::Cap, max_len: 128 * MB },
        Sig { name: "sqlite", ext: "sqlite", patterns: &[b"SQLite format 3\x00"], pattern_offset: 0, check: always, rule: Rule::Parse(sqlite_size), max_len: 1024 * MB },
        Sig { name: "mp3", ext: "mp3", patterns: &[b"ID3"], pattern_offset: 0, check: mp3_check, rule: Rule::Cap, max_len: 64 * MB },
        Sig { name: "flac", ext: "flac", patterns: &[b"fLaC"], pattern_offset: 0, check: always, rule: Rule::Cap, max_len: 128 * MB },
        Sig { name: "ogg", ext: "ogg", patterns: &[b"OggS"], pattern_offset: 0, check: ogg_check, rule: Rule::Cap, max_len: 128 * MB },
        Sig { name: "mkv", ext: "mkv", patterns: &[b"\x1A\x45\xDF\xA3"], pattern_offset: 0, check: always, rule: Rule::Cap, max_len: 1024 * MB },
        Sig { name: "asf", ext: "wmv", patterns: &[b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C"], pattern_offset: 0, check: always, rule: Rule::Cap, max_len: 512 * MB },
        Sig { name: "dwg", ext: "dwg", patterns: &[b"AC10"], pattern_offset: 0, check: dwg_check, rule: Rule::Cap, max_len: 64 * MB },
        Sig { name: "eml", ext: "eml", patterns: &[b"Return-Path: <"], pattern_offset: 0, check: always, rule: Rule::Custom(eml_size), max_len: 16 * MB },
    ];
    SIGS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sane() {
        let sigs = signatures();
        assert!(sigs.len() >= 25, "spec requires 25+ formats, have {}", sigs.len());
        for s in sigs {
            assert!(!s.patterns.is_empty(), "{} has patterns", s.name);
            for p in s.patterns {
                assert!(p.len() >= 2, "{} pattern too weak", s.name);
            }
            assert!(s.max_len >= MB, "{} cap too small", s.name);
        }
    }

    #[test]
    fn parse_rules_work() {
        // RIFF: size 100 -> 108 total.
        let mut riff = vec![0u8; 16];
        riff[..4].copy_from_slice(b"RIFF");
        riff[4..8].copy_from_slice(&100u32.to_le_bytes());
        assert_eq!(riff_size(&riff), Some((108, true)));

        // 7z: 32 + off + size.
        let mut sz = vec![0u8; 32];
        sz[12..20].copy_from_slice(&1000u64.to_le_bytes());
        sz[20..28].copy_from_slice(&50u64.to_le_bytes());
        assert_eq!(sevenz_size(&sz), Some((1082, true)));

        // SQLite: 512 * 3 pages.
        let mut db = vec![0u8; 100];
        db[16..18].copy_from_slice(&512u16.to_be_bytes());
        db[28..32].copy_from_slice(&3u32.to_be_bytes());
        assert_eq!(sqlite_size(&db), Some((1536, true)));
        db[16..18].copy_from_slice(&300u16.to_be_bytes()); // invalid page size
        assert_eq!(sqlite_size(&db), None);

        // BMP with data offset beyond size -> hostile, rejected.
        let mut bmp = vec![0u8; 16];
        bmp[2..6].copy_from_slice(&100u32.to_le_bytes());
        bmp[10..14].copy_from_slice(&200u32.to_le_bytes());
        assert_eq!(bmp_size(&bmp), None);
    }
}
