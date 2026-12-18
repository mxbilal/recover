//! Structure-walking length validators. Each gets bounded reads into the
//! source and must never trust a single field without a sanity check.

use std::io;

use recover_device::BlockSource;

use super::sigs::Sized2;

/// Bounded forward scan for `pat` in [from, cap_end). Returns the offset of
/// the first (or last) occurrence.
pub fn scan_for(
    src: &mut dyn BlockSource,
    from: u64,
    cap_end: u64,
    pat: &[u8],
    last: bool,
) -> io::Result<Option<u64>> {
    const CHUNK: usize = 1 << 20;
    if pat.is_empty() || from >= cap_end {
        return Ok(None);
    }
    let mut found = None;
    let mut pos = from;
    let overlap = pat.len() - 1;
    let mut buf = vec![0u8; CHUNK];
    while pos < cap_end {
        let n = ((cap_end - pos) as usize).min(CHUNK);
        src.read_at(pos, &mut buf[..n])?;
        let hay = &buf[..n];
        let mut at = 0usize;
        while let Some(i) = find(&hay[at..], pat) {
            let hit = pos + (at + i) as u64;
            if !last {
                return Ok(Some(hit));
            }
            found = Some(hit);
            at += i + 1;
        }
        if n < CHUNK {
            break; // reached cap/EOF
        }
        pos += (n - overlap) as u64;
    }
    Ok(found)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// JPEG: walk the marker segments. Sized APPn/DQT/SOF/... segments are
/// skipped whole — which is what makes an EMBEDDED THUMBNAIL (a full JPEG
/// inside APP1) invisible, avoiding the classic carve-it-twice failure.
/// At SOS the entropy stream runs to the EOI marker FFD9 (stuffed 0xFF
/// bytes in the stream are FF00/FFD0-D7, never FFD9).
pub fn jpeg_size(src: &mut dyn BlockSource, start: u64, cap_end: u64) -> io::Result<Option<Sized2>> {
    let mut pos = start + 2; // past FFD8
    let mut hdr = [0u8; 4];
    for _ in 0..10_000 {
        if pos + 4 > cap_end {
            return Ok(None);
        }
        src.read_at(pos, &mut hdr)?;
        if hdr[0] != 0xFF {
            return Ok(None);
        }
        match hdr[1] {
            0xD9 => return Ok(Some((pos + 2 - start, true))),
            0xDA => {
                // Start of scan: find EOI in the entropy data.
                return Ok(scan_for(src, pos + 2, cap_end, b"\xFF\xD9", false)?
                    .map(|eoi| (eoi + 2 - start, true)));
            }
            0xD8 => return Ok(None),           // nested SOI at top level: corrupt
            0x01 | 0xD0..=0xD7 => pos += 2,     // standalone markers
            0xFF => pos += 1,                   // fill byte
            _ => {
                let len = u16::from_be_bytes([hdr[2], hdr[3]]) as u64;
                if len < 2 {
                    return Ok(None);
                }
                pos += 2 + len;
            }
        }
    }
    Ok(None)
}

/// PNG: walk length-typed chunks to IEND. Exact.
pub fn png_chunks_size(
    src: &mut dyn BlockSource,
    start: u64,
    cap_end: u64,
) -> io::Result<Option<Sized2>> {
    let mut pos = start + 8;
    let mut hdr = [0u8; 8];
    for _ in 0..100_000 {
        if pos + 8 > cap_end {
            return Ok(None);
        }
        src.read_at(pos, &mut hdr)?;
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let typ = &hdr[4..8];
        if len > (1 << 31) || !typ.iter().all(u8::is_ascii_alphabetic) {
            return Ok(None);
        }
        pos += 12 + len; // length + type + data + CRC
        if typ == b"IEND" {
            return Ok((pos <= cap_end).then_some((pos - start, true)));
        }
    }
    Ok(None)
}

/// ISO-BMFF (MP4/MOV/HEIC/AVIF): sum top-level boxes from ftyp on. Exact.
pub fn mp4_boxes_size(
    src: &mut dyn BlockSource,
    start: u64,
    cap_end: u64,
) -> io::Result<Option<Sized2>> {
    const TOP: &[&[u8; 4]] = &[
        b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"pnot", b"meta", b"moof",
        b"mfra", b"udta", b"uuid", b"styp", b"sidx", b"ssix", b"prft", b"emsg",
    ];
    let mut pos = start;
    let mut end = start;
    let mut boxes = 0u32;
    let mut hdr = [0u8; 16];
    for i in 0..10_000 {
        if pos + 8 > cap_end {
            break;
        }
        src.read_at(pos, &mut hdr)?;
        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let typ: [u8; 4] = hdr[4..8].try_into().unwrap_or([0; 4]);
        if i == 0 && &typ != b"ftyp" {
            return Ok(None);
        }
        if !TOP.iter().any(|t| **t == typ) {
            break;
        }
        let size = match size32 {
            0 => cap_end - pos, // box runs to end of file
            1 => u64::from_be_bytes(hdr[8..16].try_into().unwrap_or([0; 8])),
            s => s as u64,
        };
        if size < 8 || pos.checked_add(size).is_none_or(|e| e > cap_end) {
            break;
        }
        pos += size;
        end = pos;
        boxes += 1;
        if size32 == 0 {
            break;
        }
    }
    // A real file has at least ftyp + one of moov/mdat/meta.
    Ok((boxes >= 2).then_some((end - start, true)))
}

/// ZIP: the End Of Central Directory record (PK\x05\x06) sits at the end,
/// followed only by its comment. Take the LAST one in the window (an inner
/// stored zip can contribute earlier ones) and add the comment length.
pub fn zip_size(src: &mut dyn BlockSource, start: u64, cap_end: u64) -> io::Result<Option<Sized2>> {
    let Some(eocd) = scan_for(src, start, cap_end, b"PK\x05\x06", true)? else {
        return Ok(None);
    };
    if eocd + 22 > cap_end {
        return Ok(None);
    }
    let mut rec = [0u8; 22];
    src.read_at(eocd, &mut rec)?;
    let comment = u16::from_le_bytes([rec[20], rec[21]]) as u64;
    let end = (eocd + 22 + comment).min(cap_end);
    Ok(Some((end - start, true)))
}

/// PDF: carve to the LAST %%EOF in the window (incremental updates append
/// whole new xref sections, each with its own %%EOF).
pub fn pdf_size(src: &mut dyn BlockSource, start: u64, cap_end: u64) -> io::Result<Option<Sized2>> {
    let Some(eof) = scan_for(src, start, cap_end, b"%%EOF", true)? else {
        return Ok(None);
    };
    let mut end = eof + 5;
    // Include a trailing EOL if present.
    let mut tail = [0u8; 2];
    if end + 2 <= cap_end {
        src.read_at(end, &mut tail)?;
        if tail[0] == b'\r' && tail[1] == b'\n' {
            end += 2;
        } else if tail[0] == b'\n' || tail[0] == b'\r' {
            end += 1;
        }
    }
    Ok(Some((end - start, true)))
}

/// EML: plain text; the message ends where the text does. First NUL byte
/// (or the cap) ends the carve — honest but inexact.
pub fn eml_size(src: &mut dyn BlockSource, start: u64, cap_end: u64) -> io::Result<Option<Sized2>> {
    let end = scan_for(src, start, cap_end, b"\x00", false)?.unwrap_or(cap_end);
    let len = end - start;
    Ok((len >= 64).then_some((len, false)))
}

/// Trim trailing zero bytes (free-space padding) off a capped carve,
/// keeping sector (512) granularity. Returns the trimmed length.
pub fn trim_zeros(src: &mut dyn BlockSource, start: u64, end: u64) -> io::Result<u64> {
    const STEP: usize = 64 << 10;
    let mut pos = end;
    let mut buf = vec![0u8; STEP];
    while pos > start {
        let take = ((pos - start) as usize).min(STEP);
        src.read_at(pos - take as u64, &mut buf[..take])?;
        if let Some(i) = buf[..take].iter().rposition(|&b| b != 0) {
            let last_nonzero = pos - take as u64 + i as u64;
            let rounded = (last_nonzero - start + 1).div_ceil(512) * 512;
            return Ok(rounded.min(end - start));
        }
        pos -= take as u64;
    }
    Ok(0)
}
