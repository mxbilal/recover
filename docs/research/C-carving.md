# C. File Carving — Research

Status: research complete, verified against sources listed inline. Items not re-checked against a primary source are marked **UNVERIFIED:**.

Carving = recovering files from raw bytes with no filesystem metadata: scan for known headers, determine where each file ends, validate, write out. It is the fallback when the MFT/FAT/directory entries are gone (full format, heavily overwritten FS, unknown FS).

---

## C.1 Signature table

Primary cross-check sources:

- Wikipedia, "List of file signatures" — https://en.wikipedia.org/wiki/List_of_file_signatures (verified 2026-12-18)
- Gary Kessler's table now lives at https://filesig.search.org/ (garykessler.net redirects there)
- SQLite file format — https://www.sqlite.org/fileformat2.html (verified)
- HEIF brands: PRONOM fmt/1101 — https://pronom.nationalarchives.gov.uk/fmt/1101 and MP4RA brand registry — https://mp4ra.org/registered-types/brands (verified)
- DWG version codes: Autodesk — https://www.autodesk.com/support/technical/article/drawing-version-codes-for-autocad (verified via search)
- PhotoRec source (architecture + max-size conventions) — https://github.com/cgsecurity/testdisk

Legend for the **Length strategy** column:

- **STRUCT** — the format carries enough internal structure to compute the exact (or near-exact) end. Best case; always prefer.
- **FOOTER** — scan forward for a terminator byte sequence; stop at cap if none found.
- **CAP** — no reliable end marker; cut at max size (or at the next found header of any type).

| Format | Header bytes (hex) | Offset | Footer bytes | Length strategy | Max cap (proposed) |
|---|---|---|---|---|---|
| **jpg** | `FF D8 FF` then `DB`/`E0` (JFIF)/`E1` (Exif)/`EE` | 0 | `FF D9` (EOI) | STRUCT+FOOTER: walk marker segments (`FF xx` + 2-byte BE length) until SOS (`FF DA`), then scan entropy-coded data for `FF D9`, skipping stuffed `FF 00` and restart markers `FF D0–D7` | 100 MiB |
| **png** | `89 50 4E 47 0D 0A 1A 0A` | 0 | IEND chunk: `00 00 00 00 49 45 4E 44 AE 42 60 82` | STRUCT: chunk walk — each chunk = 4-byte BE length + 4-byte type + data + 4-byte CRC32; stop after IEND. Exact length. | 100 MiB |
| **gif** | `47 49 46 38 37 61` (GIF87a) / `47 49 46 38 39 61` (GIF89a) | 0 | `00 3B` (block terminator + trailer `;`) | STRUCT preferred: walk blocks (logical screen descriptor, extensions, image descriptors; data as length-prefixed sub-blocks ending `00`) until `3B`. Fallback FOOTER scan for `00 3B`. | 32 MiB |
| **webp** | `52 49 46 46 ?? ?? ?? ?? 57 45 42 50` ("RIFF....WEBP") | 0 | none | STRUCT: RIFF size field at offset 4 (u32 LE) → total = size + 8. Exact. | 64 MiB |
| **heic/heif/avif** | `66 74 79 70` ("ftyp") + major brand: `heic`,`heix`,`hevc`,`hevx`,`mif1`,`msf1`,`avif`,`avis` | 4 | none | STRUCT: ISO-BMFF box walk (see mp4). Exact. Note: no magic at offset 0 — bytes 0–3 are the ftyp box size. Also check compatible-brands list; some encoders put `mif1` as major with `heic` only in compatible brands (libheif issue #83). | 64 MiB |
| **tiff** | `49 49 2A 00` (LE) / `4D 4D 00 2A` (BE); BigTIFF: `49 49 2B 00` / `4D 4D 00 2B` | 0 | none | STRUCT (approx): parse IFD chain; end ≈ max(strip/tile offset + byte count, IFD extents). Fragile on corrupt IFDs → fall back to CAP. | 256 MiB |
| **bmp** | `42 4D` + sanity checks (file-size field plausible, reserved bytes 0, pixel-data offset < size) | 0 | none | STRUCT: u32 LE file-size field at offset 2. Exact — but validate, since `42 4D` alone is a 2-byte magic with huge false-positive rate. | 64 MiB |
| **pdf** | `25 50 44 46 2D` ("%PDF-") | 0 | `25 25 45 4F 46` ("%%EOF"), optionally followed by CR/LF | FOOTER: scan for `%%EOF`; **a PDF may contain several `%%EOF` from incremental updates — take the LAST one within the cap** (keep extending while more appear). | 256 MiB |
| **docx/xlsx/pptx** | `50 4B 03 04` — identical to zip at header level | 0 | EOCD (see zip) | STRUCT: carve as zip; classify afterwards by local-file-header names: `[Content_Types].xml` present ⇒ OOXML; then `word/` ⇒ docx, `xl/` ⇒ xlsx, `ppt/` ⇒ pptx. | 512 MiB |
| **doc/xls/ppt (OLE2/CFB)** | `D0 CF 11 E0 A1 B1 1A E1` | 0 | none | STRUCT (approx): sector size = 1 << u16@30 (512 or 4096); walk the FAT (count of FAT sectors at offset 44, u32 LE) → file size ≈ (1 + highest used sector) × sector size. Classify via directory entries: `WordDocument`, `Workbook`/`Book`, `PowerPoint Document`. | 256 MiB |
| **zip** | `50 4B 03 04`; also `50 4B 05 06` (empty archive) and `50 4B 07 08` (spanned / data-descriptor marker) | 0 | EOCD: `50 4B 05 06` + 18 bytes + comment | STRUCT: scan forward for EOCD `PK\x05\x06`; end = EOCD offset + 22 + comment length (u16 at EOCD+20). Zip64: look for EOCD64 `50 4B 06 06` just before. Validate by walking the central directory. | 512 MiB |
| **rar (v4)** | `52 61 72 21 1A 07 00` | 0 | end-of-archive block (type 0x7B) | STRUCT: block walk — every v4 block header carries HEAD_SIZE (u16) and ADD_SIZE for data; stop at archive-end block or when headers stop validating (CRC16 in each header). Source: https://www.rarlab.com/technote.htm | 1 GiB |
| **rar (v5)** | `52 61 72 21 1A 07 01 00` | 0 | end-of-archive block (type 5) | STRUCT: vint-encoded header sizes + per-header CRC32; walk to End-of-Archive block. Same source. | 1 GiB |
| **7z** | `37 7A BC AF 27 1C` + 2-byte version | 0 | none | STRUCT: start header at offset 12 holds u64 LE NextHeaderOffset and u64 LE NextHeaderSize (plus CRCs) → total = 32 + NextHeaderOffset + NextHeaderSize. Exact. UNVERIFIED: field layout from 7zFormat.txt in the 7-Zip source distribution, not re-checked online. | 1 GiB |
| **gzip** | `1F 8B 08` (08 = deflate, the only CM in practice) | 0 | trailing CRC32+ISIZE (8 bytes) — but position unknown until stream end | CAP, or STRUCT-expensive: the only reliable end is to actually inflate the deflate stream and stop at the final block. ISIZE is uncompressed size mod 2³², useless for locating the end. | 256 MiB |
| **mp3** | `49 44 33` (ID3v2) at 0, or MPEG frame sync `FF Ex`/`FF Fx` (11 set bits) | 0 | none | STRUCT: ID3v2 tag size = 28-bit syncsafe int at offset 6 → skip tag; then frame walk: frame length computable from version/layer/bitrate/samplerate/padding bits (layer III: 144 × bitrate / samplerate + padding); continue while consecutive frames sync. Frame-sync alone is a terrible 2-byte magic — require N (≥3) consecutive valid frames before accepting a hit. | 128 MiB |
| **mp4/mov/m4a/3gp** | `66 74 79 70` at offset 4; brands `isom`,`mp41`,`mp42`,`M4A `,`M4V `,`qt  `,`3gp`,`MSNV`, etc. Bytes 0–3 = ftyp box size (typically `00 00 00 18`/`20`) | 4 | none | **STRUCT (the flagship case): walk top-level boxes.** Each box: u32 BE size + 4-char type; size == 1 ⇒ u64 BE largesize at offset 8; size == 0 ⇒ box runs to end of file (then CAP). Accept only known top-level types (`ftyp moov mdat free skip wide pnot moof mfra meta uuid`), sum sizes → exact end. | 32 GiB |
| **avi** | `52 49 46 46 ?? ?? ?? ?? 41 56 49 20` ("RIFF....AVI ") | 0 | none | STRUCT: RIFF size u32 LE at offset 4 → size + 8. OpenDML AVIs > ~1 GiB append additional `RIFF....AVIX` chunks — keep consuming consecutive AVIX RIFF chunks. | 16 GiB |
| **mkv/webm** | `1A 45 DF A3` (EBML) | 0 | none | STRUCT (partial): EBML elements carry VINT-coded sizes; walk EBML header then Segment. Caveat: Segment size is often "unknown" (VINT of all 1-bits) in live-muxed files ⇒ then walk child elements (Clusters) until a non-element, else CAP. | 32 GiB |
| **wav** | `52 49 46 46 ?? ?? ?? ?? 57 41 56 45` ("RIFF....WAVE") | 0 | none | STRUCT: RIFF size field + 8. Exact. Caveat: size field is u32 ⇒ 4 GiB limit; RF64 variant starts `52 46 36 34` ("RF64") with real size in a `ds64` chunk. | 4 GiB (RF64: 32 GiB) |
| **flac** | `66 4C 61 43` ("fLaC") | 0 | none | STRUCT (partial): metadata blocks = 1 byte (last-block flag + type) + u24 BE length — walk to last metadata block exactly. Audio frames after that are not length-prefixed ⇒ validate frame sync `FF F8..FB` headers forward, else CAP. STREAMINFO gives total samples → sanity-check estimated size. | 512 MiB |
| **ogg** (ogg/oga/ogv/opus) | `4F 67 67 53 00` ("OggS" + version 0) | 0 | last page has EOS flag | STRUCT: page walk — 27-byte page header + segment table (page_segments byte, then that many lacing bytes) gives exact page length; continue while `OggS` pages follow with same bitstream serial; stop at page with header_type bit 0x04 (EOS). | 1 GiB |
| **sqlite** | `53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00` ("SQLite format 3\0") | 0 | none | **STRUCT, exact math:** page_size = u16 BE @16 (value 1 means 65536), page_count = u32 BE @28 ⇒ size = page_size × page_count. Caveat (verified at sqlite.org): @28 is only trustworthy if non-zero AND change-counter @24 == version-valid-for @92; otherwise treat as hot/legacy and fall back to cap. Also carve companion `-wal` (magic `37 7F 06 82`/`37 7F 06 83`) if adjacent. | computed; sanity cap 16 GiB |
| **psd** | `38 42 50 53` ("8BPS") + version `00 01` (PSD) or `00 02` (PSB) | 0 | none | STRUCT (partial): color-mode-data, image-resources and layer-and-mask sections each carry u32 BE lengths — walk them; final image-data section is unsized ⇒ CAP from there. PSD format itself caps at 2 GiB (PSB larger). UNVERIFIED: section layout from Adobe PSD spec, not re-checked. | 2 GiB (psd), 4 GiB (psb) |
| **ai** | `25 50 44 46` (modern AI is PDF-based) — subtype by content: `Adobe Illustrator` / `AIPrivateData` strings | 0 | `%%EOF` | Same as pdf; rename to .ai when Illustrator markers found inside. (Pre-PDF AI files are EPS-based: `25 21 50 53` "%!PS".) | 256 MiB |
| **dwg** | ASCII version string at 0: `AC1009` (R11/12), `AC1012` (R13), `AC1014` (R14), `AC1015` (2000), `AC1018` (2004), `AC1021` (2007), `AC1024` (2010), `AC1027` (2013–17), `AC1032` (2018+) | 0 | none | CAP by default. UNVERIFIED: R2004+ headers contain section-page map with sizes (per Open Design Alliance spec) that could bound the file — needs a deep ODA-spec read before relying on it. | 256 MiB |
| **eml** | no magic — text heuristic: line-anchored headers near start: `Return-Path:`, `Received:`, `Delivered-To:`, `From:` + at least N `Name: value` header lines before a blank line | 0 | none | CAP + content rule: extend while printable text / valid MIME structure; stop at binary data. High false-positive risk; low priority, off by default. | 50 MiB |
| **html** | `3C 21 44 4F 43 54 59 50 45` ("<!DOCTYPE", case-insensitive) or `3C 68 74 6D 6C` ("<html") | 0 | `3C 2F 68 74 6D 6C 3E` ("</html>") | FOOTER (take last within cap), else CAP while printable. | 10 MiB |
| **xml** | `3C 3F 78 6D 6C 20` ("<?xml "), optionally after BOM `EF BB BF` | 0 | none | CAP while well-formed-ish text (balanced-ish, printable); or stop at first NUL run. | 100 MiB |
| **exe/dll (MZ/PE)** | `4D 5A` + validate: u32 LE e_lfanew @0x3C points within buffer to `50 45 00 00` ("PE\0\0") | 0 | none | STRUCT (approx): from PE section table, end = max(PointerToRawData + SizeOfRawData) over sections, plus the security-directory (Authenticode) size if present. 2-byte `MZ` alone is worthless — always require the PE check. | 256 MiB |

Supplementary: `gzip`-wrapped formats (`.svgz`, `.tar.gz`) and `zip`-wrapped formats (jar, apk, epub, odt/ods/odp — mimetype entry first in archive) fall out of the gzip/zip carvers with post-classification, same pattern as OOXML.

### Grouping by length strategy (design-relevant)

- **Exact structured length** (carve with confidence, and skip the interior when scanning on): png (chunk walk), mp4/mov/heic (box walk), webp/wav/avi (RIFF size), zip/ooxml (EOCD), 7z (start header), sqlite (header math), bmp (size field), ogg (page walk), rar (block walk), gif (block walk), flac metadata region, mp3 (frame walk), OLE2 (FAT walk), PE (section table).
- **Footer-based**: jpg (`FF D9`), pdf (`%%EOF`, last one wins), html (`</html>`).
- **Cap-only**: gzip (unless we inflate), tiff-when-corrupt, dwg, eml, xml, psd tail.

Notes on caps: caps are per-format defaults, user-overridable. PhotoRec similarly hard-caps each family via `max_filesize` in its per-format descriptor. A cap must exist even for structured formats as a hostile-input defense: a crafted size field must never make us allocate or scan unbounded.

---

## C.2 Failure modes and mitigations

### (a) Fragmented files

- Garfinkel's corpus study (DFRWS 2007, "Carving contiguous and fragmented files with fast object validation", https://dfrws.org/presentation/carving-contiguous-and-fragmented-files-with-object-validation/, over 300 second-hand drives): fragmentation is the exception — roughly **6% of recoverable files were fragmented** (i.e. ~94% contiguous), about half the drives had no fragmentation at all, and of fragmented files, **bifragmented (two pieces) was the most common case**. Fragmentation rate rises for large and frequently-appended files (PST, log, large video). Secondary summary: https://people.cs.umass.edu/~liberato/courses/2019-spring-compsci590f/lecture-notes/03-carving/
- Consequence: **a sequential contiguous carver recovers the large majority of files.** Ship that first.
- Future enhancement (explicitly out of scope for v1): **bifragment gap carving** (Garfinkel) — for a file with a known header and a validator, try removing a gap of g sectors between the two fragments for increasing g, validating each candidate ("fast object validation"). Only tractable because validation (e.g., jpg decode) is cheap and gaps are usually small.
- Mitigation we should do in v1: when a structured walk fails mid-file (e.g., mp4 box chain breaks), still emit the prefix with a **low confidence score** rather than silently dropping it — partial video/jpg prefixes are often playable/viewable.

### (b) False positives

- Short magics (`BM`, `MZ`, `FF Ex`) hit constantly in random data. Mitigations, in order:
  1. **Validate structure at hit time, not just magic** — this is exactly PhotoRec's `header_check` stage: cheap plausibility checks on the rest of the header (bmp size field sane, PE pointer resolves, ≥3 consecutive mp3 frames, png IHDR is first chunk, zip local header fields sane).
  2. **Validate while carving** (`data_check` analogue): png chunk types must be ASCII and CRCs should verify (check at least IHDR/IEND CRCs; checking all CRCs = free integrity signal); jpg segment walk must reach SOS before EOI; mp4 box types must be known/ASCII; zip: walk the central directory and check it references the local headers we carved.
  3. **Validate the finished file** (`file_check` analogue): fully decode jpg to EOI, parse zip CD, open sqlite header+first page, etc. Failures downgrade confidence or discard.
  4. **Entropy checks**: a "jpg" whose entropy-coded section has very low entropy is suspect; a text format (eml/html/xml) hit inside high-entropy data is suspect. Cheap Shannon-entropy per 4 KiB window is enough.
- Foremost/Scalpel history lesson: pure header/footer carvers (Foremost's original design; Scalpel is a rewritten, faster Foremost) are notorious for producing thousands of garbage files on large images precisely because they skip steps 2–3. PhotoRec's validation-first approach is the one to copy.

### (c) Embedded files (nested hits)

- Classic cases: Exif **jpg thumbnail inside a jpg**; images inside **pdf**; media inside **docx/pptx** (which are zips); album art jpg inside **mp3** ID3 tag; sqlite inside zip backups.
- Strategy (two complementary rules):
  1. **When a container's length is known structurally, do not re-scan its interior for new headers** — skip the cursor to its end. This kills the duplicate-thumbnail problem for every STRUCT format and is also a large speed win.
  2. For FOOTER/CAP formats (pdf, jpg) where we cannot prove the extent cheaply, carve both outer and inner candidates, then **dedupe by content hash** and mark inner files as `embedded-in: <outer>` when their range is fully contained in another recovered file's range.
- Make interior-skipping a per-format flag: for a *recovery* tool, users sometimes *want* the embedded photos out of an unreadable pdf — expose `--carve-nested`.

### (d) Duplicate recovery (FS recovery + carving overlap)

- The same file will frequently be found twice: once via MFT/FAT metadata (with its real name) and once by the carver (as `f0001234.jpg`).
- Mitigation: hash (BLAKE3/SHA-256) every recovered file; at report time, collapse exact-hash duplicates, **preferring the metadata-derived copy** (it has name, path, timestamps). Cheaper pre-filter: if a carve hit's device range is entirely covered by ranges already claimed by filesystem-recovered files, skip or deprioritize it before even writing it out.
- This argues for a shared "recovered ranges" interval map in the orchestrator that both the FS-recovery path and the carver consult.

### (e) Cluster alignment

- On FAT32/exFAT/NTFS, file starts are cluster-aligned, so **pass 1 should test signatures only at cluster boundaries** (cluster size from the BPB/boot sector if readable, else try 4 KiB; PhotoRec similarly aligns reads to blocksize and lowers it only when needed). This cuts candidate positions by 8–128× and most false positives with them.
- Optional **pass 2 unaligned** (sector- or byte-granular) for: NTFS-compressed files, small NTFS resident data, files inside other files, odd media. Rare payoff; off by default, explicit flag.
- Keep the scanner algorithm alignment-agnostic: alignment is just a stride parameter.

---

## C.3 PhotoRec's per-format checker architecture (concept to reimplement — no GPL code)

Verified directly from `src/filegen.h` in the TestDisk/PhotoRec source: https://github.com/cgsecurity/testdisk/blob/master/src/filegen.h (GPL — we reimplement the *pattern*, copy no code).

Each format is one static descriptor, `file_hint_t`:

- `extension`, `description` — naming/UI.
- `max_filesize` — the per-format cap (hostile-input defense, same as our table).
- `recover`, `enable_by_default` — user toggles.
- `register_header_check(file_stat_t*)` — called once at startup; the format registers one or more `(offset, magic bytes, header_check fn)` triples into a global dispatch structure. Contract in the header: offset ≤ 65535, magic length 1–4095.

The scanner then reads the disk sequentially and, at each candidate position, consults the dispatch table (effectively a multi-pattern matcher keyed by magic bytes at small offsets). On a magic hit it calls the format's:

1. **`header_check(buffer, buffer_size, safe_header_only, file_recovery_old, file_recovery_new) -> int`** — cheap plausibility validation beyond the magic; on success it fills in a fresh `file_recovery_t` (extension, min size, and which callbacks to use). It also sees the *previous* in-progress recovery (`file_recovery_old`), letting a format decide "this new header actually terminates the previous file".
2. **`data_check(buffer, size, file_recovery) -> data_check_t`** — called per buffer while carving; returns `DC_CONTINUE`, `DC_STOP` (end found — it sets `calculated_file_size` to the exact end), or `DC_ERROR` (abort as false positive). This is where chunk walks / box walks / footer scans live, incrementally and with bounded memory.
3. **`file_check(file_recovery)`** — after the file is written: whole-file validation and final truncation to `calculated_file_size` (e.g., re-scan for the real `FFD9`, verify zip CD), possibly rejecting the file.
4. **`file_rename(file_recovery)`** — optional: peek at content to pick a better name/extension (e.g., zip → docx, ID3 title → filename).

State for one in-progress file lives in `file_recovery_t`: `file_size` vs `calculated_file_size`, `min_filesize`, `offset_ok`/`offset_error` (how far the data was known-good vs where it broke — used for truncation decisions), `checkpoint_offset`/`checkpoint_status` (pause/resume of a whole scan — directly relevant to our resumability requirement), `blocksize`, and a `location` list of disk ranges (supports non-contiguous output).

**Rust translation sketch** (concept only):

```rust
pub trait Carver: Send + Sync {
    fn signatures(&self) -> &'static [Signature]; // (offset_in_block, magic bytes)
    /// Cheap check at hit time; returns initial state or None (false positive).
    fn on_header(&self, buf: &[u8], ctx: &HitCtx) -> Option<Box<dyn CarveState>>;
}

pub trait CarveState {
    /// Fed sequential buffers; bounded memory; returns Continue / Done{len} / Abort.
    fn on_data(&mut self, buf: &[u8], offset: u64) -> DataVerdict;
    /// Final validation of the written file; may truncate; returns confidence 0..=1.
    fn finish(&mut self, out: &mut dyn RecoveredFile) -> Validation;
    fn max_size(&self) -> u64;
}
```

Dispatch: aggregate all signatures into one Aho–Corasick (or first-byte-indexed) matcher over each read block, so a single sequential pass over the device/image serves every enabled format — this mirrors PhotoRec's single-pass design and is what keeps a 4 TB scan O(device size), not O(formats × size).

---

## Key takeaways for our carver design

1. **One sequential pass, many formats**: single streaming scan with a combined multi-pattern matcher; per-format logic only runs on hits. Bounded buffers; no mmap of whole device.
2. **Three-stage validation per format** (PhotoRec's proven shape): cheap `header_check` → incremental `data_check` → final `file_check` + confidence score. Magic-only carving is not acceptable; it's what made Foremost-style tools noisy.
3. **Prefer structured length over footers over caps.** png/mp4/zip/sqlite/RIFF/7z give exact ends — implement their walkers first and best. jpg/pdf get footer scans (pdf: last `%%EOF` within cap). Everything has a hard `max_filesize` cap regardless, as hostile-input defense.
4. **Scan cluster-aligned first** (huge speed + precision win), optional unaligned second pass behind a flag.
5. **Skip the interior of structurally-bounded files** to avoid embedded-file duplicates and to go faster; offer `--carve-nested` for deliberate extraction of embedded content; dedupe everything by content hash and reconcile against filesystem-recovered ranges via a shared interval map.
6. **Contiguous-only carving in v1 is the right call**: ~94% of files on real media are contiguous (Garfinkel 2007); bifragment gap carving is a documented future enhancement that slots into `file_check`-style validators.
7. **Emit partial files with low confidence instead of dropping them**, report confidence per file, and never let a parsed size field drive an unbounded allocation or seek — all sizes are clamped to caps and to device extent.
8. **Checkpointing belongs in the scanner core** (PhotoRec has it as `checkpoint_offset`): a carve of a 4 TB image must be pausable/resumable from day one.
