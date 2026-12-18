# Phase 0 Research — Windows Data Recovery Tool

Date: 2026-12-18. Status: **complete, awaiting review ("GO") before any application code.**

This is the synthesis. Full findings with code snippets, byte-level layouts and
source links live in four detail documents — read them alongside this file:

| Doc | Covers |
|---|---|
| [research/A-device-access.md](research/A-device-access.md) | Raw device access, enumeration, locking, bad sectors (questions A.1–A.5) |
| [research/B-filesystems.md](research/B-filesystems.md) | NTFS / FAT32 / exFAT on-disk structures and delete behavior (B.6–B.9) |
| [research/C-carving.md](research/C-carving.md) | 30-format signature table, carving failure modes, PhotoRec architecture (C.10–C.11) |
| [research/D-crates-licensing-prior-art.md](research/D-crates-licensing-prior-art.md) | Crate/license audit, Tauri v2, prior art (D.12–E.15) |

Everything below was verified against primary sources (Microsoft Learn, the
published exFAT spec, fatgen103, the ddrescue manual, crates.io); anything we
could not verify is explicitly marked `UNVERIFIED:` in the detail docs.

---

## 1. Headline findings

### A. Raw device access (Windows)

- **Open** `\\.\PhysicalDriveN` / `\\.\E:` with `CreateFileW(GENERIC_READ,
  FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING)`.
  `FILE_SHARE_WRITE` is **mandatory** for volume handles — it declares what
  *others* may do, not what we do; without it the open fails with
  `ERROR_SHARING_VIOLATION`.
- **Elevation**: Administrator is required; without it `CreateFileW` fails with
  `ERROR_ACCESS_DENIED` (5). `SE_BACKUP_NAME` does not bypass device ACLs.
- **Good news**: the Vista+ direct-access restrictions (KB942448) block only
  *writes* to mounted-filesystem regions. Raw **reads are unrestricted**, so a
  strictly read-only tool never needs `FSCTL_LOCK_VOLUME` or
  `FSCTL_DISMOUNT_VOLUME` to image a live drive. Locking stays an optional
  "consistent snapshot" feature; forced dismount invalidates other apps'
  handles and is never done by default.
- One quirk: on a **volume** handle, issue `FSCTL_ALLOW_EXTENDED_DASD_IO`
  right after opening, or the last sectors (backup boot sectors) are unreadable.
- **Alignment**: reads must be sector-aligned in offset *and* length (else
  `ERROR_INVALID_PARAMETER`, 87); buffers should be 4096-aligned for 4Kn
  drives. Size comes from `IOCTL_DISK_GET_LENGTH_INFO`; logical sector size
  from `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`; never compute size from CHS.
- **Enumeration** without WMI: probe `PhysicalDrive0..63` with
  `dwDesiredAccess = 0` (no admin needed just to query), then
  `IOCTL_STORAGE_QUERY_PROPERTY` → vendor/product/serial/BusType
  (USB/SATA/NVMe/SD)/RemovableMedia, and
  `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` to map drive letters to disks. That
  yields "SanDisk Ultra 32GB — USB — removable — E:" directly from IOCTLs.
- **Bad sectors**: failures surface as `ERROR_CRC` (23),
  `ERROR_SECTOR_NOT_FOUND` (27), `ERROR_IO_DEVICE` (1117), timeouts (121,
  1167)… depending on bus/bridge. A failed large read returns **no partial
  data**, and failing drives can stall `ReadFile` for seconds → do I/O on a
  worker thread with `CancelIoEx`. We adopt **ddrescue's algorithm**: copy
  easy areas first with large skipping reads → trim failed-block edges
  sector-by-sector → scrape interiors → bounded retries, all driven by a
  periodically-flushed **mapfile** sidecar (ddrescue-compatible format if
  practical), which also gives us resumability for free.

### B. Filesystems — what survives deletion

- **NTFS**: deleting a file just clears the in-use bit (0x01) in its MFT FILE
  record; names, timestamps, resident data and the data-run list stay intact
  until the record is reused. Recovery = walk every MFT record (applying the
  update-sequence fixups correctly — a 6-step procedure documented in B),
  keep records with valid `FILE` signature and in-use clear, rebuild paths via
  the $FILE_NAME parent reference, read data via decoded data runs, and
  cross-check $Bitmap to score how much of the data has been reallocated.
  Worked data-run example (`21 18 34 56 00` → 24 clusters at LCN 0x5634) is in
  the detail doc.
- **FAT32**: delete sets the first name byte to 0xE5 **and zeroes the FAT
  chain**, and Windows also zeroes the high 16 bits of the first-cluster field
  (verified quirk). So recovery must assume contiguity from the surviving
  first cluster + file size, and for files past cluster 0xFFFF, score
  candidate starts at `lo + k·0x10000` using free-cluster state and content
  signatures. Honest confidence reporting matters most here.
- **exFAT**: delete clears the top bit of each directory-entry type
  (0x85→0x05); name, full 32-bit first cluster and exact data length all
  survive. When `NoFatChain = 1` (the common case on flash) the file was
  contiguous by definition — **recovery is often better than FAT32**.
- **Survival table** (full version in B.4):

| | After delete | After quick format | After full format (Vista+) |
|---|---|---|---|
| NTFS | Full metadata + data until reused — best case | New small $MFT clobbers early records; most old metadata and data survive → metadata scan + carving | Partition is zero-filled → nothing (carving hopeless) |
| FAT32 | Name (minus 1st byte) + start cluster (low 16 bits) + size; FAT chain gone | FATs + root dir zeroed → carving (+ orphaned subdirectories) | Zero-filled → nothing |
| exFAT | Full entry set incl. 32-bit start + length; NoFatChain ⇒ exact | Bitmap/root gone → carving (+ orphaned entry sets) | Zero-filled → nothing |

### C. Carving

- Signature table built for **30 formats** (C.1), grouped by how length is
  determined — this grouping is the carver's core design:
  - **Structural (exact)**: png (chunk walk to IEND), mp4/mov/heic (box walk),
    zip/docx/xlsx/pptx (end-of-central-directory), 7z, RIFF (wav/avi), ogg,
    mkv/webm (EBML), OLE2 (doc/xls/ppt), sqlite (header math: page_size ×
    page_count), exe/PE.
  - **Footer-based**: jpg (FFD9), gif (00 3B), pdf (last `%%EOF` within cap —
    incremental updates mean multiple EOFs).
  - **Cap-only**: gzip, dwg, eml, psd tail, raw text.
- **Failure modes** (C.2): Garfinkel's DFRWS corpus study shows ~94% of files
  on real drives are contiguous → sequential carving recovers most;
  bifragment-gap carving is future work. False positives die by three-stage
  validation (header plausibility → incremental structure check → whole-file
  validation + entropy). Embedded files (EXIF thumbnails, images in pdf/docx)
  are handled by skipping structurally-bounded interiors; FS-recovery vs
  carving duplicates are reconciled via a shared recovered-ranges interval map
  + content-hash dedupe. Scan cluster-aligned offsets first; unaligned pass
  optional.
- **Architecture** (C.3): PhotoRec's per-format checker model (header check +
  incremental data check + final file check) reimplemented cleanly as a Rust
  `Carver` trait, with **aho-corasick** running all signatures in one
  streaming pass.

### D. Crates & licensing (hard constraint: MIT/Apache-2.0 only)

| Need | Decision | License |
|---|---|---|
| Win32 FFI | `windows-sys` 0.101 (Microsoft; APIs verified present) | MIT OR Apache-2.0 |
| NTFS | **Write our own** MFT walker. `ntfs` crate (MIT/Apache) can't do deleted/corrupt records (its issue #35); `mft` crate only parses extracted $MFT files. We keep the `ntfs` crate as a *test oracle* in dev-dependencies. | — |
| FAT32/exFAT | **Write our own.** `fatfs` is a read/*write* driver that hides 0xE5 entries; exfat crates dormant. | — |
| CLI / progress / errors | clap 4.6, indicatif 0.18, thiserror 2 / anyhow 1, tracing | all permissive |
| Scanning / hashing | memchr 2.8, aho-corasick 1.1, crc32fast, blake3 (+ sha2 optional) | all permissive |
| Parallelism / tests | rayon, proptest + arbitrary | permissive |
| Fuzzing | cargo-fuzz is fragile on Windows MSVC → fuzz the pure parsers on **Linux CI**; proptest locally on Windows | — |

- **Do-not-link list confirmed**: TestDisk/PhotoRec (GPLv2+), ntfs-3g
  (GPLv2+), ddrescue (GPLv2+), SleuthKit (CPL/IBM-PL mix, GPL-incompatible
  even). Rule: *reimplement from published specs/docs only; no GPL code or
  vendored source enters this repo.* Recuva/WinHex are proprietary — concepts
  only.
- **Tauri v2**: current stable 2.13.x, MIT/Apache-2.0, WebView2 ships with
  Win10 1803+. A process cannot elevate mid-flight on Windows, so the GUI plan
  is: **unprivileged Tauri/React UI + elevated worker** (our Phase 1 CLI/core,
  launched via `ShellExecuteW "runas"`, talking JSON over a pipe). This makes
  a machine-readable CLI output protocol (`--json`) a **Phase 1 requirement**,
  not a nice-to-have. egui/iced were weighed (simpler elevation story) but
  Tauri+React wins for a React developer; recommendation stands.

### E. Prior art — what we copy, what we change

- **Copy**: PhotoRec's two-engine idea (metadata recovery + carving) and
  per-format validators; ddrescue's multi-pass imaging + mapfile; Recuva's
  wizard flow and traffic-light per-file state; TestDisk's partition-scan
  ideas.
- **Do differently**: modern UI; image-first workflow by default; *honest*
  per-file confidence (cluster-reuse %, validator result, hash) instead of
  Recuva's optimism; never write to the source device (TestDisk's in-place
  repair is our anti-pattern); Microsoft's `winfr` proves a two-mode engine
  without UX investment fails with normal users.

---

## 2. Proposed module structure (Cargo workspace, already scaffolded)

```
recover/
├─ crates/
│  ├─ recover-device    # ReadOnlyDevice newtype (no write path exists, enforced by type system)
│  │                    # enumeration (IOCTLs), sector-aligned reader, imaging engine
│  │                    # (ddrescue-style passes + mapfile), bad-sector log
│  ├─ recover-fs        # partition table (MBR/GPT) + boot-sector detection
│  │                    # ntfs/ (MFT walker, fixups, data runs), fat32/, exfat/
│  │                    # parsers are pure fns over &[u8] → fuzzable, no I/O
│  ├─ recover-carve     # Carver trait per format, aho-corasick dispatch,
│  │                    # signature table, validators, interval map
│  ├─ recover-core      # orchestration: scan sessions, restore, dedupe,
│  │                    # confidence scoring, hashing, progress + cancellation
│  │                    # (no UI dependency; everything streams, bounded memory)
│  └─ recover-cli       # `recover list|image|scan|restore|carve|verify`
│                       # human output + `--json` lines protocol (future GUI IPC)
└─ docs/
```

Key structural safety decision: `recover-device` exposes only a
`ReadOnlyDevice` type created with `GENERIC_READ`; no writable-handle
constructor exists anywhere in the API, and restore/image sinks take a
destination that is validated to not reside on any source device.

## 3. Top 3 technical risks & mitigations

1. **Hand-written filesystem parsers are the highest-defect-risk code**
   (hostile input, byte-level offsets, three filesystems).
   *Mitigation*: parsers are pure functions over `&[u8]` with no I/O → unit
   tests against tiny synthetic images generated in the test suite, property
   tests (proptest) on Windows, libFuzzer on Linux CI, differential testing
   against the `ntfs` crate as oracle for in-use files, fuel-limited
   iterators + cycle detection so corrupt structures can't loop or OOM.

2. **Failing hardware behaves unpredictably** (reads stall for 30+ s, USB
   bridges return misleading error codes, drives drop off the bus mid-image).
   *Mitigation*: all device I/O on worker threads with `CancelIoEx` +
   timeouts; treat any mid-device failure as "range bad, log exact code,
   skip"; ddrescue-style easy-areas-first ordering; mapfile flushed
   periodically so a crash/unplug loses nothing; resume is a first-class
   feature from milestone 2.

3. **FAT32 recovery is fundamentally guesswork** (FAT chain destroyed, high
   16 bits of start cluster zeroed) — risk of shipping corrupt files that
   look recovered.
   *Mitigation*: candidate-start scoring (free-cluster map + content
   signature + size fit), per-file confidence surfaced in CLI/GUI from day
   one, and verification milestone (hash + format validators) flags
   likely-corrupt output instead of pretending success.

   *(Runner-up: Tauri elevation. Settled by the split-process design in D.6,
   but it constrains the CLI's output protocol, so it's baked in early.)*

## 4. Questions needing your decision before "GO"

1. **Project name** — workspace is scaffolded as `recover` (binary
   `recover.exe`). Keep, or pick a brandable name now (renaming later is
   cheap but pre-1.0 is cheapest)?
2. **Imaging default** — `recover scan` on a live device: hard-refuse and
   require `--image` first, or allow with a loud warning (current plan:
   allow with warning, as the prompt implies)? For failing drives we'd
   always steer to image-first.
3. **Mapfile format** — adopt ddrescue's mapfile *format* for compatibility
   (format is just a text spec, no GPL concern) vs our own JSON sidecar?
   Recommendation: ddrescue-compatible.
4. **MSRV / toolchain** — plan is stable MSVC toolchain, edition 2021, no
   nightly. Any objection?
5. **LICENSE holder** — LICENSE currently says "recover project
   contributors"; want your name on it instead?

## 5. Toolchain still needed on this machine (nothing installed yet)

- **Git** (required to commit this) — `winget install Git.Git`
- **Rust** — `winget install Rustlang.Rustup` then `rustup default stable-msvc`
- **Visual Studio 2022 Build Tools** (C++ workload; required by the MSVC
  linker) — `winget install Microsoft.VisualStudio.2022.BuildTools` (~2 GB)
- **Node.js LTS** — only needed when the Tauri GUI phase starts
