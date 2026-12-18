# D. Crates, Licensing, Tauri & Prior Art

Research date: **2026-12-18**. All crate versions and licenses below were verified against the
crates.io API / docs.rs / upstream GitHub on this date (not from memory). Items that could not be
fully verified are marked `UNVERIFIED:`.

**Project license constraint:** the project ships as MIT OR Apache-2.0. Therefore every
dependency we link or vendor must be MIT, Apache-2.0, BSD, Unlicense, CC0, or a compatible
permissive license. **No GPL, LGPL, AGPL, CPL/IBM-PL code may be linked or copied** — reading
their published *documentation* and format *specifications* is fine (facts and specs are not
copyrightable), copying their *code* is not.

---

## D.1 Win32 bindings: `windows` vs `windows-sys` vs `winapi`

| Crate | Version (2026-12-18) | License | Maintainer | Status |
|---|---|---|---|---|
| `windows` | **0.101.0** | MIT OR Apache-2.0 | Microsoft | Actively maintained |
| `windows-sys` | **0.101.0** | MIT OR Apache-2.0 | Microsoft | Actively maintained |
| `winapi` | 0.3.9 | MIT/Apache-2.0 | retep998 (community) | **Last release 2020-06-26 — effectively unmaintained** |

Sources:
- https://crates.io/crates/windows and https://crates.io/crates/windows-sys (repo: https://github.com/microsoft/windows-rs)
- https://crates.io/crates/winapi (repo: https://github.com/retep998/winapi-rs) — 0.3.9 published 2020-06-26; no release since. Reject.

**API coverage (verified on docs.rs for windows-sys 0.101.0):**
- `windows_sys::Win32::Storage::FileSystem` — `CreateFileW`, `ReadFile`, `GetDiskFreeSpaceW`, share-mode and access-flag constants.
- `windows_sys::Win32::System::IO` — `DeviceIoControl`, `OVERLAPPED`.
- `windows_sys::Win32::System::Ioctl` — module exists and contains the IOCTLs/FSCTLs we need; spot-verified `FSCTL_LOCK_VOLUME = 589848` (0x90018) at https://docs.rs/windows-sys/latest/windows_sys/Win32/System/Ioctl/constant.FSCTL_LOCK_VOLUME.html. The module also carries `IOCTL_DISK_*`, `IOCTL_STORAGE_*` definitions and the `STORAGE_PROPERTY_QUERY` / `DISK_GEOMETRY_EX` structs (standard windows-sys metadata coverage; the alphabetical docs page is huge, individual constants resolve as above).
- Feature flags follow the module path: `Win32_Storage_FileSystem`, `Win32_System_IO`, `Win32_System_Ioctl`, plus `Win32_Foundation`.

**Difference:**
- `windows-sys` is raw `extern "C"` declarations + constants + plain structs. Near-zero compile-time cost, no helper types, you write the unsafe FFI yourself. Version churn only renames the crate version — the API surface is the Windows SDK metadata, which is stable.
- `windows` adds ergonomic wrappers: `Result<T>` from `HRESULT`/`GetLastError`, owned `HANDLE` newtypes, COM support. Heavier to compile; Microsoft bumps its semver more aggressively (0.x cadence roughly every few months), which causes dependency-version skew in workspaces.

**Recommendation: `windows-sys`.** The device-access layer is a small, contained module (open
handle, `ReadFile`, a dozen `DeviceIoControl` calls). We will wrap every unsafe call once in our
own safe `device` module with our own error type anyway, so the ergonomic sugar of `windows`
buys little, and `windows-sys` keeps compile times and version churn low. (Non-obvious Rust
note: both crates are *bindings only* — neither makes anything safe; our wrapper owning the
`HANDLE` in a struct with `impl Drop` and exposing only `&self` read methods is what actually
enforces "read-only, structurally.")

---

## D.2 NTFS parsing crates

### `ntfs` by Colin Finck
- https://crates.io/crates/ntfs — **0.4.0**, MIT OR Apache-2.0, repo https://github.com/ColinFinck/ntfs
- Last release 2023-06-13; repo has 3 open issues including "#40 Schedule for next release?" (Aug 2026, unanswered in visible page) — maintenance is **slow but not dead**.
- Reads from **any `T: Read + Seek`** (verified in docs: `Ntfs::new<T: Read + Seek>`, and the reader "must cover the entire NTFS partition, not more and not less"). Works against our image files and our raw-device reader.
- `Ntfs::file(fs, file_record_number)` fetches an MFT record **by number**, so you *can* walk record numbers 0..N yourself.
- `NtfsFile::flags()` returns `NtfsFileFlags` with **`IN_USE` and `IS_DIRECTORY`** (verified at https://docs.rs/ntfs/latest/ntfs/struct.NtfsFileFlags.html) — so deleted records (IN_USE clear) are detectable in principle.
- **But:** open issue **#35 "How to find deleted files using the NTFS crate?"** (May 2025, unanswered) and the crate's design goal is reading *valid* filesystems. UNVERIFIED: whether `Ntfs::file()` returns an error (rather than the record) when the record fails validation (bad "FILE" signature, bad fixups, zeroed record) — the docs don't say; based on the crate's error-first design it very likely *refuses* records that don't validate, which is exactly the opposite of what a recovery tool wants (we want to salvage partially-corrupt records).
- No access to record *slack*, no tolerance knobs for corrupt $MFT runs, no way to parse an orphaned record found by signature scan.

### `mft` by omerbenamram
- https://crates.io/crates/mft — **0.11.0** (published 2026-12-05 — actively maintained), MIT/Apache-2.0, repo https://github.com/omerbenamram/mft
- Forensic parser aimed at parsing an **extracted `$MFT` file** (the artifact, not the live volume). Parses every record including not-in-use ones, exposes `$STANDARD_INFORMATION`/`$FILE_NAME`, is corruption-tolerant (it's built for DFIR evidence).
- Limitations for us: it parses *records/metadata*; it does **not** resolve non-resident data runs against the volume and read file content back, and it doesn't know about the volume geometry (cluster size, $MFT location) — it starts from an already-extracted $MFT stream.

### Others
- `ntfs-reader` — https://crates.io/crates/ntfs-reader, 0.6.0 (2026-10-01), MIT OR Apache-2.0. Reads MFT + USN journal of **live volumes**, in-memory scan of all records. Worth reading for technique; aimed at live-volume indexing, not recovery.
- `ntfs-forensic` — https://crates.io/crates/ntfs-forensic, 0.9.0 (2026-11-12), **Apache-2.0** (0.9.0; earlier versions MIT). Anomaly auditor (timestomping, ADS, deleted records, record slack). Closest in spirit; young project, audit before depending on it.

### Decision: **write our own NTFS recovery parser; optionally keep `ntfs` as a dev-dependency oracle.**
Rationale:
1. We must iterate **all** records in the $MFT (and records found orphaned by carving), **including**
   invalid/partially-overwritten ones, applying update-sequence fixups permissively and extracting
   whatever attributes still parse. Existing crates either refuse invalid records (`ntfs`) or don't
   read file content ( `mft`).
2. We must resolve data runs ourselves anyway (and against a possibly-damaged volume).
3. The parser is the heart of the product and must be fuzzed, corruption-tolerant, streaming, and
   bounded-memory — requirements no general-purpose crate commits to.
Licensing is not the blocker (both main crates are permissive); fit is. Using `ntfs` 0.4.0 in
*tests* as a cross-check oracle on synthetic valid images is cheap and useful.

---

## D.3 FAT32 / exFAT crates

- `fatfs` — https://crates.io/crates/fatfs, **0.3.6** (2023-01-17; a long-running 0.4 alpha lives in git), **MIT**, repo https://github.com/rafalh/rust-fatfs. It is a **read/write FAT12/16/32 driver for valid filesystems**: it exposes the live directory tree API (`root_dir().iter()`), follows the FAT chain, and (confirmed by its API shape and purpose) does **not** expose `0xE5`-deleted directory entries, orphaned clusters, or any corruption tolerance. It also *writes* — which our safety rules make radioactive anywhere near a source device. **Unsuitable.**
- `exfat` — https://crates.io/crates/exfat, 0.1.0 (2023-03-05), MIT, repo https://github.com/obhq/exfat. Pure-Rust read-only exFAT, but v0.1.0, dormant since 2023, and again: valid-filesystem semantics, no deleted-entry-set iteration. UNVERIFIED: exact API surface; not worth deeper diligence given the version number.
- No other credible exFAT recovery crate found on crates.io.

**Decision (confirmed): write our own read-only forensic FAT32 and exFAT parsers.** A recovery
parser walks *raw directory-entry tables* (every 32-byte slot, including `0xE5` slots and exFAT
entry sets whose in-use bit in the entry type is clear), treats the FAT/bitmap as advisory, and
assumes contiguity for deleted files. That is a fundamentally different program from a filesystem
driver, and it is small — FAT32 directory entries are 32 bytes with a fixed layout; the parser is
days, not weeks, of work. No license risk: implement from the Microsoft FAT32 spec and the exFAT
spec Microsoft published openly in 2019 (https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification).

---

## D.4 Supporting crates (all verified on crates.io, 2026-12-18)

| Crate | Version | License | Use |
|---|---|---|---|
| `clap` | 4.6.10 | MIT OR Apache-2.0 | CLI (derive API) |
| `indicatif` | 0.18.6 | MIT | progress bars |
| `tracing` | 0.1.45 | MIT | structured logging |
| `anyhow` | 1.0.105 | MIT OR Apache-2.0 | app-level errors (CLI only) |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 | typed errors in core |
| `memchr` | 2.8.4 | Unlicense OR MIT | SIMD byte scanning |
| `aho-corasick` | 1.1.5 | Unlicense OR MIT | multi-pattern signature search — one pass over the device matches all ~25+ carving headers simultaneously; this is the right primitive for the carver |
| `crc32fast` | 1.5.6 | MIT OR Apache-2.0 | PNG/zip CRC validation |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 | standard hashes for reports |
| `blake3` | 1.8.9 | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | fast hashing of recovered files (pick Apache-2.0) |
| `serde` / `serde_json` | 1.0.230 / 1.0.157 | MIT OR Apache-2.0 | scan manifests, sidecar logs |
| `rayon` | 1.12.0 | MIT OR Apache-2.0 | parallel carving/validation of buffers (never parallel *device* reads — spinning disks hate seeks) |
| `arbitrary` | 1.5.0 | MIT OR Apache-2.0 | structured fuzz inputs |
| `proptest` | 1.12.0 | MIT OR Apache-2.0 | property tests that run fine on Windows |

All compatible with MIT OR Apache-2.0 distribution. (`Unlicense OR MIT`: choose MIT. `blake3`:
choose Apache-2.0 arm.)

### Fuzzing on Windows
- `cargo-fuzz`/libFuzzer on Windows MSVC: **works but fragile.** It requires nightly Rust, specific
  MSVC components and PATH setup per the Rust Fuzz Book ("Windows Setup",
  https://rust-fuzz.github.io/book/cargo-fuzz/windows/setup.html), and users still report MSVC
  linker failures (e.g. LNK1561 report on Rust 1.90, users.rust-lang.org, 2025). Historically
  cargo-fuzz claimed Linux/macOS only; MSVC support landed later and remains the roughest path.
- **Plan:**
  1. Parsers are pure `Read + Seek` → bytes-in, structs-out. Fuzz them on **Linux CI** (GitHub
     Actions `ubuntu-latest`) with `cargo-fuzz` + `arbitrary` against in-memory images. Nothing in
     the parsers is Windows-specific, so Linux fuzzing covers them fully.
  2. On Windows dev machines, run `proptest` property tests (mutate synthetic images, assert
     "no panic, no unbounded allocation, errors are typed").
  3. Optional later: AFL++ or LibAFL on Linux for the carver.

---

## D.5 GPL/copyleft projects we must NOT link or vendor (verified)

| Project | License (verified source) | What we may use |
|---|---|---|
| TestDisk / PhotoRec | **GPLv2+** (https://www.cgsecurity.org/wiki/TestDisk, v7.2, 2024-02-22) | Concepts, published docs, UX lessons. **No code.** |
| ntfs-3g (+ ntfsprogs, libntfs-3g) | **GPLv2+**; bundled fuse-lite is LGPLv2 (https://github.com/tuxera/ntfs-3g README) | Nothing linked. NTFS layout knowledge comes from neutral docs. |
| The Sleuth Kit | **Mixed: CPL-1.0 / IBM Public License** core, some GPLv2 pieces (per-file; https://www.sleuthkit.org/sleuthkit/licenses.php, Debian copyright file) | CPL is copyleft and even GPL-incompatible — treat the whole project as off-limits for code. |
| GNU ddrescue | **GPLv2+** (https://www.gnu.org/software/ddrescue/) | Copy the *algorithm idea* (multi-pass: fast copy → trim → scrape → retry, mapfile/log of bad ranges). Algorithms aren't copyrightable; its documented strategy is fair game, its source is not. |
| Recuva | Proprietary freeware (Piriform/Gen Digital) | UX study only. |
| WinHex / X-Ways Forensics | Commercial proprietary | UX/feature study only. |

**The rule, stated once and enforced in review:** every filesystem/carving component is
implemented from *specifications and neutral documentation* — the Microsoft exFAT spec, the
Microsoft FAT white paper, the (community-written, factual) NTFS documentation such as the
Linux-NTFS project docs and flatcap.github.io/linux-ntfs, file-format specs (ISO BMFF, PNG, ZIP
APPNOTE, PDF 32000) — never by reading GPL source side-by-side with our editor open. If a PR
needs to cite how PhotoRec does something, cite its *documentation or papers*, not its source.
(We may freely *recommend users run* GPL tools; we just can't ship or link them.)

---

## D.6 Tauri v2 for the future GUI

- Current stable: **tauri 2.13.1** on crates.io (2026-12-18), license **Apache-2.0 OR MIT**, repo
  https://github.com/tauri-apps/tauri — license-compatible with our project.
- Windows requirements (https://v2.tauri.app/start/prerequisites/): MSVC Build Tools + **WebView2**,
  which is "already installed on Windows 10 (from version 1803 onward) and later" — effectively
  zero extra install for our audience.

### Elevation — the real design problem
Raw access to `\\.\PhysicalDriveN` requires Administrator. Facts (Microsoft,
https://learn.microsoft.com/en-us/windows/win32/secbp/running-with-administrator-privileges):
- A Windows process **cannot elevate itself mid-flight**; elevation happens at process creation.
- Options:
  1. **Manifest `requestedExecutionLevel = requireAdministrator`** on the whole GUI → entire app
     (WebView2 included) runs elevated. Simple, but maximal attack surface, breaks drag-and-drop
     from Explorer, and Microsoft explicitly discourages it. Also colliding with Windows 11's new
     *Administrator Protection* feature (2025+), which removes silent auto-elevation.
  2. **Relaunch-as-admin:** GUI starts unelevated; when the user picks a device action, relaunch
     itself (or the moment's work) elevated via `ShellExecuteW` with the `runas` verb. The `runas`
     crate wraps this. Caveat (verified in Rust ecosystem sources, e.g. `privesc` crate docs):
     stdout/stderr of a UAC-elevated child are not capturable — you need another channel.
  3. **Split architecture (recommended, and what mature tools do):** unprivileged Tauri GUI +
     an **elevated helper process** (our existing CLI core, or a thin `recover-helperd`) launched
     with `runas` only when needed, talking over a named pipe / stdio-replacement IPC with a
     JSON-line protocol. Precedents: Microsoft's own guidance ("keep your main application
     running as asInvoker and launch a separate elevated process only for the specific operations
     that need it"), install4j's elevated-helper design, and the `samply` profiler's
     `run_elevated_helper` + IPC-directory pattern (https://docs.rs/crate/samply/latest/source/src/windows/elevated_helper.rs).
     This also gives us *privilege separation for free*: the elevated process is the small,
     fuzzed, read-only core; the big WebView2 surface never holds an admin token.
- **Sidecar support: yes.** Tauri v2 bundles external binaries via `bundle.externalBin` in
  `tauri.conf.json` with `-$TARGET_TRIPLE`-suffixed names, spawned through the shell plugin
  (`shell:allow-execute` / `allow-spawn` capability with per-argument validation)
  (https://v2.tauri.app/develop/sidecar/). One wrinkle: `shell().sidecar()` spawns the binary
  *unelevated*; for the elevated helper we bundle the CLI as a sidecar **file** but launch it
  ourselves via `ShellExecuteW(runas)` from the Rust side rather than through the shell plugin.
  UNVERIFIED: whether the shell plugin will ever grow a `runas` option — assume not and own the
  launch code.

### Alternatives weighed
- **egui** (MIT OR Apache-2.0) / **iced** (MIT): pure-Rust native GUI, single binary, no WebView2,
  and the *whole app* could just carry a `requireAdministrator` manifest with less lost (no web
  surface). Simpler elevation story, smaller attack surface. Cost: you build every widget
  (virtualized file trees with 100k rows, checkbox hierarchies, preview panes) yourself, and the
  user's React skills are worthless there. (Versions UNVERIFIED: not looked up, since not chosen.)
- **Tauri**: the user is a 5-year React developer — file-tree, filtering, previews, progress
  dashboards are an afternoon in React + a virtualized-list library. The elevation wrinkle is
  solved once by the split architecture, which we want anyway for the CLI.

**Recommendation for THIS user: Tauri v2 + React, split-privilege architecture.** The CLI core we
build in Phase 1 *is* the elevated backend; the GUI is a thin client over the same JSON progress/
result protocol. This makes the Phase 1 CLI's machine-readable output format a hard requirement,
not a nice-to-have.

---

## D.7 Prior art

| Tool | License/model | Approach | Lessons |
|---|---|---|---|
| **PhotoRec** (cgsecurity) | GPLv2+, free | Pure **signature carving**, filesystem-agnostic; ignores metadata entirely; ~480 formats; brute, reliable | *Copy:* carving as the fallback that always works; data-first philosophy (works even after format); its documented per-format validators. *Do differently:* UX is brutal — ncurses, dumps thousands of `f12345678.jpg` into folders with no names, no preview, no triage. Users drown in output. |
| **TestDisk** (same author) | GPLv2+, free | **Metadata/structure repair**: partition-table and boot-sector rebuild, MFT/FAT undelete | *Copy:* reading backup boot sectors (NTFS keeps one at volume end, FAT32 at sector 6); treating partition scan as its own milestone. *Do differently:* it **writes to the damaged disk** to "repair" — we never will; we recover *out*, never fix *in place*. |
| **Recuva** (Piriform) | Proprietary freeware | NTFS/FAT/exFAT metadata undelete + optional deep scan | *Copy:* the wizard (file type? location? → results), and the **traffic-light per-file state** (green/amber/red = overwritten-or-not) — this is honest, user-comprehensible confidence reporting and the single best UX idea in the field. *Do differently:* it installs on (and can write to) the recovery target by default; its deep scan is weak; closed source. |
| **WinHex / X-Ways** | Commercial | Forensic suite: hex view, templates, carving, RAID reassembly, full provenance | *Copy:* **work-on-image discipline**, per-file provenance (which sectors produced this file), interpret-don't-touch. *Do differently:* expert-only UI, price. We're the free tool that borrows its *rigor*, not its interface. |
| **winfr** (Microsoft Windows File Recovery) | Free, closed-source, Microsoft Store | CLI: `regular` mode (MFT) + `extensive` mode (signatures); NTFS/FAT/exFAT | Honorable mention: validates our exact two-mode architecture. Its failure is UX (cryptic CLI, poor progress, silent empty results) — proof that the engine alone isn't the product. |

**Synthesis — what the field teaches us:**
1. **Two engines, one pipeline:** metadata recovery (names/paths/dates, high fidelity) and carving
   (nameless but format-valid) are complementary; every serious tool has both. Merge their results
   with dedup (a carved JPEG whose extents equal an MFT-recovered file is the same file).
2. **Image-first workflow** (WinHex/ddrescue culture) is the professional norm and our default;
   consumer tools skip it and occasionally destroy evidence.
3. **Honest confidence** (Recuva's lights, done better: % of clusters not reused, validator pass/
   fail, hash) beats pretending. PhotoRec/winfr show that dumping output without triage fails users.
4. **Never write to the patient** — TestDisk is the cautionary tale we learn from while admiring it.

---

## Recommendations (summary)

**Chosen dependencies (all MIT/Apache-2.0-compatible):**
`windows-sys 0.101` (FFI), `clap 4.6`, `indicatif 0.18`, `tracing 0.1`, `thiserror 2.0` (core) +
`anyhow 1.0` (CLI), `memchr 2.8`, `aho-corasick 1.1` (carver scan), `crc32fast 1.5`,
`blake3 1.8` + `sha2 0.11`, `serde`/`serde_json 1.0`, `rayon 1.12`; dev/test: `proptest 1.12`,
`arbitrary 1.5`, `cargo-fuzz` on Linux CI, `ntfs 0.4` as a test oracle only.

**Build vs buy:**
- Win32 device layer: thin safe wrapper **we write** over `windows-sys`.
- NTFS, FAT32, exFAT recovery parsers: **write our own**, read-only, corruption-tolerant, from
  public specs; no existing crate meets recovery requirements (deleted/invalid record iteration,
  data-run resolution, streaming).
- Carver: **write our own** on top of `aho-corasick`.
- Reject: `winapi` (unmaintained), `fatfs` (valid-FS driver, hides deleted entries, has write
  paths), `exfat 0.1` (dormant), linking anything from TestDisk/PhotoRec/ntfs-3g/SleuthKit/
  ddrescue (copyleft).

**GUI:** Tauri v2 (2.13.1, MIT/Apache-2.0) + React later; unprivileged GUI + elevated helper
(the Phase 1 CLI core) over JSON IPC, launched via `ShellExecuteW`/`runas`; CLI bundled as a
Tauri sidecar. Design the CLI's JSON progress/result protocol in Phase 1 with this in mind.
