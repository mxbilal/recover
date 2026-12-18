# recover (working name)

A free, open-source data recovery tool for Windows. Recovers deleted files from
USB flash drives, SD cards, and hard drives (internal and external).

**Status: Phase 0 — research. No application code yet.** See
[docs/RESEARCH.md](docs/RESEARCH.md).

## Safety principles (non-negotiable)

- The source device is **read-only, always**. The API makes it structurally
  impossible to hold a writable handle to a source device.
- Recovered files and disk images are never written to the drive being
  recovered from.
- Default workflow is image-first: copy the device to an image file, then scan
  the image. Scanning a live device directly produces a warning.
- No drive is ever auto-selected; the tool only acts on a device the user
  explicitly named.
- All data read from a device is treated as hostile input: parsers must survive
  corrupt, truncated, and maliciously crafted structures without panicking or
  allocating unbounded memory.

## Workspace layout

| Crate | Purpose |
|---|---|
| `crates/recover-device` | Raw device access (read-only), drive enumeration, imaging with bad-sector handling |
| `crates/recover-fs` | Forensic (read-only, deleted-entry-aware) parsers for NTFS, FAT32, exFAT |
| `crates/recover-carve` | Signature-based file carving for formatted/unknown volumes |
| `crates/recover-core` | Recovery orchestration, progress, cancellation, verification — no UI dependency |
| `crates/recover-cli` | `recover` command-line interface |

A Tauri v2 + React GUI is planned after the CLI milestones.

## License

MIT — see [LICENSE](LICENSE). No GPL/LGPL/AGPL code is linked or vendored;
filesystem parsers are implemented from published format documentation only.
