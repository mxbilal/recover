# recover (working name)

A free, open-source data recovery tool for Windows. Recovers deleted files from
USB flash drives, SD cards, and hard drives (internal and external).

**Status: Phase 1 complete (full CLI) · Phase 2 started (desktop GUI).**
All seven CLI milestones are implemented and tested, and a Tauri 2 + React
desktop app lives in `apps/gui`. Research notes live in
[docs/RESEARCH.md](docs/RESEARCH.md).

## Usage

Run from an **administrator** PowerShell for raw device access (`list` works
without elevation):

```powershell
recover list                                   # attached drives: model, size, bus, removable
recover image --device 2 --out F:\usb.img      # ddrescue-style imaging: multi-pass,
                                               #   bad-sector skip, resumable (.map sidecar)
recover scan  F:\usb.img                       # partition table + filesystem detection
recover files F:\usb.img                       # deleted files: names, paths, timestamps,
                                               #   per-file overwrite confidence (--all, --json)
recover restore F:\usb.img --to D:\rescued --id 1207   # or --all-deleted
recover carve F:\usb.img --out D:\carved       # signature carving, 27 formats,
                                               #   structure-aware lengths, manifest
recover verify D:\rescued                      # BLAKE3 + structural validation report
```

Every command takes `--json` where output exists, and works on image files
(preferred) or live devices (`--device N`, with a warning). NTFS, FAT32 and
exFAT are supported for metadata recovery; carving covers formatted or
destroyed filesystems. Every recovered file gets an honest verdict
(valid / suspect / corrupt) instead of a pretended success.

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

| `apps/gui` | Desktop app: React frontend + Tauri 2 backend linking `recover-core` directly |

### Running the GUI (dev)

Needs Node.js LTS and the Rust toolchain:

```powershell
cd apps/gui; npm install; npm run tauri dev
```

The GUI works fully on disk images without elevation. Scanning a live drive
needs the app started as administrator (drive cards say so). The restore
screen shows the same per-file verification verdicts as the CLI.

## License

MIT — see [LICENSE](LICENSE). No GPL/LGPL/AGPL code is linked or vendored;
filesystem parsers are implemented from published format documentation only.
