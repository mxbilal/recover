//! Recover GUI backend. Thin Tauri layer over recover-core — the same Rust
//! code the CLI uses, linked directly (no subprocess, no JSON pipe). All
//! source access stays read-only by construction (ReadOnlyDevice newtype).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs::File;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use recover_core::device::{BlockSource, ImageFileSource};
use recover_core::fs::entry::{Confidence, FileEntry, Volume};
use recover_core::fs::{scan, FsType};
use recover_core::restore::{sanitized_relpath, unique_path};
use recover_core::verify::{verify_file, Verdict};

#[derive(Deserialize, Clone)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Source {
    Image { path: PathBuf },
    Device { index: u32 },
    /// One partition opened by drive letter (\\.\D:) — lets the user scan
    /// just D: instead of the whole physical disk C:+D: live on.
    Volume { letter: String },
}

/// "D" or "d:" -> r"\\.\D:"; anything else is rejected before it can reach
/// CreateFile (a path here would otherwise open arbitrary namespaces).
fn volume_device_path(letter: &str) -> Result<(char, String), String> {
    let c = letter.trim().trim_end_matches(':').chars().next().unwrap_or(' ');
    if !c.is_ascii_alphabetic() || letter.trim().trim_end_matches(':').len() != 1 {
        return Err(format!("not a drive letter: {letter:?}"));
    }
    let c = c.to_ascii_uppercase();
    Ok((c, format!(r"\\.\{c}:")))
}

fn open_source(source: &Source) -> Result<Box<dyn BlockSource>, String> {
    #[cfg(windows)]
    fn open_raw(path: &str, what: &str) -> Result<Box<dyn BlockSource>, String> {
        use recover_core::device::DeviceSource;
        match DeviceSource::open(path, 1 << 20) {
            Ok(d) => Ok(Box::new(d)),
            Err(e) if e.raw_os_error() == Some(5) => Err(format!(
                "Access denied opening {what}: restart the app as administrator."
            )),
            Err(e) => Err(format!("opening {what}: {e}")),
        }
    }
    match source {
        Source::Image { path } => Ok(Box::new(
            ImageFileSource::open(path, 512)
                .map_err(|e| format!("opening image {}: {e}", path.display()))?,
        )),
        #[cfg(windows)]
        Source::Device { index } => open_raw(
            &format!(r"\\.\PhysicalDrive{index}"),
            &format!("drive #{index}"),
        ),
        #[cfg(windows)]
        Source::Volume { letter } => {
            let (c, path) = volume_device_path(letter)?;
            open_raw(&path, &format!("{c}:"))
        }
        #[cfg(not(windows))]
        _ => Err("live devices need Windows".into()),
    }
}

/// The drive letter the destination path lives on, if it has one.
fn dest_letter(path: &std::path::Path) -> Option<char> {
    match path.components().next() {
        Some(std::path::Component::Prefix(p)) => match p.kind() {
            std::path::Prefix::Disk(d) | std::path::Prefix::VerbatimDisk(d) => {
                Some((d as char).to_ascii_uppercase())
            }
            _ => None,
        },
        _ => None,
    }
}

/// Never write recovered data onto the drive it is being recovered from.
fn check_dest(source: &Source, dest: &std::path::Path) -> Result<(), String> {
    match source {
        Source::Image { .. } => Ok(()),
        #[cfg(windows)]
        Source::Device { index } => {
            if let Ok(Some(disks)) = recover_core::device::disks_of_path(dest) {
                if disks.contains(index) {
                    return Err(format!(
                        "Refusing: {} is on the drive being recovered from. Pick a folder on another drive.",
                        dest.display()
                    ));
                }
            }
            Ok(())
        }
        #[cfg(windows)]
        Source::Volume { letter } => {
            let (c, _) = volume_device_path(letter)?;
            if dest_letter(dest) == Some(c) {
                return Err(format!(
                    "Refusing: {} is on {c}:, the volume being recovered from. Pick a folder on another drive.",
                    dest.display()
                ));
            }
            Ok(())
        }
        #[cfg(not(windows))]
        _ => Ok(()),
    }
}

fn open_volume<'a>(
    src: &'a mut dyn BlockSource,
    which: Option<u32>,
) -> Result<Box<dyn Volume + 'a>, String> {
    let report = scan(src).map_err(|e| format!("scanning: {e}"))?;
    let vol = match which {
        Some(idx) => report
            .volumes
            .iter()
            .find(|v| v.index == idx)
            .ok_or(format!("no volume #{idx}"))?,
        None => report
            .volumes
            .iter()
            .find(|v| matches!(v.fs, FsType::Ntfs | FsType::Fat32 | FsType::ExFat))
            .ok_or("no NTFS/FAT32/exFAT volume found")?,
    };
    let offset = vol.offset_bytes;
    match vol.fs {
        FsType::Ntfs => Ok(Box::new(
            recover_core::fs::ntfs::NtfsVolume::open(src, offset).map_err(|e| e.to_string())?,
        )),
        FsType::Fat32 => Ok(Box::new(
            recover_core::fs::fat::FatVolume::open(src, offset).map_err(|e| e.to_string())?,
        )),
        FsType::ExFat => Ok(Box::new(
            recover_core::fs::exfat::ExfatVolume::open(src, offset).map_err(|e| e.to_string())?,
        )),
        other => Err(format!("volume is {other:?}; metadata recovery needs NTFS/FAT32/exFAT")),
    }
}

#[cfg(windows)]
fn elevated() -> bool {
    // Metadata handles always open; a data read needs admin. Error 5 on the
    // system drive without elevation is the reliable signal.
    use recover_core::device::DeviceSource;
    match DeviceSource::open(r"\\.\PhysicalDrive0", 4096) {
        Ok(_) => true,
        Err(e) => e.raw_os_error() != Some(5),
    }
}

#[cfg(not(windows))]
fn elevated() -> bool {
    false
}

#[tauri::command]
fn list_drives() -> Result<serde_json::Value, String> {
    #[cfg(windows)]
    {
        let e = recover_core::device::enumerate_disks();
        Ok(serde_json::json!({
            "disks": e.disks,
            "access_denied": e.access_denied,
            "elevated": elevated(),
        }))
    }
    #[cfg(not(windows))]
    Err("drive enumeration needs Windows".into())
}

#[tauri::command]
async fn scan_source(source: Source) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut src = open_source(&source)?;
        let report = scan(src.as_mut()).map_err(|e| format!("scanning: {e}"))?;
        serde_json::to_value(&report).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
struct FileList {
    fs_name: &'static str,
    files: Vec<FileEntry>,
}

#[tauri::command]
async fn list_recoverable(
    app: AppHandle,
    source: Source,
    volume: Option<u32>,
) -> Result<FileList, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut src = open_source(&source)?;
        let mut vol = open_volume(src.as_mut(), volume)?;
        let fs_name = vol.fs_name();
        let mut last = 0u64;
        let files = vol
            .list_files(&mut |n, total| {
                if n % 65536 == 0 && n != last {
                    last = n;
                    let _ = app.emit("list-progress", (n, total));
                }
            })
            .map_err(|e| format!("reading metadata: {e}"))?;
        Ok(FileList { fs_name, files })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
struct RestoredFile {
    file: String,
    original_path: String,
    id: u64,
    ok: bool,
    error: Option<String>,
    len: u64,
    blake3: String,
    verdict: Option<Verdict>,
    reasons: Vec<String>,
}

#[tauri::command]
async fn restore_files(
    app: AppHandle,
    source: Source,
    volume: Option<u32>,
    ids: Vec<u64>,
    dest: PathBuf,
) -> Result<Vec<RestoredFile>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        // Safety rule: never restore onto the drive being recovered from.
        check_dest(&source, &dest)?;
        std::fs::create_dir_all(&dest).map_err(|e| format!("creating {}: {e}", dest.display()))?;

        let mut src = open_source(&source)?;
        let mut vol = open_volume(src.as_mut(), volume)?;
        let entries = vol
            .list_files(&mut |_, _| {})
            .map_err(|e| format!("reading metadata: {e}"))?;

        let mut out = Vec::new();
        let total = ids.len() as u64;
        for (i, id) in ids.iter().enumerate() {
            let _ = app.emit("restore-progress", (i as u64, total));
            let Some(f) = entries.iter().find(|f| f.id == *id) else {
                continue;
            };
            let target = unique_path(&dest.join(sanitized_relpath(&f.path)));
            let mut entry = RestoredFile {
                file: target
                    .strip_prefix(&dest)
                    .unwrap_or(&target)
                    .to_string_lossy()
                    .replace('\\', "/"),
                original_path: f.path.clone(),
                id: *id,
                ok: false,
                error: None,
                len: 0,
                blake3: String::new(),
                verdict: None,
                reasons: match f.confidence {
                    Confidence::PartlyOverwritten => {
                        vec![format!("~{}% of clusters overwritten", f.overwritten_pct)]
                    }
                    Confidence::Unknown => vec!["source integrity unknown".into()],
                    _ => Vec::new(),
                },
            };
            if let Some(parent) = target.parent() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    entry.error = Some(e.to_string());
                    out.push(entry);
                    continue;
                }
            }
            let result = File::create(&target)
                .map_err(|e| e.to_string())
                .and_then(|mut w| {
                    vol.extract_to(*id, &mut w)
                        .and_then(|n| w.flush().map(|()| n))
                        .map_err(|e| e.to_string())
                });
            match result {
                Ok(n) => {
                    entry.ok = true;
                    entry.len = n;
                    if let Ok(v) = verify_file(&target) {
                        entry.blake3 = v.blake3;
                        entry.verdict = Some(v.verdict);
                        entry.reasons.extend(v.reasons);
                    }
                }
                Err(e) => {
                    entry.error = Some(e);
                    let _ = std::fs::remove_file(&target);
                }
            }
            out.push(entry);
        }
        Ok(out)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Extract a file's bytes (capped) so the UI can show a preview before the
/// user decides to recover it. Reads from the source exactly like a restore —
/// read-only, nothing written anywhere.
#[tauri::command]
async fn preview_file(
    source: Source,
    volume: Option<u32>,
    id: u64,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        const CAP: usize = 24 << 20; // enough for photos; videos only need headers

        struct CapWriter {
            buf: Vec<u8>,
            truncated: bool,
        }
        impl std::io::Write for CapWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                let room = CAP.saturating_sub(self.buf.len());
                if room == 0 {
                    self.truncated = true;
                } else {
                    self.buf.extend_from_slice(&data[..room.min(data.len())]);
                    if data.len() > room {
                        self.truncated = true;
                    }
                }
                Ok(data.len()) // swallow the rest; preview only needs the head
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut src = open_source(&source)?;
        let mut vol = open_volume(src.as_mut(), volume)?;
        let mut w = CapWriter { buf: Vec::new(), truncated: false };
        // NTFS can extract by record id directly; FAT/exFAT need the walk
        // that builds their id -> location cache first.
        if vol.extract_to(id, &mut w).is_err() {
            w.buf.clear();
            w.truncated = false;
            vol.list_files(&mut |_, _| {}).map_err(|e| e.to_string())?;
            vol.extract_to(id, &mut w)
                .map_err(|e| format!("reading file: {e}"))?;
        }
        use base64::Engine as _;
        Ok(serde_json::json!({
            "base64": base64::engine::general_purpose::STANDARD.encode(&w.buf),
            "len": w.buf.len(),
            "truncated": w.truncated,
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

static CARVE_CANCEL: AtomicBool = AtomicBool::new(false);

#[tauri::command]
fn cancel_carve() {
    CARVE_CANCEL.store(true, Ordering::Relaxed);
}

/// Deep scan: signature-carve straight from the source (device, volume, or
/// image) into `out`. No disk image is created — the source is read once,
/// strictly read-only, and only recovered files are written. This is the
/// space-friendly path for big drives.
#[tauri::command]
async fn carve_source(
    app: AppHandle,
    source: Source,
    out: PathBuf,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use recover_core::carve::{carve, CarveOptions, CarvedFile};

        // Safety rule: recovered files never land on the drive being read.
        check_dest(&source, &out)?;
        std::fs::create_dir_all(&out).map_err(|e| format!("creating {}: {e}", out.display()))?;

        let mut src = open_source(&source)?;

        fn carved_name(src: &mut dyn BlockSource, f: &CarvedFile) -> std::io::Result<String> {
            let mut ext = f.ext;
            if f.format == "zip" {
                let n = f.len.min(64 << 10) as usize;
                let mut head = vec![0u8; n];
                src.read_at(f.offset, &mut head)?;
                let has = |pat: &[u8]| head.windows(pat.len()).any(|w| w == pat);
                if has(b"word/") {
                    ext = "docx";
                } else if has(b"xl/") {
                    ext = "xlsx";
                } else if has(b"ppt/") {
                    ext = "pptx";
                }
            }
            Ok(format!("{:010x}.{ext}", f.offset))
        }

        fn copy_range(
            src: &mut dyn BlockSource,
            offset: u64,
            len: u64,
            out: &mut dyn std::io::Write,
        ) -> std::io::Result<()> {
            let mut buf = vec![0u8; 1 << 20];
            let mut done = 0u64;
            while done < len {
                let n = ((len - done).min(buf.len() as u64)) as usize;
                src.read_at(offset + done, &mut buf[..n])?;
                out.write_all(&buf[..n])?;
                done += n as u64;
            }
            Ok(())
        }

        #[derive(Serialize)]
        struct ManifestEntry {
            file: String,
            offset: u64,
            len: u64,
            format: &'static str,
            exact_length: bool,
            verdict: Option<Verdict>,
        }

        CARVE_CANCEL.store(false, Ordering::Relaxed);
        let mut manifest: Vec<ManifestEntry> = Vec::new();
        let mut last_emit = Instant::now() - Duration::from_secs(1);
        let mut found_bytes = 0u64;
        let out_dir = out.clone();
        let app2 = app.clone();

        carve(
            src.as_mut(),
            &CarveOptions::default(),
            &CARVE_CANCEL,
            &mut |done, total| {
                if last_emit.elapsed() >= Duration::from_millis(200) {
                    last_emit = Instant::now();
                    let _ = app.emit(
                        "carve-progress",
                        serde_json::json!({ "pos": done, "total": total }),
                    );
                }
            },
            &mut |src, f| {
                let name = carved_name(src, f)?;
                let dest = out_dir.join(&name);
                let mut w = File::create(&dest)?;
                copy_range(src, f.offset, f.len, &mut w)?;
                w.flush()?;
                drop(w);
                let verdict = verify_file(&dest).ok().map(|v| v.verdict);
                found_bytes += f.len;
                let _ = app2.emit(
                    "carve-found",
                    serde_json::json!({
                        "file": name,
                        "format": f.format,
                        "len": f.len,
                        "count": manifest.len() + 1,
                        "bytes": found_bytes,
                    }),
                );
                manifest.push(ManifestEntry {
                    file: name,
                    offset: f.offset,
                    len: f.len,
                    format: f.format,
                    exact_length: f.exact,
                    verdict,
                });
                Ok(())
            },
        )
        .map_err(|e| format!("deep scan: {e}"))?;

        let _ = std::fs::write(
            out.join("carve-manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap_or_default(),
        );

        // Summary by format, biggest count first.
        let mut by_format: Vec<(String, u64, u64)> = Vec::new();
        let (mut valid, mut suspect, mut corrupt) = (0u64, 0u64, 0u64);
        for e in &manifest {
            match by_format.iter_mut().find(|(f, _, _)| f == e.format) {
                Some((_, c, b)) => {
                    *c += 1;
                    *b += e.len;
                }
                None => by_format.push((e.format.to_string(), 1, e.len)),
            }
            match e.verdict {
                Some(Verdict::Valid) => valid += 1,
                Some(Verdict::Corrupt) => corrupt += 1,
                _ => suspect += 1,
            }
        }
        by_format.sort_by(|a, b| b.1.cmp(&a.1));

        Ok(serde_json::json!({
            "files": manifest.len(),
            "bytes": found_bytes,
            "by_format": by_format
                .iter()
                .map(|(f, c, b)| serde_json::json!({ "format": f, "count": c, "bytes": b }))
                .collect::<Vec<_>>(),
            "valid": valid,
            "suspect": suspect,
            "corrupt": corrupt,
            "interrupted": CARVE_CANCEL.load(Ordering::Relaxed),
            "out": out,
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

static IMAGE_CANCEL: AtomicBool = AtomicBool::new(false);

#[tauri::command]
fn cancel_image() {
    IMAGE_CANCEL.store(true, Ordering::Relaxed);
}

/// Image a drive to a sparse .img with the ddrescue-style engine: multi-pass,
/// bad-sector scraping, resumable via the ddrescue-compatible mapfile.
/// Progress reaches the UI as "image-progress" events.
#[tauri::command]
async fn image_device(
    app: AppHandle,
    index: Option<u32>,
    letter: Option<String>,
    out: PathBuf,
) -> Result<serde_json::Value, String> {
    #[cfg(not(windows))]
    {
        let _ = (app, index, letter, out);
        return Err("imaging needs Windows".into());
    }
    #[cfg(windows)]
    tauri::async_runtime::spawn_blocking(move || {
        use recover_core::device::{
            disks_of_path, enumerate::volumes_on_disk, image_to_file, make_sparse, DeviceSource,
            ImageOptions, RescueMap, Status,
        };

        // Whole disk by index, or one partition by letter.
        let (dev_path, what, src_for_guard) = match (&index, &letter) {
            (Some(i), None) => (
                format!(r"\\.\PhysicalDrive{i}"),
                format!("drive #{i}"),
                Source::Device { index: *i },
            ),
            (None, Some(l)) => {
                let (c, path) = volume_device_path(l)?;
                (path, format!("{c}:"), Source::Volume { letter: c.to_string() })
            }
            _ => return Err("pass exactly one of index / letter".into()),
        };

        let map_file = PathBuf::from(format!("{}.map", out.display()));
        // Safety rule: the image must never land on the drive being imaged.
        for target in [&out, &map_file] {
            check_dest(&src_for_guard, target)?;
            if let Source::Device { index } = &src_for_guard {
                if let Err(e) = disks_of_path(target) {
                    return Err(format!(
                        "cannot verify the destination is off drive #{index} ({e}); refusing"
                    ));
                }
            }
        }

        let chunk = 1usize << 20;
        let mut source = match DeviceSource::open(&dev_path, chunk) {
            Ok(s) => s,
            Err(e) if e.raw_os_error() == Some(5) => {
                return Err(
                    "Access denied: restart the app as administrator to read drives.".into(),
                )
            }
            Err(e) => return Err(format!("opening {what}: {e}")),
        };
        let total = BlockSource::size_bytes(&source);

        let mounted = match &src_for_guard {
            Source::Device { index } => volumes_on_disk(*index),
            Source::Volume { letter } => vec![format!("{letter}:")],
            _ => Vec::new(),
        };
        if !mounted.is_empty() {
            let _ = app.emit(
                "image-log",
                format!(
                    "note: volume(s) {} are mounted — files changing during imaging will be inconsistent",
                    mounted.join(" ")
                ),
            );
        }

        // Resume from a mapfile, or start fresh.
        let (mut map, mut image) = if map_file.exists() {
            let text = std::fs::read_to_string(&map_file).map_err(|e| e.to_string())?;
            let map = RescueMap::from_mapfile(&text, Some(total))
                .map_err(|e| format!("cannot resume from {}: {e}", map_file.display()))?;
            if !out.exists() {
                return Err(format!(
                    "{} exists but the image does not; delete the .map file to start fresh",
                    map_file.display()
                ));
            }
            let image = File::options()
                .read(true)
                .write(true)
                .open(&out)
                .map_err(|e| e.to_string())?;
            let _ = app.emit(
                "image-log",
                format!(
                    "resuming previous run: {} of {} already rescued",
                    format_bytes(map.total(Status::Rescued)),
                    format_bytes(total)
                ),
            );
            (map, image)
        } else {
            if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let image = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&out)
                .map_err(|e| format!("creating {}: {e}", out.display()))?;
            if make_sparse(&image).is_err() {
                let _ = app.emit(
                    "image-log",
                    "note: image could not be marked sparse; it will occupy its full size",
                );
            }
            image.set_len(total).map_err(|e| e.to_string())?;
            (RescueMap::new(total), image)
        };

        IMAGE_CANCEL.store(false, Ordering::Relaxed);
        let mut last_emit = Instant::now() - Duration::from_secs(1);
        let opts = ImageOptions {
            chunk_size: chunk as u32,
            ..Default::default()
        };
        let map_path = map_file.clone();
        let summary = image_to_file(
            &mut source,
            &mut image,
            &mut map,
            &opts,
            &IMAGE_CANCEL,
            &mut |text| {
                // tmp-then-swap so a crash can't corrupt the only map copy
                let tmp = map_path.with_extension("map.tmp");
                std::fs::write(&tmp, text)?;
                if map_path.exists() {
                    std::fs::remove_file(&map_path)?;
                }
                std::fs::rename(&tmp, &map_path)
            },
            &mut |p| {
                if last_emit.elapsed() >= Duration::from_millis(200) {
                    last_emit = Instant::now();
                    let _ = app.emit(
                        "image-progress",
                        serde_json::json!({
                            "phase": match p.phase {
                                recover_core::device::Phase::Copying => "copying",
                                recover_core::device::Phase::Scraping => "scraping",
                                recover_core::device::Phase::Retrying => "retrying",
                            },
                            "pos": p.pos,
                            "total": p.total,
                            "rescued": p.rescued,
                            "bad": p.bad,
                        }),
                    );
                }
            },
        )
        .map_err(|e| format!("imaging: {e}"))?;

        Ok(serde_json::json!({
            "rescued": summary.rescued,
            "bad": summary.bad,
            "remaining": summary.remaining,
            "interrupted": summary.interrupted,
            "total": total,
            "out": out,
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

fn format_bytes(n: u64) -> String {
    recover_core::device::parse::format_size(n)
}

/// Relaunch this app elevated (UAC prompt) and quit the unelevated instance.
#[tauri::command]
fn relaunch_elevated(app: AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("Start-Process -FilePath '{}' -Verb RunAs", exe.display()),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| e.to_string())?;
        app.exit(0);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("elevation is Windows-only".into())
    }
}

/// Show a restored folder in Explorer.
#[tauri::command]
fn open_folder(path: PathBuf) -> Result<(), String> {
    if !path.is_dir() {
        return Err("not a folder".into());
    }
    #[cfg(windows)]
    {
        std::process::Command::new("explorer")
            .arg(&path)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(windows))]
    Err("Windows-only".into())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            list_drives,
            scan_source,
            list_recoverable,
            restore_files,
            preview_file,
            carve_source,
            cancel_carve,
            image_device,
            cancel_image,
            relaunch_elevated,
            open_folder
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
