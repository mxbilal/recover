//! `recover files` (list recoverable files) and `recover restore`.

use std::collections::HashSet;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use recover_core::device::parse::format_size;
use recover_core::fs::entry::{Confidence, FileEntry, Volume};
use recover_core::verify::{verify_file, Verdict, Verification};
use serde::Serialize;
use recover_core::fs::exfat::ExfatVolume;
use recover_core::fs::fat::FatVolume;
use recover_core::fs::ntfs::NtfsVolume;
use recover_core::fs::{scan, FsType};

use crate::scan_cmd::open_source;

pub struct FilesArgs {
    pub target: Option<PathBuf>,
    pub device: Option<u32>,
    pub sector: u32,
    pub volume: Option<u32>,
    pub all: bool,
    pub json: bool,
}

pub struct RestoreArgs {
    pub target: Option<PathBuf>,
    pub device: Option<u32>,
    pub sector: u32,
    pub volume: Option<u32>,
    pub to: PathBuf,
    pub ids: Vec<u64>,
    pub all_deleted: bool,
}

fn supported(fs: FsType) -> bool {
    matches!(fs, FsType::Ntfs | FsType::Fat32 | FsType::ExFat)
}

/// Open the requested (or the only/first supported) volume on the source.
fn open_volume<'a>(
    src: &'a mut dyn recover_core::device::BlockSource,
    which: Option<u32>,
) -> Result<Box<dyn Volume + 'a>> {
    let report = scan(src).context("scanning for volumes")?;
    let usable: Vec<_> = report.volumes.iter().filter(|v| supported(v.fs)).collect();
    let vol = match which {
        Some(idx) => report
            .volumes
            .iter()
            .find(|v| v.index == idx)
            .with_context(|| format!("no volume #{idx}; `recover scan` lists them"))?,
        None => match usable.as_slice() {
            [] => bail!(
                "no NTFS/FAT32/exFAT volume found (found: {}). Carving (milestone 6) will \
                 handle unrecognized data.",
                if report.volumes.is_empty() {
                    "nothing".to_string()
                } else {
                    report
                        .volumes
                        .iter()
                        .map(|v| format!("#{} {}", v.index, v.fs_name))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ),
            [one] => one,
            many => {
                eprintln!(
                    "note: {} recoverable volumes; using #{} {} (pick another with --volume)",
                    many.len(),
                    many[0].index,
                    many[0].fs_name
                );
                many[0]
            }
        },
    };
    let offset = vol.offset_bytes;
    match vol.fs {
        FsType::Ntfs => Ok(Box::new(NtfsVolume::open(src, offset).context("opening NTFS volume")?)),
        FsType::Fat32 => {
            Ok(Box::new(FatVolume::open(src, offset).context("opening FAT32 volume")?))
        }
        FsType::ExFat => {
            Ok(Box::new(ExfatVolume::open(src, offset).context("opening exFAT volume")?))
        }
        other => bail!(
            "volume #{} is {:?}; only NTFS, FAT32 and exFAT support metadata recovery \
             (try carving once milestone 6 lands)",
            vol.index,
            other
        ),
    }
}

fn list_volume_files(
    src: &mut dyn recover_core::device::BlockSource,
    which: Option<u32>,
) -> Result<(Box<dyn Volume + '_>, Vec<FileEntry>)> {
    let mut vol = open_volume(src, which)?;
    eprintln!("filesystem: {}", vol.fs_name());
    let mut last = 0u64;
    let files = vol.list_files(&mut |n, total| {
        // Cheap progress on stderr every ~64k records/entries.
        if n % 65536 == 0 && n > 0 && n != last {
            if total > 0 {
                eprint!("\rreading metadata: {n}/{total}");
            } else {
                eprint!("\rreading metadata: {n} entries");
            }
            last = n;
        }
    })?;
    if last > 0 {
        eprintln!();
    }
    Ok((vol, files))
}

pub fn cmd_files(args: FilesArgs) -> Result<i32> {
    let mut src = open_source(&args.target, args.device, args.sector)?;
    let (_vol, mut files) = list_volume_files(src.as_mut(), args.volume)?;
    if !args.all {
        files.retain(|f| f.deleted);
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));

    if args.json {
        println!("{}", serde_json::to_string_pretty(&files)?);
        return Ok(0);
    }
    if files.is_empty() {
        if args.all {
            println!("no files found.");
        } else {
            println!("no deleted files found (use --all to list active files too).");
        }
        return Ok(0);
    }
    println!(
        "{:<8} {:<8} {:<12} {:>9}  {:<16} {}",
        "REC", "STATUS", "CONFIDENCE", "SIZE", "MODIFIED", "PATH"
    );
    for f in &files {
        println!(
            "{:<8} {:<8} {:<12} {:>9}  {:<16} {}",
            f.id,
            if !f.deleted {
                "active"
            } else if f.is_dir {
                "del-dir"
            } else {
                "deleted"
            },
            confidence_str(f),
            format_size(f.size),
            filetime_str(f.modified),
            f.path,
        );
    }
    println!(
        "\n{} file(s). Restore with: recover restore <same source> --to <DIR> --id <REC> (or --all-deleted)",
        files.len()
    );
    Ok(0)
}

pub fn cmd_restore(args: RestoreArgs) -> Result<i32> {
    if args.ids.is_empty() && !args.all_deleted {
        bail!("select files: --id <REC> (repeatable) or --all-deleted");
    }

    // SAFETY GUARD: when recovering from a live device, the destination must
    // not be on that device.
    #[cfg(windows)]
    if let Some(dev) = args.device {
        match recover_core::device::disks_of_path(&args.to) {
            Ok(Some(disks)) if disks.contains(&dev) => bail!(
                "{} is on PhysicalDrive{dev} — the drive being recovered from. Writing recovered \
                 files there can destroy the very data being recovered. Choose another drive.",
                args.to.display()
            ),
            Ok(_) => {}
            Err(e) => bail!(
                "cannot verify that {} is not on the source drive ({e}); refusing",
                args.to.display()
            ),
        }
    }

    let mut src = open_source(&args.target, args.device, args.sector)?;
    let (mut vol, files) = list_volume_files(src.as_mut(), args.volume)?;

    let wanted: Vec<&FileEntry> = if args.all_deleted {
        files.iter().filter(|f| f.deleted && !f.is_dir).collect()
    } else {
        let ids: HashSet<u64> = args.ids.iter().copied().collect();
        let found: Vec<&FileEntry> = files.iter().filter(|f| ids.contains(&f.id)).collect();
        let have: HashSet<u64> = found.iter().map(|f| f.id).collect();
        for id in &ids {
            if !have.contains(id) {
                bail!("record {id} not found (see `recover files`)");
            }
        }
        found
    };
    if wanted.is_empty() {
        println!("nothing to restore.");
        return Ok(0);
    }

    std::fs::create_dir_all(&args.to)
        .with_context(|| format!("creating {}", args.to.display()))?;

    #[derive(Serialize)]
    struct ReportEntry {
        file: String,
        original_path: String,
        id: u64,
        confidence: Confidence,
        overwritten_pct: u8,
        #[serde(flatten)]
        verification: Verification,
    }

    let mut report: Vec<ReportEntry> = Vec::new();
    let mut ok = 0u64;
    let mut warned = 0u64;
    let mut failed = 0u64;
    for f in &wanted {
        let dest = unique_path(&args.to.join(sanitized_relpath(&f.path)));
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = match File::create(&dest) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("FAIL  {} -> {e}", f.path);
                failed += 1;
                continue;
            }
        };
        match vol.extract_to(f.id, &mut out) {
            Ok(n) => {
                out.flush().ok();
                drop(out);
                // Milestone 7: never pretend it worked — hash + validate.
                let ver = verify_file(&dest).unwrap_or(Verification {
                    len: n,
                    blake3: String::new(),
                    verdict: Verdict::Suspect,
                    reasons: vec!["verification itself failed".into()],
                });
                let mut note = match f.confidence {
                    Confidence::Resident | Confidence::Good => "ok".to_string(),
                    Confidence::PartlyOverwritten => {
                        format!("WARNING ~{}% overwritten", f.overwritten_pct)
                    }
                    Confidence::Unknown => "WARNING integrity unknown".to_string(),
                };
                match ver.verdict {
                    Verdict::Valid => {
                        if note == "ok" {
                            ok += 1;
                            note = "ok (verified)".to_string();
                        } else {
                            warned += 1;
                        }
                    }
                    Verdict::Suspect | Verdict::Corrupt => {
                        warned += 1;
                        let what = ver.reasons.first().cloned().unwrap_or_default();
                        note = format!(
                            "{} {what}",
                            if ver.verdict == Verdict::Corrupt { "DAMAGED" } else { "WARNING" }
                        );
                    }
                }
                println!("{note:<40} {} ({}) -> {}", f.path, format_size(n), dest.display());
                report.push(ReportEntry {
                    file: dest
                        .strip_prefix(&args.to)
                        .unwrap_or(&dest)
                        .to_string_lossy()
                        .replace('\\', "/"),
                    original_path: f.path.clone(),
                    id: f.id,
                    confidence: f.confidence,
                    overwritten_pct: f.overwritten_pct,
                    verification: ver,
                });
            }
            Err(e) => {
                eprintln!("FAIL  {} -> {e}", f.path);
                let _ = std::fs::remove_file(&dest);
                failed += 1;
            }
        }
    }
    let report_path = args.to.join("restore-report.json");
    std::fs::write(&report_path, serde_json::to_string_pretty(&report)?)
        .with_context(|| format!("writing {}", report_path.display()))?;
    println!(
        "\nrestored {ok} verified-clean, {warned} with warnings, {failed} failed, into {}\nreport: {}",
        args.to.display(),
        report_path.display()
    );
    Ok(if failed > 0 { 3 } else { 0 })
}

fn confidence_str(f: &FileEntry) -> String {
    if !f.deleted {
        return "-".into();
    }
    match f.confidence {
        Confidence::Resident => "best".into(),
        Confidence::Good => "good".into(),
        Confidence::PartlyOverwritten => format!("{}% gone", f.overwritten_pct),
        Confidence::Unknown => "unknown".into(),
    }
}

/// FILETIME (100ns since 1601-01-01 UTC) -> "YYYY-MM-DD HH:MM".
/// Date conversion via the classic days-to-civil algorithm.
fn filetime_str(ft: u64) -> String {
    if ft == 0 {
        return "-".into();
    }
    let secs_1601 = ft / 10_000_000;
    let days = (secs_1601 / 86400) as i64;
    let rem = secs_1601 % 86400;
    let z = days - 134_774 + 719_468; // to days since civil era 0000-03-01
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, (rem % 3600) / 60)
}

/// Turn a recovered path into a safe relative path under the output dir:
/// every component sanitized, "?/" (broken parent chain) rerooted to _lost/.
fn sanitized_relpath(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    let path = match path.strip_prefix("?/") {
        Some(rest) => {
            out.push("_lost");
            rest
        }
        None => path,
    };
    for comp in path.split('/') {
        out.push(sanitize_component(comp));
    }
    out
}

fn sanitize_component(c: &str) -> String {
    let mut s: String = c
        .chars()
        .map(|ch| match ch {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            ch if (ch as u32) < 0x20 => '_',
            ch => ch,
        })
        .take(150)
        .collect();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() {
        s.push('_');
    }
    // Windows reserved device names (any extension), e.g. CON, COM1.
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    let reserved = RESERVED.contains(&stem.as_str())
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        s.insert(0, '_');
    }
    s
}

/// Never overwrite: "name.txt" -> "name (2).txt" -> "name (3).txt" ...
fn unique_path(p: &Path) -> PathBuf {
    if !p.exists() {
        return p.to_path_buf();
    }
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = p.extension().and_then(|s| s.to_str());
    for i in 2..10_000 {
        let name = match ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let cand = p.with_file_name(name);
        if !cand.exists() {
            return cand;
        }
    }
    p.with_file_name(format!("{stem}.{}", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_epochs() {
        assert_eq!(filetime_str(116_444_736_000_000_000), "1970-01-01 00:00");
        assert_eq!(filetime_str(0), "-");
        // 2024-01-01 00:00:00 UTC = (134774 + 19723) days * 86400 s * 1e7
        assert_eq!(filetime_str(133_485_408_000_000_000), "2024-01-01 00:00");
    }

    #[test]
    fn sanitization() {
        assert_eq!(sanitize_component("a<b>:c?.txt"), "a_b__c_.txt");
        assert_eq!(sanitize_component("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_component("COM1"), "_COM1");
        assert_eq!(sanitize_component("ok name.pdf"), "ok name.pdf");
        assert_eq!(sanitize_component("trailing. . "), "trailing");
        assert_eq!(sanitize_component("..."), "_");
        assert_eq!(
            sanitized_relpath("?/docs/x.txt"),
            PathBuf::from("_lost").join("docs").join("x.txt")
        );
    }
}
