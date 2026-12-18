//! `recover carve` — signature-based recovery for formatted or destroyed
//! filesystems.

use std::fs::File;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use indicatif::{ProgressBar, ProgressStyle};
use recover_core::carve::{carve, CarveOptions, CarvedFile};
use recover_core::device::parse::format_size;
use recover_core::device::BlockSource;
use recover_core::verify::{verify_file, Verdict, Verification};
use serde::Serialize;

use crate::scan_cmd::open_source;

pub struct CarveArgs {
    pub target: Option<PathBuf>,
    pub device: Option<u32>,
    pub sector: u32,
    pub out: PathBuf,
    pub formats: Option<String>,
    pub no_verify: bool,
}

#[derive(Serialize)]
struct ManifestEntry {
    file: String,
    offset: u64,
    len: u64,
    format: &'static str,
    /// Length derived from file structure (true) or capped guess (false).
    exact_length: bool,
    #[serde(skip_serializing_if = "Option::is_none", flatten)]
    verification: Option<Verification>,
}

pub fn cmd_carve(args: CarveArgs) -> Result<i32> {
    // SAFETY GUARD: never carve onto the drive being carved from.
    #[cfg(windows)]
    if let Some(dev) = args.device {
        match recover_core::device::disks_of_path(&args.out) {
            Ok(Some(disks)) if disks.contains(&dev) => bail!(
                "{} is on PhysicalDrive{dev} — the drive being recovered from. Writing there \
                 can destroy the very data being recovered. Choose another drive.",
                args.out.display()
            ),
            Ok(_) => {}
            Err(e) => bail!(
                "cannot verify that {} is not on the source drive ({e}); refusing",
                args.out.display()
            ),
        }
    }

    // Map user tokens ("jpg" or "jpeg") to signature names.
    let mut formats = Vec::new();
    if let Some(list) = &args.formats {
        let sigs = recover_core::carve::sigs::signatures();
        for tok in list.split(',').map(|t| t.trim().to_ascii_lowercase()) {
            match sigs.iter().find(|s| s.name == tok || s.ext == tok) {
                Some(s) => formats.push(s.name.to_string()),
                None => bail!(
                    "unknown format {tok:?}; known: {}",
                    sigs.iter().map(|s| s.name).collect::<Vec<_>>().join(", ")
                ),
            }
        }
    }

    let mut src = open_source(&args.target, args.device, args.sector)?;
    std::fs::create_dir_all(&args.out)
        .with_context(|| format!("creating {}", args.out.display()))?;

    let cancel = Arc::new(AtomicBool::new(false));
    {
        let cancel = cancel.clone();
        let _ = ctrlc::set_handler(move || cancel.store(true, Ordering::Relaxed));
    }

    let total = src.size_bytes();
    let bar = ProgressBar::new(total);
    bar.set_style(
        ProgressStyle::with_template(
            "{bar:30} {bytes}/{total_bytes} ({eta}) {msg}",
        )
        .unwrap_or_else(|_| ProgressStyle::default_bar()),
    );

    let mut manifest: Vec<ManifestEntry> = Vec::new();
    let out_dir = args.out.clone();
    let n = carve(
        src.as_mut(),
        &CarveOptions { formats },
        &cancel,
        &mut |done, _| bar.set_position(done),
        &mut |src, f| {
            let name = carved_name(src, f)?;
            let dest = out_dir.join(&name);
            let mut out = File::create(&dest)?;
            copy_range(src, f.offset, f.len, &mut out)?;
            out.flush()?;
            drop(out);
            let verification = if args.no_verify { None } else { verify_file(&dest).ok() };
            manifest.push(ManifestEntry {
                file: name.clone(),
                offset: f.offset,
                len: f.len,
                format: f.format,
                exact_length: f.exact,
                verification,
            });
            bar.set_message(format!("{} files, last: {name}", manifest.len()));
            Ok(())
        },
    )?;
    bar.finish();

    let manifest_path = args.out.join("carve-manifest.json");
    std::fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)
        .with_context(|| format!("writing {}", manifest_path.display()))?;

    // Summary by format.
    let mut counts: Vec<(&str, u64, u64)> = Vec::new(); // (format, n, bytes)
    for e in &manifest {
        match counts.iter_mut().find(|(f, _, _)| *f == e.format) {
            Some((_, c, b)) => {
                *c += 1;
                *b += e.len;
            }
            None => counts.push((e.format, 1, e.len)),
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1));
    println!("\ncarved {n} file(s) into {}:", args.out.display());
    for (f, c, b) in &counts {
        println!("  {f:<8} {c:>6}  {}", format_size(*b));
    }
    if !args.no_verify {
        let (mut valid, mut suspect, mut corrupt) = (0u64, 0u64, 0u64);
        for e in &manifest {
            match e.verification.as_ref().map(|v| v.verdict) {
                Some(Verdict::Valid) => valid += 1,
                Some(Verdict::Suspect) | None => suspect += 1,
                Some(Verdict::Corrupt) => corrupt += 1,
            }
        }
        println!("verified: {valid} valid, {suspect} suspect, {corrupt} corrupt");
    }
    println!("manifest: {}", manifest_path.display());
    println!(
        "note: lengths marked inexact in the manifest are capped guesses; fragmented \
         files cannot be carved correctly by any tool."
    );

    if cancel.load(Ordering::Relaxed) {
        eprintln!("interrupted — results so far are saved.");
        return Ok(130);
    }
    Ok(0)
}

/// Name a carved file; ZIPs get sniffed for Office subtypes.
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
