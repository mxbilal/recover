//! `recover image` — copy a device to a sparse image file, ddrescue-style.

#![cfg(windows)]

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use indicatif::{ProgressBar, ProgressStyle};
use recover_core::device::{
    disks_of_path, enumerate::volumes_on_disk, image_to_file, make_sparse, parse::format_size,
    DeviceSource, ImageOptions, Phase, RescueMap,
};

pub use crate::ImageArgs;

pub fn cmd_image(args: ImageArgs) -> Result<i32> {
    let dev_path = format!(r"\\.\PhysicalDrive{}", args.device);
    let chunk = (args.chunk_mib.clamp(1, 64) as usize) << 20;

    // --- SAFETY GUARD: destination must not live on the source disk ---
    for target in [&args.out, &map_path(&args.out)] {
        match disks_of_path(target) {
            Ok(Some(disks)) if disks.contains(&args.device) => {
                bail!(
                    "{} is on PhysicalDrive{} — the drive being imaged. Writing anything to the \
                     source device can destroy the data you are recovering. Choose a destination \
                     on a different drive.",
                    target.display(),
                    args.device
                );
            }
            Ok(_) => {}
            Err(e) => {
                bail!(
                    "cannot verify that {} is not on the source drive ({e}); refusing to write",
                    target.display()
                );
            }
        }
    }

    // --- open source (read-only by construction) ---
    let mut source = match DeviceSource::open(&dev_path, chunk) {
        Ok(s) => s,
        Err(e) if e.raw_os_error() == Some(5) => {
            bail!("access denied opening {dev_path}: reading a raw device requires an elevated terminal (Run as administrator)");
        }
        Err(e) => return Err(e).context(format!("opening {dev_path}")),
    };
    let total = recover_core::device::BlockSource::size_bytes(&source);
    let sector = recover_core::device::BlockSource::sector_size(&source);

    let mounted = volumes_on_disk(args.device);
    if !mounted.is_empty() {
        eprintln!(
            "note: PhysicalDrive{} has mounted volume(s) {} — files changing during imaging \
             will be inconsistent in the image. Close programs using the drive if possible.",
            args.device,
            mounted.join(" ")
        );
    }

    // --- resume or fresh start ---
    let map_file = map_path(&args.out);
    let (mut map, mut image) = if map_file.exists() {
        let text = std::fs::read_to_string(&map_file)
            .with_context(|| format!("reading {}", map_file.display()))?;
        let map = RescueMap::from_mapfile(&text, Some(total))
            .map_err(|e| anyhow::anyhow!("cannot resume from {}: {e}", map_file.display()))?;
        if !args.out.exists() {
            bail!(
                "{} exists but the image {} does not; delete the mapfile to start fresh",
                map_file.display(),
                args.out.display()
            );
        }
        let image = File::options()
            .read(true)
            .write(true)
            .open(&args.out)
            .with_context(|| format!("opening {}", args.out.display()))?;
        eprintln!(
            "resuming: {} rescued, {} bad, {} to go",
            format_size(map.total(recover_core::device::Status::Rescued)),
            format_size(map.total(recover_core::device::Status::Bad)),
            format_size(total - map.total(recover_core::device::Status::Rescued)),
        );
        (map, image)
    } else {
        if args.out.exists() && !args.force {
            bail!(
                "{} already exists (and has no mapfile to resume from); pass --force to overwrite",
                args.out.display()
            );
        }
        if let Some(parent) = args.out.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let image = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&args.out)
            .with_context(|| format!("creating {}", args.out.display()))?;
        if let Err(e) = make_sparse(&image) {
            eprintln!(
                "note: could not mark image sparse ({e}); it will occupy its full {} on disk",
                format_size(total)
            );
        }
        image.set_len(total)?;
        (RescueMap::new(total), image)
    };

    // --- Ctrl+C => clean checkpoint, resumable ---
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let cancel = cancel.clone();
        ctrlc::set_handler(move || {
            eprintln!("\ninterrupt: checkpointing (run the same command to resume)...");
            cancel.store(true, Ordering::Relaxed);
        })
        .context("installing Ctrl+C handler")?;
    }

    // --- progress bar ---
    let pb = ProgressBar::new(total);
    pb.set_style(
        ProgressStyle::with_template(
            "{bar:36} {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}",
        )?
        .progress_chars("█▎ "),
    );

    println!(
        "imaging {dev_path} ({}, {} B/sector) -> {}",
        format_size(total),
        sector,
        args.out.display()
    );

    let opts = ImageOptions {
        chunk_size: chunk as u32,
        retries: args.retries,
        ..Default::default()
    };
    let map_file_for_save = map_file.clone();
    let summary = image_to_file(
        &mut source,
        &mut image,
        &mut map,
        &opts,
        &cancel,
        &mut |text| save_map_atomically(&map_file_for_save, text),
        &mut |p| {
            pb.set_position(p.rescued + p.bad);
            pb.set_message(match p.phase {
                Phase::Copying => String::new(),
                Phase::Scraping => format!("scraping bad areas ({} bad)", format_size(p.bad)),
                Phase::Retrying => format!("retrying bad sectors ({} bad)", format_size(p.bad)),
            });
        },
    )?;
    pb.finish_and_clear();

    // --- honest summary ---
    println!(
        "rescued  {} ({} of device)",
        format_size(summary.rescued),
        percent(summary.rescued, total)
    );
    if summary.bad > 0 {
        println!(
            "bad      {} ({}) — unreadable ranges are zero-filled; see {}",
            format_size(summary.bad),
            percent(summary.bad, total),
            map_file.display()
        );
    }
    if summary.interrupted {
        println!(
            "stopped early: {} not yet read. Rerun the same command to resume.",
            format_size(summary.remaining)
        );
        return Ok(130);
    }
    println!("image complete: {}", args.out.display());
    Ok(if summary.bad > 0 { 3 } else { 0 })
}

fn map_path(out: &Path) -> PathBuf {
    let mut p = out.as_os_str().to_owned();
    p.push(".map");
    PathBuf::from(p)
}

/// Write tmp then swap, so a crash mid-write can't corrupt the only copy of
/// the rescue map (a corrupt map means restarting a possibly day-long image).
fn save_map_atomically(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("map.tmp");
    std::fs::write(&tmp, text)?;
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    std::fs::rename(&tmp, path)
}

fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        "0%".into()
    } else {
        format!("{:.2}%", part as f64 * 100.0 / whole as f64)
    }
}
