//! `recover scan` — identify partition layout and filesystems.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use recover_core::device::{parse::format_size, BlockSource, ImageFileSource};
use recover_core::fs::{scan, TableType};

pub struct ScanArgs {
    pub target: Option<PathBuf>,
    pub device: Option<u32>,
    pub json: bool,
    pub sector: u32,
}

/// Open an image file or a live device as a scan source (shared by scan,
/// files, restore).
pub fn open_source(
    target: &Option<PathBuf>,
    device: Option<u32>,
    sector: u32,
) -> Result<Box<dyn BlockSource>> {
    match (target, device) {
        (Some(path), None) => Ok(Box::new(
            ImageFileSource::open(path, sector)
                .with_context(|| format!("opening image {}", path.display()))?,
        )),
        (None, Some(n)) => open_device(n),
        (Some(_), Some(_)) => bail!("give either an image path or --device, not both"),
        (None, None) => bail!("give an image path, or --device N for a live drive"),
    }
}

pub fn cmd_scan(args: ScanArgs) -> Result<i32> {
    let mut source = open_source(&args.target, args.device, args.sector)?;

    let report = scan(source.as_mut()).context("scanning")?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(0);
    }

    println!(
        "source: {} — table: {}",
        format_size(report.source_size),
        match report.table {
            TableType::Gpt => "GPT",
            TableType::Mbr => "MBR",
            TableType::Superfloppy => "none (filesystem at sector 0)",
            TableType::None => "none found",
        }
    );
    if report.volumes.is_empty() {
        println!("no identifiable volumes. Carving (milestone 6) can still search raw data.");
    } else {
        println!(
            "{:<3} {:>14} {:>9}  {:<9} {:<14} {}",
            "#", "Offset", "Size", "FS", "Type", "Label"
        );
        for v in &report.volumes {
            println!(
                "{:<3} {:>14} {:>9}  {:<9} {:<14} {}",
                v.index,
                format!("0x{:X}", v.offset_bytes),
                format_size(v.size_bytes),
                v.fs_name,
                v.table_type,
                v.label.as_deref().unwrap_or("-"),
            );
        }
    }
    for w in &report.warnings {
        eprintln!("warning: {w}");
    }
    Ok(0)
}

#[cfg(windows)]
fn open_device(n: u32) -> Result<Box<dyn BlockSource>> {
    use recover_core::device::DeviceSource;
    eprintln!(
        "note: scanning the LIVE device \\\\.\\PhysicalDrive{n} (read-only). For a failing \
         drive, image it first (`recover image`) and scan the image instead."
    );
    match DeviceSource::open(&format!(r"\\.\PhysicalDrive{n}"), 1 << 20) {
        Ok(d) => Ok(Box::new(d)),
        Err(e) if e.raw_os_error() == Some(5) => bail!(
            "access denied opening PhysicalDrive{n}: run from an elevated terminal (Run as administrator)"
        ),
        Err(e) => Err(e).context(format!("opening PhysicalDrive{n}")),
    }
}

#[cfg(not(windows))]
fn open_device(_n: u32) -> Result<Box<dyn BlockSource>> {
    bail!("--device needs Windows; scan an image file instead")
}
