//! `recover` — free, open-source data recovery for Windows.
//!
//! Milestone 1: `recover list`. Human table by default; `--json` emits one
//! JSON object (the future GUI talks to this binary over that output).

mod carve_cmd;
mod files_cmd;
#[cfg(windows)]
mod image;
mod scan_cmd;
mod verify_cmd;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "recover",
    version,
    about = "Free, open-source data recovery for Windows (read-only by design)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List attached physical drives with model, size, bus and volumes
    List {
        /// Emit machine-readable JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Copy a whole device to a sparse image file (read-only on the source,
    /// skips then scrapes bad sectors, resumable via <out>.map)
    Image {
        /// Physical drive number from `recover list` (the # column)
        #[arg(long)]
        device: u32,
        /// Image file to write; must be on a different drive than --device
        #[arg(long)]
        out: PathBuf,
        /// Copy-pass read size in MiB (1-64)
        #[arg(long, default_value_t = 1)]
        chunk_mib: u32,
        /// Extra passes over still-bad sectors
        #[arg(long, default_value_t = 0)]
        retries: u32,
        /// Overwrite an existing image that has no mapfile to resume from
        #[arg(long)]
        force: bool,
    },
    /// Identify the partition layout and filesystem(s) of an image or device
    Scan {
        /// Disk image file to scan (preferred)
        target: Option<PathBuf>,
        /// Scan a live drive instead (number from `recover list`)
        #[arg(long, conflicts_with = "target")]
        device: Option<u32>,
        /// Sector size the image was taken with
        #[arg(long, default_value_t = 512)]
        sector: u32,
        /// Emit machine-readable JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// List recoverable (deleted) files on an NTFS volume
    Files {
        /// Disk image file (preferred)
        target: Option<PathBuf>,
        /// Read a live drive instead (number from `recover list`)
        #[arg(long, conflicts_with = "target")]
        device: Option<u32>,
        /// Sector size the image was taken with
        #[arg(long, default_value_t = 512)]
        sector: u32,
        /// Volume number from `recover scan` (default: the NTFS volume)
        #[arg(long)]
        volume: Option<u32>,
        /// Also list active (not deleted) files
        #[arg(long)]
        all: bool,
        /// Emit machine-readable JSON instead of a table
        #[arg(long)]
        json: bool,
    },
    /// Restore files found by `recover files` to a destination directory
    Restore {
        /// Disk image file (preferred)
        target: Option<PathBuf>,
        /// Read a live drive instead (number from `recover list`)
        #[arg(long, conflicts_with = "target")]
        device: Option<u32>,
        /// Sector size the image was taken with
        #[arg(long, default_value_t = 512)]
        sector: u32,
        /// Volume number from `recover scan` (default: the NTFS volume)
        #[arg(long)]
        volume: Option<u32>,
        /// Destination directory (never the drive being recovered from)
        #[arg(long)]
        to: PathBuf,
        /// Record number(s) from `recover files` (repeatable)
        #[arg(long = "id")]
        ids: Vec<u64>,
        /// Restore every deleted file
        #[arg(long)]
        all_deleted: bool,
    },
    /// Carve files by signature from raw bytes (formatted or damaged media)
    Carve {
        /// Disk image file (preferred)
        target: Option<PathBuf>,
        /// Read a live drive instead (number from `recover list`)
        #[arg(long, conflicts_with = "target")]
        device: Option<u32>,
        /// Sector size the image was taken with
        #[arg(long, default_value_t = 512)]
        sector: u32,
        /// Destination directory for carved files (never the source drive)
        #[arg(long)]
        out: PathBuf,
        /// Comma-separated formats, e.g. jpg,png,pdf (default: all)
        #[arg(long)]
        formats: Option<String>,
        /// Skip hashing/validation of carved files (faster)
        #[arg(long)]
        no_verify: bool,
    },
    /// Hash and structurally validate recovered files (never pretend it worked)
    Verify {
        /// Directory of recovered files (or a single file)
        target: PathBuf,
        /// Emit machine-readable JSON instead of a table
        #[arg(long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::List { json } => {
            cmd_list(json)?;
            0
        }
        Command::Image {
            device,
            out,
            chunk_mib,
            retries,
            force,
        } => cmd_image(ImageArgs {
            device,
            out,
            chunk_mib,
            retries,
            force,
        })?,
        Command::Scan {
            target,
            device,
            sector,
            json,
        } => scan_cmd::cmd_scan(scan_cmd::ScanArgs {
            target,
            device,
            json,
            sector,
        })?,
        Command::Files {
            target,
            device,
            sector,
            volume,
            all,
            json,
        } => files_cmd::cmd_files(files_cmd::FilesArgs {
            target,
            device,
            sector,
            volume,
            all,
            json,
        })?,
        Command::Restore {
            target,
            device,
            sector,
            volume,
            to,
            ids,
            all_deleted,
        } => files_cmd::cmd_restore(files_cmd::RestoreArgs {
            target,
            device,
            sector,
            volume,
            to,
            ids,
            all_deleted,
        })?,
        Command::Carve {
            target,
            device,
            sector,
            out,
            formats,
            no_verify,
        } => carve_cmd::cmd_carve(carve_cmd::CarveArgs {
            target,
            device,
            sector,
            out,
            formats,
            no_verify,
        })?,
        Command::Verify { target, json } => {
            verify_cmd::cmd_verify(verify_cmd::VerifyArgs { target, json })?
        }
    };
    std::process::exit(code)
}

pub struct ImageArgs {
    pub device: u32,
    pub out: PathBuf,
    pub chunk_mib: u32,
    pub retries: u32,
    pub force: bool,
}

#[cfg(windows)]
fn cmd_image(args: ImageArgs) -> Result<i32> {
    image::cmd_image(args)
}

#[cfg(not(windows))]
fn cmd_image(_args: ImageArgs) -> Result<i32> {
    anyhow::bail!("`recover image` reads Windows raw devices; this build is not for Windows")
}

#[cfg(windows)]
fn cmd_list(json: bool) -> Result<()> {
    use recover_core::device::enumerate_disks;

    let e = enumerate_disks();

    if json {
        println!("{}", serde_json::to_string_pretty(&e)?);
        return Ok(());
    }

    if e.needs_elevation_hint() {
        eprintln!(
            "No drives visible and access was denied: run this from an \
             elevated (Run as administrator) terminal."
        );
        std::process::exit(2);
    }
    if e.disks.is_empty() {
        println!("No physical drives found.");
        return Ok(());
    }

    // #  Device                              Size      Bus   Removable  Sector  Volumes
    println!(
        "{:<3} {:<40} {:>9}  {:<8} {:<9} {:>6}  {}",
        "#", "Device", "Size", "Bus", "Removable", "Sector", "Volumes"
    );
    for d in &e.disks {
        println!(
            "{:<3} {:<40} {:>9}  {:<8} {:<9} {:>6}  {}",
            d.index,
            truncate(&d.display_name(), 40),
            d.size_display.as_deref().unwrap_or("?"),
            d.bus_name,
            if d.removable { "yes" } else { "no" },
            d.bytes_per_sector
                .map(|b| b.to_string())
                .unwrap_or_else(|| "?".into()),
            if d.volumes.is_empty() {
                "-".to_string()
            } else {
                d.volumes.join(" ")
            },
        );
    }
    if e.access_denied > 0 {
        eprintln!(
            "\nNote: {} device path(s) refused access; run elevated to see everything.",
            e.access_denied
        );
    }
    Ok(())
}

#[cfg(not(windows))]
fn cmd_list(_json: bool) -> Result<()> {
    anyhow::bail!("`recover list` enumerates Windows drives; this build is not for Windows");
}

#[cfg(windows)]
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}
