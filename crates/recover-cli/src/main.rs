//! `recover` — free, open-source data recovery for Windows.
//!
//! Milestone 1: `recover list`. Human table by default; `--json` emits one
//! JSON object (the future GUI talks to this binary over that output).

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
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::List { json } => cmd_list(json),
    }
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
