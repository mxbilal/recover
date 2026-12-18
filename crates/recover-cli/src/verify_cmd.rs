//! `recover verify` — hash and structurally validate a directory of
//! recovered files (from `restore` or `carve`), or a single file.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use recover_core::device::parse::format_size;
use recover_core::verify::{verify_file, Verdict, Verification};
use serde::Serialize;

pub struct VerifyArgs {
    pub target: PathBuf,
    pub json: bool,
}

#[derive(Serialize)]
struct Entry {
    file: String,
    #[serde(flatten)]
    v: Verification,
}

pub fn cmd_verify(args: VerifyArgs) -> Result<i32> {
    let (root, mut files) = if args.target.is_file() {
        let root = args.target.parent().map(Path::to_path_buf).unwrap_or_default();
        let name = args.target.file_name().map(PathBuf::from).unwrap_or_default();
        (root, vec![name])
    } else {
        let mut files = Vec::new();
        collect(&args.target, &args.target, &mut files)?;
        (args.target.clone(), files)
    };
    files.sort();
    if files.is_empty() {
        println!("nothing to verify in {}", args.target.display());
        return Ok(0);
    }

    let mut entries = Vec::new();
    let (mut valid, mut suspect, mut corrupt) = (0u64, 0u64, 0u64);
    for rel in &files {
        let full = root.join(rel);
        let v = verify_file(&full).with_context(|| format!("verifying {}", full.display()))?;
        match v.verdict {
            Verdict::Valid => valid += 1,
            Verdict::Suspect => suspect += 1,
            Verdict::Corrupt => corrupt += 1,
        }
        entries.push(Entry { file: rel.to_string_lossy().replace('\\', "/"), v });
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
    } else {
        println!("{:<8} {:>9}  {:<16} {}", "VERDICT", "SIZE", "BLAKE3 (short)", "FILE");
        for e in &entries {
            println!(
                "{:<8} {:>9}  {:<16} {}{}",
                match e.v.verdict {
                    Verdict::Valid => "valid",
                    Verdict::Suspect => "SUSPECT",
                    Verdict::Corrupt => "CORRUPT",
                },
                format_size(e.v.len),
                &e.v.blake3[..16],
                e.file,
                if e.v.reasons.is_empty() {
                    String::new()
                } else {
                    format!("  [{}]", e.v.reasons.join("; "))
                }
            );
        }
        println!("\n{valid} valid, {suspect} suspect, {corrupt} corrupt");
    }

    // Report lives next to the files (only when the target is a directory).
    if args.target.is_dir() {
        let report = args.target.join("verify-report.json");
        std::fs::write(&report, serde_json::to_string_pretty(&entries)?)
            .with_context(|| format!("writing {}", report.display()))?;
        if !args.json {
            println!("report: {}", report.display());
        }
    }
    Ok(if corrupt > 0 || suspect > 0 { 3 } else { 0 })
}

/// Collect files recursively, as paths relative to `root`; reports from
/// earlier runs are skipped.
fn collect(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect(root, &path, out)?;
        } else {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if matches!(
                name.as_str(),
                "verify-report.json" | "carve-manifest.json" | "restore-report.json"
            ) {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_path_buf());
            }
        }
    }
    Ok(())
}
