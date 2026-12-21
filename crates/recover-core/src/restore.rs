//! Shared restore helpers: turning recovered paths into safe output paths.
//! Used by the CLI and the GUI.

use std::path::{Path, PathBuf};

/// Turn a recovered path into a safe relative path under the output dir:
/// every component sanitized, "?/" (broken parent chain) rerooted to _lost/.
pub fn sanitized_relpath(path: &str) -> PathBuf {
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

pub fn sanitize_component(c: &str) -> String {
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
pub fn unique_path(p: &Path) -> PathBuf {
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
