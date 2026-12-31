//! Library-level path and stub directory discovery (`rsis::compiler::paths`).
//!
//! Shared between library callers (`CompileOptions::discover()`) and the `rsis` CLI so
//! embedding `rsis` as a Rust library never requires manually hunting for `target/stubs`.

use std::env;
use std::path::{Path, PathBuf};

/// Strip Windows verbatim prefix (`\\?\`) from canonicalized paths for clean display and
/// script/command compatibility.
pub fn clean_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

/// Discover a stub directory in priority order:
/// 1. Explicit `explicit` directory (if non-empty)
/// 2. `RSIS_STUBS_DIR` environment variable
/// 3. `<exe_dir>/stubs` (sibling to the running executable)
/// 4. `<workspace>/target/stubs` (walking up from `current_exe`, `current_dir`, and `CARGO_MANIFEST_DIR`)
/// 5. `<nsis_dir>/Stubs` if present on disk
pub fn discover_stub_dir(explicit: Option<&Path>, nsis_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        if !dir.as_os_str().is_empty() {
            return Some(dir.to_path_buf());
        }
    }
    if let Some(val) = env::var_os("RSIS_STUBS_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(val));
    }

    if let Ok(exe) = env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let sibling = exe_dir.join("stubs");
            if sibling.is_dir() {
                return Some(clean_path(&sibling));
            }
        }
    }

    if let Some(target_stubs) = find_target_stubs_dir() {
        return Some(target_stubs);
    }

    if let Some(nd) = nsis_dir {
        let nsis_stubs = nd.join("Stubs");
        if nsis_stubs.is_dir() {
            return Some(clean_path(&nsis_stubs));
        }
    }

    None
}

/// Walk up from `current_exe`, `current_dir`, and `CARGO_MANIFEST_DIR` to locate `<workspace>/target/stubs`.
fn find_target_stubs_dir() -> Option<PathBuf> {
    let mut seeds: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            seeds.push(parent.to_path_buf());
        }
    }
    if let Ok(cwd) = env::current_dir() {
        seeds.push(cwd);
    }
    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        seeds.push(PathBuf::from(manifest_dir));
    }

    for seed in seeds {
        for ancestor in seed.ancestors() {
            let under_target = ancestor.join("target").join("stubs");
            if under_target.is_dir() {
                return Some(clean_path(&under_target));
            }
            if ancestor
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("target"))
            {
                let direct = ancestor.join("stubs");
                if direct.is_dir() {
                    return Some(clean_path(&direct));
                }
            }
        }
    }
    None
}

/// Locate the `rsis` Cargo workspace root (directory containing `Cargo.toml` and `crates/rsis-stub/Cargo.toml`).
pub fn find_workspace_root() -> Option<PathBuf> {
    let mut seeds: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        seeds.push(cwd);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            seeds.push(parent.to_path_buf());
        }
    }
    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        seeds.push(PathBuf::from(manifest_dir));
    }

    for seed in seeds {
        for ancestor in seed.ancestors() {
            if ancestor.join("Cargo.toml").is_file()
                && ancestor
                    .join("crates")
                    .join("rsis-stub")
                    .join("Cargo.toml")
                    .is_file()
            {
                return Some(clean_path(ancestor));
            }
        }
    }
    None
}
