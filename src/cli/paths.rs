//! Smart path discovery for `--stub-dir`, `--nsis-dir`, workspace roots, and safe output paths.

use std::env;
use std::fs;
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

/// Canonicalize `path` if possible and strip any Windows `\\?\` verbatim prefix.
pub fn canonicalize_clean(path: &Path) -> PathBuf {
    match fs::canonicalize(path) {
        Ok(canon) => clean_path(&canon),
        Err(_) => clean_path(path),
    }
}

/// Discover `--nsis-dir` in priority order:
/// 1. Explicit CLI `--nsis-dir`
/// 2. `NSISDIR` provided via `-D`/`/D` defines (if any)
/// 3. `RSISDIR` environment variable
/// 4. `NSISDIR` environment variable
/// 5. Standard Windows (`C:\Program Files (x86)\NSIS`, `C:\Program Files\NSIS`, `D:\NSIS`)
///    and POSIX/macOS (`/usr/share/nsis`, `/usr/local/share/nsis`, `/opt/homebrew/share/nsis`)
///    installation paths if present on disk
const DEFAULT_NSIS_DIRS: &[&str] = &[
    r"C:\Program Files (x86)\NSIS",
    r"C:\Program Files\NSIS",
    r"D:\NSIS",
    "/usr/share/nsis",
    "/usr/local/share/nsis",
    "/opt/homebrew/share/nsis",
];

pub fn resolve_nsis_dir(
    explicit: Option<&Path>,
    define_nsis_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        if !dir.as_os_str().is_empty() {
            return Some(dir.to_path_buf());
        }
    }
    if let Some(dir) = define_nsis_dir {
        if !dir.as_os_str().is_empty() {
            return Some(dir.to_path_buf());
        }
    }
    if let Some(val) = env::var_os("RSISDIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(val));
    }
    if let Some(val) = env::var_os("NSISDIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(val));
    }
    for raw in DEFAULT_NSIS_DIRS {
        let candidate = Path::new(raw);
        if candidate.is_dir() {
            return Some(candidate.to_path_buf());
        }
    }
    None
}

/// Discover `--stub-dir` in priority order:
/// 1. Explicit CLI `--stub-dir`
/// 2. `RSIS_STUBS_DIR` environment variable
/// 3. `<exe_dir>/stubs`
/// 4. `<workspace>/target/stubs` (walking up from `current_exe`, `current_dir`, and compile-time `CARGO_MANIFEST_DIR`)
/// 5. `<nsis_dir>/Stubs`
pub fn resolve_stub_dir(explicit: Option<&Path>, nsis_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        return Some(dir.to_path_buf());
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

/// Locate the `rsis_repo` Cargo workspace root (directory containing `Cargo.toml` and `stub/Cargo.toml`).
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
                && ancestor.join("stub").join("Cargo.toml").is_file()
            {
                return Some(clean_path(ancestor));
            }
        }
    }
    None
}

/// Normalize a path string for prefix comparison (case-insensitive and backslash-normalized on Windows).
fn normalized_cmp_str(path: &Path) -> String {
    let cleaned = canonicalize_clean(path);
    let mut s = cleaned.to_string_lossy().replace('/', "\\");
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

/// Returns `true` if `path` equals or is located inside `root`.
fn path_is_within(path: &Path, root: &Path) -> bool {
    let p = normalized_cmp_str(path);
    let r = normalized_cmp_str(root);
    if p == r {
        return true;
    }
    if let Some(rest) = p.strip_prefix(&r) {
        rest.starts_with('\\') || r.ends_with('\\')
    } else {
        false
    }
}

/// Returns `true` if `dir` lies inside a protected/read-only NSIS installation or reference tree
/// (such as `D:\NSIS\Examples\`, `${NSISDIR}`, or `ref\nsis`), where relative `OutFile` outputs
/// must never be written implicitly.
pub fn is_protected_dir(dir: &Path, nsis_dir: Option<&Path>) -> bool {
    if let Some(nd) = nsis_dir {
        if path_is_within(dir, nd) {
            return true;
        }
    }
    for raw in DEFAULT_NSIS_DIRS {
        let default_nsis = Path::new(raw);
        if default_nsis.is_dir() && path_is_within(dir, default_nsis) {
            return true;
        }
    }
    if let Some(ws) = find_workspace_root() {
        if let Some(parent) = ws.parent() {
            let ref_nsis = parent.join("ref").join("nsis");
            if ref_nsis.is_dir() && path_is_within(dir, &ref_nsis) {
                return true;
            }
        }
    }
    false
}

/// Resolve the final installer `.exe` output path:
/// - Explicit `-o <path>` is always respected verbatim.
/// - Absolute `ir_out_file` is respected verbatim.
/// - Relative `ir_out_file` resolves relative to `input_file`'s parent directory when `!no_cd` AND
///   the script directory is not a protected directory (`D:\NSIS\...`, `nsis_dir`, `ref\nsis`);
///   otherwise it resolves relative to `cwd`.
pub fn resolve_output_path(
    explicit_out: Option<&Path>,
    ir_out_file: &Path,
    input_file: Option<&Path>,
    no_cd: bool,
    nsis_dir: Option<&Path>,
) -> PathBuf {
    if let Some(out) = explicit_out {
        return out.to_path_buf();
    }
    if ir_out_file.is_absolute() {
        return ir_out_file.to_path_buf();
    }

    if !no_cd {
        if let Some(script_dir) = input_file
            .map(canonicalize_clean)
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .filter(|p| !p.as_os_str().is_empty())
        {
            if !is_protected_dir(&script_dir, nsis_dir) {
                return script_dir.join(ir_out_file);
            }
        }
    }

    match env::current_dir() {
        Ok(cwd) => clean_path(&cwd).join(ir_out_file),
        Err(_) => ir_out_file.to_path_buf(),
    }
}
