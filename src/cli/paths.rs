//! Clean path discovery for `--stub-dir`, optional `--nsis-dir`, workspace roots, and safe output paths.
//!
//! Never hardcodes machine-specific legacy NSIS installation directories.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Strip Windows verbatim prefix (`\\?\`) from canonicalized paths for clean display and
/// script/command compatibility.
pub fn clean_path(path: &Path) -> PathBuf {
    crate::compiler::paths::clean_path(path)
}

/// Canonicalize `path` if possible and strip any Windows `\\?\` verbatim prefix.
pub fn canonicalize_clean(path: &Path) -> PathBuf {
    match fs::canonicalize(path) {
        Ok(canon) => clean_path(&canon),
        Err(_) => clean_path(path),
    }
}

/// Resolve optional NSIS include/resource root directory in priority order:
/// 1. Explicit CLI `--nsis-dir`
/// 2. `NSISDIR` provided via `-D`/`/D` defines (if any)
/// 3. `RSISDIR` environment variable
/// 4. `NSISDIR` environment variable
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
    if let Some(val) = env::var_os("RSISDIR")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("RSIS_DIR").filter(|v| !v.is_empty()))
    {
        return Some(PathBuf::from(val));
    }
    if let Some(val) = env::var_os("NSISDIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(val));
    }
    None
}

/// Discover `--stub-dir` in priority order (honoring `RSIS_STUBS_DIR` and `RSIS_STUB_DIR`,
/// then delegating to `crate::compiler::paths::discover_stub_dir`).
pub fn resolve_stub_dir(explicit: Option<&Path>, nsis_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        if !dir.as_os_str().is_empty() {
            return Some(dir.to_path_buf());
        }
    }
    if let Some(val) = env::var_os("RSIS_STUBS_DIR")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("RSIS_STUB_DIR").filter(|v| !v.is_empty()))
    {
        return Some(PathBuf::from(val));
    }
    crate::compiler::paths::discover_stub_dir(explicit, nsis_dir)
}

/// Locate the `rsis` Cargo workspace root (delegates to `crate::compiler::paths::find_workspace_root`).
pub fn find_workspace_root() -> Option<PathBuf> {
    crate::compiler::paths::find_workspace_root()
}

/// Lexically normalize `path` against `current_dir()`, resolving `.` and `..`, then
/// canonicalize the deepest existing ancestor (re-appending non-existent trailing segments)
/// so relative or non-existent `..` paths cannot bypass `path_is_within`.
fn canonicalize_or_normalize_clean(path: &Path) -> PathBuf {
    use std::path::Component;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut lex = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !lex.pop() {
                    lex.push(comp.as_os_str());
                }
            }
            other => lex.push(other.as_os_str()),
        }
    }

    if let Ok(canon) = fs::canonicalize(&lex) {
        return clean_path(&canon);
    }

    // Walk up until we find an existing ancestor to canonicalize (resolving symlinks/junctions),
    // then re-append the normalized non-existent suffix.
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = lex.as_path();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        }
        if parent.exists() {
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                let mut rebuilt = clean_path(&canon_parent);
                for seg in suffix.into_iter().rev() {
                    rebuilt.push(seg);
                }
                return rebuilt;
            }
            break;
        }
        cur = parent;
    }

    clean_path(&lex)
}

/// Normalize a path string for prefix comparison (case-insensitive and backslash-normalized on Windows).
fn normalized_cmp_str(path: &Path) -> String {
    let cleaned = canonicalize_or_normalize_clean(path);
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
pub(crate) fn path_is_within(path: &Path, root: &Path) -> bool {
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

/// Returns `true` if `dir` lies inside a protected read-only reference tree (`${NSISDIR}` or
/// `ref/nsis`), where relative `out_file` outputs must never be written implicitly.
pub fn is_protected_dir(dir: &Path, nsis_dir: Option<&Path>) -> bool {
    if let Some(nd) = nsis_dir {
        if path_is_within(dir, nd) {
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
/// - Explicit `-o`/`--out <path>` is always respected verbatim.
/// - Absolute `spec_out_file` is respected verbatim.
/// - Relative `spec_out_file` resolves relative to `base_dir` (if provided) or `input_file`'s
///   parent directory when `!no_cd` AND the directory is not protected; otherwise relative to `cwd`.
pub fn resolve_output_path(
    explicit_out: Option<&Path>,
    spec_out_file: &Path,
    input_file: Option<&Path>,
    base_dir: Option<&Path>,
    no_cd: bool,
    nsis_dir: Option<&Path>,
) -> PathBuf {
    if let Some(out) = explicit_out {
        return out.to_path_buf();
    }
    if spec_out_file.is_absolute() {
        return spec_out_file.to_path_buf();
    }

    if let Some(bd) = base_dir {
        if !bd.as_os_str().is_empty() && !is_protected_dir(bd, nsis_dir) {
            return bd.join(spec_out_file);
        }
    }

    if !no_cd {
        if let Some(script_dir) = input_file
            .map(canonicalize_clean)
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .filter(|p| !p.as_os_str().is_empty())
        {
            if !is_protected_dir(&script_dir, nsis_dir) {
                return script_dir.join(spec_out_file);
            }
        }
    }

    match env::current_dir() {
        Ok(cwd) => clean_path(&cwd).join(spec_out_file),
        Err(_) => spec_out_file.to_path_buf(),
    }
}
