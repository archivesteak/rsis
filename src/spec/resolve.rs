//! Deterministic host file and glob expansion using `globset` + `walkdir`.
//!
//! All matched files are normalized to forward-slash relative paths and sorted lexicographically
//! so compiled installers are byte-for-byte reproducible across filesystems and operating systems.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use globset::{Glob, GlobSet, GlobSetBuilder};
use walkdir::WalkDir;

use rsis_core::common::{system_time_to_filetime, unix_secs_to_filetime, FileTimestamp};
use crate::spec::error::SpecError;
use crate::spec::model::{FileGlobSpec, OverwriteModeSpec};

/// Single deterministically resolved file produced by expanding a [`FileGlobSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFile {
    /// Host path to the matched file on disk.
    pub host_path: PathBuf,
    /// Normalized forward-slash relative path from the glob base directory (sort key).
    pub normalized_rel_path: String,
    /// Target Windows destination path (e.g., `"$INSTDIR\\bin\\app.exe"`).
    pub dest_path: String,
    /// Uncompressed file size in bytes.
    pub size: u64,
    /// Deterministic `FILETIME` (honoring `source_date_epoch` when set).
    pub timestamp: Option<FileTimestamp>,
    pub overwrite: OverwriteModeSpec,
    pub reserve: bool,
    pub no_compress: bool,
}

/// Resolve `path` relative to `base_dir` if `path` is relative.
pub fn resolve_host_path(path: &Path, base_dir: Option<&Path>) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(path)
    } else {
        path.to_path_buf()
    }
}

/// Canonicalize `path` if it exists; otherwise absolutize against `base_dir` / `current_dir()`,
/// lexically normalize `.` and `..` (resolving existing ancestor symlinks before popping `..`),
/// and canonicalize the deepest existing ancestor so prefix checks match canonical root paths.
fn canonicalize_or_normalize_host_path(path: &Path, base_dir: Option<&Path>) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(path)
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut norm = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => norm.push(p.as_os_str()),
            Component::RootDir => norm.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if let Ok(c) = std::fs::canonicalize(&norm) {
                    norm = c;
                }
                norm.pop();
            }
            Component::Normal(s) => norm.push(s),
        }
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = norm.as_path();
    loop {
        if let Ok(mut canon_anc) = std::fs::canonicalize(probe) {
            for seg in tail.into_iter().rev() {
                canon_anc.push(seg);
            }
            return canon_anc;
        }
        match (probe.file_name(), probe.parent()) {
            (Some(name), Some(parent)) if parent != probe => {
                tail.push(name.to_os_string());
                probe = parent;
            }
            _ => return norm,
        }
    }
}

/// Resolve `path` relative to `base_dir`, enforcing canonical containment inside
/// `allowed_read_roots` whenever `allowed_read_roots` is non-empty.
pub fn resolve_host_path_checked(
    path: &Path,
    base_dir: Option<&Path>,
    allowed_read_roots: &[PathBuf],
    field_path: &str,
) -> Result<PathBuf, SpecError> {
    let resolved = resolve_host_path(path, base_dir);
    if allowed_read_roots.is_empty() {
        return Ok(resolved);
    }
    let canon = canonicalize_or_normalize_host_path(&resolved, base_dir);
    let allowed = allowed_read_roots.iter().any(|root| {
        let canon_root = canonicalize_or_normalize_host_path(root, base_dir);
        canon.starts_with(&canon_root)
    });
    if !allowed {
        return Err(SpecError::validation(
            field_path,
            format!(
                "host path '{}' escapes allowed read roots",
                path.display()
            ),
        ));
    }
    Ok(resolved)
}

/// Normalize a relative `Path` to canonical forward-slash UTF-8 string (stripping leading `./`).
pub fn normalize_rel_path(rel: &Path) -> String {
    let mut parts = Vec::new();
    for comp in rel.components() {
        let s = comp.as_os_str().to_string_lossy();
        if s == "." || s.is_empty() {
            continue;
        }
        parts.push(s.into_owned());
    }
    parts.join("/")
}

/// Join a target Windows directory prefix (`$INSTDIR`, `$INSTDIR\bin`) with a relative path
/// using backslashes.
pub fn join_win_dest(dest_dir: &str, rel_forward: &str) -> String {
    let dir_clean = dest_dir.trim_end_matches(['\\', '/']);
    let rel_win = rel_forward.replace('/', "\\");
    let rel_clean = rel_win.trim_start_matches('\\');
    if dir_clean.is_empty() {
        rel_clean.to_string()
    } else if rel_clean.is_empty() {
        dir_clean.to_string()
    } else {
        format!("{dir_clean}\\{rel_clean}")
    }
}

/// Normalize a single file's destination path: if it does not start with `$` or a drive letter
/// or `\\`, place it under `$INSTDIR\`.
pub fn normalize_win_dest_path(dest: &str) -> String {
    let trimmed = dest.trim().replace('/', "\\");
    if trimmed.starts_with('$')
        || trimmed.starts_with("\\\\")
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
    {
        trimmed
    } else {
        join_win_dest("$INSTDIR", &trimmed)
    }
}

/// Compute a deterministic FAT-rounded `FILETIME` for `host_path`, honoring `source_date_epoch`.
pub fn resolve_file_timestamp(
    host_path: &Path,
    source_date_epoch: Option<i64>,
) -> Option<FileTimestamp> {
    if let Some(epoch) = source_date_epoch {
        return Some(unix_secs_to_filetime(epoch, true));
    }
    std::fs::metadata(host_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(|t| system_time_to_filetime(t, true))
}

/// Expand a [`FileGlobSpec`] deterministically using `globset` + `walkdir`, returning files
/// sorted strictly lexicographically by [`ResolvedFile::normalized_rel_path`].
pub fn expand_file_glob(
    glob_spec: &FileGlobSpec,
    spec_base_dir: Option<&Path>,
    field_path: &str,
    source_date_epoch: Option<i64>,
) -> Result<Vec<ResolvedFile>, SpecError> {
    expand_file_glob_checked(glob_spec, spec_base_dir, &[], field_path, source_date_epoch)
}

/// Like [`expand_file_glob`], additionally enforcing host read-root confinement whenever
/// `allowed_read_roots` is non-empty.
pub fn expand_file_glob_checked(
    glob_spec: &FileGlobSpec,
    spec_base_dir: Option<&Path>,
    allowed_read_roots: &[PathBuf],
    field_path: &str,
    source_date_epoch: Option<i64>,
) -> Result<Vec<ResolvedFile>, SpecError> {
    let root = resolve_host_path_checked(
        &glob_spec.base_dir,
        spec_base_dir,
        allowed_read_roots,
        &format!("{field_path}.baseDir"),
    )?;
    if !root.is_dir() {
        return Err(SpecError::MissingFile {
            kind: "filesGlob base directory",
            path: root,
        });
    }

    let default_include = ["**/*".to_string()];
    let include_patterns = if glob_spec.include.is_empty() {
        &default_include[..]
    } else {
        &glob_spec.include[..]
    };
    let include_set = build_glob_set(include_patterns, &format!("{field_path}.include"))?;
    let exclude_set = build_glob_set(&glob_spec.exclude, &format!("{field_path}.exclude"))?;

    let mut matched: Vec<ResolvedFile> = Vec::new();
    for entry_res in WalkDir::new(&root).follow_links(false) {
        let entry = entry_res.map_err(|err| {
            let io_err = err
                .into_io_error()
                .unwrap_or_else(|| std::io::Error::other("walkdir traversal error"));
            SpecError::io(format!("walking glob directory '{}'", root.display()), io_err)
        })?;

        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let host_path = entry.path().to_path_buf();
        if !allowed_read_roots.is_empty() {
            let _ = resolve_host_path_checked(
                &host_path,
                spec_base_dir,
                allowed_read_roots,
                field_path,
            )?;
        }
        let Ok(rel) = host_path.strip_prefix(&root) else {
            continue;
        };
        let norm_rel = normalize_rel_path(rel);
        if norm_rel.is_empty() {
            continue;
        }
        if !include_set.is_match(&norm_rel) {
            continue;
        }
        if !glob_spec.exclude.is_empty() && exclude_set.is_match(&norm_rel) {
            continue;
        }

        let meta = std::fs::metadata(&host_path).map_err(|err| {
            SpecError::io(format!("reading metadata for '{}'", host_path.display()), err)
        })?;
        let dest_rel = if glob_spec.preserve_structure {
            norm_rel.as_str()
        } else {
            norm_rel.rsplit('/').next().unwrap_or(&norm_rel)
        };
        let dest_path = join_win_dest(&glob_spec.dest_dir, dest_rel);
        let timestamp = resolve_file_timestamp(&host_path, source_date_epoch);

        matched.push(ResolvedFile {
            host_path,
            normalized_rel_path: norm_rel,
            dest_path,
            size: meta.len(),
            timestamp,
            overwrite: glob_spec.overwrite,
            reserve: glob_spec.reserve,
            no_compress: glob_spec.no_compress,
        });
    }

    // Strict lexicographical sort by normalized relative path for reproducible builds.
    matched.sort_by(|a, b| a.normalized_rel_path.cmp(&b.normalized_rel_path));

    // Reject duplicate destination paths (e.g. `preserveStructure: false` flattening `a/x.dll` and `b/x.dll`).
    let mut seen_dests: HashMap<String, String> = HashMap::with_capacity(matched.len());
    for rf in &matched {
        let key = rf.dest_path.to_ascii_lowercase();
        if let Some(prev) = seen_dests.insert(key, rf.normalized_rel_path.clone()) {
            return Err(SpecError::validation(
                field_path,
                format!(
                    "glob files '{}' and '{}' collide at destination '{}'",
                    prev, rf.normalized_rel_path, rf.dest_path
                ),
            ));
        }
    }

    if matched.is_empty() && glob_spec.fail_if_empty {
        return Err(SpecError::validation(
            field_path,
            format!(
                "glob under '{}' matched zero files (set failIfEmpty: false to allow empty matches)",
                root.display()
            ),
        ));
    }

    Ok(matched)
}

fn build_glob_set(patterns: &[String], field_path: &str) -> Result<GlobSet, SpecError> {
    let mut builder = GlobSetBuilder::new();
    for (idx, pat) in patterns.iter().enumerate() {
        let mut normalized = pat.replace('\\', "/");
        while let Some(stripped) = normalized.strip_prefix("./") {
            normalized = stripped.to_string();
        }
        let glob = Glob::new(&normalized).map_err(|source| SpecError::InvalidGlob {
            path: format!("{field_path}[{idx}]"),
            pattern: pat.clone(),
            source,
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|source| SpecError::InvalidGlob {
        path: field_path.to_string(),
        pattern: patterns.join(", "),
        source,
    })
}
