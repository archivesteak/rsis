//! Include resolution, safe-mode read-root confinement, bounded file reads, and `/fileexists`.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::ascii_ci::wildcard_match_ci;
use crate::error::{NsiError, Result, SourceSpan};

use super::text_ops::{match_files_in_path, normalize_slashes, resolve_path_ci_fallback};
use super::{PreprocState, DEFAULT_SAFE_MODE_MAX_READ_BYTES};

pub(crate) enum CheckedReadError {
    NotFound,
    Io(NsiError),
    Policy(NsiError),
}

impl PreprocState {
    /// Resolve a path against the virtual working directory `self.cwd`.
    pub fn resolve_path(&self, raw: &str) -> PathBuf {
        let normalized = normalize_slashes(raw);
        let p = Path::new(&normalized);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.cwd.join(p)
        }
    }

    /// Configure opt-in safe-mode execution, allowed read roots, and file-size caps.
    pub(crate) fn configure_safety(
        &mut self,
        safe_mode: bool,
        explicit_roots: &[PathBuf],
        max_read_file_bytes: Option<u64>,
        allow_host_env: Option<bool>,
        extra_default_roots: &[PathBuf],
    ) {
        self.safe_mode = safe_mode;
        self.allow_host_env = allow_host_env.unwrap_or(!safe_mode);
        self.max_read_file_bytes = max_read_file_bytes;
        let mut roots = Vec::new();
        if !explicit_roots.is_empty() {
            for r in explicit_roots {
                roots.push(self.canonicalize_or_normalize(r));
            }
        } else if safe_mode {
            roots.push(self.canonicalize_or_normalize(&self.cwd));
            for r in &self.include_dirs {
                let canon = self.canonicalize_or_normalize(r);
                if !roots.contains(&canon) {
                    roots.push(canon);
                }
            }
            if let Some(ref d) = self.nsis_dir {
                let canon = self.canonicalize_or_normalize(d);
                if !roots.contains(&canon) {
                    roots.push(canon);
                }
            }
            for r in extra_default_roots {
                let canon = self.canonicalize_or_normalize(r);
                if !roots.contains(&canon) {
                    roots.push(canon);
                }
            }
        }
        self.allowed_read_roots = roots;
    }

    /// Canonicalize `path` if it exists; otherwise absolutize against `self.cwd`, normalize `.`
    /// and `..` components (resolving symlinks on existing ancestors before popping `..`), and
    /// canonicalize the deepest existing ancestor so prefix checks match canonical roots.
    pub(crate) fn canonicalize_or_normalize(&self, path: &Path) -> PathBuf {
        if let Ok(canon) = fs::canonicalize(path) {
            return canon;
        }
        use std::path::Component;
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.cwd.join(path)
        };
        let mut norm = PathBuf::new();
        for comp in abs.components() {
            match comp {
                Component::Prefix(p) => norm.push(p.as_os_str()),
                Component::RootDir => norm.push(Component::RootDir.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    if let Ok(c) = fs::canonicalize(&norm) {
                        norm = c;
                    }
                    norm.pop();
                }
                Component::Normal(s) => norm.push(s),
            }
        }
        // Canonicalize deepest existing ancestor so Windows `\\?\` prefixes and symlinks match.
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut probe = norm.as_path();
        loop {
            if let Ok(mut canon_anc) = fs::canonicalize(probe) {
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

    pub(crate) fn ensure_unsafe_allowed(&self, span: &SourceSpan, directive: &str) -> Result<()> {
        if self.safe_mode {
            return Err(NsiError::preproc(
                span.clone(),
                format!("{directive} is disabled in safe mode"),
            ));
        }
        Ok(())
    }

    pub(crate) fn read_size_limit(&self) -> Option<u64> {
        self.max_read_file_bytes
            .or_else(|| self.safe_mode.then_some(DEFAULT_SAFE_MODE_MAX_READ_BYTES))
    }

    pub(crate) fn is_read_restricted(&self) -> bool {
        self.safe_mode || !self.allowed_read_roots.is_empty()
    }

    pub(crate) fn is_canonical_path_allowed(&self, canon: &Path) -> bool {
        if !self.is_read_restricted() {
            return true;
        }
        self.allowed_read_roots
            .iter()
            .any(|root| canon.starts_with(root))
    }

    pub(crate) fn check_read_path_allowed(
        &self,
        path: &Path,
        span: &SourceSpan,
        directive: &str,
    ) -> Result<PathBuf> {
        let canon = self.canonicalize_or_normalize(path);
        if self.is_read_restricted() && !self.is_canonical_path_allowed(&canon) {
            return Err(NsiError::preproc(
                span.clone(),
                format!(
                    "{directive}: access to '{}' is outside allowed read roots",
                    path.display()
                ),
            ));
        }
        Ok(canon)
    }

    /// Read a file while enforcing `allowed_read_roots` and `max_read_file_bytes` (including a
    /// streaming `.take(limit + 1)` guard against growing/special files).
    pub(crate) fn read_file_checked(
        &self,
        path: &Path,
        span: &SourceSpan,
        directive: &str,
    ) -> std::result::Result<Vec<u8>, CheckedReadError> {
        if self.is_read_restricted() {
            let norm = self.canonicalize_or_normalize(path);
            if !self.is_canonical_path_allowed(&norm) {
                return Err(CheckedReadError::Policy(NsiError::preproc(
                    span.clone(),
                    format!(
                        "{directive}: access to '{}' is outside allowed read roots",
                        path.display()
                    ),
                )));
            }
        }
        let canon = match fs::canonicalize(path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(CheckedReadError::NotFound);
            }
            Err(source) => {
                return Err(CheckedReadError::Io(NsiError::Io {
                    path: path.to_path_buf(),
                    source,
                }));
            }
        };
        if self.is_read_restricted() && !self.is_canonical_path_allowed(&canon) {
            return Err(CheckedReadError::Policy(NsiError::preproc(
                span.clone(),
                format!(
                    "{directive}: access to '{}' is outside allowed read roots",
                    path.display()
                ),
            )));
        }
        let mut file = fs::File::open(&canon).map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                CheckedReadError::NotFound
            } else {
                CheckedReadError::Io(NsiError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            }
        })?;
        if let Some(limit) = self.read_size_limit() {
            if let Ok(meta) = file.metadata() {
                if meta.len() > limit {
                    return Err(CheckedReadError::Policy(NsiError::preproc(
                        span.clone(),
                        format!(
                            "{directive}: file '{}' ({} bytes) exceeds maximum allowed read size ({limit} bytes)",
                            path.display(),
                            meta.len()
                        ),
                    )));
                }
            }
            let mut buf = Vec::new();
            file.take(limit.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|source| {
                    CheckedReadError::Io(NsiError::Io {
                        path: path.to_path_buf(),
                        source,
                    })
                })?;
            if buf.len() as u64 > limit {
                return Err(CheckedReadError::Policy(NsiError::preproc(
                    span.clone(),
                    format!(
                        "{directive}: file '{}' exceeds maximum allowed read size ({limit} bytes)",
                        path.display()
                    ),
                )));
            }
            Ok(buf)
        } else {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf).map_err(|source| {
                CheckedReadError::Io(NsiError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            })?;
            Ok(buf)
        }
    }

    /// Check `!if /fileexists pattern` against files and directories relative to `self.cwd`.
    pub fn check_file_exists(&self, pattern: &str) -> bool {
        let resolved = self.resolve_path(pattern);
        if !pattern.contains(['*', '?']) {
            let target = resolve_path_ci_fallback(&resolved);
            if self.is_read_restricted() {
                let Ok(canon) = fs::canonicalize(&target) else {
                    return false;
                };
                if !self.is_canonical_path_allowed(&canon) {
                    return false;
                }
                return canon.exists();
            }
            return target.exists();
        }
        let dir = resolved
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(self.cwd.as_path());
        let dir = resolve_path_ci_fallback(dir);
        if self.is_read_restricted() {
            let Ok(canon_dir) = fs::canonicalize(&dir) else {
                return false;
            };
            if !self.is_canonical_path_allowed(&canon_dir) {
                return false;
            }
        }
        let Some(spec) = resolved.file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        let Ok(entries) = fs::read_dir(&dir) else {
            return false;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if wildcard_match_ci(spec, name) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolve `!include` file path(s) in NSIS search order: virtual `cwd` -> `!addincludedir`
    /// directories (and `${NSISDIR}/Include`, added at init). Supports wildcards.
    pub fn resolve_include_files(&self, spec_raw: &str) -> Vec<PathBuf> {
        let dummy = SourceSpan::new("<include>", 0);
        self.resolve_include_files_checked(spec_raw, &dummy)
            .unwrap_or_default()
    }

    /// Resolve `!include` file path(s) while enforcing read-root policy BEFORE probing the
    /// filesystem (preventing pre-policy existence oracles in `safe_mode`).
    pub(crate) fn resolve_include_files_checked(
        &self,
        spec_raw: &str,
        span: &SourceSpan,
    ) -> Result<Vec<PathBuf>> {
        let normalized = normalize_slashes(spec_raw);
        let p = Path::new(&normalized);

        if p.is_absolute() {
            return self.match_include_candidate_checked(p, span);
        }

        let mut policy_err: Option<NsiError> = None;

        // 1. Search relative to virtual `cwd` (NSIS searches CWD first)
        match self.match_include_candidate_checked(&self.cwd.join(p), span) {
            Ok(matches) if !matches.is_empty() => return Ok(matches),
            Ok(_) => {}
            Err(err) => policy_err = Some(err),
        }

        // 2. Search `!addincludedir` directories (and `${NSISDIR}/Include` added at init)
        for inc_dir in &self.include_dirs {
            match self.match_include_candidate_checked(&inc_dir.join(p), span) {
                Ok(matches) if !matches.is_empty() => return Ok(matches),
                Ok(_) => {}
                Err(err) => {
                    if policy_err.is_none() {
                        policy_err = Some(err);
                    }
                }
            }
        }

        if let Some(err) = policy_err {
            return Err(err);
        }
        Ok(Vec::new())
    }

    fn match_include_candidate_checked(
        &self,
        candidate: &Path,
        span: &SourceSpan,
    ) -> Result<Vec<PathBuf>> {
        if self.is_read_restricted() {
            let s = candidate.to_string_lossy();
            let check_target = if s.contains(['*', '?']) {
                candidate.parent().unwrap_or(self.cwd.as_path())
            } else {
                candidate
            };
            self.check_read_path_allowed(check_target, span, "!include")?;
        }
        let matches = match_files_in_path(candidate);
        if self.is_read_restricted() {
            for m in &matches {
                self.check_read_path_allowed(m, span, "!include")?;
            }
        }
        Ok(matches)
    }
}
