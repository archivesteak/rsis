//! Localization commands (`LoadLanguageFile`, `LangString`, `LicenseLangString`).

use std::path::{Path, PathBuf};

use crate::lang::NlfFileSource;
use crate::error::{NsiError, Result, SourceSpan};
use crate::lexer::{decode_bytes_with_default, parse_int, CharsetSpec, LineParser};
use crate::preproc::{normalize_slashes, resolve_path_ci_fallback, CheckedReadError};

use super::NsiCompiler;

impl NsiCompiler {
    fn resolve_nlf_path(&self, raw_path: &str, span: &SourceSpan) -> Result<Option<PathBuf>> {
        let mut policy_err: Option<NsiError> = None;
        let mut try_candidate = |cand: PathBuf| -> Option<PathBuf> {
            if self.pp.is_read_restricted() {
                if let Err(err) = self
                    .pp
                    .check_read_path_allowed(&cand, span, "LoadLanguageFile")
                {
                    if policy_err.is_none() {
                        policy_err = Some(err);
                    }
                    return None;
                }
            }
            if cand.is_file() {
                Some(cand)
            } else {
                None
            }
        };

        let direct = resolve_path_ci_fallback(&self.pp.resolve_path(raw_path));
        if let Some(found) = try_candidate(direct) {
            return Ok(Some(found));
        }
        let normalized = normalize_slashes(raw_path);
        let rel = Path::new(&normalized);
        if rel.is_relative() {
            if let Some(ref nsis_dir) = self.pp.nsis_dir {
                let under_langs = resolve_path_ci_fallback(
                    &nsis_dir
                        .join("Contrib")
                        .join("Language files")
                        .join(rel),
                );
                if let Some(found) = try_candidate(under_langs) {
                    return Ok(Some(found));
                }
                let under_root = resolve_path_ci_fallback(&nsis_dir.join(rel));
                if let Some(found) = try_candidate(under_root) {
                    return Ok(Some(found));
                }
            }
        }
        if let Some(err) = policy_err {
            return Err(err);
        }
        Ok(None)
    }

    pub(super) fn handle_load_nlf(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let raw_path = line.get_str(1);
        let Some(path) = self.resolve_nlf_path(raw_path, span)? else {
            return Err(NsiError::FileNotFound {
                span: span.clone(),
                path: raw_path.to_string(),
            });
        };

        self.target_locked = true;
        let bytes = match self.pp.read_file_checked(&path, span, "LoadLanguageFile") {
            Ok(b) => b,
            Err(CheckedReadError::NotFound) => {
                return Err(NsiError::FileNotFound {
                    span: span.clone(),
                    path: raw_path.to_string(),
                });
            }
            Err(CheckedReadError::Io(err)) | Err(CheckedReadError::Policy(err)) => {
                return Err(err);
            }
        };
        let derived_name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(str::to_owned);
        let source = match derived_name {
            Some(name) => NlfFileSource::from_bytes_named(name, bytes),
            None => NlfFileSource::from_bytes(bytes),
        };
        let lang_id = self
            .ir
            .languages
            .add_source(&source)
            .map_err(|source| NsiError::Language {
                span: span.clone(),
                source,
            })?;

        if let Some(spec) = self.ir.languages.language(lang_id) {
            let name = spec
                .name
                .clone()
                .or_else(|| {
                    path.file_stem()
                        .and_then(|s| s.to_str())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| format!("{lang_id}"));
            let upper = name.to_ascii_uppercase();
            self.pp
                .defines
                .set(format!("LANG_{upper}"), lang_id.to_string());
            self.pp
                .defines
                .set(format!("LANG_{upper}_CP"), spec.codepage.to_string());
        }
        Ok(())
    }

    pub(super) fn handle_lang_string(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let name = line.get_str(1);
        let lang_id = self.parse_lang_id_param(line, 2, span)?;
        let text = line.get_str(3);
        if let Some(warn) = self.ir.languages.define_lang_string(name, lang_id, text) {
            self.pp
                .emit_warning(Some(6032), warn.to_string(), Some(span.clone()))?;
        }
        Ok(())
    }

    pub(super) fn handle_license_lang_string(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let name = line.get_str(1);
        let lang_id = self.parse_lang_id_param(line, 2, span)?;
        let file_arg = line.get_str(3);
        let path = resolve_path_ci_fallback(&self.pp.resolve_path(file_arg));

        let bytes = match self.pp.read_file_checked(&path, span, "LicenseLangString") {
            Ok(b) => b,
            Err(CheckedReadError::Policy(err)) => return Err(err),
            Err(_) => {
                return Err(NsiError::FileNotFound {
                    span: span.clone(),
                    path: file_arg.to_string(),
                });
            }
        };

        let cp_charset = self
            .ir
            .languages
            .language(if lang_id == 0 {
                self.ir.languages.last_used_lang()
            } else {
                lang_id
            })
            .map(|spec| {
                if spec.is_unicode_only() {
                    CharsetSpec::Auto
                } else {
                    CharsetSpec::CodePage(spec.codepage)
                }
            })
            .unwrap_or(CharsetSpec::Auto);

        let effective_charset = if CharsetSpec::detect_bom(&bytes).is_some() {
            CharsetSpec::Auto
        } else {
            cp_charset
        };

        let content =
            decode_bytes_with_default(&bytes, effective_charset, self.ir.config.unicode, span)?;
        if let Some(warn) = self
            .ir
            .languages
            .define_license_lang_string(name, lang_id, content)
        {
            self.pp
                .emit_warning(Some(6033), warn.to_string(), Some(span.clone()))?;
        }
        Ok(())
    }

    fn parse_lang_id_param(
        &mut self,
        line: &LineParser,
        idx: usize,
        span: &SourceSpan,
    ) -> Result<u16> {
        let raw = line.get_str(idx);
        match parse_int(raw) {
            Some(v) if (0..=u16::MAX as i32).contains(&v) => {
                let lid = v as u16;
                if lid == 0 {
                    Ok(self.ir.languages.last_used_lang())
                } else {
                    Ok(lid)
                }
            }
            _ => {
                let fallback = self.ir.languages.last_used_lang();
                self.pp.emit_warning(
                    Some(6020),
                    format!("\"{raw}\" is not a valid language id, using language id {fallback}"),
                    Some(span.clone()),
                )?;
                Ok(fallback)
            }
        }
    }
}
