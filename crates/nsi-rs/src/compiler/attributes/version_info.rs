//! PE `VS_VERSIONINFO` attribute handlers (`VIProductVersion`, `VIFileVersion`, `VIAddVersionKey`).

use pe_rs::DEFAULT_VERSION_CODEPAGE;
use rsis_core::common::DEFAULT_LANG_ID;

use crate::compiler::parse_helpers::{parse_lang_id, starts_with_ignore_ascii_case};
use crate::compiler::NsiCompiler;
use crate::error::{NsiError, Result, SourceSpan};
use crate::ir::{VersionInfoSpec, VersionKeyEntry};
use crate::lexer::LineParser;

impl NsiCompiler {
    pub(super) fn handle_vi_product_version(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        if self.vi_product_ver_set {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "VIProductVersion",
                "VIProductVersion already defined",
            ));
        }
        let ver = line.get_str(1).to_string();
        pe_rs::parse_version_quad(&ver).map_err(|source| NsiError::Pe {
            span: span.clone(),
            source,
        })?;
        self.vi_product_ver_set = true;
        let vi = self
            .ir
            .resources
            .version_info
            .get_or_insert_with(VersionInfoSpec::default);
        vi.product_version = Some(ver);
        Ok(())
    }

    pub(super) fn handle_vi_file_version(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        if self.vi_file_ver_set {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "VIFileVersion",
                "VIFileVersion already defined",
            ));
        }
        let ver = line.get_str(1).to_string();
        pe_rs::parse_version_quad(&ver).map_err(|source| NsiError::Pe {
            span: span.clone(),
            source,
        })?;
        self.vi_file_ver_set = true;
        let vi = self
            .ir
            .resources
            .version_info
            .get_or_insert_with(VersionInfoSpec::default);
        vi.file_version = Some(ver);
        Ok(())
    }

    pub(super) fn handle_vi_add_key(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut explicit_lang: Option<u16> = None;
        let tok1 = line.get_str(1);
        if starts_with_ignore_ascii_case(tok1, "/LANG=") {
            let lid = parse_lang_id(&tok1[6..]).ok_or_else(|| {
                NsiError::invalid_arg(
                    span.clone(),
                    "VIAddVersionKey",
                    format!("'{tok1}' is not a valid language code"),
                )
            })?;
            explicit_lang = Some(lid);
            idx = 2;
        }
        if idx + 2 != line.num_tokens() {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "VIAddVersionKey".into(),
                expected: "2..=3".into(),
                actual: line.num_tokens() - 1,
            });
        }

        let key = line.get_str(idx).to_string();
        let value = line.get_str(idx + 1).to_string();
        if key.is_empty() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "VIAddVersionKey",
                "empty name for version info key",
            ));
        }

        let lang_id = explicit_lang.unwrap_or_else(|| {
            self.ir
                .languages
                .language_ids()
                .next()
                .unwrap_or(DEFAULT_LANG_ID)
        });
        let codepage = DEFAULT_VERSION_CODEPAGE;

        let vi = self
            .ir
            .resources
            .version_info
            .get_or_insert_with(VersionInfoSpec::default);
        if vi
            .entries
            .iter()
            .any(|e| e.lang_id == lang_id && e.key.eq_ignore_ascii_case(&key))
        {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "VIAddVersionKey",
                format!("version key '{key}' for language {lang_id} already defined"),
            ));
        }
        vi.entries.push(VersionKeyEntry {
            lang_id,
            codepage,
            key,
            value,
        });
        Ok(())
    }
}
