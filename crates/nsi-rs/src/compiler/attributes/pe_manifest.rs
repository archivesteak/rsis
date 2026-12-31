//! PE resource, DLL characteristics, subsystem version, and Windows application manifest handlers.

use pe_rs::{DpiAware, ExecutionLevel, LongPathAware, SupportedOs};

use crate::compiler::parse_helpers::{
    parse_enum, parse_int_arg, parse_resource_lang_add, parse_resource_lang_remove,
    parse_resource_name_id, parse_resource_type_id,
};
use crate::compiler::NsiCompiler;
use crate::error::{NsiError, Result, SourceSpan};
use crate::ir::{
    AddResourceMode, ManifestCustomAppend, ResourcePatch, ResourcePatchData, SupportedOsSpec,
};
use crate::lexer::LineParser;

impl NsiCompiler {
    pub(super) fn handle_pe_dll_characteristics(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let add_raw = parse_int_arg(line, 1, span, "PEDllCharacteristics")?;
        let rem_raw = parse_int_arg(line, 2, span, "PEDllCharacteristics")?;
        let add = u16::try_from(add_raw).map_err(|_| {
            NsiError::invalid_arg(
                span.clone(),
                "PEDllCharacteristics",
                format!("add mask {add_raw} out of u16 range (0..=65535)"),
            )
        })?;
        let rem = u16::try_from(rem_raw).map_err(|_| {
            NsiError::invalid_arg(
                span.clone(),
                "PEDllCharacteristics",
                format!("remove mask {rem_raw} out of u16 range (0..=65535)"),
            )
        })?;
        self.ir.config.pe_dll_characteristics_add =
            (self.ir.config.pe_dll_characteristics_add & !rem) | add;
        self.ir.config.pe_dll_characteristics_remove =
            (self.ir.config.pe_dll_characteristics_remove & !add) | rem;
        Ok(())
    }

    pub(super) fn handle_pe_subsys_ver(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let raw = line.get_str(1);
        let (maj_s, min_s) = raw.split_once('.').ok_or_else(|| {
            NsiError::invalid_arg(
                span.clone(),
                "PESubsysVer",
                format!("expected 'major.minor', got '{raw}'"),
            )
        })?;
        let maj: u16 = maj_s.parse().map_err(|_| {
            NsiError::invalid_arg(
                span.clone(),
                "PESubsysVer",
                format!("invalid major '{maj_s}'"),
            )
        })?;
        let min: u16 = min_s.parse().map_err(|_| {
            NsiError::invalid_arg(
                span.clone(),
                "PESubsysVer",
                format!("invalid minor '{min_s}'"),
            )
        })?;
        self.ir.config.pe_subsys_version = Some((maj, min));
        Ok(())
    }

    pub(super) fn handle_req_exec_level(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let lvl = ExecutionLevel::parse(line.get_str(1)).map_err(|source| NsiError::Pe {
            span: span.clone(),
            source,
        })?;
        self.ir.resources.manifest.execution_level = lvl;
        Ok(())
    }

    pub(super) fn handle_manifest_append_custom(
        &mut self,
        line: &LineParser,
    ) -> Result<()> {
        self.ir
            .resources
            .manifest
            .custom_appends
            .push(ManifestCustomAppend {
                xpath: line.get_str(1).to_string(),
                xml: line.get_str(2).to_string(),
            });
        Ok(())
    }

    pub(super) fn handle_manifest_dpi_aware(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let val = DpiAware::parse(line.get_str(1)).map_err(|source| NsiError::Pe {
            span: span.clone(),
            source,
        })?;
        self.ir.resources.manifest.dpi_aware = val;
        Ok(())
    }

    pub(super) fn handle_manifest_lp_aware(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let val = LongPathAware::parse(line.get_str(1)).map_err(|source| NsiError::Pe {
            span: span.clone(),
            source,
        })?;
        self.ir.resources.manifest.long_path_aware = val;
        Ok(())
    }

    pub(super) fn handle_manifest_supported_os(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let first = line.get_str(1);
        if line.num_tokens() == 2 {
            if first.eq_ignore_ascii_case("none") {
                self.ir.resources.manifest.supported_os = SupportedOsSpec::None;
                return Ok(());
            }
            if first.eq_ignore_ascii_case("all") {
                self.ir.resources.manifest.supported_os = SupportedOsSpec::All;
                return Ok(());
            }
        }
        let mut list = Vec::new();
        for i in 1..line.num_tokens() {
            let os = SupportedOs::parse(line.get_str(i)).map_err(|source| NsiError::Pe {
                span: span.clone(),
                source,
            })?;
            list.push(os);
        }
        self.ir.resources.manifest.supported_os = SupportedOsSpec::Explicit(list);
        Ok(())
    }

    pub(super) fn handle_manifest_disable_window_filtering(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        self.ir.resources.manifest.disable_window_filtering = parse_enum(
            line,
            1,
            &[("notset", false), ("false", false), ("true", true)],
            span,
            "ManifestDisableWindowFiltering",
        )?;
        Ok(())
    }

    pub(super) fn handle_manifest_gdi_scaling(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        self.ir.resources.manifest.gdi_scaling = parse_enum(
            line,
            1,
            &[("notset", false), ("false", false), ("true", true)],
            span,
            "ManifestGdiScaling",
        )?;
        Ok(())
    }

    pub(super) fn handle_pe_add_resource(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let mut idx = 1usize;
        let tok1 = line.get_str(1);
        let mode = if tok1.eq_ignore_ascii_case("/OVERWRITE") {
            idx = 2;
            AddResourceMode::Overwrite
        } else if tok1.eq_ignore_ascii_case("/REPLACE") {
            idx = 2;
            AddResourceMode::ReplaceOnly
        } else if tok1.starts_with('/') {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PEAddResource",
                format!("unknown switch '{tok1}'"),
            ));
        } else {
            AddResourceMode::FailIfExists
        };

        let rem = line.num_tokens().saturating_sub(idx);
        if rem != 3 && rem != 4 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PEAddResource",
                "expected [/OVERWRITE|/REPLACE] file restype resname [reslang]",
            ));
        }

        let file_arg = line.get_str(idx);
        let file_path = self.resolve_required_file(file_arg, span)?;
        let res_type = parse_resource_type_id(line.get_str(idx + 1));
        let res_name = parse_resource_name_id(line.get_str(idx + 2));
        let lang_raw = if rem == 4 { line.get_str(idx + 3) } else { "" };
        let lang_id = parse_resource_lang_add(lang_raw, span)?;

        self.compressor_set = true;
        self.target_locked = true;
        self.ir.resources.resource_patches.push(ResourcePatch::Add {
            res_type,
            res_name,
            lang_id,
            data: ResourcePatchData::File(file_path),
            mode,
        });
        Ok(())
    }

    pub(super) fn handle_pe_remove_resource(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let mut idx = 1usize;
        let mut no_errors = false;
        if line.get_str(1).eq_ignore_ascii_case("/NOERRORS") {
            no_errors = true;
            idx = 2;
        } else if line.get_str(1).starts_with('/') {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PERemoveResource",
                format!("unknown switch '{}'", line.get_str(1)),
            ));
        }
        if idx + 3 != line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PERemoveResource",
                "expected [/NOERRORS] restype resname reslang|ALL",
            ));
        }
        let res_type = parse_resource_type_id(line.get_str(idx));
        let res_name = parse_resource_name_id(line.get_str(idx + 1));
        let lang_id = parse_resource_lang_remove(line.get_str(idx + 2), span)?;

        self.compressor_set = true;
        self.target_locked = true;
        self.ir
            .resources
            .resource_patches
            .push(ResourcePatch::Remove {
                res_type,
                res_name,
                lang_id,
                no_errors,
            });
        Ok(())
    }
}
