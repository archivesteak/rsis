//! Structural and semantic validation for [`InstallerIr`].

use std::collections::HashSet;

use crate::format::header::NSIS_MAX_INST_TYPES;
use crate::format::opcode::CS_II_MAX;
use crate::format::section::{SF_SECGRP, SF_SECGRPEND};

use crate::ir::config::TargetArch;
use crate::ir::error::IrError;
use crate::ir::instruction::{
    CallTarget, DatablockRef, FunctionRef, InstTypeSetMode, IntCmpWidth, IntFmtMode, IrInstruction,
    IrStmt, JumpTarget, PushPopOp, RegBinaryData, RegWriteValue, SectionRef, SectionSetMode,
};
use crate::ir::program::{InstallerIr, ProgramIr};
use crate::ir::resource::LicenseData;
use crate::ir::variable::{BuiltinVar, VarRef, MAX_USER_VARS};

impl InstallerIr {
    /// Validate this IR for structural and semantic correctness, returning the first error found.
    ///
    /// Checks:
    /// - Target architecture / Unicode compatibility (`X64` requires Unicode), compression limits, non-empty `out_file`
    /// - Language catalog compatibility with ANSI mode (when `unicode = false`)
    /// - PE version info & manifest specs, and `LicenseData::LangString` references
    /// - Variable table uniqueness, built-in collision checks, and `MAX_CODED` limit
    /// - All variable, label, function, section, datablock, and `CtlColors` references in both
    ///   `install` and `uninstall` programs
    /// - Balanced `SF_SECGRP` / `SF_SECGRPEND` section group nesting and `<= 32` install types
    /// - Unicode-only opcodes (`EW_FPUTWS` / `EW_FGETWS`), 64-bit integer opcodes, shortcut icon index bounds,
    ///   and `WriteUninstaller` placement / presence of `uninstall` program
    pub fn validate(&self) -> Result<(), IrError> {
        let mut errors = self.validate_all();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.remove(0))
        }
    }

    /// Run all validation passes and collect every [`IrError`] discovered.
    pub fn validate_all(&self) -> Vec<IrError> {
        let mut errors = Vec::new();
        self.validate_config(&mut errors);
        self.validate_resources(&mut errors);
        self.validate_variables(&mut errors);
        self.validate_plugins(&mut errors);
        self.validate_program(&self.install, false, &mut errors);
        if let Some(ref uninst) = self.uninstall {
            self.validate_program(uninst, true, &mut errors);
        }
        errors
    }

    fn validate_config(&self, errors: &mut Vec<IrError>) {
        if self.config.out_file.as_os_str().is_empty() {
            errors.push(IrError::EmptyOutFile);
        }
        if self.config.target_arch == TargetArch::X64 && !self.config.unicode {
            errors.push(IrError::AnsiNotSupportedOnArch);
        }
        if self.config.compress_level > 9 {
            errors.push(IrError::InvalidCompressionLevel(self.config.compress_level));
        }
        if self.config.dict_size_mb == 0 {
            errors.push(IrError::InvalidDictSize(self.config.dict_size_mb));
        }
        if !self.config.unicode {
            if let Err(err) = self.languages.validate_for_ansi() {
                errors.push(IrError::InvalidLanguageCatalog(err));
            }
        }
        if let Some(ref dir_var) = self.config.dir_var {
            self.check_var(dir_var, "config.dir_var", errors);
        }
    }

    fn validate_resources(&self, errors: &mut Vec<IrError>) {
        if let Some(ref license) = self.resources.license_data {
            self.check_license_data(license, errors);
        }
        if let Some(ref vi) = self.resources.version_info {
            if let Err(err) = vi.to_builder() {
                errors.push(IrError::InvalidPeSpec(err));
            }
        }
        if let Err(err) = self.resources.manifest.to_builder() {
            errors.push(IrError::InvalidPeSpec(err));
        }
    }

    fn validate_variables(&self, errors: &mut Vec<IrError>) {
        if self.variables.user_vars.len() > MAX_USER_VARS {
            errors.push(IrError::InvalidVariableDecl {
                name: "<variable table>".into(),
                reason: format!(
                    "declared {} user variables, exceeding maximum ({MAX_USER_VARS})",
                    self.variables.user_vars.len()
                ),
            });
        }

        let mut seen = HashSet::new();
        for decl in &self.variables.user_vars {
            if decl.name.is_empty() {
                errors.push(IrError::InvalidVariableDecl {
                    name: decl.name.clone(),
                    reason: "variable name cannot be empty".into(),
                });
                continue;
            }
            if BuiltinVar::from_name(&decl.name).is_some() {
                errors.push(IrError::InvalidVariableDecl {
                    name: decl.name.clone(),
                    reason: "name collides with a built-in NSIS variable".into(),
                });
            }
            let lower = decl.name.to_ascii_lowercase();
            if !seen.insert(lower) {
                errors.push(IrError::InvalidVariableDecl {
                    name: decl.name.clone(),
                    reason: "duplicate user variable declaration".into(),
                });
            }
        }
    }

    fn validate_plugins(&self, errors: &mut Vec<IrError>) {
        for plugin in &self.plugins {
            if let Some(asset_ref) = plugin.datablock_asset {
                let ctx = format!("plugin '{}'", plugin.name);
                self.check_datablock_ref(asset_ref, &ctx, errors);
            }
        }
    }

    fn validate_program(
        &self,
        program: &ProgramIr,
        is_uninstall: bool,
        errors: &mut Vec<IrError>,
    ) {
        let prog_name = if is_uninstall { "uninstall" } else { "install" };

        if program.inst_types.len() > NSIS_MAX_INST_TYPES {
            errors.push(IrError::TooManyInstTypes {
                program: prog_name.into(),
                count: program.inst_types.len(),
                max: NSIS_MAX_INST_TYPES,
            });
        }

        // Validate section group nesting & symbolic section IDs
        let mut group_depth: usize = 0;
        let mut seen_section_ids = HashSet::new();
        for (idx, sec) in program.sections.iter().enumerate() {
            if let Some(ref id) = sec.id {
                let lower = id.to_ascii_lowercase();
                if !seen_section_ids.insert(lower) {
                    errors.push(IrError::DuplicateSectionId {
                        id: id.clone(),
                        program: prog_name.into(),
                    });
                }
            }

            let is_start = (sec.flags & SF_SECGRP) != 0;
            let is_end = (sec.flags & SF_SECGRPEND) != 0;
            if is_start && is_end {
                errors.push(IrError::InvalidSectionConfig {
                    program: prog_name.into(),
                    index: idx,
                    name: sec.name.clone(),
                    reason: "section cannot have both SF_SECGRP and SF_SECGRPEND flags".into(),
                });
            } else if is_start {
                group_depth += 1;
            } else if is_end {
                if group_depth == 0 {
                    errors.push(IrError::UnbalancedSectionGroup {
                        program: prog_name.into(),
                        reason: format!(
                            "unexpected SectionGroupEnd at section #{idx} without a matching SectionGroup"
                        ),
                    });
                } else {
                    group_depth -= 1;
                }
            }
        }
        if group_depth > 0 {
            errors.push(IrError::UnbalancedSectionGroup {
                program: prog_name.into(),
                reason: format!("{group_depth} unclosed SectionGroup(s) at end of {prog_name}"),
            });
        }

        // Validate pages
        for (idx, page) in program.pages.iter().enumerate() {
            let ctx = format!("{prog_name} page #{idx} ({:?})", page.kind);
            if let Some(ref f) = page.pre_func {
                self.check_function(program, f, &format!("{ctx} pre_func"), errors);
            }
            if let Some(ref f) = page.show_func {
                self.check_function(program, f, &format!("{ctx} show_func"), errors);
            }
            if let Some(ref f) = page.leave_func {
                self.check_function(program, f, &format!("{ctx} leave_func"), errors);
            }
            if let Some(ref v) = page.dir_verify_var {
                self.check_var(v, &format!("{ctx} dir_verify_var"), errors);
            }
            if let Some(ref license) = page.license_data {
                self.check_license_data(license, errors);
            }
        }

        // Collect program-wide global labels (names starting with `.`)
        let mut global_labels = HashSet::new();
        for (idx, sec) in program.sections.iter().enumerate() {
            let ctx = format!("{prog_name} section #{idx} ('{}')", sec.name);
            collect_global_labels(&sec.body, &ctx, &mut global_labels, errors);
        }
        for (fn_name, func) in &program.functions {
            let ctx = format!("{prog_name} function '{fn_name}'");
            collect_global_labels(&func.body, &ctx, &mut global_labels, errors);
        }

        // Validate every section body
        for (idx, sec) in program.sections.iter().enumerate() {
            let ctx = format!("{prog_name} section #{idx} ('{}')", sec.name);
            self.validate_body(
                program,
                &sec.body,
                is_uninstall,
                &global_labels,
                &ctx,
                errors,
            );
        }

        // Validate every function body
        for (fn_name, func) in &program.functions {
            let ctx = format!("{prog_name} function '{fn_name}'");
            self.validate_body(
                program,
                &func.body,
                is_uninstall,
                &global_labels,
                &ctx,
                errors,
            );
        }
    }

    fn validate_body(
        &self,
        program: &ProgramIr,
        body: &[IrStmt],
        is_uninstall: bool,
        global_labels: &HashSet<String>,
        ctx: &str,
        errors: &mut Vec<IrError>,
    ) {
        let mut local_labels = HashSet::new();
        for stmt in body {
            if let IrStmt::Label(label) = stmt {
                if !label.starts_with('.') {
                    let lower = label.to_ascii_lowercase();
                    if !local_labels.insert(lower) {
                        errors.push(IrError::DuplicateLabel {
                            label: label.clone(),
                            context: ctx.to_string(),
                        });
                    }
                }
            }
        }

        for stmt in body {
            let IrStmt::Instruction(inst) = stmt else {
                continue;
            };
            self.validate_instruction(
                program,
                inst,
                is_uninstall,
                &local_labels,
                global_labels,
                ctx,
                errors,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_instruction(
        &self,
        program: &ProgramIr,
        inst: &IrInstruction,
        is_uninstall: bool,
        local_labels: &HashSet<String>,
        global_labels: &HashSet<String>,
        ctx: &str,
        errors: &mut Vec<IrError>,
    ) {
        let opcode = inst.opcode();
        if opcode.is_unicode_only() && !self.config.unicode {
            errors.push(IrError::UnicodeOnlyOpcodeInAnsi {
                opcode: opcode.nsis_name(),
                context: ctx.to_string(),
            });
        }

        match inst {
            IrInstruction::InvalidOpcode
            | IrInstruction::Ret
            | IrInstruction::Nop
            | IrInstruction::Abort { .. }
            | IrInstruction::Quit
            | IrInstruction::DetailPrint { .. }
            | IrInstruction::Sleep { .. }
            | IrInstruction::BringToFront
            | IrInstruction::SetDetailsView { .. }
            | IrInstruction::SetFileAttributes { .. }
            | IrInstruction::CreateDir { .. }
            | IrInstruction::SetFlag { .. }
            | IrInstruction::Rename { .. }
            | IrInstruction::DeleteFile { .. }
            | IrInstruction::RmDir { .. }
            | IrInstruction::ShowWindow { .. }
            | IrInstruction::ShellExec { .. }
            | IrInstruction::RegisterDll { .. }
            | IrInstruction::CopyFiles { .. }
            | IrInstruction::Reboot
            | IrInstruction::WriteIni { .. }
            | IrInstruction::DelReg { .. }
            | IrInstruction::ReservedOpcode { .. }
            | IrInstruction::LockWindow { .. } => {}

            IrInstruction::Goto { target } => {
                self.check_jump(target, local_labels, global_labels, ctx, errors);
            }

            IrInstruction::Call { target } => match target {
                CallTarget::Function(func) => self.check_function(program, func, ctx, errors),
                CallTarget::Label(label) => {
                    self.check_label(label, local_labels, global_labels, ctx, errors);
                }
                CallTarget::Var(var) => self.check_var(var, ctx, errors),
            },

            IrInstruction::IfFileExists {
                if_exists,
                if_not_exists,
                ..
            } => {
                self.check_jump(if_exists, local_labels, global_labels, ctx, errors);
                self.check_jump(if_not_exists, local_labels, global_labels, ctx, errors);
            }

            IrInstruction::IfFlag {
                if_set, if_not_set, ..
            } => {
                self.check_jump(if_set, local_labels, global_labels, ctx, errors);
                self.check_jump(if_not_set, local_labels, global_labels, ctx, errors);
            }

            IrInstruction::GetFlag { output, .. }
            | IrInstruction::GetFullPathName { output, .. }
            | IrInstruction::SearchPath { output, .. }
            | IrInstruction::GetTempFileName { output, .. }
            | IrInstruction::StrLen { output, .. }
            | IrInstruction::ReadEnvStr { output, .. }
            | IrInstruction::IntOp { output, .. }
            | IrInstruction::FindWindow { output, .. }
            | IrInstruction::GetDlgItem { output, .. }
            | IrInstruction::CreateFont { output, .. }
            | IrInstruction::ReadIniStr { output, .. }
            | IrInstruction::ReadRegStr { output, .. }
            | IrInstruction::RegEnum { output, .. }
            | IrInstruction::GetOsInfo { output, .. } => {
                self.check_var(output, ctx, errors);
            }

            IrInstruction::ExtractFile { asset, .. } => {
                self.check_datablock_ref(*asset, ctx, errors);
            }

            IrInstruction::MessageBox {
                on_return1,
                on_return2,
                ..
            } => {
                if let Some((_, target)) = on_return1 {
                    self.check_jump(target, local_labels, global_labels, ctx, errors);
                }
                if let Some((_, target)) = on_return2 {
                    self.check_jump(target, local_labels, global_labels, ctx, errors);
                }
            }

            IrInstruction::AssignVar { target, .. } => {
                self.check_var(target, ctx, errors);
            }

            IrInstruction::StrCmp {
                if_equal,
                if_not_equal,
                ..
            } => {
                self.check_jump(if_equal, local_labels, global_labels, ctx, errors);
                self.check_jump(if_not_equal, local_labels, global_labels, ctx, errors);
            }

            IrInstruction::IntCmp {
                if_equal,
                if_less,
                if_greater,
                width,
                ..
            } => {
                if *width == IntCmpWidth::Bits64 && !self.config.target_arch.is_64bit() {
                    errors.push(IrError::Require64BitTarget {
                        context: ctx.to_string(),
                    });
                }
                self.check_jump(if_equal, local_labels, global_labels, ctx, errors);
                self.check_jump(if_less, local_labels, global_labels, ctx, errors);
                self.check_jump(if_greater, local_labels, global_labels, ctx, errors);
            }

            IrInstruction::IntFmt { output, mode, .. } => {
                if *mode == IntFmtMode::Int64 && !self.config.target_arch.is_64bit() {
                    errors.push(IrError::Require64BitTarget {
                        context: ctx.to_string(),
                    });
                }
                self.check_var(output, ctx, errors);
            }

            IrInstruction::PushPop(op) => match op {
                PushPopOp::Push(_) | PushPopOp::ExchStack(_) => {}
                PushPopOp::Pop(var) | PushPopOp::ExchVar(var) => self.check_var(var, ctx, errors),
            },

            IrInstruction::SendMessage { output, .. }
            | IrInstruction::LoadAndSetImage { output, .. } => {
                if let Some(var) = output {
                    self.check_var(var, ctx, errors);
                }
            }

            IrInstruction::IsWindow {
                if_window,
                if_not_window,
                ..
            } => {
                self.check_jump(if_window, local_labels, global_labels, ctx, errors);
                self.check_jump(if_not_window, local_labels, global_labels, ctx, errors);
            }

            IrInstruction::SetCtlColors { colors_index, .. } => {
                if *colors_index >= program.ctl_colors.len() {
                    errors.push(IrError::InvalidCtlColors {
                        index: *colors_index,
                        len: program.ctl_colors.len(),
                        context: ctx.to_string(),
                    });
                }
            }

            IrInstruction::Execute {
                exit_code_output, ..
            } => {
                if let Some(var) = exit_code_output {
                    self.check_var(var, ctx, errors);
                }
            }

            IrInstruction::GetFileTime {
                high_output,
                low_output,
                ..
            }
            | IrInstruction::GetDllVersion {
                high_output,
                low_output,
                ..
            } => {
                self.check_var(high_output, ctx, errors);
                self.check_var(low_output, ctx, errors);
            }

            IrInstruction::CreateShortcut { icon_index, .. } => {
                if (*icon_index as u32) > CS_II_MAX {
                    errors.push(IrError::InvalidShortcutIconIndex {
                        index: *icon_index,
                        max: CS_II_MAX,
                        context: ctx.to_string(),
                    });
                }
            }

            IrInstruction::WriteReg { value, .. } => match value {
                RegWriteValue::Binary(RegBinaryData::Asset(asset_ref))
                | RegWriteValue::MultiStr(RegBinaryData::Asset(asset_ref))
                | RegWriteValue::None(RegBinaryData::Asset(asset_ref)) => {
                    self.check_datablock_ref(*asset_ref, ctx, errors);
                }
                RegWriteValue::Str(_)
                | RegWriteValue::ExpandStr(_)
                | RegWriteValue::Dword(_)
                | RegWriteValue::Binary(RegBinaryData::Inline(_))
                | RegWriteValue::MultiStr(RegBinaryData::Inline(_))
                | RegWriteValue::None(RegBinaryData::Inline(_)) => {}
            },

            IrInstruction::FileClose { handle }
            | IrInstruction::FileWrite { handle, .. }
            | IrInstruction::FileWriteUtf16Le { handle, .. }
            | IrInstruction::FindClose { handle } => {
                self.check_var(handle, ctx, errors);
            }

            IrInstruction::FileOpen { handle_output, .. } => {
                self.check_var(handle_output, ctx, errors);
            }

            IrInstruction::FileRead { handle, output, .. }
            | IrInstruction::FileReadUtf16Le { handle, output, .. } => {
                self.check_var(handle, ctx, errors);
                self.check_var(output, ctx, errors);
            }

            IrInstruction::FileSeek {
                handle,
                position_output,
                ..
            } => {
                self.check_var(handle, ctx, errors);
                if let Some(var) = position_output {
                    self.check_var(var, ctx, errors);
                }
            }

            IrInstruction::FindNext {
                handle,
                filename_output,
            } => {
                self.check_var(handle, ctx, errors);
                self.check_var(filename_output, ctx, errors);
            }

            IrInstruction::FindFirst {
                handle_output,
                filename_output,
                ..
            } => {
                self.check_var(handle_output, ctx, errors);
                self.check_var(filename_output, ctx, errors);
            }

            IrInstruction::WriteUninstaller { .. } => {
                if is_uninstall {
                    errors.push(IrError::WriteUninstallerInUninstaller {
                        context: ctx.to_string(),
                    });
                } else if self.uninstall.is_none() {
                    errors.push(IrError::MissingUninstallerProgram {
                        context: ctx.to_string(),
                    });
                }
            }

            IrInstruction::SectionSet { section, mode } => {
                self.check_section(program, section, ctx, errors);
                match mode {
                    SectionSetMode::GetText(v)
                    | SectionSetMode::GetFlags(v)
                    | SectionSetMode::GetInstTypes(v)
                    | SectionSetMode::GetSize(v) => self.check_var(v, ctx, errors),
                    SectionSetMode::SetText(_)
                    | SectionSetMode::SetFlags(_)
                    | SectionSetMode::SetInstTypes(_)
                    | SectionSetMode::SetSize(_) => {}
                }
            }

            IrInstruction::InstTypeSet { mode } => match mode {
                InstTypeSetMode::GetText { output, .. }
                | InstTypeSetMode::GetCurrent { output } => self.check_var(output, ctx, errors),
                InstTypeSetMode::SetText { .. } | InstTypeSetMode::SetCurrent { .. } => {}
            },

            IrInstruction::GetLabelAddr { output, target } => {
                self.check_var(output, ctx, errors);
                self.check_jump(target, local_labels, global_labels, ctx, errors);
            }

            IrInstruction::GetFunctionAddr { output, function } => {
                self.check_var(output, ctx, errors);
                self.check_function(program, function, ctx, errors);
            }
        }
    }

    fn check_var(&self, var: &VarRef, ctx: &str, errors: &mut Vec<IrError>) {
        if self.variables.resolve(var).is_none() {
            errors.push(IrError::InvalidVariable {
                name: var.to_nsis_token(),
                context: ctx.to_string(),
            });
        }
    }

    fn check_jump(
        &self,
        target: &JumpTarget,
        local_labels: &HashSet<String>,
        global_labels: &HashSet<String>,
        ctx: &str,
        errors: &mut Vec<IrError>,
    ) {
        match target {
            JumpTarget::Next | JumpTarget::Relative(_) | JumpTarget::Return | JumpTarget::Nop => {}
            JumpTarget::Label(label) => {
                self.check_label(label, local_labels, global_labels, ctx, errors);
            }
            JumpTarget::Var(var) => self.check_var(var, ctx, errors),
        }
    }

    fn check_label(
        &self,
        label: &str,
        local_labels: &HashSet<String>,
        global_labels: &HashSet<String>,
        ctx: &str,
        errors: &mut Vec<IrError>,
    ) {
        let lower = label.to_ascii_lowercase();
        let found = if label.starts_with('.') {
            global_labels.contains(&lower)
        } else {
            local_labels.contains(&lower)
        };
        if !found {
            errors.push(IrError::InvalidLabel {
                label: label.to_string(),
                context: ctx.to_string(),
            });
        }
    }

    fn check_function(
        &self,
        program: &ProgramIr,
        func: &FunctionRef,
        ctx: &str,
        errors: &mut Vec<IrError>,
    ) {
        if program.get_function(func.as_str()).is_none() {
            errors.push(IrError::InvalidFunction {
                function: func.as_str().to_string(),
                context: ctx.to_string(),
            });
        }
    }

    fn check_section(
        &self,
        program: &ProgramIr,
        section: &SectionRef,
        ctx: &str,
        errors: &mut Vec<IrError>,
    ) {
        match section {
            SectionRef::Index(idx) => {
                if *idx >= program.sections.len() {
                    errors.push(IrError::InvalidSection {
                        section: section.to_string(),
                        context: ctx.to_string(),
                    });
                }
            }
            SectionRef::Named(id) => {
                if program.section_index_by_id(id).is_none() {
                    errors.push(IrError::InvalidSection {
                        section: id.clone(),
                        context: ctx.to_string(),
                    });
                }
            }
            SectionRef::Dynamic(_) => {}
        }
    }

    fn check_datablock_ref(&self, asset_ref: DatablockRef, ctx: &str, errors: &mut Vec<IrError>) {
        if asset_ref.0 >= self.datablock.len() {
            errors.push(IrError::InvalidDatablockAsset {
                index: asset_ref.0,
                len: self.datablock.len(),
                context: ctx.to_string(),
            });
        }
    }

    fn check_license_data(&self, license: &LicenseData, errors: &mut Vec<IrError>) {
        if let LicenseData::LangString(name) = license {
            if self.languages.get_lang_string(name).is_none() {
                errors.push(IrError::InvalidLicenseLangString { name: name.clone() });
            }
        }
    }
}

fn collect_global_labels(
    body: &[IrStmt],
    ctx: &str,
    global_labels: &mut HashSet<String>,
    errors: &mut Vec<IrError>,
) {
    for stmt in body {
        if let IrStmt::Label(label) = stmt {
            if label.starts_with('.') {
                let lower = label.to_ascii_lowercase();
                if !global_labels.insert(lower) {
                    errors.push(IrError::DuplicateLabel {
                        label: label.clone(),
                        context: ctx.to_string(),
                    });
                }
            }
        }
    }
}
