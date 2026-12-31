//! Structural and semantic validation for [`InstallerIr`].

use std::collections::HashSet;

use rsis_core::common::{CallbackKind, CS_II_MAX, NSIS_MAX_INST_TYPES, SF_SECGRP, SF_SECGRPEND};
use rsis_core::compress::CompressionMethod;

use crate::error::SourceSpan;
use crate::ir::error::IrError;
use crate::ir::instruction::{
    CallTarget, DatablockRef, FunctionRef, InstTypeSetMode, IrInstruction, IrStmt, JumpTarget,
    PushPopOp, RegBinaryData, RegWriteValue, SectionRef, SectionSetMode,
};
use crate::ir::program::{callback_name, detect_callback_kind, InstallerIr, ProgramIr};
use crate::ir::resource::LicenseData;
use crate::ir::spans::IrBlockKey;
use crate::ir::variable::{validate_user_var_name, BuiltinVar, VarRef, MAX_USER_VARS};

fn push_spanned(errors: &mut Vec<IrError>, err: IrError, span: Option<&SourceSpan>) {
    match span {
        Some(s) => errors.push(err.with_span(s.clone())),
        None => errors.push(err),
    }
}

fn attach_span_from(errors: &mut [IrError], start_idx: usize, span: Option<&SourceSpan>) {
    let Some(s) = span else {
        return;
    };
    for slot in &mut errors[start_idx..] {
        let taken = std::mem::replace(slot, IrError::EmptyOutFile);
        *slot = taken.with_span(s.clone());
    }
}

impl InstallerIr {
    /// Validate this IR for structural and semantic correctness, returning the first error found.
    ///
    /// Checks:
    /// - Target architecture / Unicode compatibility (`X64` / `Arm64` require Unicode), compression limits, non-empty `out_file`
    /// - Language catalog structural validity (`lang_id != 0`, acyclic `LangString`s) and ANSI compatibility (when `unicode = false`)
    /// - PE version info & manifest specs, and `LicenseData::LangString` references
    /// - Variable table uniqueness, built-in collision checks, and `MAX_CODED` limit
    /// - All variable (including writable file/find handles), label, relative jump/call bounds, function,
    ///   section, datablock, and `CtlColors` references in both `install` and `uninstall` programs
    /// - Balanced `SF_SECGRP` / `SF_SECGRPEND` section group nesting and `<= 32` install types
    /// - Unicode-only opcodes (`FileWriteUtf16Le` / `FileReadUtf16Le` when not word mode), shortcut icon
    ///   index bounds, and `WriteUninstaller` placement / presence of `uninstall` program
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
        self.validate_languages(&mut errors);
        self.validate_resources(&mut errors);
        self.validate_variables(&mut errors);
        self.validate_datablock(&mut errors);
        self.validate_plugins(&mut errors);
        self.validate_program(&self.install, false, &mut errors);
        if let Some(ref uninst) = self.uninstall {
            self.validate_program(uninst, true, &mut errors);
        }
        errors
    }

    fn validate_config(&self, errors: &mut Vec<IrError>) {
        if self.config.target_arch.is_64bit() && !self.config.unicode {
            push_spanned(
                errors,
                IrError::InvalidTargetConfig(format!(
                    "{:?} targets require Unicode mode (`config.unicode = true`)",
                    self.config.target_arch
                )),
                self.spans.config_target.as_ref(),
            );
        }
        if self.config.out_file.as_os_str().is_empty() {
            push_spanned(
                errors,
                IrError::EmptyOutFile,
                self.spans.config_out_file.as_ref(),
            );
        }
        let max_level = match self.config.compression {
            CompressionMethod::Zstd => 22,
            CompressionMethod::Lzma => 9,
            CompressionMethod::None => 22,
        };
        if self.config.compress_level > max_level {
            push_spanned(
                errors,
                IrError::InvalidCompressionLevel(self.config.compress_level),
                self.spans.config_compress_level.as_ref(),
            );
        }
        let max_dict_mb = if self.config.target_arch.is_64bit() {
            256
        } else {
            128
        };
        if self.config.dict_size_mb == 0 || self.config.dict_size_mb > max_dict_mb {
            push_spanned(
                errors,
                IrError::InvalidDictSize(self.config.dict_size_mb),
                self.spans.config_dict_size.as_ref(),
            );
        }
        if let Some(0) = self.config.file_buf_size_mb {
            errors.push(IrError::InvalidFileBufSize(0));
        }
        if let Some(ref dir_var) = self.config.dir_var {
            let start = errors.len();
            self.check_writable_var(dir_var, "config.dir_var", errors);
            attach_span_from(errors, start, self.spans.config_dir_var.as_ref());
        }
    }

    fn validate_languages(&self, errors: &mut Vec<IrError>) {
        if let Err(err) = self.languages.validate_structural() {
            errors.push(IrError::InvalidLanguageCatalog(err));
        }
        if !self.config.unicode {
            for spec in self.languages.languages() {
                if spec.is_unicode_only() {
                    errors.push(IrError::InvalidTargetConfig(format!(
                        "Unicode-only language {} (codepage {}) requires Unicode mode (`config.unicode = true`)",
                        spec.lang_id, spec.codepage
                    )));
                }
            }
        }
    }

    fn validate_resources(&self, errors: &mut Vec<IrError>) {
        if let Some(ref license) = self.resources.license_data {
            let start = errors.len();
            self.check_license_data(license, errors);
            attach_span_from(errors, start, self.spans.license_data.as_ref());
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
            let var_span = self.spans.variable_span(&decl.name);
            if let Err(reason) = validate_user_var_name(&decl.name) {
                push_spanned(
                    errors,
                    IrError::InvalidVariableDecl {
                        name: decl.name.clone(),
                        reason: reason.into(),
                    },
                    var_span,
                );
                continue;
            }
            let lower = decl.name.to_ascii_lowercase();
            if !seen.insert(lower) {
                push_spanned(
                    errors,
                    IrError::InvalidVariableDecl {
                        name: decl.name.clone(),
                        reason: "duplicate user variable declaration".into(),
                    },
                    var_span,
                );
            }
        }
    }

    fn validate_datablock(&self, errors: &mut Vec<IrError>) {
        let max_level = match self.config.compression {
            CompressionMethod::Zstd => 22,
            CompressionMethod::Lzma => 9,
            CompressionMethod::None => 22,
        };
        for asset in &self.datablock {
            if let Some(level) = asset.compress_level {
                if level > max_level {
                    errors.push(IrError::InvalidCompressionLevel(level));
                }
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
                if !sec.body.is_empty() {
                    errors.push(IrError::InvalidSectionConfig {
                        program: prog_name.into(),
                        index: idx,
                        name: sec.name.clone(),
                        reason: "SectionGroup marker must have an empty body".into(),
                    });
                }
                group_depth += 1;
            } else if is_end {
                if !sec.body.is_empty() {
                    errors.push(IrError::InvalidSectionConfig {
                        program: prog_name.into(),
                        index: idx,
                        name: sec.name.clone(),
                        reason: "SectionGroupEnd marker must have an empty body".into(),
                    });
                }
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

        // Validate function map keys, case-insensitive uniqueness, and callback uniqueness
        let mut seen_fn_names = HashSet::new();
        let mut seen_callbacks: HashSet<CallbackKind> = HashSet::new();
        for (map_key, func) in &program.functions {
            if map_key.is_empty() || func.name.is_empty() {
                errors.push(IrError::InvalidFunction {
                    function: func.name.clone(),
                    context: format!("{prog_name} functions (empty function name)"),
                });
                continue;
            }
            if map_key != &func.name {
                errors.push(IrError::FunctionNameMismatch {
                    key: map_key.clone(),
                    name: func.name.clone(),
                    program: prog_name.into(),
                });
            }
            let lower = map_key.to_ascii_lowercase();
            if !seen_fn_names.insert(lower) {
                errors.push(IrError::DuplicateFunction {
                    function: map_key.clone(),
                    program: prog_name.into(),
                });
            }
            let detected_cb = detect_callback_kind(&func.name, is_uninstall);
            if let (Some(explicit), Some(detected)) = (func.callback, detected_cb) {
                if explicit != detected {
                    errors.push(IrError::InvalidFunction {
                        function: func.name.clone(),
                        context: format!(
                            "{prog_name} function '{}' declares callback {explicit:?} contradicting its name ({detected:?})",
                            func.name
                        ),
                    });
                }
            }
            if let Some(cb) = func.callback.or(detected_cb) {
                if !seen_callbacks.insert(cb) {
                    errors.push(IrError::DuplicateCallback {
                        callback: callback_name(cb, is_uninstall).to_string(),
                        program: prog_name.into(),
                    });
                }
            }
        }

        // Validate pages
        for (idx, page) in program.pages.iter().enumerate() {
            let start = errors.len();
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
                self.check_writable_var(v, &format!("{ctx} dir_verify_var"), errors);
            }
            if let Some(ref license) = page.license_data {
                self.check_license_data(license, errors);
            }
            attach_span_from(errors, start, self.spans.page_span(is_uninstall, idx));
        }

        // Collect program-wide global labels (names starting with `.`)
        let mut global_labels = HashSet::new();
        for (idx, sec) in program.sections.iter().enumerate() {
            let ctx = format!("{prog_name} section #{idx} ('{}')", sec.name);
            let block = IrBlockKey::section(idx);
            let start = errors.len();
            collect_global_labels(&sec.body, &ctx, &mut global_labels, errors);
            attach_span_from(errors, start, self.spans.section_span(is_uninstall, idx));
            let _ = block;
        }
        for (fn_name, func) in &program.functions {
            let ctx = format!("{prog_name} function '{fn_name}'");
            let start = errors.len();
            collect_global_labels(&func.body, &ctx, &mut global_labels, errors);
            attach_span_from(
                errors,
                start,
                self.spans.function_span(is_uninstall, fn_name),
            );
        }

        // Validate every section body
        for (idx, sec) in program.sections.iter().enumerate() {
            let ctx = format!("{prog_name} section #{idx} ('{}')", sec.name);
            let block = IrBlockKey::section(idx);
            let block_span = self.spans.section_span(is_uninstall, idx);
            self.validate_body(
                program,
                &sec.body,
                is_uninstall,
                &block,
                block_span,
                &global_labels,
                &ctx,
                errors,
            );
        }

        // Validate every function body
        for (fn_name, func) in &program.functions {
            let ctx = format!("{prog_name} function '{fn_name}'");
            let block = IrBlockKey::function(fn_name);
            let block_span = self.spans.function_span(is_uninstall, fn_name);
            self.validate_body(
                program,
                &func.body,
                is_uninstall,
                &block,
                block_span,
                &global_labels,
                &ctx,
                errors,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_body(
        &self,
        program: &ProgramIr,
        body: &[IrStmt],
        is_uninstall: bool,
        block: &IrBlockKey,
        block_span: Option<&SourceSpan>,
        global_labels: &HashSet<String>,
        ctx: &str,
        errors: &mut Vec<IrError>,
    ) {
        let mut local_labels = HashSet::new();
        for stmt in body {
            if let IrStmt::Label(label) = stmt {
                let lbl_span = self
                    .spans
                    .label_span(is_uninstall, block, label)
                    .or(block_span);
                if label.is_empty() {
                    push_spanned(
                        errors,
                        IrError::InvalidLabel {
                            label: label.clone(),
                            context: ctx.to_string(),
                        },
                        lbl_span,
                    );
                } else if !label.starts_with('.') {
                    let lower = label.to_ascii_lowercase();
                    if !local_labels.insert(lower) {
                        push_spanned(
                            errors,
                            IrError::DuplicateLabel {
                                label: label.clone(),
                                context: ctx.to_string(),
                            },
                            lbl_span,
                        );
                    }
                }
            }
        }

        let total_insts = body
            .iter()
            .filter(|s| matches!(s, IrStmt::Instruction(_)))
            .count();
        let mut inst_idx = 0usize;
        for stmt in body {
            let IrStmt::Instruction(inst) = stmt else {
                continue;
            };
            let start = errors.len();
            self.validate_instruction(
                program,
                inst,
                is_uninstall,
                inst_idx,
                total_insts,
                &local_labels,
                global_labels,
                ctx,
                errors,
            );
            let inst_span = self
                .spans
                .instruction_span(is_uninstall, block, inst_idx)
                .or(block_span);
            attach_span_from(errors, start, inst_span);
            inst_idx += 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_instruction(
        &self,
        program: &ProgramIr,
        inst: &IrInstruction,
        is_uninstall: bool,
        inst_idx: usize,
        total_insts: usize,
        local_labels: &HashSet<String>,
        global_labels: &HashSet<String>,
        ctx: &str,
        errors: &mut Vec<IrError>,
    ) {
        let opcode_name = inst.name();

        match inst {
            IrInstruction::InvalidOpcode => {
                errors.push(IrError::InvalidInstruction {
                    opcode: opcode_name,
                    reason: "InvalidOpcode is a sentinel and cannot appear in a valid program"
                        .into(),
                    context: ctx.to_string(),
                });
            }

            IrInstruction::Ret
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
            | IrInstruction::LockWindow { .. }
            | IrInstruction::BuiltinPluginCall { .. } => {}

            IrInstruction::Goto { target } => {
                self.check_jump(
                    target,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
            }

            IrInstruction::Call { target } => match target {
                CallTarget::Function(func) => self.check_function(program, func, ctx, errors),
                CallTarget::Label(label) => {
                    self.check_label(label, local_labels, global_labels, ctx, errors);
                }
                CallTarget::Relative(delta) => {
                    self.check_relative_offset(*delta, inst_idx, total_insts, false, ctx, errors);
                }
                CallTarget::Var(var) => self.check_var(var, ctx, errors),
            },

            IrInstruction::IfFileExists {
                if_exists,
                if_not_exists,
                ..
            } => {
                self.check_jump(
                    if_exists,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
                self.check_jump(
                    if_not_exists,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
            }

            IrInstruction::IfFlag {
                if_set, if_not_set, ..
            } => {
                self.check_jump(
                    if_set,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
                self.check_jump(
                    if_not_set,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
            }

            IrInstruction::GetFlag { output, .. }
            | IrInstruction::GetFullPathName { output, .. }
            | IrInstruction::SearchPath { output, .. }
            | IrInstruction::GetTempFileName { output, .. }
            | IrInstruction::StrLen { output, .. }
            | IrInstruction::ReadEnvStr { output, .. }
            | IrInstruction::FindWindow { output, .. }
            | IrInstruction::GetDlgItem { output, .. }
            | IrInstruction::CreateFont { output, .. }
            | IrInstruction::ReadIniStr { output, .. }
            | IrInstruction::ReadRegStr { output, .. }
            | IrInstruction::RegEnum { output, .. }
            | IrInstruction::GetOsInfo { output, .. } => {
                self.check_writable_var(output, ctx, errors);
            }

            IrInstruction::IntOp {
                output, rhs, op, ..
            } => {
                self.check_writable_var(output, ctx, errors);
                if !op.is_unary() && rhs.is_none() {
                    errors.push(IrError::InvalidInstruction {
                        opcode: opcode_name,
                        reason: format!(
                            "binary IntOp::{op:?} requires a right-hand operand (`rhs`)"
                        ),
                        context: ctx.to_string(),
                    });
                }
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
                    self.check_jump(
                        target,
                        inst_idx,
                        total_insts,
                        false,
                        local_labels,
                        global_labels,
                        ctx,
                        errors,
                    );
                }
                if let Some((_, target)) = on_return2 {
                    self.check_jump(
                        target,
                        inst_idx,
                        total_insts,
                        false,
                        local_labels,
                        global_labels,
                        ctx,
                        errors,
                    );
                }
            }

            IrInstruction::AssignVar {
                target,
                unsafe_write,
                ..
            } => {
                if *unsafe_write {
                    self.check_var(target, ctx, errors);
                } else {
                    self.check_writable_var(target, ctx, errors);
                }
            }

            IrInstruction::StrCmp {
                if_equal,
                if_not_equal,
                ..
            } => {
                self.check_jump(
                    if_equal,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
                self.check_jump(
                    if_not_equal,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
            }

            IrInstruction::IntCmp {
                if_equal,
                if_less,
                if_greater,
                ..
            } => {
                self.check_jump(
                    if_equal,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
                self.check_jump(
                    if_less,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
                self.check_jump(
                    if_greater,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
            }

            IrInstruction::IntFmt { output, .. } => {
                self.check_writable_var(output, ctx, errors);
            }

            IrInstruction::PushPop(op) => match op {
                PushPopOp::Push(_) | PushPopOp::ExchStack(_) => {}
                PushPopOp::Pop(var) | PushPopOp::ExchVar(var) => {
                    self.check_writable_var(var, ctx, errors);
                }
            },

            IrInstruction::SendMessage { output, .. }
            | IrInstruction::LoadAndSetImage { output, .. } => {
                if let Some(var) = output {
                    self.check_writable_var(var, ctx, errors);
                }
            }

            IrInstruction::IsWindow {
                if_window,
                if_not_window,
                ..
            } => {
                self.check_jump(
                    if_window,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
                self.check_jump(
                    if_not_window,
                    inst_idx,
                    total_insts,
                    false,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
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
                    self.check_writable_var(var, ctx, errors);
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
                self.check_writable_var(high_output, ctx, errors);
                self.check_writable_var(low_output, ctx, errors);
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
            | IrInstruction::FindClose { handle } => {
                self.check_var(handle, ctx, errors);
            }

            IrInstruction::FileWriteUtf16Le {
                handle, write_word, ..
            } => {
                if !*write_word && !self.config.unicode {
                    errors.push(IrError::InvalidInstruction {
                        opcode: opcode_name,
                        reason: "FileWriteUTF16LE requires Unicode mode (`config.unicode = true`)"
                            .into(),
                        context: ctx.to_string(),
                    });
                }
                self.check_var(handle, ctx, errors);
            }

            IrInstruction::FileOpen { handle_output, .. } => {
                self.check_writable_var(handle_output, ctx, errors);
            }

            IrInstruction::FileRead { handle, output, .. } => {
                self.check_var(handle, ctx, errors);
                self.check_writable_var(output, ctx, errors);
            }

            IrInstruction::FileReadUtf16Le {
                handle,
                output,
                read_word,
                ..
            } => {
                if !*read_word && !self.config.unicode {
                    errors.push(IrError::InvalidInstruction {
                        opcode: opcode_name,
                        reason: "FileReadUTF16LE requires Unicode mode (`config.unicode = true`)"
                            .into(),
                        context: ctx.to_string(),
                    });
                }
                self.check_var(handle, ctx, errors);
                self.check_writable_var(output, ctx, errors);
            }

            IrInstruction::FileSeek {
                handle,
                position_output,
                ..
            } => {
                self.check_var(handle, ctx, errors);
                if let Some(var) = position_output {
                    self.check_writable_var(var, ctx, errors);
                }
            }

            IrInstruction::FindNext {
                handle,
                filename_output,
            } => {
                self.check_var(handle, ctx, errors);
                self.check_writable_var(filename_output, ctx, errors);
            }

            IrInstruction::FindFirst {
                handle_output,
                filename_output,
                ..
            } => {
                self.check_writable_var(handle_output, ctx, errors);
                self.check_writable_var(filename_output, ctx, errors);
            }

            IrInstruction::WriteUninstaller { .. } => {
                if is_uninstall {
                    errors.push(IrError::WriteUninstallerInUninstaller {
                        context: ctx.to_string(),
                    });
                } else {
                    let has_uninst_section = self.uninstall.as_ref().is_some_and(|u| {
                        u.sections
                            .iter()
                            .any(|s| !s.is_group_start() && !s.is_group_end())
                    });
                    if !has_uninst_section {
                        errors.push(IrError::MissingUninstallerProgram {
                            context: ctx.to_string(),
                        });
                    }
                }
            }

            IrInstruction::SectionSet { section, mode } => {
                self.check_section(program, section, ctx, errors);
                match mode {
                    SectionSetMode::GetText(v)
                    | SectionSetMode::GetFlags(v)
                    | SectionSetMode::GetInstTypes(v)
                    | SectionSetMode::GetSize(v) => self.check_writable_var(v, ctx, errors),
                    SectionSetMode::SetText(_)
                    | SectionSetMode::SetFlags(_)
                    | SectionSetMode::SetInstTypes(_)
                    | SectionSetMode::SetSize(_) => {}
                }
            }

            IrInstruction::InstTypeSet { mode } => match mode {
                InstTypeSetMode::GetText { output, .. }
                | InstTypeSetMode::GetCurrent { output } => {
                    self.check_writable_var(output, ctx, errors);
                }
                InstTypeSetMode::SetText { .. } | InstTypeSetMode::SetCurrent { .. } => {}
            },

            IrInstruction::GetLabelAddr { output, target } => {
                self.check_writable_var(output, ctx, errors);
                self.check_jump(
                    target,
                    inst_idx,
                    total_insts,
                    true,
                    local_labels,
                    global_labels,
                    ctx,
                    errors,
                );
            }

            IrInstruction::GetFunctionAddr { output, function } => {
                self.check_writable_var(output, ctx, errors);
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

    fn check_writable_var(&self, var: &VarRef, ctx: &str, errors: &mut Vec<IrError>) {
        let Some(idx) = self.variables.resolve(var) else {
            errors.push(IrError::InvalidVariable {
                name: var.to_nsis_token(),
                context: ctx.to_string(),
            });
            return;
        };
        if let Some(builtin) = BuiltinVar::from_index(idx) {
            if !builtin.is_writable() {
                errors.push(IrError::ReadOnlyVariable {
                    name: var.to_nsis_token(),
                    context: ctx.to_string(),
                });
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_jump(
        &self,
        target: &JumpTarget,
        inst_idx: usize,
        total_insts: usize,
        allow_zero: bool,
        local_labels: &HashSet<String>,
        global_labels: &HashSet<String>,
        ctx: &str,
        errors: &mut Vec<IrError>,
    ) {
        match target {
            JumpTarget::Next | JumpTarget::Return | JumpTarget::Nop => {}
            JumpTarget::Relative(delta) => {
                self.check_relative_offset(*delta, inst_idx, total_insts, allow_zero, ctx, errors);
            }
            JumpTarget::Label(label) => {
                self.check_label(label, local_labels, global_labels, ctx, errors);
            }
            JumpTarget::Var(var) => self.check_var(var, ctx, errors),
        }
    }

    fn check_relative_offset(
        &self,
        delta: i32,
        inst_idx: usize,
        total_insts: usize,
        allow_zero: bool,
        ctx: &str,
        errors: &mut Vec<IrError>,
    ) {
        if delta == 0 && !allow_zero {
            errors.push(IrError::InvalidInstruction {
                opcode: "RelativeJump",
                reason: "relative jump/call offset 0 is invalid".into(),
                context: ctx.to_string(),
            });
            return;
        }
        let in_bounds = (inst_idx as i64)
            .checked_add(delta as i64)
            .and_then(|d| if d < 0 { None } else { usize::try_from(d).ok() })
            .is_some_and(|d| d <= total_insts);
        if !in_bounds {
            errors.push(IrError::InvalidInstruction {
                opcode: "RelativeJump",
                reason: format!(
                    "relative offset {delta:+} from instruction #{inst_idx} is out of bounds (0..={total_insts})"
                ),
                context: ctx.to_string(),
            });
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
        if label.is_empty() || label == "." {
            errors.push(IrError::InvalidLabel {
                label: label.to_string(),
                context: ctx.to_string(),
            });
            return;
        }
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
            if label == "." {
                errors.push(IrError::InvalidLabel {
                    label: label.clone(),
                    context: ctx.to_string(),
                });
            } else if label.starts_with('.') {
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
