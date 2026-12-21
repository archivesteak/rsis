//! Faithful lowering from legacy `.nsi` IR ([`nsi_rs::ir::InstallerIr`]) into [`BuildUnit`]
//! (`RsisManifest` + `VmModule` + `DatablockAsset`s + PE `ResourceConfig`).
//!
//! Preserves full `.nsi` + `.nlf` + MUI2 + `nsDialogs` + `StartMenu` + `LangDLL` + `UserInfo` +
//! 54 `System::Call` `SystemIntrinsicOp` + `Int64Op` + 1-based `GetLabelAddress` /
//! `GetFunctionAddress` + `Goto $var` `"0"`/`""` fallthrough + dedicated `nsis_stack`
//! (`NsisPush` / `NsisPop` / `NsisExch`) semantics.

use std::collections::HashMap;
use std::path::Path;

use rsis_core::common::{
    CallbackKind, IntWidth, PageKind, RegValueKind, RegView, ShowWindowCmd, COLOR_BTNFACE,
    PF_BACK_ENABLE, PF_BACK_SHOW, PF_CANCEL_ENABLE, PF_DIR_NO_BTN_DISABLE,
    PF_LICENSE_FORCE_SELECTION, PF_LICENSE_NO_FORCE_SELECTION, PF_LICENSE_SELECTED,
    PF_LICENSE_STREAM, PF_NEXT_ENABLE, REGROOTVIEW32, REGROOTVIEW64, SF_RO, SF_SECGRPEND,
    SF_SELECTED,
};
use nsi_rs::ir::variable::{
    BuiltinVar, INST_BASE_VARS_NUM, INST_CLICK, INST_CMDLINE, INST_EXEDIR, INST_EXEFILE,
    INST_EXEPATH, INST_HWNDPARENT, INST_INSTDIR, INST_LANG, INST_OUTDIR, INST_OUTDIR_ORIG,
    INST_PLUGINSDIR, INST_TEMP,
};
use nsi_rs::ir::{
    BuiltinPluginCall, CallTarget, CompressMode, DatablockAsset, DatablockRef, DatablockSource,
    DelRegAction, DirVerifyMode, DllCallMode, FileOpenMode, FlagValue, GetOsInfoOp, ImageControlTarget,
    ImageId, IniWriteAction, InstTypeSetMode, InstallColorsSpec, InstallerIr, IntFmtMode, IntOpKind,
    IrInstruction, IrStmt, JumpTarget, LicenseData, LicenseForceSelection, PageIr, ProgramIr,
    PushPopOp, RegBinaryData, RegWriteValue, SectionRef, SectionSetMode, SendMessageParam,
    ShowWindowState, SilentInstallMode, SilentUninstallMode, SpaceTexts, StringExpr, VarRef,
    WinVerField,
};
use nsi_rs::lang::{
    BuiltinStringId, LangWarning, LanguageCatalog, PlannedManifestLanguages, TableMode,
};
use pe_rs::{
    IDC_BRANDIMAGE, IDD_DIR, IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB,
    IDD_SELCOM, IDD_UNINST,
};
use crate::spec::{
    BuildUnit, PlannedLanguageInfo, UninstallerPayloadMode, UsedDialogs, IDD_NATIVE_CUSTOM,
    IDD_NATIVE_FINISH, IDD_NATIVE_WELCOME,
};
use rsis_core::vm::{
    BuiltinId, CodeTarget, ConstValue, HostOp, KnownFolderId, LicenseBody, ManifestBgGradient,
    ManifestInstallColors, ManifestInstallDirReg, ManifestLanguage, ManifestPage, ManifestSection,
    RsisManifest, StringTemplate, SystemIntrinsicOp, TemplatePart, VmFunction, VmInstr, VmModule,
    BIT_AND, BIT_NOT, BIT_OR, BIT_SAR, BIT_SHL, BIT_SHR, BIT_XOR, CMP_EQ, CMP_LE, CMP_LT,
    CMP_STREQ, CMP_STREQ_CI, CMP_ULT, STR_FMT32, STR_FMT64, STR_LEN, STR_SLICE,
};

use crate::compiler::error::CompileError;

/// Lower a validated [`InstallerIr`] directly into a [`BuildUnit`] targeting `RSISPAK` v1 +
/// `RsisManifest` + `VmModule`.
pub fn lower_nsi_ir(ir: &InstallerIr) -> Result<BuildUnit, CompileError> {
    ir.validate()?;

    let mut warnings = Vec::new();
    let config = ir.config.clone();
    if config.solid && config.compress_mode == CompressMode::Off {
        warnings.push(
            "'SetCompress off' encountered, and in solid compression mode. Effectively ignored."
                .to_string(),
        );
    }

    // 1. Prepare LanguageCatalog applying all InstallerConfig overrides.
    let catalog = prepare_language_catalog(ir);
    let install_planned = catalog.plan_all_manifest_languages(TableMode::Install)?;

    let planned_languages: Vec<PlannedLanguageInfo> = install_planned
        .languages
        .iter()
        .map(|l| PlannedLanguageInfo {
            lang_id: l.lang_id,
            font_name: l.font_name.clone(),
            font_size: l.font_size,
            rtl: l.rtl,
            dlg_offset: l.dlg_offset,
        })
        .collect();
    let mut lang_warnings = install_planned.warnings.clone();

    // 2. Lower installer program.
    let install_lowered = lower_program(ir, &ir.install, &install_planned, false)?;
    lang_warnings.extend(install_lowered.lang_warnings);
    let mut used_dialogs = install_lowered.used_dialogs;

    // 3. Lower optional uninstaller program if present and referenced by `WriteUninstaller`.
    let (uninstall_manifest, uninstall_assets, uninstall_branding_slots) =
        if let Some(ref uninst_prog) = ir.uninstall {
            if !install_lowered.has_write_uninstaller {
                if !uninst_prog.sections.is_empty() || !uninst_prog.functions.is_empty() {
                    warnings.push(
                        "Uninstaller script code found but WriteUninstaller never used - no uninstaller will be created."
                            .to_string(),
                    );
                }
                (None, Vec::new(), Vec::new())
            } else {
                let uninst_planned = catalog.plan_all_manifest_languages(TableMode::Uninstall)?;
                lang_warnings.extend(uninst_planned.warnings.iter().cloned());
                let un_lowered = lower_program(ir, uninst_prog, &uninst_planned, true)?;
                lang_warnings.extend(un_lowered.lang_warnings);
                used_dialogs.merge(un_lowered.used_dialogs);
                (
                    Some(un_lowered.manifest),
                    un_lowered.assets,
                    un_lowered.branding_image_const_slots,
                )
            }
        } else {
            (None, Vec::new(), Vec::new())
        };

    Ok(BuildUnit {
        config,
        resources: ir.resources.clone(),
        mui2_preset: None,
        install_manifest: install_lowered.manifest,
        uninstall_manifest,
        install_assets: install_lowered.assets,
        uninstall_assets,
        uninstaller_mode: UninstallerPayloadMode::Compact,
        used_dialogs,
        planned_languages,
        branding_image_const_slots: install_lowered.branding_image_const_slots,
        uninstall_branding_image_const_slots: uninstall_branding_slots,
        lang_warnings,
        warnings,
    })
}

// ============================================================================
// Language Catalog Preparation
// ============================================================================

fn prepare_language_catalog(ir: &InstallerIr) -> LanguageCatalog {
    let mut catalog = ir.languages.clone();
    let cfg = &ir.config;

    if !cfg.name.is_empty() {
        catalog.set_app_name(cfg.name.clone(), cfg.name_da.clone());
    }
    if let Some(ref cap) = cfg.caption {
        catalog.set_inner_string(BuiltinStringId::Caption, cap.clone());
    }
    if let Some(ref ucap) = cfg.uninstall_caption {
        catalog.set_inner_string(BuiltinStringId::UninstallCaption, ucap.clone());
    }
    if let Some(ref branding) = cfg.branding_text {
        catalog.set_inner_string(BuiltinStringId::Branding, branding.clone());
    }
    if let Some(ref misc) = cfg.misc_button_text {
        if let Some(ref v) = misc.back {
            catalog.set_inner_string(BuiltinStringId::BtnBack, v.clone());
        }
        if let Some(ref v) = misc.next {
            catalog.set_inner_string(BuiltinStringId::BtnNext, v.clone());
        }
        if let Some(ref v) = misc.cancel {
            catalog.set_inner_string(BuiltinStringId::BtnCancel, v.clone());
        }
        if let Some(ref v) = misc.close {
            catalog.set_inner_string(BuiltinStringId::BtnClose, v.clone());
        }
    }
    if let Some(ref v) = cfg.install_button_text {
        catalog.set_inner_string(BuiltinStringId::BtnInstall, v.clone());
    }
    if let Some(ref v) = cfg.uninstall_button_text {
        catalog.set_inner_string(BuiltinStringId::BtnUninstall, v.clone());
    }
    if let Some(ref sp) = cfg.space_texts {
        match sp {
            SpaceTexts::Disabled => catalog.set_no_space_texts(true),
            SpaceTexts::Custom {
                required,
                available,
            } => {
                if let Some(ref r) = required {
                    catalog.set_inner_string(BuiltinStringId::SpaceReq, r.clone());
                }
                if let Some(ref a) = available {
                    catalog.set_inner_string(BuiltinStringId::SpaceAvail, a.clone());
                }
            }
        }
    }
    if let Some(ref fet) = cfg.file_error_text {
        if let Some(ref v) = fet.with_ignore {
            catalog.set_inner_string(BuiltinStringId::FileError, v.clone());
        }
        if let Some(ref v) = fet.without_ignore {
            catalog.set_inner_string(BuiltinStringId::FileErrorNoIgnore, v.clone());
        }
    }
    if let Some(ref v) = cfg.details_button_text {
        catalog.set_inner_string(BuiltinStringId::BtnDetails, v.clone());
    }
    if let Some(ref v) = cfg.completed_text {
        catalog.set_inner_string(BuiltinStringId::Completed, v.clone());
    }
    if let Some(ref ut) = cfg.uninstall_text {
        catalog.set_inner_string(BuiltinStringId::UninstText, ut.text.clone());
        if let Some(ref sub) = ut.subtext {
            catalog.set_inner_string(BuiltinStringId::UninstSubText, sub.clone());
        }
    }
    if let Some(ref dt) = cfg.dir_text {
        if let Some(ref v) = dt.text {
            catalog.set_inner_string(BuiltinStringId::DirText, v.clone());
        }
        if let Some(ref v) = dt.subtext {
            catalog.set_inner_string(BuiltinStringId::DirSubText, v.clone());
        }
        if let Some(ref v) = dt.browse_button {
            catalog.set_inner_string(BuiltinStringId::BtnBrowse, v.clone());
        }
        if let Some(ref v) = dt.browse_dialog {
            catalog.set_inner_string(BuiltinStringId::DirBrowseText, v.clone());
        }
    }
    if let Some(ref ct) = cfg.component_text {
        if let Some(ref v) = ct.text {
            catalog.set_inner_string(BuiltinStringId::CompText, v.clone());
        }
        if let Some(ref v) = ct.subtext1 {
            catalog.set_inner_string(BuiltinStringId::CompSubText1, v.clone());
        }
        if let Some(ref v) = ct.subtext2 {
            catalog.set_inner_string(BuiltinStringId::CompSubText2, v.clone());
        }
    }
    if let Some(ref lt) = cfg.license_text {
        catalog.set_inner_string(BuiltinStringId::LicenseText, lt.text.clone());
        if let Some(ref btn) = lt.button_text {
            catalog.set_inner_string(BuiltinStringId::BtnLicense, btn.clone());
        }
    }
    if let Some(ref lfs) = cfg.license_force_selection {
        match lfs {
            LicenseForceSelection::Off => {}
            LicenseForceSelection::Checkbox { accept_text } => {
                if let Some(ref t) = accept_text {
                    catalog.set_inner_string(BuiltinStringId::BtnLicenseAgree, t.clone());
                }
            }
            LicenseForceSelection::RadioButtons {
                accept_text,
                decline_text,
            } => {
                if let Some(ref t) = accept_text {
                    catalog.set_inner_string(BuiltinStringId::BtnLicenseAgree, t.clone());
                }
                if let Some(ref t) = decline_text {
                    catalog.set_inner_string(BuiltinStringId::BtnLicenseDisagree, t.clone());
                }
            }
        }
    }

    let inst_sub_ids = [
        BuiltinStringId::SubCaptionLicense,
        BuiltinStringId::SubCaptionOptions,
        BuiltinStringId::SubCaptionDir,
        BuiltinStringId::SubCaptionInstFiles,
        BuiltinStringId::SubCaptionCompleted,
    ];
    for (i, id) in inst_sub_ids.into_iter().enumerate() {
        if let Some(ref v) = cfg.subcaptions[i] {
            catalog.set_inner_string(id, v.clone());
        }
    }

    let uninst_sub_ids = [
        BuiltinStringId::UnSubCaptionConfirm,
        BuiltinStringId::UnSubCaptionInstFiles,
        BuiltinStringId::UnSubCaptionCompleted,
    ];
    for (i, id) in uninst_sub_ids.into_iter().enumerate() {
        if let Some(ref v) = cfg.uninstall_subcaptions[i] {
            catalog.set_inner_string(id, v.clone());
        }
    }

    if let Some(ref font) = cfg.set_font {
        catalog.set_global_font(&font.face_name, font.size);
    }
    for (&lang_id, font) in &cfg.lang_fonts {
        if let Some(spec) = catalog.language_mut(lang_id) {
            spec.font_name = Some(font.face_name.clone());
            spec.font_size = Some(font.size);
        }
    }

    catalog
}

// ============================================================================
// Program Lowering (Functions, Sections, Labels, Pages, Manifest)
// ============================================================================

struct LoweredProgram {
    manifest: RsisManifest,
    assets: Vec<DatablockAsset>,
    used_dialogs: UsedDialogs,
    has_write_uninstaller: bool,
    branding_image_const_slots: Vec<u32>,
    lang_warnings: Vec<LangWarning>,
}

/// Scratch local slots reserved in every lowered NSIS function/section for multi-use expressions
/// (e.g., 3-way `IntCmp` operands).
const SCRATCH_LOCAL_LHS: u16 = 0;
const SCRATCH_LOCAL_RHS: u16 = 1;
const SCRATCH_LOCAL_COUNT: u16 = 2;

enum PendingPatchKind {
    /// Patch a branch instruction (`Jump`/`JumpIfTrue`/`JumpIfFalse`) targeting a label or relative offset.
    Branch {
        instr_pc: usize,
        target: JumpTarget,
        exec_idx: usize,
        context: String,
    },
    /// Patch a `PushConst(const_slot)` holding a 1-based `CodeTarget` ID (`Call :label` or `GetLabelAddr`).
    CodeTargetConst {
        const_slot: u32,
        target: JumpTarget,
        exec_idx: usize,
        context: String,
    },
}

struct FunctionLowerState {
    func_id: u32,
    return_pc: u32,
    exec_instr_pcs: Vec<u32>,
    local_labels: HashMap<String, u32>,
    patches: Vec<PendingPatchKind>,
}

struct ProgramLoweringCtx<'a> {
    ir: &'a InstallerIr,
    prog: &'a ProgramIr,
    planned: &'a PlannedManifestLanguages,
    is_uninstall: bool,

    // Asset table remapping
    assets: Vec<DatablockAsset>,
    orig_asset_map: HashMap<usize, u32>,

    // VM module accumulators
    const_pool: Vec<ConstValue>,
    const_index: HashMap<ConstValue, u32>,
    code_targets: Vec<CodeTarget>,
    code_target_index: HashMap<CodeTarget, u32>,
    functions: Vec<VmFunction>,

    // Symbol maps
    func_ids: HashMap<String, u32>,
    global_labels: HashMap<String, (u32, u32)>,
    func_states: Vec<FunctionLowerState>,

    // Bookkeeping
    has_write_uninstaller: bool,
    branding_image_const_slots: Vec<u32>,
}

impl<'a> ProgramLoweringCtx<'a> {
    fn new(
        ir: &'a InstallerIr,
        prog: &'a ProgramIr,
        planned: &'a PlannedManifestLanguages,
        is_uninstall: bool,
    ) -> Self {
        let mut ctx = Self {
            ir,
            prog,
            planned,
            is_uninstall,
            assets: Vec::new(),
            orig_asset_map: HashMap::new(),
            const_pool: Vec::new(),
            const_index: HashMap::new(),
            code_targets: Vec::new(),
            code_target_index: HashMap::new(),
            functions: Vec::new(),
            func_ids: HashMap::new(),
            global_labels: HashMap::new(),
            func_states: Vec::new(),
            has_write_uninstaller: false,
            branding_image_const_slots: Vec::new(),
        };

        // Always include `ReserveFile` assets belonging to this program unit first.
        for (orig_idx, asset) in ir.datablock.iter().enumerate() {
            if asset.reserve && asset.for_uninstaller == is_uninstall {
                ctx.remap_datablock_ref(DatablockRef(orig_idx));
            }
        }

        ctx
    }

    fn remap_datablock_ref(&mut self, asset_ref: DatablockRef) -> Option<u32> {
        let orig = asset_ref.0;
        if let Some(&id) = self.orig_asset_map.get(&orig) {
            return Some(id);
        }
        let asset = self.ir.datablock.get(orig)?.clone();
        let id = self.assets.len() as u32;
        self.assets.push(asset);
        self.orig_asset_map.insert(orig, id);
        Some(id)
    }

    fn add_inline_asset(&mut self, bytes: Vec<u8>) -> u32 {
        let id = self.assets.len() as u32;
        self.assets
            .push(DatablockAsset::from_bytes(bytes).with_for_uninstaller(self.is_uninstall));
        id
    }

    fn intern_const(&mut self, val: ConstValue) -> u32 {
        if let Some(&idx) = self.const_index.get(&val) {
            return idx;
        }
        let idx = self.const_pool.len() as u32;
        self.const_pool.push(val.clone());
        self.const_index.insert(val, idx);
        idx
    }

    /// Allocate a dedicated (non-deduplicated) constant pool entry that will be backpatched later
    /// (used for `GetLabelAddr`, `Call :label`, and `DefaultBrandingImage`).
    fn alloc_patchable_const(&mut self, placeholder: ConstValue) -> u32 {
        let idx = self.const_pool.len() as u32;
        self.const_pool.push(placeholder);
        idx
    }

    /// Register a `CodeTarget` and return its 1-based runtime ID (`1..=N`).
    fn intern_code_target(&mut self, target: CodeTarget) -> u32 {
        if let Some(&id) = self.code_target_index.get(&target) {
            return id;
        }
        let id = (self.code_targets.len() + 1) as u32;
        self.code_targets.push(target);
        self.code_target_index.insert(target, id);
        id
    }

    fn reserve_function(&mut self, name: &str) -> u32 {
        let fid = self.functions.len() as u32;
        self.functions.push(VmFunction {
            name: name.to_string(),
            param_count: 0,
            local_count: SCRATCH_LOCAL_COUNT,
            flags: 0,
            code: Vec::new(),
        });
        fid
    }

    fn lookup_function(&self, name: &str) -> Option<u32> {
        self.func_ids.get(&name.to_ascii_lowercase()).copied()
    }

    fn resolve_var(&self, var: &VarRef, context: &str) -> Result<u16, CompileError> {
        self.ir
            .variables
            .resolve(var)
            .ok_or_else(|| CompileError::UnresolvedSymbol {
                kind: "variable",
                name: var.to_nsis_token(),
                context: context.to_string(),
            })
    }

    fn parse_template(&self, raw: &str) -> StringTemplate {
        parse_nsis_template(raw, self.ir, self.planned)
    }

    fn effective_int_width(&self, width: IntWidth) -> IntWidth {
        match width {
            IntWidth::Bits32 => IntWidth::Bits32,
            IntWidth::Bits64 => IntWidth::Bits64,
            IntWidth::Ptr => {
                if self.ir.config.target_arch.is_64bit() {
                    IntWidth::Bits64
                } else {
                    IntWidth::Bits32
                }
            }
        }
    }

    fn emit_body(
        &mut self,
        func_id: u32,
        stmts: &[IrStmt],
        context_label: &str,
        section_bytes_acc: Option<&mut u64>,
    ) -> Result<(), CompileError> {
        let mut code: Vec<VmInstr> = Vec::new();
        let mut local_labels: HashMap<String, u32> = HashMap::new();
        let mut exec_instr_pcs: Vec<u32> = Vec::new();
        let mut patches: Vec<PendingPatchKind> = Vec::new();
        let mut section_extra_bytes = 0u64;

        for stmt in stmts {
            match stmt {
                IrStmt::Label(label_name) => {
                    let pc = code.len() as u32;
                    let key = label_name.to_ascii_lowercase();
                    local_labels.entry(key.clone()).or_insert(pc);
                    if label_name.starts_with('.') {
                        self.global_labels.entry(key).or_insert((func_id, pc));
                    }
                }
                IrStmt::Instruction(instr) => {
                    let exec_idx = exec_instr_pcs.len();
                    exec_instr_pcs.push(code.len() as u32);
                    self.emit_instruction(
                        instr,
                        exec_idx,
                        context_label,
                        &mut code,
                        &mut patches,
                        &mut section_extra_bytes,
                    )?;
                }
            }
        }

        let return_pc = code.len() as u32;
        code.push(VmInstr::PushNull);
        code.push(VmInstr::Return);

        self.functions[func_id as usize].code = code;
        self.func_states.push(FunctionLowerState {
            func_id,
            return_pc,
            exec_instr_pcs,
            local_labels,
            patches,
        });

        if let Some(acc) = section_bytes_acc {
            *acc = acc.saturating_add(section_extra_bytes);
        }
        Ok(())
    }

    fn emit_load_slot(code: &mut Vec<VmInstr>, slot: u16) {
        if let Some(bid) = slot_to_builtin_id(slot) {
            code.push(VmInstr::LoadBuiltin(bid));
        } else {
            code.push(VmInstr::LoadGlobal(slot));
        }
    }

    fn emit_store_slot(code: &mut Vec<VmInstr>, slot: u16) {
        if let Some(bid) = slot_to_builtin_id(slot) {
            code.push(VmInstr::StoreBuiltin(bid));
        } else {
            code.push(VmInstr::StoreGlobal(slot));
        }
    }

    fn emit_const_int(&mut self, code: &mut Vec<VmInstr>, val: i64) {
        let idx = self.intern_const(ConstValue::Int(val));
        code.push(VmInstr::PushConst(idx));
    }

    fn emit_const_str(&mut self, code: &mut Vec<VmInstr>, s: &str) {
        let idx = self.intern_const(ConstValue::Str(s.to_string()));
        code.push(VmInstr::PushConst(idx));
    }

    fn emit_string_expr(&mut self, code: &mut Vec<VmInstr>, expr: &StringExpr) {
        let tpl = self.parse_template(expr.as_str());
        if tpl.0.is_empty() {
            self.emit_const_str(code, "");
            return;
        }
        if tpl.0.len() == 1 {
            if let TemplatePart::Literal(ref s) = tpl.0[0] {
                self.emit_const_str(code, s);
                return;
            }
        }
        let mut count = 0u16;
        for part in tpl.0 {
            match part {
                TemplatePart::Literal(s) => self.emit_const_str(code, &s),
                TemplatePart::Global(slot) => {
                    Self::emit_load_slot(code, slot);
                    code.push(VmInstr::ToStr);
                }
                TemplatePart::KnownFolder(kf) => {
                    code.push(VmInstr::LoadKnownFolder(kf));
                }
                TemplatePart::LangStr(slot) => {
                    self.emit_const_int(code, slot as i64);
                    code.push(VmInstr::HostCall(HostOp::ResolveLangStr, 1));
                }
            }
            count = count.saturating_add(1);
        }
        if count > 1 {
            code.push(VmInstr::StrConcat(count));
        }
    }

    /// Emit unconditional jump to `target` (handles `Next`/`Nop`, `Return`, `Label`, `Relative`,
    /// and `Var` with `"0"`/`""` fallthrough semantics).
    fn emit_goto(
        &mut self,
        code: &mut Vec<VmInstr>,
        patches: &mut Vec<PendingPatchKind>,
        target: &JumpTarget,
        exec_idx: usize,
        context: &str,
    ) -> Result<(), CompileError> {
        match target {
            JumpTarget::Next | JumpTarget::Nop => {}
            JumpTarget::Return => {
                code.push(VmInstr::PushNull);
                code.push(VmInstr::Return);
            }
            JumpTarget::Label(_) | JumpTarget::Relative(_) => {
                let pc = code.len();
                code.push(VmInstr::Jump(0));
                patches.push(PendingPatchKind::Branch {
                    instr_pc: pc,
                    target: target.clone(),
                    exec_idx,
                    context: context.to_string(),
                });
            }
            JumpTarget::Var(var) => {
                self.emit_guarded_dynamic_jump(code, var, false, context)?;
            }
        }
        Ok(())
    }

    /// Emit guarded `Goto $var` (`is_call = false`) or `Call $var` (`is_call = true`), falling
    /// through cleanly without jumping/calling when `$var` evaluates to `""`, `"0"`, or `<= 0`.
    fn emit_guarded_dynamic_jump(
        &mut self,
        code: &mut Vec<VmInstr>,
        var: &VarRef,
        is_call: bool,
        context: &str,
    ) -> Result<(), CompileError> {
        let slot = self.resolve_var(var, context)?;
        Self::emit_load_slot(code, slot);
        code.push(VmInstr::ToStr);

        // If "" -> fallthrough
        code.push(VmInstr::Dup);
        self.emit_const_str(code, "");
        code.push(VmInstr::Cmp(CMP_STREQ));
        let jmp_empty = code.len();
        code.push(VmInstr::JumpIfTrue(0));

        // If "0" -> fallthrough
        code.push(VmInstr::Dup);
        self.emit_const_str(code, "0");
        code.push(VmInstr::Cmp(CMP_STREQ));
        let jmp_zero_str = code.len();
        code.push(VmInstr::JumpIfTrue(0));

        // Convert to Int and ensure > 0
        code.push(VmInstr::ToInt(IntWidth::Bits64));
        code.push(VmInstr::Dup);
        self.emit_const_int(code, 0);
        code.push(VmInstr::Cmp(CMP_LE));
        let jmp_le_zero = code.len();
        code.push(VmInstr::JumpIfTrue(0));

        if is_call {
            code.push(VmInstr::CallDynamic(0));
            code.push(VmInstr::Pop);
        } else {
            code.push(VmInstr::JumpDynamic);
        }
        let jmp_after = code.len();
        code.push(VmInstr::Jump(0));

        let fallthrough_pop_pc = code.len() as u32;
        code.push(VmInstr::Pop);
        let after_pc = code.len() as u32;

        patch_local_jump(code, jmp_empty, fallthrough_pop_pc);
        patch_local_jump(code, jmp_zero_str, fallthrough_pop_pc);
        patch_local_jump(code, jmp_le_zero, fallthrough_pop_pc);
        patch_local_jump(code, jmp_after, after_pc);
        Ok(())
    }

    /// Emit conditional branch consuming a boolean on top of the stack:
    /// branches to `if_true` when truthy, otherwise branches to `if_false`.
    fn emit_cond_branch(
        &mut self,
        code: &mut Vec<VmInstr>,
        patches: &mut Vec<PendingPatchKind>,
        if_true: &JumpTarget,
        if_false: &JumpTarget,
        exec_idx: usize,
        context: &str,
    ) -> Result<(), CompileError> {
        let true_is_fallthrough = matches!(if_true, JumpTarget::Next | JumpTarget::Nop);
        let false_is_fallthrough = matches!(if_false, JumpTarget::Next | JumpTarget::Nop);

        match (true_is_fallthrough, false_is_fallthrough) {
            (true, true) => {
                code.push(VmInstr::Pop);
            }
            (false, true) => {
                if matches!(if_true, JumpTarget::Label(_) | JumpTarget::Relative(_)) {
                    let pc = code.len();
                    code.push(VmInstr::JumpIfTrue(0));
                    patches.push(PendingPatchKind::Branch {
                        instr_pc: pc,
                        target: if_true.clone(),
                        exec_idx,
                        context: context.to_string(),
                    });
                } else {
                    let skip = code.len();
                    code.push(VmInstr::JumpIfFalse(0));
                    self.emit_goto(code, patches, if_true, exec_idx, context)?;
                    let end_pc = code.len() as u32;
                    patch_local_jump(code, skip, end_pc);
                }
            }
            (true, false) => {
                if matches!(if_false, JumpTarget::Label(_) | JumpTarget::Relative(_)) {
                    let pc = code.len();
                    code.push(VmInstr::JumpIfFalse(0));
                    patches.push(PendingPatchKind::Branch {
                        instr_pc: pc,
                        target: if_false.clone(),
                        exec_idx,
                        context: context.to_string(),
                    });
                } else {
                    let skip = code.len();
                    code.push(VmInstr::JumpIfTrue(0));
                    self.emit_goto(code, patches, if_false, exec_idx, context)?;
                    let end_pc = code.len() as u32;
                    patch_local_jump(code, skip, end_pc);
                }
            }
            (false, false) => {
                let jmp_false = code.len();
                code.push(VmInstr::JumpIfFalse(0));
                self.emit_goto(code, patches, if_true, exec_idx, context)?;
                let jmp_after = code.len();
                code.push(VmInstr::Jump(0));
                let false_pc = code.len() as u32;
                patch_local_jump(code, jmp_false, false_pc);
                self.emit_goto(code, patches, if_false, exec_idx, context)?;
                let after_pc = code.len() as u32;
                patch_local_jump(code, jmp_after, after_pc);
            }
        }
        Ok(())
    }

    fn emit_instruction(
        &mut self,
        instr: &IrInstruction,
        exec_idx: usize,
        context: &str,
        code: &mut Vec<VmInstr>,
        patches: &mut Vec<PendingPatchKind>,
        section_bytes_acc: &mut u64,
    ) -> Result<(), CompileError> {
        match instr {
            IrInstruction::InvalidOpcode => {
                self.emit_const_str(code, "invalid opcode");
                code.push(VmInstr::HostCall(HostOp::Abort, 1));
                code.push(VmInstr::Pop);
            }
            IrInstruction::Ret => {
                code.push(VmInstr::PushNull);
                code.push(VmInstr::Return);
            }
            IrInstruction::Nop | IrInstruction::ReservedOpcode { .. } => {
                code.push(VmInstr::Nop);
            }
            IrInstruction::Goto { target } => {
                self.emit_goto(code, patches, target, exec_idx, context)?;
            }
            IrInstruction::Abort { message } => {
                match message {
                    Some(msg) => self.emit_string_expr(code, msg),
                    None => code.push(VmInstr::PushNull),
                }
                code.push(VmInstr::HostCall(HostOp::Abort, 1));
                code.push(VmInstr::Pop);
            }
            IrInstruction::Quit => {
                code.push(VmInstr::HostCall(HostOp::Quit, 0));
                code.push(VmInstr::Pop);
            }
            IrInstruction::Call { target } => match target {
                CallTarget::Function(fref) => {
                    let fid = self.lookup_function(fref.as_str()).ok_or_else(|| {
                        CompileError::UnresolvedSymbol {
                            kind: "function",
                            name: fref.as_str().to_string(),
                            context: context.to_string(),
                        }
                    })?;
                    code.push(VmInstr::Call(fid, 0));
                    code.push(VmInstr::Pop);
                }
                CallTarget::Label(lbl) => {
                    let const_slot = self.alloc_patchable_const(ConstValue::Int(0));
                    code.push(VmInstr::PushConst(const_slot));
                    code.push(VmInstr::CallDynamic(0));
                    code.push(VmInstr::Pop);
                    patches.push(PendingPatchKind::CodeTargetConst {
                        const_slot,
                        target: JumpTarget::Label(lbl.clone()),
                        exec_idx,
                        context: context.to_string(),
                    });
                }
                CallTarget::Relative(rel) => {
                    let const_slot = self.alloc_patchable_const(ConstValue::Int(0));
                    code.push(VmInstr::PushConst(const_slot));
                    code.push(VmInstr::CallDynamic(0));
                    code.push(VmInstr::Pop);
                    patches.push(PendingPatchKind::CodeTargetConst {
                        const_slot,
                        target: JumpTarget::Relative(*rel),
                        exec_idx,
                        context: context.to_string(),
                    });
                }
                CallTarget::Var(var) => {
                    self.emit_guarded_dynamic_jump(code, var, true, context)?;
                }
            },
            IrInstruction::DetailPrint { text, update_flag } => {
                self.emit_string_expr(code, text);
                self.emit_const_int(code, i64::from(update_flag.unwrap_or(-1)));
                code.push(VmInstr::HostCall(HostOp::DetailPrint, 2));
                code.push(VmInstr::Pop);
            }
            IrInstruction::Sleep { duration_ms } => {
                self.emit_string_expr(code, duration_ms);
                code.push(VmInstr::ToInt(IntWidth::Bits32));
                code.push(VmInstr::HostCall(HostOp::Sleep, 1));
                code.push(VmInstr::Pop);
            }
            IrInstruction::BringToFront => {
                code.push(VmInstr::HostCall(HostOp::BringToFront, 0));
                code.push(VmInstr::Pop);
            }
            IrInstruction::SetDetailsView {
                list_action,
                button_action,
            } => {
                self.emit_const_int(code, i64::from(list_action.to_i32()));
                self.emit_const_int(code, i64::from(button_action.to_i32()));
                code.push(VmInstr::HostCall(HostOp::SetDetailsView, 2));
                code.push(VmInstr::Pop);
            }
            IrInstruction::SetFileAttributes { path, attributes } => {
                self.emit_string_expr(code, path);
                self.emit_const_int(code, i64::from(attributes.raw()));
                code.push(VmInstr::HostCall(HostOp::SetFileAttributes, 2));
                code.push(VmInstr::Pop);
            }
            IrInstruction::CreateDir {
                path,
                set_out_path,
                restrict_acl,
            } => {
                self.emit_string_expr(code, path);
                code.push(VmInstr::PushBool(u8::from(*set_out_path)));
                code.push(VmInstr::PushBool(u8::from(*restrict_acl)));
                code.push(VmInstr::HostCall(HostOp::CreateDir, 3));
                code.push(VmInstr::Pop);
            }
            IrInstruction::IfFileExists {
                path,
                if_exists,
                if_not_exists,
            } => {
                self.emit_string_expr(code, path);
                code.push(VmInstr::HostCall(HostOp::FileExists, 1));
                self.emit_cond_branch(code, patches, if_exists, if_not_exists, exec_idx, context)?;
            }
            IrInstruction::SetFlag { flag, value } => {
                self.emit_const_int(code, i64::from(flag.to_u8()));
                match value {
                    FlagValue::Set(expr) => {
                        self.emit_const_int(code, 0);
                        self.emit_string_expr(code, expr);
                    }
                    FlagValue::RestoreLastUsed => {
                        self.emit_const_int(code, 1);
                        code.push(VmInstr::PushNull);
                    }
                    FlagValue::RegView(view) => match view {
                        RegView::LastUsed => {
                            self.emit_const_int(code, 1);
                            code.push(VmInstr::PushNull);
                        }
                        RegView::Default => {
                            self.emit_const_int(code, 0);
                            self.emit_const_int(code, 0);
                        }
                        RegView::View32 => {
                            self.emit_const_int(code, 0);
                            self.emit_const_int(code, i64::from(REGROOTVIEW32));
                        }
                        RegView::View64 => {
                            self.emit_const_int(code, 0);
                            self.emit_const_int(code, i64::from(REGROOTVIEW64));
                        }
                    },
                    FlagValue::SetWithHackSave(expr) => {
                        self.emit_const_int(code, 2);
                        self.emit_string_expr(code, expr);
                    }
                    FlagValue::RestoreHack => {
                        self.emit_const_int(code, 3);
                        code.push(VmInstr::PushNull);
                    }
                }
                code.push(VmInstr::HostCall(HostOp::SetFlag, 3));
                code.push(VmInstr::Pop);
            }
            IrInstruction::IfFlag {
                flag,
                if_set,
                if_not_set,
                new_value_mask,
            } => {
                self.emit_const_int(code, i64::from(flag.to_u8()));
                self.emit_const_int(code, i64::from(*new_value_mask));
                code.push(VmInstr::HostCall(HostOp::TestAndMaskFlag, 2));
                self.emit_cond_branch(code, patches, if_set, if_not_set, exec_idx, context)?;
            }
            IrInstruction::GetFlag { output, flag } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_const_int(code, i64::from(flag.to_u8()));
                code.push(VmInstr::HostCall(HostOp::GetFlag, 1));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::Rename {
                source,
                dest,
                reboot_ok,
            } => {
                self.emit_string_expr(code, source);
                self.emit_string_expr(code, dest);
                code.push(VmInstr::PushBool(u8::from(*reboot_ok)));
                code.push(VmInstr::HostCall(HostOp::Rename, 3));
                code.push(VmInstr::Pop);
            }
            IrInstruction::GetFullPathName {
                output,
                input,
                short_name,
            } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_string_expr(code, input);
                code.push(VmInstr::PushBool(u8::from(*short_name)));
                code.push(VmInstr::HostCall(HostOp::GetFullPathName, 2));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::SearchPath { output, filename } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_string_expr(code, filename);
                code.push(VmInstr::HostCall(HostOp::SearchPath, 1));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::GetTempFileName { output, base_dir } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_string_expr(code, base_dir);
                code.push(VmInstr::HostCall(HostOp::GetTempFileName, 1));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::ExtractFile {
                output_name,
                asset,
                overwrite,
                allow_skip_files,
                timestamp,
                add_size,
            } => {
                let asset_id = self.remap_datablock_ref(*asset).ok_or_else(|| {
                    CompileError::InvalidConfig(format!(
                        "invalid DatablockRef({}) in {context}",
                        asset.0
                    ))
                })?;
                if *add_size {
                    let sz = asset_byte_size(&self.assets[asset_id as usize]);
                    *section_bytes_acc = section_bytes_acc.saturating_add(sz);
                }
                let eff_ts = timestamp.or(self.assets[asset_id as usize].timestamp);
                let (ft_low, ft_high) =
                    eff_ts.map_or((0i64, 0i64), |t| (i64::from(t.low), i64::from(t.high)));
                self.emit_const_int(code, i64::from(asset_id));
                self.emit_string_expr(code, output_name);
                self.emit_const_int(code, i64::from(overwrite.to_u8()));
                code.push(VmInstr::PushBool(u8::from(*allow_skip_files)));
                self.emit_const_int(code, ft_low);
                self.emit_const_int(code, ft_high);
                code.push(VmInstr::HostCall(HostOp::ExtractAsset, 6));
                code.push(VmInstr::Pop);
            }
            IrInstruction::DeleteFile { path, reboot_ok } => {
                self.emit_string_expr(code, path);
                code.push(VmInstr::PushBool(u8::from(*reboot_ok)));
                code.push(VmInstr::HostCall(HostOp::DeleteFile, 2));
                code.push(VmInstr::Pop);
            }
            IrInstruction::MessageBox {
                flags,
                text,
                silent_default,
                on_return1,
                on_return2,
            } => {
                self.emit_const_int(code, i64::from(flags.raw()));
                self.emit_string_expr(code, text);
                self.emit_const_int(
                    code,
                    i64::from(silent_default.map_or(0i32, |r| r.to_i32())),
                );
                code.push(VmInstr::HostCall(HostOp::MessageBox, 3));

                if on_return1.is_none() && on_return2.is_none() {
                    code.push(VmInstr::Pop);
                } else {
                    code.push(VmInstr::StoreLocal(SCRATCH_LOCAL_LHS));
                    if let Some((ret1, ref target1)) = on_return1 {
                        code.push(VmInstr::LoadLocal(SCRATCH_LOCAL_LHS));
                        self.emit_const_int(code, i64::from(ret1.to_i32()));
                        code.push(VmInstr::Cmp(CMP_EQ));
                        self.emit_cond_branch(
                            code,
                            patches,
                            target1,
                            &JumpTarget::Next,
                            exec_idx,
                            context,
                        )?;
                    }
                    if let Some((ret2, ref target2)) = on_return2 {
                        code.push(VmInstr::LoadLocal(SCRATCH_LOCAL_LHS));
                        self.emit_const_int(code, i64::from(ret2.to_i32()));
                        code.push(VmInstr::Cmp(CMP_EQ));
                        self.emit_cond_branch(
                            code,
                            patches,
                            target2,
                            &JumpTarget::Next,
                            exec_idx,
                            context,
                        )?;
                    }
                }
            }
            IrInstruction::RmDir {
                path,
                recursive,
                reboot_ok,
            } => {
                self.emit_string_expr(code, path);
                code.push(VmInstr::PushBool(u8::from(*recursive)));
                code.push(VmInstr::PushBool(u8::from(*reboot_ok)));
                code.push(VmInstr::HostCall(HostOp::RmDir, 3));
                code.push(VmInstr::Pop);
            }
            IrInstruction::StrLen { output, input } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_string_expr(code, input);
                code.push(VmInstr::StrOp(STR_LEN));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::AssignVar {
                target,
                value,
                max_len,
                start_offset,
                ..
            } => {
                let slot = self.resolve_var(target, context)?;
                self.emit_string_expr(code, value);
                if max_len.is_some() || start_offset.is_some() {
                    match start_offset {
                        Some(off) => {
                            self.emit_string_expr(code, off);
                            code.push(VmInstr::ToInt(IntWidth::Bits32));
                        }
                        None => self.emit_const_int(code, 0),
                    }
                    match max_len {
                        Some(len) => {
                            self.emit_string_expr(code, len);
                            code.push(VmInstr::ToInt(IntWidth::Bits32));
                        }
                        None => code.push(VmInstr::PushNull),
                    }
                    code.push(VmInstr::StrOp(STR_SLICE));
                }
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::StrCmp {
                lhs,
                rhs,
                if_equal,
                if_not_equal,
                case_sensitive,
            } => {
                self.emit_string_expr(code, lhs);
                self.emit_string_expr(code, rhs);
                code.push(VmInstr::Cmp(if *case_sensitive {
                    CMP_STREQ
                } else {
                    CMP_STREQ_CI
                }));
                self.emit_cond_branch(code, patches, if_equal, if_not_equal, exec_idx, context)?;
            }
            IrInstruction::ReadEnvStr {
                output,
                input,
                fail_if_unexpanded,
            } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_string_expr(code, input);
                let op = if *fail_if_unexpanded {
                    HostOp::GetEnv
                } else {
                    HostOp::ExpandEnv
                };
                code.push(VmInstr::HostCall(op, 1));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::IntCmp {
                lhs,
                rhs,
                if_equal,
                if_less,
                if_greater,
                unsigned,
                width,
            } => {
                let w = self.effective_int_width(*width);
                self.emit_string_expr(code, lhs);
                code.push(VmInstr::ToInt(w));
                code.push(VmInstr::StoreLocal(SCRATCH_LOCAL_LHS));
                self.emit_string_expr(code, rhs);
                code.push(VmInstr::ToInt(w));
                code.push(VmInstr::StoreLocal(SCRATCH_LOCAL_RHS));

                // Equal?
                code.push(VmInstr::LoadLocal(SCRATCH_LOCAL_LHS));
                code.push(VmInstr::LoadLocal(SCRATCH_LOCAL_RHS));
                code.push(VmInstr::Cmp(CMP_EQ));
                let jmp_not_eq = code.len();
                code.push(VmInstr::JumpIfFalse(0));
                self.emit_goto(code, patches, if_equal, exec_idx, context)?;
                let jmp_done_eq = code.len();
                code.push(VmInstr::Jump(0));

                // Less?
                let not_eq_pc = code.len() as u32;
                patch_local_jump(code, jmp_not_eq, not_eq_pc);
                code.push(VmInstr::LoadLocal(SCRATCH_LOCAL_LHS));
                code.push(VmInstr::LoadLocal(SCRATCH_LOCAL_RHS));
                code.push(VmInstr::Cmp(if *unsigned { CMP_ULT } else { CMP_LT }));
                self.emit_cond_branch(code, patches, if_less, if_greater, exec_idx, context)?;

                let done_pc = code.len() as u32;
                patch_local_jump(code, jmp_done_eq, done_pc);
            }
            IrInstruction::IntOp {
                output,
                lhs,
                rhs,
                op,
                width,
            } => {
                let slot = self.resolve_var(output, context)?;
                let w = self.effective_int_width(*width);
                self.emit_string_expr(code, lhs);
                code.push(VmInstr::ToInt(w));

                match op {
                    IntOpKind::LogicalNot => {
                        self.emit_const_int(code, 0);
                        code.push(VmInstr::Cmp(CMP_EQ));
                        code.push(VmInstr::ToInt(w));
                    }
                    IntOpKind::BitNot => {
                        code.push(VmInstr::BitOp(BIT_NOT));
                        code.push(VmInstr::ToInt(w));
                    }
                    _ => {
                        if let Some(ref r) = rhs {
                            self.emit_string_expr(code, r);
                        } else {
                            self.emit_const_int(code, 0);
                        }
                        code.push(VmInstr::ToInt(w));
                        match op {
                            IntOpKind::Add => code.push(VmInstr::Add),
                            IntOpKind::Sub => code.push(VmInstr::Sub),
                            IntOpKind::Mul => code.push(VmInstr::Mul),
                            IntOpKind::Div => code.push(VmInstr::Div),
                            IntOpKind::Mod => code.push(VmInstr::Mod),
                            IntOpKind::BitOr => code.push(VmInstr::BitOp(BIT_OR)),
                            IntOpKind::BitAnd => code.push(VmInstr::BitOp(BIT_AND)),
                            IntOpKind::BitXor => code.push(VmInstr::BitOp(BIT_XOR)),
                            IntOpKind::Shl => code.push(VmInstr::BitOp(BIT_SHL)),
                            IntOpKind::Sar => code.push(VmInstr::BitOp(BIT_SAR)),
                            IntOpKind::Shr => code.push(VmInstr::BitOp(BIT_SHR)),
                            IntOpKind::LogicalOr => {
                                code.push(VmInstr::StoreLocal(SCRATCH_LOCAL_RHS));
                                self.emit_const_int(code, 0);
                                code.push(VmInstr::Cmp(CMP_EQ));
                                code.push(VmInstr::Not);
                                code.push(VmInstr::ToInt(IntWidth::Bits32));
                                code.push(VmInstr::LoadLocal(SCRATCH_LOCAL_RHS));
                                self.emit_const_int(code, 0);
                                code.push(VmInstr::Cmp(CMP_EQ));
                                code.push(VmInstr::Not);
                                code.push(VmInstr::ToInt(IntWidth::Bits32));
                                code.push(VmInstr::BitOp(BIT_OR));
                            }
                            IntOpKind::LogicalAnd => {
                                code.push(VmInstr::StoreLocal(SCRATCH_LOCAL_RHS));
                                self.emit_const_int(code, 0);
                                code.push(VmInstr::Cmp(CMP_EQ));
                                code.push(VmInstr::Not);
                                code.push(VmInstr::ToInt(IntWidth::Bits32));
                                code.push(VmInstr::LoadLocal(SCRATCH_LOCAL_RHS));
                                self.emit_const_int(code, 0);
                                code.push(VmInstr::Cmp(CMP_EQ));
                                code.push(VmInstr::Not);
                                code.push(VmInstr::ToInt(IntWidth::Bits32));
                                code.push(VmInstr::BitOp(BIT_AND));
                            }
                            IntOpKind::LogicalNot | IntOpKind::BitNot => unreachable!(),
                        }
                        if w == IntWidth::Bits32 {
                            code.push(VmInstr::ToInt(IntWidth::Bits32));
                        }
                    }
                }
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::IntFmt {
                output,
                format,
                input,
                mode,
            } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_string_expr(code, format);
                self.emit_string_expr(code, input);
                match mode {
                    IntFmtMode::Int32 => {
                        code.push(VmInstr::ToInt(IntWidth::Bits32));
                        code.push(VmInstr::StrOp(STR_FMT32));
                    }
                    IntFmtMode::Int64 => {
                        code.push(VmInstr::ToInt(IntWidth::Bits64));
                        code.push(VmInstr::StrOp(STR_FMT64));
                    }
                }
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::PushPop(op) => match op {
                PushPopOp::Push(expr) => {
                    self.emit_string_expr(code, expr);
                    code.push(VmInstr::NsisPush);
                }
                PushPopOp::Pop(var) => {
                    let slot = self.resolve_var(var, context)?;
                    code.push(VmInstr::NsisPop);
                    Self::emit_store_slot(code, slot);
                }
                PushPopOp::ExchStack(depth) => {
                    code.push(VmInstr::NsisExch(*depth));
                }
                PushPopOp::ExchVar(var) => {
                    let slot = self.resolve_var(var, context)?;
                    Self::emit_load_slot(code, slot);
                    code.push(VmInstr::NsisPush);
                    code.push(VmInstr::NsisExch(1));
                    code.push(VmInstr::NsisPop);
                    Self::emit_store_slot(code, slot);
                }
            },
            IrInstruction::FindWindow {
                output,
                class,
                title,
                parent,
                after,
            } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_string_expr(code, class);
                match title {
                    Some(t) => self.emit_string_expr(code, t),
                    None => self.emit_const_str(code, ""),
                }
                match parent {
                    Some(p) => self.emit_string_expr(code, p),
                    None => self.emit_const_int(code, 0),
                }
                match after {
                    Some(a) => self.emit_string_expr(code, a),
                    None => self.emit_const_int(code, 0),
                }
                code.push(VmInstr::HostCall(HostOp::FindWindow, 4));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::SendMessage {
                output,
                hwnd,
                msg,
                wparam,
                lparam,
                timeout_ms,
            } => {
                self.emit_string_expr(code, hwnd);
                self.emit_string_expr(code, msg);
                match wparam {
                    SendMessageParam::Int(e) => {
                        code.push(VmInstr::PushBool(0));
                        self.emit_string_expr(code, e);
                    }
                    SendMessageParam::Str(e) => {
                        code.push(VmInstr::PushBool(1));
                        self.emit_string_expr(code, e);
                    }
                }
                match lparam {
                    SendMessageParam::Int(e) => {
                        code.push(VmInstr::PushBool(0));
                        self.emit_string_expr(code, e);
                    }
                    SendMessageParam::Str(e) => {
                        code.push(VmInstr::PushBool(1));
                        self.emit_string_expr(code, e);
                    }
                }
                self.emit_const_int(code, timeout_ms.map_or(-1, i64::from));
                code.push(VmInstr::HostCall(HostOp::SendMessage, 7));
                if let Some(ref out_var) = output {
                    let slot = self.resolve_var(out_var, context)?;
                    Self::emit_store_slot(code, slot);
                } else {
                    code.push(VmInstr::Pop);
                }
            }
            IrInstruction::IsWindow {
                hwnd,
                if_window,
                if_not_window,
            } => {
                self.emit_string_expr(code, hwnd);
                code.push(VmInstr::HostCall(HostOp::IsWindow, 1));
                self.emit_cond_branch(code, patches, if_window, if_not_window, exec_idx, context)?;
            }
            IrInstruction::GetDlgItem {
                output,
                dialog,
                item_id,
            } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_string_expr(code, dialog);
                self.emit_string_expr(code, item_id);
                code.push(VmInstr::HostCall(HostOp::GetDlgItem, 2));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::SetCtlColors { hwnd, colors_index } => {
                self.emit_string_expr(code, hwnd);
                self.emit_const_int(code, *colors_index as i64);
                code.push(VmInstr::HostCall(HostOp::SetCtlColors, 2));
                code.push(VmInstr::Pop);
            }
            IrInstruction::LoadAndSetImage {
                control,
                image_type,
                lr_flags,
                image_id,
                exe_resource,
                fit_width,
                fit_height,
                output,
            } => {
                match control {
                    ImageControlTarget::Hwnd(expr) => {
                        code.push(VmInstr::PushBool(1));
                        self.emit_string_expr(code, expr);
                    }
                    ImageControlTarget::DlgItemId(id) => {
                        code.push(VmInstr::PushBool(0));
                        self.emit_const_int(code, i64::from(*id));
                    }
                    ImageControlTarget::DefaultBrandingImage => {
                        code.push(VmInstr::PushBool(0));
                        let const_slot =
                            self.alloc_patchable_const(ConstValue::Int(i64::from(IDC_BRANDIMAGE)));
                        self.branding_image_const_slots.push(const_slot);
                        code.push(VmInstr::PushConst(const_slot));
                    }
                }
                self.emit_const_int(code, i64::from(image_type.to_u32()));
                self.emit_const_int(code, i64::from(*lr_flags));
                match image_id {
                    ImageId::String(expr) => {
                        code.push(VmInstr::PushBool(1));
                        self.emit_string_expr(code, expr);
                    }
                    ImageId::ResourceId(id) => {
                        code.push(VmInstr::PushBool(0));
                        self.emit_const_int(code, i64::from(*id));
                    }
                }
                code.push(VmInstr::PushBool(u8::from(*exe_resource)));
                code.push(VmInstr::PushBool(u8::from(*fit_width)));
                code.push(VmInstr::PushBool(u8::from(*fit_height)));
                code.push(VmInstr::HostCall(HostOp::LoadAndSetImage, 9));
                if let Some(ref out_var) = output {
                    let slot = self.resolve_var(out_var, context)?;
                    Self::emit_store_slot(code, slot);
                } else {
                    code.push(VmInstr::Pop);
                }
            }
            IrInstruction::CreateFont {
                output,
                face_name,
                height,
                weight,
                italic,
                underline,
                strike_out,
            } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_string_expr(code, face_name);
                match height {
                    Some(h) => {
                        self.emit_string_expr(code, h);
                        code.push(VmInstr::ToInt(IntWidth::Bits32));
                    }
                    None => self.emit_const_int(code, 0),
                }
                match weight {
                    Some(w) => {
                        self.emit_string_expr(code, w);
                        code.push(VmInstr::ToInt(IntWidth::Bits32));
                    }
                    None => self.emit_const_int(code, 0),
                }
                code.push(VmInstr::PushBool(u8::from(*italic)));
                code.push(VmInstr::PushBool(u8::from(*underline)));
                code.push(VmInstr::PushBool(u8::from(*strike_out)));
                code.push(VmInstr::HostCall(HostOp::CreateFont, 6));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::ShowWindow {
                hwnd,
                state,
                is_hide_window,
                enable_window,
            } => {
                self.emit_string_expr(code, hwnd);
                match state {
                    ShowWindowState::Cmd(cmd) => self.emit_const_int(code, i64::from(cmd.to_i32())),
                    ShowWindowState::Expr(e) => {
                        self.emit_string_expr(code, e);
                        code.push(VmInstr::ToInt(IntWidth::Bits32));
                    }
                }
                if *enable_window {
                    code.push(VmInstr::HostCall(HostOp::EnableControl, 2));
                } else {
                    code.push(VmInstr::PushBool(u8::from(*is_hide_window)));
                    code.push(VmInstr::HostCall(HostOp::ShowWindow, 3));
                }
                code.push(VmInstr::Pop);
            }
            IrInstruction::ShellExec {
                verb,
                file,
                parameters,
                show_cmd,
                wait,
                see_mask_flags,
                allow_error_ui,
            } => {
                self.emit_string_expr(code, verb);
                self.emit_string_expr(code, file);
                match parameters {
                    Some(p) => self.emit_string_expr(code, p),
                    None => self.emit_const_str(code, ""),
                }
                self.emit_const_int(code, i64::from(show_cmd.to_i32()));
                code.push(VmInstr::PushBool(u8::from(*wait)));
                self.emit_const_int(code, i64::from(*see_mask_flags));
                code.push(VmInstr::PushBool(u8::from(*allow_error_ui)));
                code.push(VmInstr::HostCall(HostOp::ShellExec, 7));
                code.push(VmInstr::Pop);
            }
            IrInstruction::Execute {
                command_line,
                wait,
                exit_code_output,
            } => {
                self.emit_string_expr(code, command_line);
                code.push(VmInstr::PushBool(u8::from(*wait)));
                code.push(VmInstr::HostCall(HostOp::Exec, 2));
                if let Some(ref var) = exit_code_output {
                    let slot = self.resolve_var(var, context)?;
                    Self::emit_store_slot(code, slot);
                } else {
                    code.push(VmInstr::Pop);
                }
            }
            IrInstruction::GetFileTime {
                file,
                high_output,
                low_output,
            } => {
                let hi_slot = self.resolve_var(high_output, context)?;
                let lo_slot = self.resolve_var(low_output, context)?;
                self.emit_string_expr(code, file);
                code.push(VmInstr::HostCall(HostOp::GetFileTime, 1));
                code.push(VmInstr::Dup);
                self.emit_const_int(code, 0);
                code.push(VmInstr::GetIndex);
                Self::emit_store_slot(code, hi_slot);
                self.emit_const_int(code, 1);
                code.push(VmInstr::GetIndex);
                Self::emit_store_slot(code, lo_slot);
            }
            IrInstruction::GetDllVersion {
                file,
                high_output,
                low_output,
                product_version,
            } => {
                let hi_slot = self.resolve_var(high_output, context)?;
                let lo_slot = self.resolve_var(low_output, context)?;
                self.emit_string_expr(code, file);
                code.push(VmInstr::PushBool(u8::from(*product_version)));
                code.push(VmInstr::HostCall(HostOp::GetDllVersion, 2));
                code.push(VmInstr::Dup);
                self.emit_const_int(code, 0);
                code.push(VmInstr::GetIndex);
                Self::emit_store_slot(code, hi_slot);
                self.emit_const_int(code, 1);
                code.push(VmInstr::GetIndex);
                Self::emit_store_slot(code, lo_slot);
            }
            IrInstruction::RegisterDll {
                dll_path,
                function,
                mode,
                no_unload,
                use_loaded_module,
            } => {
                let mode_id: i64 = match mode {
                    DllCallMode::Register => 0,
                    DllCallMode::Unregister => 1,
                    DllCallMode::PluginCall => 2,
                };
                self.emit_string_expr(code, dll_path);
                self.emit_string_expr(code, function);
                self.emit_const_int(code, mode_id);
                code.push(VmInstr::PushBool(u8::from(*no_unload)));
                code.push(VmInstr::PushBool(u8::from(*use_loaded_module)));
                code.push(VmInstr::HostCall(HostOp::DllRegister, 5));
                code.push(VmInstr::Pop);
            }
            IrInstruction::CreateShortcut {
                link_path,
                target_path,
                parameters,
                icon_file,
                icon_index,
                show_cmd,
                hotkey,
                description,
                no_working_dir,
            } => {
                self.emit_string_expr(code, link_path);
                self.emit_string_expr(code, target_path);
                match parameters {
                    Some(p) => self.emit_string_expr(code, p),
                    None => self.emit_const_str(code, ""),
                }
                match icon_file {
                    Some(ic) => self.emit_string_expr(code, ic),
                    None => self.emit_const_str(code, ""),
                }
                self.emit_const_int(code, i64::from(*icon_index));
                self.emit_const_int(
                    code,
                    i64::from(show_cmd.unwrap_or(ShowWindowCmd::ShowNormal).to_i32()),
                );
                self.emit_const_int(code, i64::from(*hotkey));
                match description {
                    Some(d) => self.emit_string_expr(code, d),
                    None => self.emit_const_str(code, ""),
                }
                code.push(VmInstr::PushBool(u8::from(*no_working_dir)));
                code.push(VmInstr::HostCall(HostOp::CreateShortcut, 9));
                code.push(VmInstr::Pop);
            }
            IrInstruction::CopyFiles {
                source,
                dest,
                silent,
                files_only,
                size_kb,
            } => {
                if let Some(kb) = size_kb {
                    *section_bytes_acc =
                        section_bytes_acc.saturating_add(u64::from(*kb).saturating_mul(1024));
                }
                self.emit_string_expr(code, source);
                self.emit_string_expr(code, dest);
                code.push(VmInstr::PushBool(u8::from(*silent)));
                code.push(VmInstr::PushBool(u8::from(*files_only)));
                code.push(VmInstr::HostCall(HostOp::CopyFiles, 4));
                code.push(VmInstr::Pop);
            }
            IrInstruction::Reboot => {
                code.push(VmInstr::HostCall(HostOp::Reboot, 0));
                code.push(VmInstr::Pop);
            }
            IrInstruction::WriteIni { ini_file, action } => {
                self.emit_string_expr(code, ini_file);
                match action {
                    IniWriteAction::WriteStr {
                        section,
                        key,
                        value,
                    } => {
                        self.emit_string_expr(code, section);
                        self.emit_string_expr(code, key);
                        self.emit_string_expr(code, value);
                    }
                    IniWriteAction::DeleteStr { section, key } => {
                        self.emit_string_expr(code, section);
                        self.emit_string_expr(code, key);
                        code.push(VmInstr::PushNull);
                    }
                    IniWriteAction::DeleteSection { section } => {
                        self.emit_string_expr(code, section);
                        code.push(VmInstr::PushNull);
                        code.push(VmInstr::PushNull);
                    }
                    IniWriteAction::Flush => {
                        code.push(VmInstr::PushNull);
                        code.push(VmInstr::PushNull);
                        code.push(VmInstr::PushNull);
                    }
                }
                code.push(VmInstr::HostCall(HostOp::IniWrite, 4));
                code.push(VmInstr::Pop);
            }
            IrInstruction::ReadIniStr {
                output,
                ini_file,
                section,
                key,
            } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_string_expr(code, ini_file);
                self.emit_string_expr(code, section);
                self.emit_string_expr(code, key);
                code.push(VmInstr::HostCall(HostOp::IniRead, 3));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::DelReg {
                root,
                subkey,
                action,
            } => {
                self.emit_const_int(code, i64::from(root.to_u8()));
                self.emit_string_expr(code, subkey);
                match action {
                    DelRegAction::Value(val_name) => {
                        self.emit_string_expr(code, val_name);
                        self.emit_const_int(code, 0);
                    }
                    DelRegAction::Key {
                        only_if_no_subkeys,
                        only_if_no_values,
                    } => {
                        code.push(VmInstr::PushNull);
                        let flags = i64::from(*only_if_no_subkeys)
                            | (i64::from(*only_if_no_values) << 1);
                        self.emit_const_int(code, flags);
                    }
                }
                code.push(VmInstr::HostCall(HostOp::RegDelete, 4));
                code.push(VmInstr::Pop);
            }
            IrInstruction::WriteReg {
                root,
                subkey,
                value_name,
                value,
            } => {
                self.emit_const_int(code, i64::from(root.to_u8()));
                self.emit_string_expr(code, subkey);
                self.emit_string_expr(code, value_name);
                match value {
                    RegWriteValue::Str(s) => {
                        self.emit_const_int(code, i64::from(RegValueKind::Sz.to_u8()));
                        self.emit_string_expr(code, s);
                    }
                    RegWriteValue::ExpandStr(s) => {
                        self.emit_const_int(code, i64::from(RegValueKind::ExpandSz.to_u8()));
                        self.emit_string_expr(code, s);
                    }
                    RegWriteValue::Dword(s) => {
                        self.emit_const_int(code, i64::from(RegValueKind::Dword.to_u8()));
                        self.emit_string_expr(code, s);
                        code.push(VmInstr::ToInt(IntWidth::Bits64));
                    }
                    RegWriteValue::Binary(bin) => {
                        self.emit_const_int(code, i64::from(RegValueKind::Binary.to_u8()));
                        let id = self.resolve_reg_binary(bin, context)?;
                        self.emit_const_int(code, i64::from(id));
                    }
                    RegWriteValue::MultiStr(bin) => {
                        self.emit_const_int(code, i64::from(RegValueKind::MultiSz.to_u8()));
                        let id = self.resolve_reg_binary(bin, context)?;
                        self.emit_const_int(code, i64::from(id));
                    }
                    RegWriteValue::None(bin) => {
                        self.emit_const_int(code, i64::from(RegValueKind::None.to_u8()));
                        let id = self.resolve_reg_binary(bin, context)?;
                        self.emit_const_int(code, i64::from(id));
                    }
                }
                code.push(VmInstr::HostCall(HostOp::RegWrite, 5));
                code.push(VmInstr::Pop);
            }
            IrInstruction::ReadRegStr {
                output,
                root,
                subkey,
                value_name,
                as_dword,
            } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_const_int(code, i64::from(root.to_u8()));
                self.emit_string_expr(code, subkey);
                self.emit_string_expr(code, value_name);
                code.push(VmInstr::PushBool(u8::from(*as_dword)));
                code.push(VmInstr::HostCall(HostOp::RegRead, 4));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::RegEnum {
                output,
                root,
                subkey,
                index,
                enumerate_keys,
            } => {
                let slot = self.resolve_var(output, context)?;
                self.emit_const_int(code, i64::from(root.to_u8()));
                self.emit_string_expr(code, subkey);
                self.emit_string_expr(code, index);
                code.push(VmInstr::ToInt(IntWidth::Bits32));
                code.push(VmInstr::PushBool(u8::from(*enumerate_keys)));
                code.push(VmInstr::HostCall(HostOp::RegEnum, 4));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::FileClose { handle } => {
                let slot = self.resolve_var(handle, context)?;
                Self::emit_load_slot(code, slot);
                code.push(VmInstr::HostCall(HostOp::FileClose, 1));
                code.push(VmInstr::Pop);
            }
            IrInstruction::FileOpen {
                handle_output,
                path,
                mode,
            } => {
                let slot = self.resolve_var(handle_output, context)?;
                let mode_str = match mode {
                    FileOpenMode::Read => "r",
                    FileOpenMode::Write => "w",
                    FileOpenMode::Append => "a",
                };
                self.emit_string_expr(code, path);
                self.emit_const_str(code, mode_str);
                code.push(VmInstr::HostCall(HostOp::FileOpen, 2));
                Self::emit_store_slot(code, slot);
            }
            IrInstruction::FileWrite {
                handle,
                data,
                write_byte,
            } => {
                let hslot = self.resolve_var(handle, context)?;
                Self::emit_load_slot(code, hslot);
                self.emit_string_expr(code, data);
                code.push(VmInstr::PushBool(u8::from(*write_byte)));
                code.push(VmInstr::PushBool(0)); // utf16 = false
                code.push(VmInstr::PushBool(0)); // write_bom = false
                code.push(VmInstr::HostCall(HostOp::FileWrite, 5));
                code.push(VmInstr::Pop);
            }
            IrInstruction::FileRead {
                handle,
                output,
                max_len,
                read_byte,
            } => {
                let hslot = self.resolve_var(handle, context)?;
                let oslot = self.resolve_var(output, context)?;
                Self::emit_load_slot(code, hslot);
                match max_len {
                    Some(m) => {
                        self.emit_string_expr(code, m);
                        code.push(VmInstr::ToInt(IntWidth::Bits32));
                    }
                    None => code.push(VmInstr::PushNull),
                }
                code.push(VmInstr::PushBool(u8::from(*read_byte)));
                code.push(VmInstr::PushBool(0)); // utf16 = false
                code.push(VmInstr::HostCall(HostOp::FileRead, 4));
                Self::emit_store_slot(code, oslot);
            }
            IrInstruction::FileSeek {
                handle,
                offset,
                origin,
                position_output,
            } => {
                let hslot = self.resolve_var(handle, context)?;
                Self::emit_load_slot(code, hslot);
                self.emit_string_expr(code, offset);
                code.push(VmInstr::ToInt(IntWidth::Bits64));
                self.emit_const_int(code, i64::from(origin.to_i32()));
                code.push(VmInstr::HostCall(HostOp::FileSeek, 3));
                if let Some(ref pos_var) = position_output {
                    let oslot = self.resolve_var(pos_var, context)?;
                    Self::emit_store_slot(code, oslot);
                } else {
                    code.push(VmInstr::Pop);
                }
            }
            IrInstruction::FileWriteUtf16Le {
                handle,
                data,
                write_word,
                write_bom,
            } => {
                let hslot = self.resolve_var(handle, context)?;
                Self::emit_load_slot(code, hslot);
                self.emit_string_expr(code, data);
                code.push(VmInstr::PushBool(u8::from(*write_word)));
                code.push(VmInstr::PushBool(1)); // utf16 = true
                code.push(VmInstr::PushBool(u8::from(*write_bom)));
                code.push(VmInstr::HostCall(HostOp::FileWrite, 5));
                code.push(VmInstr::Pop);
            }
            IrInstruction::FileReadUtf16Le {
                handle,
                output,
                max_len,
                read_word,
            } => {
                let hslot = self.resolve_var(handle, context)?;
                let oslot = self.resolve_var(output, context)?;
                Self::emit_load_slot(code, hslot);
                match max_len {
                    Some(m) => {
                        self.emit_string_expr(code, m);
                        code.push(VmInstr::ToInt(IntWidth::Bits32));
                    }
                    None => code.push(VmInstr::PushNull),
                }
                code.push(VmInstr::PushBool(u8::from(*read_word)));
                code.push(VmInstr::PushBool(1)); // utf16 = true
                code.push(VmInstr::HostCall(HostOp::FileRead, 4));
                Self::emit_store_slot(code, oslot);
            }
            IrInstruction::FindClose { handle } => {
                let hslot = self.resolve_var(handle, context)?;
                Self::emit_load_slot(code, hslot);
                code.push(VmInstr::HostCall(HostOp::FindClose, 1));
                code.push(VmInstr::Pop);
            }
            IrInstruction::FindNext {
                handle,
                filename_output,
            } => {
                let hslot = self.resolve_var(handle, context)?;
                let oslot = self.resolve_var(filename_output, context)?;
                Self::emit_load_slot(code, hslot);
                code.push(VmInstr::HostCall(HostOp::FindNext, 1));
                Self::emit_store_slot(code, oslot);
            }
            IrInstruction::FindFirst {
                handle_output,
                filename_output,
                filespec,
            } => {
                let hslot = self.resolve_var(handle_output, context)?;
                let fslot = self.resolve_var(filename_output, context)?;
                self.emit_string_expr(code, filespec);
                code.push(VmInstr::HostCall(HostOp::FindFirst, 1));
                code.push(VmInstr::Dup);
                self.emit_const_int(code, 0);
                code.push(VmInstr::GetIndex);
                Self::emit_store_slot(code, hslot);
                self.emit_const_int(code, 1);
                code.push(VmInstr::GetIndex);
                Self::emit_store_slot(code, fslot);
            }
            IrInstruction::WriteUninstaller { path } => {
                self.has_write_uninstaller = true;
                self.emit_string_expr(code, path);
                code.push(VmInstr::HostCall(HostOp::WriteUninstaller, 1));
                code.push(VmInstr::Pop);
            }
            IrInstruction::SectionSet { section, mode } => {
                let op_code: i64 = match mode {
                    SectionSetMode::SetText(_) => 0,
                    SectionSetMode::GetText(_) => 1,
                    SectionSetMode::SetFlags(_) => 2,
                    SectionSetMode::GetFlags(_) => 3,
                    SectionSetMode::SetInstTypes(_) => 4,
                    SectionSetMode::GetInstTypes(_) => 5,
                    SectionSetMode::SetSize(_) => 6,
                    SectionSetMode::GetSize(_) => 7,
                };
                self.emit_const_int(code, op_code);
                match section {
                    SectionRef::Index(i) => self.emit_const_int(code, *i as i64),
                    SectionRef::Named(id) => {
                        let idx = self.prog.section_index_by_id(id).ok_or_else(|| {
                            CompileError::UnresolvedSymbol {
                                kind: "section",
                                name: id.clone(),
                                context: context.to_string(),
                            }
                        })?;
                        self.emit_const_int(code, idx as i64);
                    }
                    SectionRef::Dynamic(expr) => {
                        self.emit_string_expr(code, expr);
                        code.push(VmInstr::ToInt(IntWidth::Bits32));
                    }
                }
                match mode {
                    SectionSetMode::SetText(e) => {
                        self.emit_string_expr(code, e);
                        code.push(VmInstr::HostCall(HostOp::SectionProp, 3));
                        code.push(VmInstr::Pop);
                    }
                    SectionSetMode::SetFlags(e)
                    | SectionSetMode::SetInstTypes(e)
                    | SectionSetMode::SetSize(e) => {
                        self.emit_string_expr(code, e);
                        code.push(VmInstr::ToInt(IntWidth::Bits64));
                        code.push(VmInstr::HostCall(HostOp::SectionProp, 3));
                        code.push(VmInstr::Pop);
                    }
                    SectionSetMode::GetText(v)
                    | SectionSetMode::GetFlags(v)
                    | SectionSetMode::GetInstTypes(v)
                    | SectionSetMode::GetSize(v) => {
                        let oslot = self.resolve_var(v, context)?;
                        code.push(VmInstr::PushNull);
                        code.push(VmInstr::HostCall(HostOp::SectionProp, 3));
                        Self::emit_store_slot(code, oslot);
                    }
                }
            }
            IrInstruction::InstTypeSet { mode } => match mode {
                InstTypeSetMode::SetText { index, text } => {
                    self.emit_const_int(code, 0);
                    self.emit_string_expr(code, index);
                    code.push(VmInstr::ToInt(IntWidth::Bits32));
                    self.emit_string_expr(code, text);
                    code.push(VmInstr::HostCall(HostOp::InstTypeProp, 3));
                    code.push(VmInstr::Pop);
                }
                InstTypeSetMode::GetText { index, output } => {
                    let oslot = self.resolve_var(output, context)?;
                    self.emit_const_int(code, 1);
                    self.emit_string_expr(code, index);
                    code.push(VmInstr::ToInt(IntWidth::Bits32));
                    code.push(VmInstr::PushNull);
                    code.push(VmInstr::HostCall(HostOp::InstTypeProp, 3));
                    Self::emit_store_slot(code, oslot);
                }
                InstTypeSetMode::SetCurrent { index } => {
                    self.emit_const_int(code, 2);
                    self.emit_string_expr(code, index);
                    code.push(VmInstr::ToInt(IntWidth::Bits32));
                    code.push(VmInstr::PushNull);
                    code.push(VmInstr::HostCall(HostOp::InstTypeProp, 3));
                    code.push(VmInstr::Pop);
                }
                InstTypeSetMode::GetCurrent { output } => {
                    let oslot = self.resolve_var(output, context)?;
                    self.emit_const_int(code, 3);
                    self.emit_const_int(code, 0);
                    code.push(VmInstr::PushNull);
                    code.push(VmInstr::HostCall(HostOp::InstTypeProp, 3));
                    Self::emit_store_slot(code, oslot);
                }
            },
            IrInstruction::GetOsInfo { output, op } => {
                let oslot = self.resolve_var(output, context)?;
                match op {
                    GetOsInfoOp::KnownFolderPath { folder_id } => {
                        self.emit_string_expr(code, folder_id);
                        code.push(VmInstr::HostCall(HostOp::ResolveKnownFolderByGuid, 1));
                        Self::emit_store_slot(code, oslot);
                    }
                    GetOsInfoOp::WinVer(field) => {
                        let fid: i64 = match field {
                            WinVerField::Major => 0,
                            WinVerField::Minor => 1,
                            WinVerField::Build => 2,
                            WinVerField::ServicePack => 3,
                            WinVerField::Product => 4,
                            WinVerField::NtddiMajMin => 5,
                        };
                        self.emit_const_int(code, fid);
                        code.push(VmInstr::HostCall(HostOp::GetWinVer, 1));
                        Self::emit_store_slot(code, oslot);
                    }
                    GetOsInfoOp::ReadMemory { address, .. } => {
                        if is_native_machine_arch_address(address.as_str()) {
                            code.push(VmInstr::HostCall(
                                HostOp::SystemIntrinsic(SystemIntrinsicOp::ReadNativeMachineArch),
                                0,
                            ));
                            Self::emit_store_slot(code, oslot);
                        } else {
                            return Err(CompileError::InvalidConfig(format!(
                                "arbitrary ReadMemory address '{}' in {context} is disallowed in RSIS (only 0x7FFE002E native machine arch probe is supported)",
                                address.as_str()
                            )));
                        }
                    }
                }
            }
            IrInstruction::LockWindow { locked } => {
                code.push(VmInstr::PushBool(u8::from(*locked)));
                code.push(VmInstr::HostCall(HostOp::LockWindow, 1));
                code.push(VmInstr::Pop);
            }
            IrInstruction::GetLabelAddr { output, target } => {
                let oslot = self.resolve_var(output, context)?;
                match target {
                    JumpTarget::Next | JumpTarget::Nop => {
                        self.emit_const_int(code, 0);
                    }
                    JumpTarget::Return => {
                        let const_slot = self.alloc_patchable_const(ConstValue::Int(0));
                        code.push(VmInstr::PushConst(const_slot));
                        patches.push(PendingPatchKind::CodeTargetConst {
                            const_slot,
                            target: JumpTarget::Return,
                            exec_idx,
                            context: context.to_string(),
                        });
                    }
                    JumpTarget::Label(_) | JumpTarget::Relative(_) => {
                        let const_slot = self.alloc_patchable_const(ConstValue::Int(0));
                        code.push(VmInstr::PushConst(const_slot));
                        patches.push(PendingPatchKind::CodeTargetConst {
                            const_slot,
                            target: target.clone(),
                            exec_idx,
                            context: context.to_string(),
                        });
                    }
                    JumpTarget::Var(v) => {
                        let vslot = self.resolve_var(v, context)?;
                        Self::emit_load_slot(code, vslot);
                    }
                }
                Self::emit_store_slot(code, oslot);
            }
            IrInstruction::GetFunctionAddr { output, function } => {
                let oslot = self.resolve_var(output, context)?;
                let fid = self.lookup_function(function.as_str()).ok_or_else(|| {
                    CompileError::UnresolvedSymbol {
                        kind: "function",
                        name: function.as_str().to_string(),
                        context: context.to_string(),
                    }
                })?;
                let target_id = self.intern_code_target(CodeTarget::Function(fid));
                self.emit_const_int(code, i64::from(target_id));
                Self::emit_store_slot(code, oslot);
            }
            IrInstruction::BuiltinPluginCall { plugin, args, .. } => {
                // Push inline args onto `nsis_stack` in reverse so `args[0]` is on top and any
                // previously pushed stack arguments (e.g. `MUI_LANGDLL_DISPLAY` / `nsDialogs.nsh`)
                // remain preserved beneath them.
                for arg in args.iter().rev() {
                    self.emit_string_expr(code, arg);
                    code.push(VmInstr::NsisPush);
                }
                let host_op = match plugin {
                    BuiltinPluginCall::NsDialogs(op) => HostOp::NsDialogs(*op),
                    BuiltinPluginCall::StartMenu(op) => HostOp::StartMenu(*op),
                    BuiltinPluginCall::LangDllDialog => HostOp::LangDllDialog,
                    BuiltinPluginCall::UserInfo(op) => HostOp::UserInfo(*op),
                    BuiltinPluginCall::System(op) => HostOp::SystemIntrinsic(*op),
                };
                code.push(VmInstr::HostCall(host_op, 0));
                code.push(VmInstr::Pop);
            }
        }
        Ok(())
    }

    fn resolve_reg_binary(
        &mut self,
        bin: &RegBinaryData,
        context: &str,
    ) -> Result<u32, CompileError> {
        match bin {
            RegBinaryData::Asset(r) => self.remap_datablock_ref(*r).ok_or_else(|| {
                CompileError::InvalidConfig(format!(
                    "invalid DatablockRef({}) in registry binary value ({context})",
                    r.0
                ))
            }),
            RegBinaryData::Inline(bytes) => Ok(self.add_inline_asset(bytes.clone())),
        }
    }

    /// Pass 2: resolve all local labels, relative jumps, cross-function `.global` labels,
    /// `Call :label`, and `GetLabelAddress` constant entries.
    fn resolve_all_patches(&mut self) -> Result<(), CompileError> {
        let states = std::mem::take(&mut self.func_states);

        for state in states {
            let fid = state.func_id;
            for patch in &state.patches {
                match patch {
                    PendingPatchKind::Branch {
                        instr_pc,
                        target,
                        exec_idx,
                        context,
                    } => {
                        let (target_fid, target_pc) =
                            self.resolve_jump_target(&state, target, *exec_idx, context)?;
                        if target_fid == fid {
                            patch_local_jump(
                                &mut self.functions[fid as usize].code,
                                *instr_pc,
                                target_pc,
                            );
                        } else {
                            // Cross-function `.global` label jump via a tiny trampoline appended
                            // after the function's return instruction.
                            let code_target_id = self.intern_code_target(CodeTarget::Label {
                                func_id: target_fid,
                                pc: target_pc,
                            });
                            let const_idx =
                                self.intern_const(ConstValue::Int(i64::from(code_target_id)));
                            let func_code = &mut self.functions[fid as usize].code;
                            let tramp_pc = func_code.len() as u32;
                            func_code.push(VmInstr::PushConst(const_idx));
                            func_code.push(VmInstr::JumpDynamic);
                            patch_local_jump(func_code, *instr_pc, tramp_pc);
                        }
                    }
                    PendingPatchKind::CodeTargetConst {
                        const_slot,
                        target,
                        exec_idx,
                        context,
                    } => {
                        let (target_fid, target_pc) =
                            self.resolve_jump_target(&state, target, *exec_idx, context)?;
                        let code_target_id = self.intern_code_target(CodeTarget::Label {
                            func_id: target_fid,
                            pc: target_pc,
                        });
                        self.const_pool[*const_slot as usize] =
                            ConstValue::Int(i64::from(code_target_id));
                    }
                }
            }
        }
        Ok(())
    }

    fn resolve_jump_target(
        &self,
        state: &FunctionLowerState,
        target: &JumpTarget,
        exec_idx: usize,
        context: &str,
    ) -> Result<(u32, u32), CompileError> {
        match target {
            JumpTarget::Return => Ok((state.func_id, state.return_pc)),
            JumpTarget::Relative(offset) => {
                let count = state.exec_instr_pcs.len();
                let resolved = exec_idx as isize + *offset as isize;
                if resolved < 0 || resolved > count as isize {
                    return Err(CompileError::InvalidRelativeJump {
                        offset: *offset,
                        entry_index: exec_idx,
                        resolved,
                        entry_count: count,
                        context: context.to_string(),
                    });
                }
                let pc = if resolved as usize == count {
                    state.return_pc
                } else {
                    state.exec_instr_pcs[resolved as usize]
                };
                Ok((state.func_id, pc))
            }
            JumpTarget::Label(name) => {
                let key = name.to_ascii_lowercase();
                if let Some(&pc) = state.local_labels.get(&key) {
                    return Ok((state.func_id, pc));
                }
                if name.starts_with('.') {
                    if let Some(&(target_fid, target_pc)) = self.global_labels.get(&key) {
                        return Ok((target_fid, target_pc));
                    }
                }
                Err(CompileError::UnresolvedSymbol {
                    kind: "label",
                    name: name.clone(),
                    context: context.to_string(),
                })
            }
            JumpTarget::Next | JumpTarget::Nop => {
                let next_idx = exec_idx + 1;
                let pc = state
                    .exec_instr_pcs
                    .get(next_idx)
                    .copied()
                    .unwrap_or(state.return_pc);
                Ok((state.func_id, pc))
            }
            JumpTarget::Var(_) => Err(CompileError::InvalidConfig(format!(
                "unexpected dynamic JumpTarget::Var in static patch resolution ({context})"
            ))),
        }
    }
}

fn lower_program(
    ir: &InstallerIr,
    prog: &ProgramIr,
    planned: &PlannedManifestLanguages,
    is_uninstall: bool,
) -> Result<LoweredProgram, CompileError> {
    let mut ctx = ProgramLoweringCtx::new(ir, prog, planned, is_uninstall);

    // 1. Pre-reserve VM functions for every named FunctionIr (case-insensitive map).
    for func in prog.functions.values() {
        let fid = ctx.reserve_function(&func.name);
        ctx.func_ids.insert(func.name.to_ascii_lowercase(), fid);
    }

    // 2. Emit all named functions.
    for func in prog.functions.values() {
        let fid = ctx.func_ids[&func.name.to_ascii_lowercase()];
        let label = format!("function '{}'", func.name);
        ctx.emit_body(fid, &func.body, &label, None)?;
    }

    // 3. Emit all sections & build ManifestSections.
    let mut manifest_sections: Vec<ManifestSection> = Vec::with_capacity(prog.sections.len());
    for (idx, sec) in prog.sections.iter().enumerate() {
        let is_marker = sec.is_group_start() || sec.is_group_end();
        let (func_id, size_kb) = if is_marker {
            (None, i64::from(sec.extra_size_kb))
        } else {
            let fn_name = format!(
                "__nsi_sec_{}_{}",
                if is_uninstall { "un" } else { "in" },
                idx
            );
            let fid = ctx.reserve_function(&fn_name);
            let mut extracted_bytes = 0u64;
            let label = format!("section #{idx} ('{}')", sec.name);
            ctx.emit_body(fid, &sec.body, &label, Some(&mut extracted_bytes))?;
            let kb = (extracted_bytes.div_ceil(1024) as i64).saturating_add(i64::from(sec.extra_size_kb));
            (Some(fid), kb)
        };

        manifest_sections.push(ManifestSection {
            name: ctx.parse_template(&sec.name),
            flags: sec.flags,
            inst_types_mask: sec.inst_types_mask,
            size_kb,
            func_id,
        });
    }

    // Normalize section InstType masks & initial selection matching NSIS `PrepareInstTypes`.
    normalize_section_inst_types(&mut manifest_sections, !prog.inst_types.is_empty());

    // 4. Resolve all label/relative/cross-function jump patches (Pass 2).
    ctx.resolve_all_patches()?;

    // 5. Populate lifecycle callbacks array.
    let mut callbacks = [None; CallbackKind::COUNT];
    for kind in CallbackKind::ALL {
        if let Some(cb_func) = prog.get_callback(kind, is_uninstall) {
            callbacks[kind.as_index()] = ctx.lookup_function(&cb_func.name);
        }
    }

    // 6. Lower wizard pages & track UsedDialogs.
    let mut used_dialogs = UsedDialogs::default();
    let mut lang_warnings = Vec::new();
    let pages = lower_pages(
        ir,
        prog,
        planned,
        &ctx,
        is_uninstall,
        &mut used_dialogs,
        &mut lang_warnings,
    )?;

    // 7. Lower language tables into ManifestLanguage entries.
    let languages: Vec<ManifestLanguage> = planned
        .languages
        .iter()
        .map(|pl| {
            let strings = pl
                .strings
                .iter()
                .enumerate()
                .map(|(slot_idx, raw)| {
                    if planned.slots[slot_idx].process {
                        parse_nsis_template(raw, ir, planned)
                    } else {
                        StringTemplate::literal(raw.clone())
                    }
                })
                .collect();
            ManifestLanguage {
                lang_id: pl.lang_id,
                font_name: pl.font_name.clone(),
                font_size: pl.font_size,
                rtl: pl.rtl,
                dlg_offset: pl.dlg_offset,
                strings,
                builtin_slots: pl.builtin_slots,
            }
        })
        .collect();

    let inst_types: Vec<StringTemplate> = prog
        .inst_types
        .iter()
        .map(|t| ctx.parse_template(t))
        .collect();
    let custom_inst_type_text = prog
        .custom_inst_type_text
        .as_deref()
        .map(|s| ctx.parse_template(s));

    let cfg = &ir.config;
    let num_globals = u16::try_from(ir.variables.total_var_count()).map_err(|_| {
        CompileError::Overflow("total variable count exceeds u16::MAX".into())
    })?;

    let install_dir_auto_append = cfg.install_dir_auto_append.clone().or_else(|| {
        cfg.install_dir
            .as_deref()
            .and_then(derive_install_dir_auto_append)
    });

    let manifest = RsisManifest {
        ui_flags: cfg.effective_common_flags(is_uninstall),
        install_dir_default: cfg.install_dir.as_deref().map(|s| ctx.parse_template(s)),
        install_dir_auto_append,
        install_dir_reg: cfg.install_dir_reg_key.as_ref().map(|r| ManifestInstallDirReg {
            root: r.root,
            subkey: r.subkey.clone(),
            value_name: r.value_name.clone(),
        }),
        bg_gradient: cfg.bg_gradient.map(|bg| ManifestBgGradient {
            top_color: bg.top_color,
            bottom_color: bg.bottom_color,
            text_color: bg.text_color,
        }),
        bg_font: cfg.bg_font.clone(),
        install_colors: cfg.install_colors.map(|ic| match ic {
            InstallColorsSpec::Windows => ManifestInstallColors::Windows,
            InstallColorsSpec::Custom {
                foreground,
                background,
            } => ManifestInstallColors::Custom {
                foreground,
                background,
            },
        }),
        license_bg: cfg
            .license_bg
            .map_or(-COLOR_BTNFACE, |lb| lb.to_header_value()),
        ctl_colors: prog.ctl_colors.clone(),
        callbacks,
        pages,
        sections: manifest_sections,
        inst_types,
        custom_inst_type_text,
        languages,
        num_globals,
        uninstaller: None,
        vm: VmModule {
            const_pool: ctx.const_pool,
            code_targets: ctx.code_targets,
            functions: ctx.functions,
        },
        identity: None,
        mui2_meta: None,
    };

    Ok(LoweredProgram {
        manifest,
        assets: ctx.assets,
        used_dialogs,
        has_write_uninstaller: ctx.has_write_uninstaller,
        branding_image_const_slots: ctx.branding_image_const_slots,
        lang_warnings,
    })
}

fn lower_pages(
    ir: &InstallerIr,
    prog: &ProgramIr,
    planned: &PlannedManifestLanguages,
    ctx: &ProgramLoweringCtx<'_>,
    is_uninstall: bool,
    used_dialogs: &mut UsedDialogs,
    lang_warnings: &mut Vec<LangWarning>,
) -> Result<Vec<ManifestPage>, CompileError> {
    let is_silent = if is_uninstall {
        ir.config.silent_uninstall == SilentUninstallMode::Silent
    } else {
        matches!(
            ir.config.silent_install,
            SilentInstallMode::Silent | SilentInstallMode::SilentLog
        )
    };

    let raw_pages: Vec<PageIr> = if prog.pages.is_empty() {
        if is_silent {
            Vec::new()
        } else if is_uninstall {
            vec![
                PageIr::new(PageKind::UninstConfirm),
                PageIr::new(PageKind::InstFiles),
                PageIr::new(PageKind::Completed),
            ]
        } else {
            let mut synth = Vec::new();
            if ir.resources.license_data.is_some() {
                synth.push(PageIr::new(PageKind::License));
            }
            let visible_sections = prog
                .sections
                .iter()
                .filter(|s| !s.name.is_empty() && !s.is_group_end())
                .count();
            if visible_sections > 1 || !prog.inst_types.is_empty() {
                synth.push(PageIr::new(PageKind::Components));
            }
            if ir.config.install_dir.is_some() {
                synth.push(PageIr::new(PageKind::Directory));
            }
            synth.push(PageIr::new(PageKind::InstFiles));
            synth.push(PageIr::new(PageKind::Completed));
            synth
        }
    } else {
        // Ensure a `Completed` sentinel page immediately follows every `InstFiles` page if omitted.
        let mut expanded = Vec::with_capacity(prog.pages.len() + 1);
        for (i, p) in prog.pages.iter().enumerate() {
            expanded.push(p.clone());
            if p.kind == PageKind::InstFiles {
                let next_is_completed = prog
                    .pages
                    .get(i + 1)
                    .is_some_and(|np| np.kind == PageKind::Completed);
                if !next_is_completed {
                    expanded.push(PageIr::new(PageKind::Completed));
                }
            }
        }
        expanded
    };

    if !raw_pages.is_empty() {
        used_dialogs.main = true;
    }

    let mut out = Vec::with_capacity(raw_pages.len());

    for (idx, p) in raw_pages.iter().enumerate() {
        let eff_lfs = p
            .license_force_selection
            .as_ref()
            .or(ir.config.license_force_selection.as_ref());

        let dlg_id = if let Some(explicit) = p.dlg_id {
            explicit
        } else if p.kind == PageKind::License {
            eff_lfs
                .map(|l| l.dialog_id() as i32)
                .unwrap_or(IDD_LICENSE as i32)
        } else {
            p.kind.default_dlg_id()
        };

        mark_used_dialog(used_dialogs, p.kind, dlg_id);

        let mut flags = p.flags | PF_NEXT_ENABLE | PF_CANCEL_ENABLE;
        if idx > 0 {
            flags |= PF_BACK_SHOW | PF_BACK_ENABLE;
        }
        if p.kind == PageKind::Directory && p.dir_verify_mode == Some(DirVerifyMode::Leave) {
            flags |= PF_DIR_NO_BTN_DISABLE;
        }

        let mut parms: [Option<StringTemplate>; 5] = [
            p.parms[0].as_deref().map(|s| ctx.parse_template(s)),
            p.parms[1].as_deref().map(|s| ctx.parse_template(s)),
            p.parms[2].as_deref().map(|s| ctx.parse_template(s)),
            p.parms[3].as_deref().map(|s| ctx.parse_template(s)),
            p.parms[4].as_deref().map(|s| ctx.parse_template(s)),
        ];

        let mut license_body: Option<LicenseBody> = None;
        if p.kind == PageKind::License {
            match eff_lfs {
                Some(LicenseForceSelection::Off) | None => {
                    flags |= PF_LICENSE_NO_FORCE_SELECTION;
                }
                Some(LicenseForceSelection::Checkbox { .. })
                | Some(LicenseForceSelection::RadioButtons { .. }) => {
                    flags |= PF_LICENSE_FORCE_SELECTION;
                }
            }
            if (flags & PF_LICENSE_FORCE_SELECTION) == 0 {
                flags |= PF_LICENSE_SELECTED;
            }

            let eff_lic = p
                .license_data
                .as_ref()
                .or(ir.resources.license_data.as_ref());
            if let Some(lic) = eff_lic {
                match lic {
                    LicenseData::Text(s) => {
                        if s.starts_with("{\\rtf") {
                            flags |= PF_LICENSE_STREAM;
                            license_body = Some(LicenseBody::Rtf(s.as_bytes().to_vec()));
                        } else {
                            license_body = Some(LicenseBody::Text(s.clone()));
                        }
                    }
                    LicenseData::Rtf(s) => {
                        flags |= PF_LICENSE_STREAM;
                        license_body = Some(LicenseBody::Rtf(s.as_bytes().to_vec()));
                    }
                    LicenseData::File(path) => {
                        let body = load_license_file_bom_aware(path)?;
                        if matches!(body, LicenseBody::Rtf(_)) {
                            flags |= PF_LICENSE_STREAM;
                        }
                        license_body = Some(body);
                    }
                    LicenseData::LangString(name) => {
                        if let Some(slot) = planned.slot_index(name) {
                            parms[1] = Some(StringTemplate(vec![TemplatePart::LangStr(slot)]));
                        } else {
                            lang_warnings.push(LangWarning::UndefinedLangString {
                                name: name.clone(),
                            });
                        }
                    }
                }
            }
        }

        let pre_func = resolve_page_func(ctx, p.pre_func.as_ref(), idx, "pre")?;
        let show_func = resolve_page_func(ctx, p.show_func.as_ref(), idx, "show")?;
        let leave_func = resolve_page_func(ctx, p.leave_func.as_ref(), idx, "leave")?;

        let dir_var_global = if let Some(ref dv) = p.dir_verify_var {
            ctx.resolve_var(dv, &format!("page #{idx} DirVar"))?
        } else if let Some(ref dv) = ir.config.dir_var {
            ctx.resolve_var(dv, "global DirVar")?
        } else {
            INST_INSTDIR
        };

        out.push(ManifestPage {
            kind: p.kind,
            dlg_id,
            flags,
            pre_func,
            show_func,
            leave_func,
            caption: p.caption.as_deref().map(|s| ctx.parse_template(s)),
            back_text: p.back.as_deref().map(|s| ctx.parse_template(s)),
            next_text: p.next.as_deref().map(|s| ctx.parse_template(s)),
            click_next_text: p.clicknext.as_deref().map(|s| ctx.parse_template(s)),
            cancel_text: p.cancel.as_deref().map(|s| ctx.parse_template(s)),
            parms,
            license_body,
            dir_var_global,
            controls: Vec::new(),
        });
    }

    // Clear cancel on last page unless explicitly enabled.
    if let Some(last) = out.last_mut() {
        let enable_cancel = if is_uninstall {
            ir.config.uninst_enable_last_page_cancel
        } else {
            ir.config.enable_last_page_cancel
        };
        if !enable_cancel {
            last.flags &= !PF_CANCEL_ENABLE;
        }
    }

    Ok(out)
}

fn resolve_page_func(
    ctx: &ProgramLoweringCtx<'_>,
    func_ref: Option<&nsi_rs::ir::FunctionRef>,
    page_idx: usize,
    role: &str,
) -> Result<Option<u32>, CompileError> {
    let Some(fref) = func_ref else {
        return Ok(None);
    };
    let fid = ctx.lookup_function(fref.as_str()).ok_or_else(|| {
        CompileError::UnresolvedSymbol {
            kind: "page callback function",
            name: fref.as_str().to_string(),
            context: format!("page #{page_idx} ({role})"),
        }
    })?;
    Ok(Some(fid))
}

fn mark_used_dialog(used: &mut UsedDialogs, kind: PageKind, dlg_id: i32) {
    match kind {
        PageKind::License => match dlg_id {
            x if x == IDD_LICENSE_FSRB as i32 => used.license_fsrb = true,
            x if x == IDD_LICENSE_FSCB as i32 => used.license_fscb = true,
            _ => used.license_normal = true,
        },
        PageKind::Components => used.selcom = true,
        PageKind::Directory => used.dir = true,
        PageKind::UninstConfirm => used.uninstconfirm = true,
        PageKind::InstFiles => used.instlog = true,
        PageKind::Welcome => used.welcome = true,
        PageKind::Finish => used.finish = true,
        PageKind::NativeCustom => used.native_custom = true,
        PageKind::Completed | PageKind::Custom => {}
    }
    match dlg_id {
        x if x == IDD_LICENSE as i32 => used.license_normal = true,
        x if x == IDD_LICENSE_FSRB as i32 => used.license_fsrb = true,
        x if x == IDD_LICENSE_FSCB as i32 => used.license_fscb = true,
        x if x == IDD_SELCOM as i32 => used.selcom = true,
        x if x == IDD_DIR as i32 => used.dir = true,
        x if x == IDD_UNINST as i32 => used.uninstconfirm = true,
        x if x == IDD_INSTFILES as i32 => used.instlog = true,
        x if x == IDD_NATIVE_WELCOME => used.welcome = true,
        x if x == IDD_NATIVE_FINISH => used.finish = true,
        x if x == IDD_NATIVE_CUSTOM => used.native_custom = true,
        _ => {}
    }
}

/// BOM-aware license file reader supporting UTF-8, UTF-16LE, UTF-16BE, Windows-1252, and RTF.
fn load_license_file_bom_aware(path: &Path) -> Result<LicenseBody, CompileError> {
    let raw = CompileError::read_file_bytes("license file", path)?;
    if raw.starts_with(b"{\\rtf") {
        return Ok(LicenseBody::Rtf(raw));
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let s = String::from_utf8_lossy(&raw[3..]).into_owned();
        return if s.starts_with("{\\rtf") {
            Ok(LicenseBody::Rtf(s.into_bytes()))
        } else {
            Ok(LicenseBody::Text(s))
        };
    }
    if raw.starts_with(&[0xFF, 0xFE]) {
        let (cow, _) = encoding_rs::UTF_16LE.decode_without_bom_handling(&raw[2..]);
        let s = cow.into_owned();
        return if s.starts_with("{\\rtf") {
            Ok(LicenseBody::Rtf(s.into_bytes()))
        } else {
            Ok(LicenseBody::Text(s))
        };
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        let (cow, _) = encoding_rs::UTF_16BE.decode_without_bom_handling(&raw[2..]);
        let s = cow.into_owned();
        return if s.starts_with("{\\rtf") {
            Ok(LicenseBody::Rtf(s.into_bytes()))
        } else {
            Ok(LicenseBody::Text(s))
        };
    }
    let text = match std::str::from_utf8(&raw) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(&raw);
            cow.into_owned()
        }
    };
    if text.starts_with("{\\rtf") {
        Ok(LicenseBody::Rtf(text.into_bytes()))
    } else {
        Ok(LicenseBody::Text(text))
    }
}

fn normalize_section_inst_types(sections: &mut [ManifestSection], has_inst_types: bool) {
    for sec in sections.iter_mut() {
        if (sec.flags & SF_SECGRPEND) == 0
            && (sec.name.is_empty() || (sec.flags & SF_RO) != 0)
            && sec.inst_types_mask == 0
        {
            sec.inst_types_mask = u32::MAX;
        }
    }
    if has_inst_types
        && sections
            .iter()
            .all(|s| (s.flags & SF_SECGRPEND) != 0 || (s.flags & SF_SELECTED) != 0)
    {
        for sec in sections.iter_mut() {
            if (sec.inst_types_mask & 1) == 0 {
                sec.flags &= !SF_SELECTED;
            }
        }
    }
}

fn derive_install_dir_auto_append(install_dir: &str) -> Option<String> {
    let trimmed = install_dir.trim_end_matches(['\\', '/']);
    let idx = trimmed.rfind(['\\', '/'])?;
    let tail = &trimmed[idx + 1..];
    if tail.is_empty() || tail.starts_with('$') {
        None
    } else {
        Some(tail.to_string())
    }
}

fn asset_byte_size(asset: &DatablockAsset) -> u64 {
    if let Some(sz) = asset.file_size {
        return sz;
    }
    match &asset.source {
        DatablockSource::Bytes(b) => b.len() as u64,
        DatablockSource::FilePath(p) => std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
    }
}

fn patch_local_jump(code: &mut [VmInstr], pc: usize, target_pc: u32) {
    match &mut code[pc] {
        VmInstr::Jump(dest) | VmInstr::JumpIfTrue(dest) | VmInstr::JumpIfFalse(dest) => {
            *dest = target_pc;
        }
        _ => unreachable!("attempted to patch non-jump instruction at pc {pc}"),
    }
}

/// Detect `x64.nsh`'s `KUSER_SHARED_DATA.NativeProcessorArchitecture` probe (`0x7FFE002E`).
fn is_native_machine_arch_address(raw: &str) -> bool {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16) == Ok(0x7FFE_002E)
    } else {
        s.parse::<u64>() == Ok(0x7FFE_002E)
    }
}

/// Map built-in global slots `20..32` to their `BuiltinId` for VM `LoadBuiltin`/`StoreBuiltin`.
fn slot_to_builtin_id(slot: u16) -> Option<BuiltinId> {
    match slot {
        INST_CMDLINE => Some(BuiltinId::CmdLine),
        INST_INSTDIR => Some(BuiltinId::InstDir),
        INST_OUTDIR => Some(BuiltinId::OutDir),
        INST_EXEDIR => Some(BuiltinId::ExeDir),
        INST_LANG => Some(BuiltinId::Language),
        INST_TEMP => Some(BuiltinId::TempDir),
        INST_PLUGINSDIR => Some(BuiltinId::PluginsDir),
        INST_EXEPATH => Some(BuiltinId::ExePath),
        INST_EXEFILE => Some(BuiltinId::ExeFile),
        INST_HWNDPARENT => Some(BuiltinId::HwndParent),
        INST_CLICK => Some(BuiltinId::ClickText),
        INST_OUTDIR_ORIG => Some(BuiltinId::OrigOutDir),
        _ => None,
    }
}

// ============================================================================
// NSIS String Template Parser (`$var`, `$KNOWNFOLDER`, `$(LangStr)`, `$$`, `$\r/n/t`)
// ============================================================================

fn parse_nsis_template(
    raw: &str,
    ir: &InstallerIr,
    planned: &PlannedManifestLanguages,
) -> StringTemplate {
    if !raw.contains('$') {
        return StringTemplate::literal(raw.to_string());
    }

    let bytes = raw.as_bytes();
    let mut parts: Vec<TemplatePart> = Vec::new();
    let mut lit = String::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'$' {
            let ch = raw[i..].chars().next().unwrap();
            lit.push(ch);
            i += ch.len_utf8();
            continue;
        }

        // Escape sequences: `$$`, `$\r`, `$\n`, `$\t`
        if i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'$' => {
                    lit.push('$');
                    i += 2;
                    continue;
                }
                b'\\' if i + 2 < bytes.len() => match bytes[i + 2] {
                    b'r' => {
                        lit.push('\r');
                        i += 3;
                        continue;
                    }
                    b'n' => {
                        lit.push('\n');
                        i += 3;
                        continue;
                    }
                    b't' => {
                        lit.push('\t');
                        i += 3;
                        continue;
                    }
                    _ => {}
                },
                b'(' => {
                    if let Some(close_rel) = raw[i + 2..].find(')') {
                        let name = &raw[i + 2..i + 2 + close_rel];
                        if let Some(slot) = planned.slot_index(name) {
                            if !lit.is_empty() {
                                parts.push(TemplatePart::Literal(std::mem::take(&mut lit)));
                            }
                            parts.push(TemplatePart::LangStr(slot));
                            i = i + 2 + close_rel + 1;
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }

        // Longest-match lookup across KnownFolders, BuiltinVars, and declared UserVars.
        let rest = &raw[i + 1..];
        let mut best_len = 0usize;
        let mut best_part: Option<TemplatePart> = None;

        // 1. Known folders (47 standard + PROGRAMDATA alias)
        for id_idx in 0..KnownFolderId::COUNT as u8 {
            if let Some(kf) = KnownFolderId::from_u8(id_idx) {
                let name = kf.nsis_name();
                if name.len() > best_len && starts_with_ignore_ascii_case(rest, name) {
                    best_len = name.len();
                    best_part = Some(TemplatePart::KnownFolder(kf));
                }
            }
        }
        if "PROGRAMDATA".len() > best_len && starts_with_ignore_ascii_case(rest, "PROGRAMDATA") {
            best_len = "PROGRAMDATA".len();
            best_part = Some(TemplatePart::KnownFolder(KnownFolderId::CommonProgramData));
        }

        // 2. Built-in variables (`0..32`)
        for bv in BuiltinVar::ALL {
            let name = bv.name();
            if name.len() > best_len && starts_with_ignore_ascii_case(rest, name) {
                best_len = name.len();
                best_part = Some(TemplatePart::Global(bv.index()));
            }
        }

        // 3. Declared user variables (`32..`)
        for (slot_idx, decl) in ir.variables.iter_user_vars() {
            let name = decl.name.as_str();
            if name.len() > best_len && starts_with_ignore_ascii_case(rest, name) {
                best_len = name.len();
                best_part = Some(TemplatePart::Global(slot_idx));
            }
        }

        // Also handle explicit `${var}`? No, NSIS preprocessor expands `${...}` before IR.
        // Guard against matching a prefix of a longer identifier only? No — in NSIS, `$INSTDIRfoo`
        // IS `$INSTDIR` followed by `foo`! Longest-match across known names is exact NSIS behavior.
        if let Some(part) = best_part {
            if !lit.is_empty() {
                parts.push(TemplatePart::Literal(std::mem::take(&mut lit)));
            }
            parts.push(part);
            i += 1 + best_len;
        } else {
            lit.push('$');
            i += 1;
        }
    }

    if !lit.is_empty() {
        parts.push(TemplatePart::Literal(lit));
    }

    let _ = INST_BASE_VARS_NUM;
    StringTemplate(parts)
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .get(..needle.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle))
}
