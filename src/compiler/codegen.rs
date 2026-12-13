//! Program lowering (`ProgramIr` -> `CommonHeader`, `Pages`, `Sections`, `Entries`,
//! `NB_STRINGS`, `NB_LANGTABLES`, `CtlColors`, `BgFont`) and `PrepareHeaders` binary serialization.
//!
//! Faithfully mirrors `CEXEBuild::resolve_coderefs`, `CEXEBuild::ProcessPages`,
//! `CEXEBuild::PrepareInstTypes`, `CEXEBuild::AddStandardStrings`, `CEXEBuild::GenerateLangTables`,
//! and `CEXEBuild::PrepareHeaders` from `ref/nsis/Source/build.cpp` & `Source/script.cpp`.

use std::collections::HashMap;
use std::path::Path;

use crate::format::header::{
    BlockHeader, BlockKind, CommonHeader, BLOCKS_NUM, CH_FLAGS_NO_CUSTOM, CH_FLAGS_SILENT,
    CH_FLAGS_SILENT_LOG, COMMON_HEADER_SIZE, COMMON_HEADER_SIZE_64, NSIS_MAX_INST_TYPES,
};
use crate::format::opcode::{
    Entry, Opcode, ABI_OSINFOADDRESS, ABI_OSINFOOFFSET, CS_HK_SHIFT, CS_NWD, CS_SC_SHIFT,
    DELREGKEYFLAGSSHIFT, DELREGKEY_ONLYIFNOSUBKEYS, DELREGKEY_ONLYIFNOVALUES, DELREG_KEY,
    DELREG_VALUE, DEL_DIR, DEL_REBOOT, DEL_RECURSE, GETOSINFO_KNOWNFOLDER, GETOSINFO_READMEMORY,
    LASIF_EXERES, LASIF_FITCTLH, LASIF_FITCTLW, LASIF_HWND, LASIF_STRID, LASIM_IMAGE, LASIM_LR,
};
use crate::format::page::{
    Page, PageWndProc, PF_BACK_ENABLE, PF_BACK_SHOW, PF_CANCEL_ENABLE, PF_DIR_NO_BTN_DISABLE,
    PF_LICENSE_FORCE_SELECTION, PF_LICENSE_NO_FORCE_SELECTION, PF_NEXT_ENABLE, PF_NO_NEXT_FOCUS,
    PF_PAGE_EX, PWP_COMPLETED, PWP_CUSTOM, PWP_INSTFILES, PWP_LICENSE,
};
use crate::format::section::{Section, SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED};
use crate::format::strings::INST_INSTDIR;
use crate::format::ui::{BgFont, CtlColors, CTLCOLORS_SIZE_32, CTLCOLORS_SIZE_64};
use crate::ir::{
    detect_callback_kind, CallTarget, DelRegAction, DirVerifyMode, DllCallMode, FlagValue, FunctionRef, GetOsInfoOp, ImageControlTarget, ImageId, IniWriteAction,
    InstTypeSetMode, InstallColorsSpec, InstallerIr, IntCmpWidth, IntFmtMode, IntOpKind, IrInstruction, IrStmt, JumpTarget, LicenseData, LicenseForceSelection,
    MessageBoxFlags, MessageBoxReturn, PageIr, PageKind, ProgramIr, PushPopOp, RegBinaryData,
    RegView, RegWriteValue, SectionRef, SectionSetMode, SendMessageParam, ShowWindowState,
    SpaceTexts, VarRef, VariableTable, WinVerField,
};
use crate::lang::{
    LangTablePlanner, LanguageCatalog, NlfStringId, ResolvedLangTables, TableMode,
    DEFAULT_ASCII_CODEPAGE,
};
use crate::pe::{
    IDC_BRANDIMAGE, IDD_DIR, IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB,
    IDD_SELCOM, IDD_UNINST,
};

use crate::compiler::datablock::DatablockPacker;
use crate::compiler::error::CompileError;
use crate::compiler::options::ProgramReport;
use crate::compiler::strings::StringPool;

// Win32 registry types (`Source/Platform.h` / `script.cpp`).
const REG_NONE: i32 = 0;
const REG_SZ: i32 = 1;
const REG_EXPAND_SZ: i32 = 2;
const REG_BINARY: i32 = 3;
const REG_DWORD: i32 = 4;
const REG_MULTI_SZ: i32 = 7;

// Win32 SHFileOperation flags (`EW_COPYFILES`, `script.cpp:3448-3470`).
const FOF_SILENT: i32 = 0x0004;
const FOF_NOCONFIRMATION: i32 = 0x0010;
const FOF_FILESONLY: i32 = 0x0080;
const FOF_SIMPLEPROGRESS: i32 = 0x0100;
const FOF_NOCONFIRMMKDIR: i32 = 0x0200;
const FOF_NOERRORUI: i32 = 0x0400;

// Win32 ShellExecuteEx mask flags (`EW_SHELLEXEC`, `script.cpp:4625-4650`).
const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
const SEE_MASK_FLAG_DDEWAIT: u32 = 0x0000_0100;
const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;
const SEE_MASK_NO_CONSOLE: u32 = 0x0000_8000;

// Win32 WOW64 registry view flags (`EW_SETFLAG`, `script.cpp:4275`).
const KEY_WOW64_64KEY: i32 = 0x0100;
const KEY_WOW64_32KEY: i32 = 0x0200;

// `EW_REBOOT` magic sentinel (`script.cpp:4698`).
const REBOOT_MAGIC: i32 = 0x0BAD_F00D;

/// Tracks which standard NSIS dialogs are referenced by installer and/or uninstaller pages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UsedDialogs {
    pub main: bool,
    pub license_normal: bool,
    pub license_fsrb: bool,
    pub license_fscb: bool,
    pub selcom: bool,
    pub dir: bool,
    pub uninstconfirm: bool,
    pub instlog: bool,
}

impl UsedDialogs {
    pub(crate) fn merge(&mut self, other: Self) {
        self.main |= other.main;
        self.license_normal |= other.license_normal;
        self.license_fsrb |= other.license_fsrb;
        self.license_fscb |= other.license_fscb;
        self.selcom |= other.selcom;
        self.dir |= other.dir;
        self.uninstconfirm |= other.uninstconfirm;
        self.instlog |= other.instlog;
    }
}

/// Complete lowered program unit (installer or uninstaller), ready for post-PE fixups
/// (`EW_WRITEUNINSTALLER`, `DefaultBrandingImage`) and `PrepareHeaders` binary serialization.
#[derive(Debug, Clone)]
pub(crate) struct CompiledProgram {
    pub header: CommonHeader,
    pub pages: Vec<Page>,
    pub sections: Vec<Section>,
    pub entries: Vec<Entry>,
    pub string_pool: StringPool,
    pub resolved_lang_tables: ResolvedLangTables,
    pub nb_langtables_bytes: Vec<u8>,
    pub ctl_colors: Vec<CtlColors>,
    pub bg_font: Option<BgFont>,
    pub used_dialogs: UsedDialogs,
    /// Indices in `entries` of `EW_WRITEUNINSTALLER` instructions waiting for uninstaller offsets.
    pub write_uninstaller_entries: Vec<usize>,
    /// Indices in `entries` of `EW_LOADANDSETIMAGE` instructions using `DefaultBrandingImage`.
    pub branding_image_entries: Vec<usize>,
}

impl CompiledProgram {
    /// Patch all `DefaultBrandingImage` entries once PE patching has resolved `branding_image_id`.
    pub(crate) fn patch_branding_image_id(&mut self, branding_image_id: Option<u16>) {
        let id = branding_image_id.unwrap_or(IDC_BRANDIMAGE) as i32;
        for &idx in &self.branding_image_entries {
            if let Some(ent) = self.entries.get_mut(idx) {
                ent.offsets[2] = id;
            }
        }
    }

    /// Patch all `EW_WRITEUNINSTALLER` entries with `(uninstdata_offset, unicon_size)`
    /// (matching `build.cpp:3114-3123`).
    pub(crate) fn patch_write_uninstaller(
        &mut self,
        uninstdata_offset: u32,
        unicon_size: usize,
    ) -> Result<(), CompileError> {
        let off_i32 = i32::try_from(uninstdata_offset).map_err(|_| {
            CompileError::Overflow(format!(
                "uninstaller datablock offset {uninstdata_offset} exceeds i32::MAX"
            ))
        })?;
        let icon_i32 = i32::try_from(unicon_size).map_err(|_| {
            CompileError::Overflow(format!("uninstaller icon data size {unicon_size} exceeds i32::MAX"))
        })?;
        for &idx in &self.write_uninstaller_entries {
            if let Some(ent) = self.entries.get_mut(idx) {
                ent.offsets[1] = off_i32;
                ent.offsets[2] = icon_i32;
            }
        }
        Ok(())
    }

    /// Serialize `CommonHeader` + all blocks matching `CEXEBuild::PrepareHeaders`
    /// (`ref/nsis/Source/build.cpp:2340-2384`).
    pub(crate) fn serialize_header_block(
        &mut self,
        unicode: bool,
        is_64bit: bool,
    ) -> Result<Vec<u8>, CompileError> {
        let hdr_size = if is_64bit {
            COMMON_HEADER_SIZE_64
        } else {
            COMMON_HEADER_SIZE
        };

        let mut blocks_buf: Vec<u8> = Vec::new();
        let mut blocks = [BlockHeader::default(); BLOCKS_NUM];

        // 0: NB_PAGES
        blocks[BlockKind::Pages.as_index()] = BlockHeader {
            offset: checked_u32(hdr_size + blocks_buf.len(), "NB_PAGES offset")?,
            num: checked_u32(self.pages.len(), "NB_PAGES count")?,
        };
        for page in &self.pages {
            blocks_buf.extend_from_slice(&page.to_le_bytes());
        }

        // 1: NB_SECTIONS
        blocks[BlockKind::Sections.as_index()] = BlockHeader {
            offset: checked_u32(hdr_size + blocks_buf.len(), "NB_SECTIONS offset")?,
            num: checked_u32(self.sections.len(), "NB_SECTIONS count")?,
        };
        for sec in &self.sections {
            if unicode {
                blocks_buf.extend_from_slice(&sec.to_le_bytes_unicode());
            } else {
                blocks_buf.extend_from_slice(&sec.to_le_bytes_ansi());
            }
        }

        // 2: NB_ENTRIES
        blocks[BlockKind::Entries.as_index()] = BlockHeader {
            offset: checked_u32(hdr_size + blocks_buf.len(), "NB_ENTRIES offset")?,
            num: checked_u32(self.entries.len(), "NB_ENTRIES count")?,
        };
        for ent in &self.entries {
            blocks_buf.extend_from_slice(&ent.to_le_bytes());
        }

        // 3: NB_STRINGS
        blocks[BlockKind::Strings.as_index()] = BlockHeader {
            offset: checked_u32(hdr_size + blocks_buf.len(), "NB_STRINGS offset")?,
            num: 0,
        };
        blocks_buf.extend_from_slice(self.string_pool.as_bytes());

        // 4: NB_LANGTABLES
        blocks[BlockKind::LangTables.as_index()] = BlockHeader {
            offset: checked_u32(hdr_size + blocks_buf.len(), "NB_LANGTABLES offset")?,
            num: checked_u32(self.resolved_lang_tables.tables.len(), "NB_LANGTABLES count")?,
        };
        blocks_buf.extend_from_slice(&self.nb_langtables_bytes);

        // 5: NB_CTLCOLORS
        blocks[BlockKind::CtlColors.as_index()] = BlockHeader {
            offset: checked_u32(hdr_size + blocks_buf.len(), "NB_CTLCOLORS offset")?,
            num: checked_u32(self.ctl_colors.len(), "NB_CTLCOLORS count")?,
        };
        for cc in &self.ctl_colors {
            if is_64bit {
                blocks_buf.extend_from_slice(&cc.to_le_bytes_64());
            } else {
                blocks_buf.extend_from_slice(&cc.to_le_bytes());
            }
        }

        // 6: NB_BGFONT (only written if BGGradient enabled: bg_color1 != -1)
        if let Some(ref bg_font) = self.bg_font {
            blocks[BlockKind::BgFont.as_index()] = BlockHeader {
                offset: checked_u32(hdr_size + blocks_buf.len(), "NB_BGFONT offset")?,
                num: 0,
            };
            if unicode {
                blocks_buf.extend_from_slice(&bg_font.to_le_bytes_unicode());
            } else {
                blocks_buf.extend_from_slice(&bg_font.to_le_bytes_ansi());
            }
        }

        // 7: NB_DATA stays { offset: 0, num: 0 } (populated at runtime by exehead)
        self.header.blocks = blocks;

        let mut out = Vec::with_capacity(hdr_size + blocks_buf.len());
        if is_64bit {
            out.extend_from_slice(&self.header.to_le_bytes_64());
        } else {
            out.extend_from_slice(&self.header.to_le_bytes());
        }
        out.extend_from_slice(&blocks_buf);
        Ok(out)
    }

    /// Produce a [`ProgramReport`] summarizing this compiled program unit.
    pub(crate) fn report(&self, uncompressed_header_bytes: usize) -> ProgramReport {
        ProgramReport {
            page_count: self.pages.len(),
            section_count: self.sections.len(),
            entry_count: self.entries.len(),
            string_table_bytes: self.string_pool.as_bytes().len(),
            lang_table_count: self.resolved_lang_tables.tables.len(),
            lang_table_size: self.header.langtable_size,
            ctl_colors_count: self.ctl_colors.len(),
            uncompressed_header_bytes,
        }
    }
}

/// Clone `ir.languages` and apply all `InstallerConfig` & global `LicenseData` overrides.
pub(crate) fn prepare_language_catalog(ir: &InstallerIr) -> Result<LanguageCatalog, CompileError> {
    let mut catalog = ir.languages.clone();
    let cfg = &ir.config;

    if !cfg.name.is_empty() {
        catalog.set_app_name(cfg.name.clone(), cfg.name_da.clone());
    }
    if let Some(ref caption) = cfg.caption {
        catalog.set_inner_string(NlfStringId::Caption, caption.clone());
    }
    if let Some(ref ucaption) = cfg.uninstall_caption {
        catalog.set_inner_string(NlfStringId::UninstallCaption, ucaption.clone());
    }
    if let Some(ref branding) = cfg.branding_text {
        catalog.set_inner_string(NlfStringId::Branding, branding.clone());
    }
    if let Some(ref btn) = cfg.install_button_text {
        catalog.set_inner_string(NlfStringId::BtnInstall, btn.clone());
    }
    if let Some(ref btn) = cfg.uninstall_button_text {
        catalog.set_inner_string(NlfStringId::BtnUninstall, btn.clone());
    }
    if let Some(ref btn) = cfg.details_button_text {
        catalog.set_inner_string(NlfStringId::BtnDetails, btn.clone());
    }
    if let Some(ref completed) = cfg.completed_text {
        catalog.set_inner_string(NlfStringId::Completed, completed.clone());
    }
    if let Some(ref misc) = cfg.misc_button_text {
        if let Some(ref back) = misc.back {
            catalog.set_inner_string(NlfStringId::BtnBack, back.clone());
        }
        if let Some(ref next) = misc.next {
            catalog.set_inner_string(NlfStringId::BtnNext, next.clone());
        }
        if let Some(ref cancel) = misc.cancel {
            catalog.set_inner_string(NlfStringId::BtnCancel, cancel.clone());
        }
        if let Some(ref close) = misc.close {
            catalog.set_inner_string(NlfStringId::BtnClose, close.clone());
        }
    }
    if let Some(ref space) = cfg.space_texts {
        match space {
            SpaceTexts::Disabled => catalog.set_no_space_texts(true),
            SpaceTexts::Custom {
                required,
                available,
            } => {
                catalog.set_no_space_texts(false);
                if let Some(req) = required {
                    catalog.set_inner_string(NlfStringId::SpaceReq, req.clone());
                }
                if let Some(avail) = available {
                    catalog.set_inner_string(NlfStringId::SpaceAvail, avail.clone());
                }
            }
        }
    }
    if let Some(ref fe) = cfg.file_error_text {
        if let Some(ref with_ignore) = fe.with_ignore {
            catalog.set_inner_string(NlfStringId::FileError, with_ignore.clone());
        }
        if let Some(ref without_ignore) = fe.without_ignore {
            catalog.set_inner_string(NlfStringId::FileErrorNoIgnore, without_ignore.clone());
        }
    }
    if let Some(ref ut) = cfg.uninstall_text {
        catalog.set_inner_string(NlfStringId::UninstText, ut.text.clone());
        if let Some(ref sub) = ut.subtext {
            catalog.set_inner_string(NlfStringId::UninstSubText, sub.clone());
        }
    }

    const INST_SUBCAPS: [NlfStringId; 5] = [
        NlfStringId::SubCaptionLicense,
        NlfStringId::SubCaptionOptions,
        NlfStringId::SubCaptionDir,
        NlfStringId::SubCaptionInstFiles,
        NlfStringId::SubCaptionCompleted,
    ];
    for (slot, id) in cfg.subcaptions.iter().zip(INST_SUBCAPS) {
        if let Some(text) = slot {
            catalog.set_inner_string(id, text.clone());
        }
    }

    const UNINST_SUBCAPS: [NlfStringId; 3] = [
        NlfStringId::UnSubCaptionConfirm,
        NlfStringId::UnSubCaptionInstFiles,
        NlfStringId::UnSubCaptionCompleted,
    ];
    for (slot, id) in cfg.uninstall_subcaptions.iter().zip(UNINST_SUBCAPS) {
        if let Some(text) = slot {
            catalog.set_inner_string(id, text.clone());
        }
    }

    if let Some(ref dt) = cfg.dir_text {
        if let Some(ref text) = dt.text {
            catalog.set_inner_string(NlfStringId::DirText, text.clone());
        }
        if let Some(ref sub) = dt.subtext {
            catalog.set_inner_string(NlfStringId::DirSubText, sub.clone());
        }
        if let Some(ref btn) = dt.browse_button {
            catalog.set_inner_string(NlfStringId::BtnBrowse, btn.clone());
        }
        if let Some(ref dlg) = dt.browse_dialog {
            catalog.set_inner_string(NlfStringId::DirBrowseText, dlg.clone());
        }
    }

    if let Some(ref ct) = cfg.component_text {
        if let Some(ref text) = ct.text {
            catalog.set_inner_string(NlfStringId::CompText, text.clone());
        }
        if let Some(ref sub1) = ct.subtext1 {
            catalog.set_inner_string(NlfStringId::CompSubText1, sub1.clone());
        }
        if let Some(ref sub2) = ct.subtext2 {
            catalog.set_inner_string(NlfStringId::CompSubText2, sub2.clone());
        }
    }

    if let Some(ref lt) = cfg.license_text {
        catalog.set_inner_string(NlfStringId::LicenseText, lt.text.clone());
        if let Some(ref btn) = lt.button_text {
            catalog.set_inner_string(NlfStringId::BtnLicense, btn.clone());
        }
    }

    if let Some(ref lfs) = cfg.license_force_selection {
        match lfs {
            LicenseForceSelection::Off => {}
            LicenseForceSelection::Checkbox { accept_text } => {
                if let Some(t) = accept_text {
                    catalog.set_inner_string(NlfStringId::BtnLicenseAgree, t.clone());
                }
            }
            LicenseForceSelection::RadioButtons {
                accept_text,
                decline_text,
            } => {
                if let Some(t) = accept_text {
                    catalog.set_inner_string(NlfStringId::BtnLicenseAgree, t.clone());
                }
                if let Some(t) = decline_text {
                    catalog.set_inner_string(NlfStringId::BtnLicenseDisagree, t.clone());
                }
            }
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

    if let Some(ref license) = ir.resources.license_data {
        match license {
            LicenseData::Text(s) | LicenseData::Rtf(s) => {
                catalog.set_inner_string(NlfStringId::LicenseData, s.clone());
            }
            LicenseData::File(path) => {
                let text = load_license_file(path)?;
                catalog.set_inner_string(NlfStringId::LicenseData, text);
            }
            LicenseData::LangString(_) => {}
        }
    }

    Ok(catalog)
}

/// Scan a `ProgramIr` to determine which indices in `ir.datablock` are referenced.
pub(crate) fn collect_referenced_assets(program: &ProgramIr, asset_count: usize) -> Vec<bool> {
    let mut used = vec![false; asset_count];
    let mut scan_body = |body: &[IrStmt]| {
        for stmt in body {
            let IrStmt::Instruction(inst) = stmt else {
                continue;
            };
            match inst {
                IrInstruction::ExtractFile { asset, .. }
                | IrInstruction::WriteReg {
                    value:
                        RegWriteValue::Binary(RegBinaryData::Asset(asset))
                        | RegWriteValue::MultiStr(RegBinaryData::Asset(asset))
                        | RegWriteValue::None(RegBinaryData::Asset(asset)),
                    ..
                } if asset.0 < used.len() => {
                    used[asset.0] = true;
                }
                _ => {}
            }
        }
    };

    for sec in &program.sections {
        scan_body(&sec.body);
    }
    for func in program.functions.values() {
        scan_body(&func.body);
    }
    used
}

struct ScopeInfo {
    local_labels: HashMap<String, usize>,
    end_ret_idx: usize,
}

struct JumpFixup {
    entry_idx: usize,
    operand_idx: usize,
    target: JumpTarget,
    scope_idx: usize,
    context: String,
}

struct CallFixup {
    entry_idx: usize,
    target: CallTarget,
    scope_idx: usize,
    context: String,
}

struct GetLabelAddrFixup {
    entry_idx: usize,
    output_var: u16,
    target: JumpTarget,
    scope_idx: usize,
    context: String,
}

struct GetFunctionAddrFixup {
    entry_idx: usize,
    output_var: u16,
    function: FunctionRef,
    context: String,
}

/// Lower a single [`ProgramIr`] (installer or uninstaller) into a [`CompiledProgram`].
pub(crate) fn compile_program(
    ir: &InstallerIr,
    program: &ProgramIr,
    catalog: &LanguageCatalog,
    packer: &mut DatablockPacker,
    is_uninstall: bool,
) -> Result<CompiledProgram, CompileError> {
    let config = &ir.config;
    let unicode = config.unicode;
    let is_64bit = config.target_arch.is_64bit();
    let vars = &ir.variables;
    let mode = if is_uninstall {
        TableMode::Uninstall
    } else {
        TableMode::Install
    };

    let mut pool = StringPool::new(unicode, is_64bit)?;
    let mut planner = LangTablePlanner::new(mode);

    // 1. Initialize CommonHeader metadata
    let mut header = if is_uninstall {
        CommonHeader::uninstaller_default()
    } else {
        CommonHeader::installer_default()
    };
    header.flags = config.effective_common_flags(is_uninstall);

    if let Some(bg) = config.bg_gradient {
        header.bg_color1 = bg.top_color as i32;
        header.bg_color2 = bg.bottom_color as i32;
        header.bg_textcolor = bg.text_color.map_or(-1, |c| c as i32);
    }
    if let Some(ic) = config.install_colors {
        match ic {
            InstallColorsSpec::Windows => {
                header.lb_bg = u32::MAX;
                header.lb_fg = u32::MAX;
            }
            InstallColorsSpec::Custom {
                foreground,
                background,
            } => {
                header.lb_fg = foreground;
                header.lb_bg = background;
            }
        }
    }
    if let Some(lbg) = config.license_bg {
        header.license_bg = lbg.to_header_value();
    }

    if !is_uninstall {
        if let Some(ref dir) = config.install_dir {
            header.install_directory_ptr = pool.add_string(dir, vars, &mut planner)?;
            if let Some(ref auto_append) = config.install_dir_auto_append {
                header.install_directory_auto_append =
                    pool.add_string(auto_append, vars, &mut planner)?;
            } else if !dir.ends_with('\\') {
                if let Some(pos) = dir.rfind('\\') {
                    let suffix = &dir[pos + 1..];
                    if !suffix.is_empty() {
                        header.install_directory_auto_append =
                            pool.add_string(suffix, vars, &mut planner)?;
                    }
                }
            }
        }
        if let Some(ref rk) = config.install_dir_reg_key {
            header.install_reg_rootkey = rk.root.to_nsis_raw();
            header.install_reg_key_ptr =
                pool.add_unprocessed(&rk.subkey, DEFAULT_ASCII_CODEPAGE)?;
            header.install_reg_value_ptr =
                pool.add_unprocessed(&rk.value_name, DEFAULT_ASCII_CODEPAGE)?;
        } else if let Some(ref val_name) = config.install_reg_val_name {
            header.install_reg_value_ptr =
                pool.add_unprocessed(val_name, DEFAULT_ASCII_CODEPAGE)?;
        }
    }

    // Standard caption inner string (matching `build.cpp:2615`)
    planner.define_inner_lang_string(if is_uninstall {
        NlfStringId::UninstallCaption
    } else {
        NlfStringId::Caption
    })?;

    // 2. Emit sections and functions sequentially into flat `Vec<Entry>`
    let mut entries: Vec<Entry> = Vec::new();
    let mut skip_map: Vec<bool> = Vec::new();
    let mut sections: Vec<Section> = Vec::with_capacity(program.sections.len());
    let mut scopes: Vec<ScopeInfo> = Vec::new();
    let mut global_labels: HashMap<String, usize> = HashMap::new();
    let mut function_addrs: HashMap<String, usize> = HashMap::new();
    let mut jump_fixups: Vec<JumpFixup> = Vec::new();
    let mut call_fixups: Vec<CallFixup> = Vec::new();
    let mut label_addr_fixups: Vec<GetLabelAddrFixup> = Vec::new();
    let mut fn_addr_fixups: Vec<GetFunctionAddrFixup> = Vec::new();
    let mut write_uninstaller_entries: Vec<usize> = Vec::new();
    let mut branding_image_entries: Vec<usize> = Vec::new();

    let prog_label = if is_uninstall { "uninstall" } else { "install" };

    // 2a. Sections
    for (sec_idx, sec) in program.sections.iter().enumerate() {
        let ctx = format!("{prog_label} section #{sec_idx} ('{}')", sec.name);
        let name_ptr = if sec.name.is_empty() {
            0
        } else {
            pool.add_string(&sec.name, vars, &mut planner)?
        };
        let sec_start = entries.len();
        let scope_idx = scopes.len();

        if (sec.flags & (SF_SECGRP | SF_SECGRPEND)) != 0 {
            entries.push(Entry::new(Opcode::Ret, [0; 6]));
            skip_map.push(false);
            scopes.push(ScopeInfo {
                local_labels: HashMap::new(),
                end_ret_idx: sec_start,
            });
            sections.push(Section {
                name_ptr,
                install_types: sec.inst_types_mask,
                flags: sec.flags,
                code: checked_i32(sec_start, "section code offset")?,
                code_size: 0,
                size_kb: sec.extra_size_kb,
            });
            continue;
        }

        let mut local_labels: HashMap<String, usize> = HashMap::new();
        let mut added_size_kb: i64 = 0;

        {
            let mut emitter = CodeEmitter {
                program,
                vars,
                is_64bit,
                packer,
                pool: &mut pool,
                planner: &mut planner,
                entries: &mut entries,
                skip_map: &mut skip_map,
                jump_fixups: &mut jump_fixups,
                call_fixups: &mut call_fixups,
                label_addr_fixups: &mut label_addr_fixups,
                fn_addr_fixups: &mut fn_addr_fixups,
                write_uninstaller_entries: &mut write_uninstaller_entries,
                branding_image_entries: &mut branding_image_entries,
                scope_idx,
                context: &ctx,
            };
            emitter.emit_body(
                &sec.body,
                &mut local_labels,
                &mut global_labels,
                &mut added_size_kb,
            )?;
        }

        let end_ret_idx = entries.len();
        let code_size = checked_i32(end_ret_idx - sec_start, "section code_size")?;
        entries.push(Entry::new(Opcode::Ret, [0; 6]));
        skip_map.push(false);

        scopes.push(ScopeInfo {
            local_labels,
            end_ret_idx,
        });

        let total_size_kb = (sec.extra_size_kb as i64)
            .saturating_add(added_size_kb)
            .clamp(i32::MIN as i64, i32::MAX as i64) as i32;

        sections.push(Section {
            name_ptr,
            install_types: sec.inst_types_mask,
            flags: sec.flags,
            code: checked_i32(sec_start, "section code offset")?,
            code_size,
            size_kb: total_size_kb,
        });
    }

    // 2b. Functions and callbacks
    for (fn_key, func) in &program.functions {
        let ctx = format!("{prog_label} function '{fn_key}'");
        let fn_start = entries.len();
        let scope_idx = scopes.len();

        function_addrs.insert(fn_key.to_ascii_lowercase(), fn_start);
        function_addrs.insert(func.name.to_ascii_lowercase(), fn_start);

        if let Some(cb) = func
            .callback
            .or_else(|| detect_callback_kind(&func.name, is_uninstall))
        {
            header.set_callback(cb, checked_i32(fn_start, "callback entry index")?);
        }

        let mut local_labels: HashMap<String, usize> = HashMap::new();
        let mut ignored_size_kb: i64 = 0;

        {
            let mut emitter = CodeEmitter {
                program,
                vars,
                is_64bit,
                packer,
                pool: &mut pool,
                planner: &mut planner,
                entries: &mut entries,
                skip_map: &mut skip_map,
                jump_fixups: &mut jump_fixups,
                call_fixups: &mut call_fixups,
                label_addr_fixups: &mut label_addr_fixups,
                fn_addr_fixups: &mut fn_addr_fixups,
                write_uninstaller_entries: &mut write_uninstaller_entries,
                branding_image_entries: &mut branding_image_entries,
                scope_idx,
                context: &ctx,
            };
            emitter.emit_body(
                &func.body,
                &mut local_labels,
                &mut global_labels,
                &mut ignored_size_kb,
            )?;
        }

        let end_ret_idx = entries.len();
        entries.push(Entry::new(Opcode::Ret, [0; 6]));
        skip_map.push(false);

        scopes.push(ScopeInfo {
            local_labels,
            end_ret_idx,
        });
    }

    // 3. Resolve all jumps, calls, GetLabelAddress, GetFunctionAddress
    for fixup in jump_fixups {
        let resolved = resolve_jump_target(
            &fixup.target,
            fixup.entry_idx,
            fixup.scope_idx,
            &scopes,
            &global_labels,
            &skip_map,
            vars,
            &fixup.context,
        )?;
        entries[fixup.entry_idx].offsets[fixup.operand_idx] = resolved;
    }

    for fixup in call_fixups {
        match fixup.target {
            CallTarget::Function(f) => {
                let addr = resolve_function_addr(&function_addrs, f.as_str(), &fixup.context)?;
                entries[fixup.entry_idx].offsets[0] = checked_i32(addr + 1, "call target")?;
                entries[fixup.entry_idx].offsets[1] = 0;
            }
            CallTarget::Label(lbl) => {
                let addr = resolve_label_index(
                    &lbl,
                    fixup.scope_idx,
                    &scopes,
                    &global_labels,
                    &fixup.context,
                )?;
                entries[fixup.entry_idx].offsets[0] = checked_i32(addr + 1, "call label target")?;
                entries[fixup.entry_idx].offsets[1] = 1;
            }
            CallTarget::Var(v) => {
                let var_idx = resolve_var(vars, &v, &fixup.context)?;
                entries[fixup.entry_idx].offsets[0] = -(var_idx as i32) - 1;
                entries[fixup.entry_idx].offsets[1] = 0;
            }
        }
    }

    for fixup in label_addr_fixups {
        let resolved = resolve_jump_target(
            &fixup.target,
            fixup.entry_idx,
            fixup.scope_idx,
            &scopes,
            &global_labels,
            &skip_map,
            vars,
            &fixup.context,
        )?;
        let addr_str = pool.add_intstring(resolved, vars, &mut planner)?;
        entries[fixup.entry_idx] = Entry::new(
            Opcode::AssignVar,
            [fixup.output_var as i32, addr_str, 0, 0, 0, 0],
        );
    }

    for fixup in fn_addr_fixups {
        let fn_start =
            resolve_function_addr(&function_addrs, fixup.function.as_str(), &fixup.context)?;
        let addr_1based = checked_i32(fn_start + 1, "function address")?;
        let addr_str = pool.add_intstring(addr_1based, vars, &mut planner)?;
        entries[fixup.entry_idx] = Entry::new(
            Opcode::AssignVar,
            [fixup.output_var as i32, addr_str, 0, 0, 0, 0],
        );
    }

    // 4. PrepareInstTypes (`build.cpp:2307-2322`)
    for (i, inst_type) in program
        .inst_types
        .iter()
        .take(NSIS_MAX_INST_TYPES)
        .enumerate()
    {
        header.install_types[i] = pool.add_string(inst_type, vars, &mut planner)?;
    }
    if !program.inst_types.is_empty() || program.custom_inst_type_text.is_some() {
        if let Some(ref custom) = program.custom_inst_type_text {
            header.install_types[NSIS_MAX_INST_TYPES] =
                pool.add_string(custom, vars, &mut planner)?;
        } else if (header.flags & CH_FLAGS_NO_CUSTOM) == 0 {
            header.install_types[NSIS_MAX_INST_TYPES] =
                planner.define_inner_lang_string(NlfStringId::CompCustom)?;
        }
    }

    // Set insttype list for RO sections that didn't use SectionIn (`build.cpp:2294-2302`).
    for sec in &mut sections {
        if (sec.flags & SF_RO) != 0 && sec.install_types == 0 {
            sec.install_types = u32::MAX;
        }
    }

    // Set selection to first InstType unless `/o` was explicitly used (`build.cpp:2305-2320`).
    if header.install_types[0] != 0 && sections.iter().all(|s| (s.flags & SF_SELECTED) != 0) {
        for sec in &mut sections {
            if (sec.install_types & 1) == 0 {
                sec.flags &= !SF_SELECTED;
            }
        }
    }

    // 5. ProcessPages (`build.cpp:1886-2194`)
    let mut used_dialogs = UsedDialogs::default();
    let pages = build_pages(
        ir,
        program,
        &header,
        &function_addrs,
        vars,
        &mut pool,
        &mut planner,
        is_uninstall,
        &mut used_dialogs,
    )?;

    // 6. Standard strings (`AddStandardStrings`, `build.cpp:2324-2336`)
    if is_uninstall {
        header.str_uninstchild = pool.add_string("$TEMP\\Un.exe", vars, &mut planner)?;
        header.str_uninstcmd =
            pool.add_string("\"$TEMP\\Un.exe\" $0 _?=$INSTDIR\\", vars, &mut planner)?;
    }
    header.str_wininit = if is_64bit {
        0
    } else {
        pool.add_string("$WINDIR\\wininit.ini", vars, &mut planner)?
    };

    // 7. CtlColors & BgFont
    let ctl_colors: Vec<CtlColors> = program.ctl_colors.iter().map(|c| c.to_format()).collect();
    let bg_font = if header.has_bg_gradient() {
        Some(config.bg_font.clone().unwrap_or_default())
    } else {
        None
    };

    // 8. Finalize LangTables & pack `NB_LANGTABLES`
    let resolved_lang_tables = planner.finish(catalog)?;
    header.langtable_size = checked_u32(
        resolved_lang_tables.langtable_size_bytes(),
        "langtable_size",
    )?;

    let mut pack_err: Option<CompileError> = None;
    let nb_langtables_bytes =
        resolved_lang_tables.pack_nb_langtables(|table, slot_info, text| {
            if pack_err.is_some() {
                return 0;
            }
            match pool.add_langtable_string(
                text,
                slot_info.process,
                slot_info.is_license,
                table.codepage,
                vars,
                &resolved_lang_tables,
            ) {
                Ok(off) => off,
                Err(err) => {
                    pack_err = Some(err);
                    0
                }
            }
        });
    if let Some(err) = pack_err {
        return Err(err);
    }

    Ok(CompiledProgram {
        header,
        pages,
        sections,
        entries,
        string_pool: pool,
        resolved_lang_tables,
        nb_langtables_bytes,
        ctl_colors,
        bg_font,
        used_dialogs,
        write_uninstaller_entries,
        branding_image_entries,
    })
}

struct CodeEmitter<'a> {
    program: &'a ProgramIr,
    vars: &'a VariableTable,
    is_64bit: bool,
    packer: &'a mut DatablockPacker,
    pool: &'a mut StringPool,
    planner: &'a mut LangTablePlanner,
    entries: &'a mut Vec<Entry>,
    skip_map: &'a mut Vec<bool>,
    jump_fixups: &'a mut Vec<JumpFixup>,
    call_fixups: &'a mut Vec<CallFixup>,
    label_addr_fixups: &'a mut Vec<GetLabelAddrFixup>,
    fn_addr_fixups: &'a mut Vec<GetFunctionAddrFixup>,
    write_uninstaller_entries: &'a mut Vec<usize>,
    branding_image_entries: &'a mut Vec<usize>,
    scope_idx: usize,
    context: &'a str,
}

impl<'a> CodeEmitter<'a> {
    fn add_str(&mut self, s: &str) -> Result<i32, CompileError> {
        self.pool.add_string(s, self.vars, self.planner)
    }

    fn add_int(&mut self, v: i32) -> Result<i32, CompileError> {
        self.pool.add_intstring(v, self.vars, self.planner)
    }

    fn var_i32(&self, v: &VarRef) -> Result<i32, CompileError> {
        Ok(resolve_var(self.vars, v, self.context)? as i32)
    }

    fn push_entry(&mut self, entry: Entry, is_continuation: bool) -> usize {
        let idx = self.entries.len();
        self.entries.push(entry);
        self.skip_map.push(is_continuation);
        idx
    }

    fn record_jump(&mut self, entry_idx: usize, operand_idx: usize, target: &JumpTarget) {
        if matches!(target, JumpTarget::Next | JumpTarget::Nop) {
            return;
        }
        self.jump_fixups.push(JumpFixup {
            entry_idx,
            operand_idx,
            target: target.clone(),
            scope_idx: self.scope_idx,
            context: self.context.to_string(),
        });
    }

    fn emit_body(
        &mut self,
        body: &[IrStmt],
        local_labels: &mut HashMap<String, usize>,
        global_labels: &mut HashMap<String, usize>,
        added_size_kb: &mut i64,
    ) -> Result<(), CompileError> {
        for stmt in body {
            match stmt {
                IrStmt::Label(label) => {
                    let addr = self.entries.len();
                    let lower = label.to_ascii_lowercase();
                    if label.starts_with('.') {
                        global_labels.insert(lower, addr);
                    } else {
                        local_labels.insert(lower, addr);
                    }
                }
                IrStmt::Instruction(inst) => {
                    self.emit_instruction(inst, added_size_kb)?;
                }
            }
        }
        Ok(())
    }

    fn emit_instruction(
        &mut self,
        inst: &IrInstruction,
        added_size_kb: &mut i64,
    ) -> Result<(), CompileError> {
        match inst {
            IrInstruction::InvalidOpcode => {
                self.push_entry(Entry::new(Opcode::InvalidOpcode, [0; 6]), false);
            }

            IrInstruction::Ret => {
                self.push_entry(Entry::new(Opcode::Ret, [0; 6]), false);
            }

            IrInstruction::Nop => {
                self.push_entry(Entry::new(Opcode::Nop, [0; 6]), false);
            }

            IrInstruction::Goto { target } => {
                let idx = self.push_entry(Entry::new(Opcode::Nop, [0; 6]), false);
                self.record_jump(idx, 0, target);
            }

            IrInstruction::Abort { message } => {
                let msg = match message {
                    Some(m) => self.add_str(m.as_str())?,
                    None => 0,
                };
                self.push_entry(Entry::new(Opcode::Abort, [msg, 0, 0, 0, 0, 0]), false);
            }

            IrInstruction::Quit => {
                self.push_entry(Entry::new(Opcode::Quit, [0; 6]), false);
            }

            IrInstruction::Call { target } => {
                let idx = self.push_entry(Entry::new(Opcode::Call, [0; 6]), false);
                self.call_fixups.push(CallFixup {
                    entry_idx: idx,
                    target: target.clone(),
                    scope_idx: self.scope_idx,
                    context: self.context.to_string(),
                });
            }

            IrInstruction::DetailPrint { text, update_flag } => {
                let s = self.add_str(text.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::UpdateText,
                        [s, update_flag.unwrap_or(0), 0, 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::Sleep { duration_ms } => {
                let ms = self.add_str(duration_ms.as_str())?;
                self.push_entry(Entry::new(Opcode::Sleep, [ms, 0, 0, 0, 0, 0]), false);
            }

            IrInstruction::BringToFront => {
                // Exact `script.cpp:3529-3538`: ShowWindow($HWNDPARENT, SW_SHOW=5) + BringToFront
                let hwnd = self.add_str("$HWNDPARENT")?;
                let sw_show = self.add_int(5)?;
                self.push_entry(
                    Entry::new(Opcode::ShowWindow, [hwnd, sw_show, 0, 0, 0, 0]),
                    false,
                );
                self.push_entry(Entry::new(Opcode::BringToFront, [0; 6]), true);
            }

            IrInstruction::SetDetailsView {
                list_action,
                button_action,
            } => {
                self.push_entry(
                    Entry::new(
                        Opcode::ChDetailsView,
                        [list_action.to_i32(), button_action.to_i32(), 0, 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::SetFileAttributes { path, attributes } => {
                let p = self.add_str(path.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::SetFileAttributes,
                        [p, attributes.raw() as i32, 0, 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::CreateDir {
                path,
                set_out_path,
                restrict_acl,
            } => {
                let p = self.add_str(path.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::CreateDir,
                        [p, i32::from(*set_out_path), i32::from(*restrict_acl), 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::IfFileExists {
                path,
                if_exists,
                if_not_exists,
            } => {
                let p = self.add_str(path.as_str())?;
                let idx =
                    self.push_entry(Entry::new(Opcode::IfFileExists, [p, 0, 0, 0, 0, 0]), false);
                self.record_jump(idx, 1, if_exists);
                self.record_jump(idx, 2, if_not_exists);
            }

            IrInstruction::SetFlag { flag, value } => {
                let flag_id = flag.to_u32() as i32;
                let (o1, o2, o3) = match value {
                    FlagValue::Set(expr) => (self.add_str(expr.as_str())?, 0, 0),
                    FlagValue::RestoreLastUsed => (0, 1, 0),
                    FlagValue::RegView(rv) => match rv {
                        RegView::Default => (self.add_int(0)?, 0, 0),
                        RegView::View32 => {
                            let v = if self.is_64bit { KEY_WOW64_32KEY } else { 0 };
                            (self.add_int(v)?, 0, 0)
                        }
                        RegView::View64 => {
                            let v = if self.is_64bit { 0 } else { KEY_WOW64_64KEY };
                            (self.add_int(v)?, 0, 0)
                        }
                        RegView::LastUsed => (0, 1, 0),
                    },
                    FlagValue::SetWithHackSave(expr) => (self.add_str(expr.as_str())?, -1, 0),
                    FlagValue::RestoreHack => (0, 1, -1),
                };
                self.push_entry(
                    Entry::new(Opcode::SetFlag, [flag_id, o1, o2, o3, 0, 0]),
                    false,
                );
            }

            IrInstruction::IfFlag {
                flag,
                if_set,
                if_not_set,
                new_value_mask,
            } => {
                let idx = self.push_entry(
                    Entry::new(
                        Opcode::IfFlag,
                        [0, 0, flag.to_u32() as i32, *new_value_mask, 0, 0],
                    ),
                    false,
                );
                self.record_jump(idx, 0, if_set);
                self.record_jump(idx, 1, if_not_set);
            }

            IrInstruction::GetFlag { output, flag } => {
                let out_v = self.var_i32(output)?;
                self.push_entry(
                    Entry::new(Opcode::GetFlag, [out_v, flag.to_u32() as i32, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::Rename {
                source,
                dest,
                reboot_ok,
            } => {
                let s = self.add_str(source.as_str())?;
                let d = self.add_str(dest.as_str())?;
                let detail = self.add_str(&format!("{}->{}", source.as_str(), dest.as_str()))?;
                self.push_entry(
                    Entry::new(
                        Opcode::Rename,
                        [s, d, i32::from(*reboot_ok), detail, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::GetFullPathName {
                output,
                input,
                short_name,
            } => {
                // `script.cpp:4123-4125`: offsets[0]=input, offsets[1]=output_var, offsets[2]=!short
                let inp = self.add_str(input.as_str())?;
                let out_v = self.var_i32(output)?;
                self.push_entry(
                    Entry::new(
                        Opcode::GetFullPathName,
                        [inp, out_v, i32::from(!*short_name), 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::SearchPath { output, filename } => {
                let out_v = self.var_i32(output)?;
                let f = self.add_str(filename.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::SearchPath, [out_v, f, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::GetTempFileName { output, base_dir } => {
                let out_v = self.var_i32(output)?;
                let dir = if base_dir.is_empty() {
                    self.add_str("$TEMP")?
                } else {
                    self.add_str(base_dir.as_str())?
                };
                self.push_entry(
                    Entry::new(Opcode::GetTempFileName, [out_v, dir, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::ExtractFile {
                output_name,
                asset,
                overwrite,
                allow_skip_files,
                timestamp,
            } => {
                let db_offset = self.packer.asset_offset(*asset)?;
                let file_size = self.packer.asset_size(*asset);
                *added_size_kb += ((file_size.saturating_add(1023)) / 1024) as i64;

                let mb_flags: u32 = if *allow_skip_files {
                    MessageBoxFlags::MB_ABORTRETRYIGNORE.raw()
                        | MessageBoxFlags::MB_ICONSTOP.raw()
                        | ((MessageBoxReturn::IdIgnore.to_i32() as u32) << 21)
                } else {
                    MessageBoxFlags::MB_RETRYCANCEL.raw()
                        | MessageBoxFlags::MB_ICONSTOP.raw()
                        | ((MessageBoxReturn::IdCancel.to_i32() as u32) << 21)
                };
                let o0 = (overwrite.to_nsis_flag() | (mb_flags << 3)) as i32;
                let o1 = self.add_str(output_name.as_str())?;
                let o2 = checked_i32(db_offset as usize, "extract datablock offset")?;
                let (ft_low, ft_high) = match timestamp {
                    Some(ts) => (ts.low as i32, ts.high as i32),
                    None => (-1, -1),
                };
                let err_str = self.planner.define_inner_lang_string(if *allow_skip_files {
                    NlfStringId::FileError
                } else {
                    NlfStringId::FileErrorNoIgnore
                })?;

                self.push_entry(
                    Entry::new(Opcode::ExtractFile, [o0, o1, o2, ft_low, ft_high, err_str]),
                    false,
                );
            }

            IrInstruction::DeleteFile { path, reboot_ok } => {
                let p = self.add_str(path.as_str())?;
                let flags = if *reboot_ok { DEL_REBOOT as i32 } else { 0 };
                self.push_entry(
                    Entry::new(Opcode::DeleteFile, [p, flags, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::MessageBox {
                flags,
                text,
                silent_default,
                on_return1,
                on_return2,
            } => {
                let mut packed_flags = flags.raw();
                if let Some(sd) = silent_default {
                    packed_flags |= (sd.to_i32() as u32) << 21;
                }
                let txt = self.add_str(text.as_str())?;
                let ret1 = on_return1.as_ref().map_or(0, |(r, _)| r.to_i32());
                let ret2 = on_return2.as_ref().map_or(0, |(r, _)| r.to_i32());

                let idx = self.push_entry(
                    Entry::new(
                        Opcode::MessageBox,
                        [packed_flags as i32, txt, ret1, 0, ret2, 0],
                    ),
                    false,
                );
                if let Some((_, ref t1)) = on_return1 {
                    self.record_jump(idx, 3, t1);
                }
                if let Some((_, ref t2)) = on_return2 {
                    self.record_jump(idx, 5, t2);
                }
            }

            IrInstruction::RmDir {
                path,
                recursive,
                reboot_ok,
            } => {
                let p = self.add_str(path.as_str())?;
                let mut flags = DEL_DIR;
                if *recursive {
                    flags |= DEL_RECURSE;
                }
                if *reboot_ok {
                    flags |= DEL_REBOOT;
                }
                self.push_entry(
                    Entry::new(Opcode::RmDir, [p, flags as i32, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::StrLen { output, input } => {
                let out_v = self.var_i32(output)?;
                let inp = self.add_str(input.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::StrLen, [out_v, inp, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::AssignVar {
                target,
                value,
                max_len,
                start_offset,
                ..
            } => {
                let dst = self.var_i32(target)?;
                let val = self.add_str(value.as_str())?;
                let ml = match max_len {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let so = match start_offset {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                self.push_entry(
                    Entry::new(Opcode::AssignVar, [dst, val, ml, so, 0, 0]),
                    false,
                );
            }

            IrInstruction::StrCmp {
                lhs,
                rhs,
                if_equal,
                if_not_equal,
                case_sensitive,
            } => {
                let a = self.add_str(lhs.as_str())?;
                let b = self.add_str(rhs.as_str())?;
                let idx = self.push_entry(
                    Entry::new(
                        Opcode::StrCmp,
                        [a, b, 0, 0, i32::from(*case_sensitive), 0],
                    ),
                    false,
                );
                self.record_jump(idx, 2, if_equal);
                self.record_jump(idx, 3, if_not_equal);
            }

            IrInstruction::ReadEnvStr {
                output,
                input,
                fail_if_unexpanded,
            } => {
                let out_v = self.var_i32(output)?;
                let raw = input.as_str();
                let inp = if *fail_if_unexpanded
                    && !(raw.len() >= 2 && raw.starts_with('%') && raw.ends_with('%'))
                {
                    self.add_str(&format!("%{raw}%"))?
                } else {
                    self.add_str(raw)?
                };
                self.push_entry(
                    Entry::new(
                        Opcode::ReadEnvStr,
                        [out_v, inp, i32::from(*fail_if_unexpanded), 0, 0, 0],
                    ),
                    false,
                );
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
                let a = self.add_str(lhs.as_str())?;
                let b = self.add_str(rhs.as_str())?;
                let mut flags = i32::from(*unsigned);
                if self.is_64bit && *width != IntCmpWidth::Bits32 {
                    flags |= 0x8000;
                }
                let idx = self.push_entry(
                    Entry::new(Opcode::IntCmp, [a, b, 0, 0, 0, flags]),
                    false,
                );
                self.record_jump(idx, 2, if_equal);
                self.record_jump(idx, 3, if_less);
                self.record_jump(idx, 4, if_greater);
            }

            IrInstruction::IntOp {
                output,
                lhs,
                rhs,
                op,
            } => {
                let out_v = self.var_i32(output)?;
                let a = self.add_str(lhs.as_str())?;
                let (b, op_code) = match op {
                    IntOpKind::BitNot => {
                        let mask = if self.is_64bit {
                            "0xFFFFFFFFFFFFFFFF"
                        } else {
                            "0xFFFFFFFF"
                        };
                        (self.add_str(mask)?, 6)
                    }
                    IntOpKind::LogicalNot => (0, 7),
                    other => {
                        let rhs_s = match rhs {
                            Some(r) => self.add_str(r.as_str())?,
                            None => 0,
                        };
                        (rhs_s, other.to_nsis_op_code().unwrap_or(0))
                    }
                };
                self.push_entry(
                    Entry::new(Opcode::IntOp, [out_v, a, b, op_code, 0, 0]),
                    false,
                );
            }

            IrInstruction::IntFmt {
                output,
                format,
                input,
                mode,
            } => {
                let out_v = self.var_i32(output)?;
                let fmt = self.add_str(format.as_str())?;
                let inp = self.add_str(input.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::IntFmt,
                        [out_v, fmt, inp, i32::from(*mode == IntFmtMode::Int64), 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::PushPop(op) => match op {
                PushPopOp::Push(expr) => {
                    let s = self.add_str(expr.as_str())?;
                    self.push_entry(Entry::new(Opcode::PushPop, [s, 0, 0, 0, 0, 0]), false);
                }
                PushPopOp::Pop(var) => {
                    let v = self.var_i32(var)?;
                    self.push_entry(Entry::new(Opcode::PushPop, [v, 1, 0, 0, 0, 0]), false);
                }
                PushPopOp::ExchStack(depth) => {
                    self.push_entry(
                        Entry::new(Opcode::PushPop, [0, 0, *depth as i32, 0, 0, 0]),
                        false,
                    );
                }
                PushPopOp::ExchVar(var) => {
                    // Exact `script.cpp:4771-4784`: Push $var, Exch 1, Pop $var (2nd & 3rd skipped in relative jumps)
                    let var_token = var.to_nsis_token();
                    let s = self.add_str(&var_token)?;
                    let v = self.var_i32(var)?;
                    self.push_entry(Entry::new(Opcode::PushPop, [s, 0, 0, 0, 0, 0]), false);
                    self.push_entry(Entry::new(Opcode::PushPop, [0, 0, 1, 0, 0, 0]), true);
                    self.push_entry(Entry::new(Opcode::PushPop, [v, 1, 0, 0, 0, 0]), true);
                }
            },

            IrInstruction::FindWindow {
                output,
                class,
                title,
                parent,
                after,
            } => {
                let out_v = self.var_i32(output)?;
                let cls = self.add_str(class.as_str())?;
                let ttl = match title {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let par = match parent {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let aft = match after {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                self.push_entry(
                    Entry::new(Opcode::FindWindow, [out_v, cls, ttl, par, aft, 0]),
                    false,
                );
            }

            IrInstruction::SendMessage {
                output,
                hwnd,
                msg,
                wparam,
                lparam,
                timeout_ms,
            } => {
                let out_v = match output {
                    Some(v) => self.var_i32(v)?,
                    None => -1,
                };
                let h = self.add_str(hwnd.as_str())?;
                let m = self.add_str(msg.as_str())?;
                let mut flags_timeout: u32 = timeout_ms.unwrap_or(0) << 2;
                let wp = match wparam {
                    SendMessageParam::Int(e) => self.add_str(e.as_str())?,
                    SendMessageParam::Str(e) => {
                        flags_timeout |= 1;
                        self.add_str(e.as_str())?
                    }
                };
                let lp = match lparam {
                    SendMessageParam::Int(e) => self.add_str(e.as_str())?,
                    SendMessageParam::Str(e) => {
                        flags_timeout |= 2;
                        self.add_str(e.as_str())?
                    }
                };
                self.push_entry(
                    Entry::new(
                        Opcode::SendMessage,
                        [out_v, h, m, wp, lp, flags_timeout as i32],
                    ),
                    false,
                );
            }

            IrInstruction::IsWindow {
                hwnd,
                if_window,
                if_not_window,
            } => {
                let h = self.add_str(hwnd.as_str())?;
                let idx =
                    self.push_entry(Entry::new(Opcode::IsWindow, [h, 0, 0, 0, 0, 0]), false);
                self.record_jump(idx, 1, if_window);
                self.record_jump(idx, 2, if_not_window);
            }

            IrInstruction::GetDlgItem {
                output,
                dialog,
                item_id,
            } => {
                let out_v = self.var_i32(output)?;
                let dlg = self.add_str(dialog.as_str())?;
                let item = self.add_str(item_id.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::GetDlgItem, [out_v, dlg, item, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::SetCtlColors { hwnd, colors_index } => {
                let h = self.add_str(hwnd.as_str())?;
                let stride = if self.is_64bit {
                    CTLCOLORS_SIZE_64
                } else {
                    CTLCOLORS_SIZE_32
                };
                let byte_offset = checked_i32(
                    colors_index.saturating_mul(stride),
                    "SetCtlColors byte offset",
                )?;
                self.push_entry(
                    Entry::new(Opcode::SetCtlColors, [h, byte_offset, 0, 0, 0, 0]),
                    false,
                );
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
                // Exact `script.cpp:4860-4920`:
                // offsets[0]=outvar(-1 if none), offsets[1]=image_id/str, offsets[2]=hwnd/ctrl_id, offsets[3]=flags
                let out_v = match output {
                    Some(v) => self.var_i32(v)?,
                    None => -1,
                };
                let mut flags: u32 = (image_type.to_u32() & LASIM_IMAGE) | (*lr_flags & LASIM_LR);
                if *exe_resource {
                    flags |= LASIF_EXERES;
                }
                if *fit_width {
                    flags |= LASIF_FITCTLW;
                }
                if *fit_height {
                    flags |= LASIF_FITCTLH;
                }
                let o1 = match image_id {
                    ImageId::String(s) => {
                        flags |= LASIF_STRID;
                        self.add_str(s.as_str())?
                    }
                    ImageId::ResourceId(id) => *id as i32,
                };
                let mut needs_branding_fixup = false;
                let o2 = match control {
                    ImageControlTarget::Hwnd(h) => {
                        flags |= LASIF_HWND;
                        self.add_str(h.as_str())?
                    }
                    ImageControlTarget::DlgItemId(id) => *id as i32,
                    ImageControlTarget::DefaultBrandingImage => {
                        needs_branding_fixup = true;
                        IDC_BRANDIMAGE as i32
                    }
                };
                let idx = self.push_entry(
                    Entry::new(
                        Opcode::LoadAndSetImage,
                        [out_v, o1, o2, flags as i32, 0, 0],
                    ),
                    false,
                );
                if needs_branding_fixup {
                    self.branding_image_entries.push(idx);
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
                let out_v = self.var_i32(output)?;
                let face = self.add_str(face_name.as_str())?;
                let h = match height {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let w = match weight {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let flags = i32::from(*italic)
                    | (i32::from(*underline) << 1)
                    | (i32::from(*strike_out) << 2);
                self.push_entry(
                    Entry::new(Opcode::CreateFont, [out_v, face, h, w, flags, 0]),
                    false,
                );
            }

            IrInstruction::ShowWindow {
                hwnd,
                state,
                is_hide_window,
                enable_window,
            } => {
                let h = self.add_str(hwnd.as_str())?;
                let st = match state {
                    ShowWindowState::Cmd(c) => self.add_int(c.to_i32())?,
                    ShowWindowState::Expr(e) => self.add_str(e.as_str())?,
                };
                self.push_entry(
                    Entry::new(
                        Opcode::ShowWindow,
                        [h, st, i32::from(*is_hide_window), i32::from(*enable_window), 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::ShellExec {
                verb,
                file,
                parameters,
                show_cmd,
                wait,
                see_mask_flags,
            } => {
                let v = self.add_str(verb.as_str())?;
                let f = self.add_str(file.as_str())?;
                let p = match parameters {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let mut mask = SEE_MASK_FLAG_DDEWAIT | SEE_MASK_FLAG_NO_UI | *see_mask_flags;
                if *wait {
                    mask |= SEE_MASK_NOCLOSEPROCESS;
                }
                let _ = SEE_MASK_NO_CONSOLE; // passed through `see_mask_flags` if caller set it
                let detail_str = if verb.is_empty() {
                    file.as_str().to_string()
                } else {
                    format!("{} {}", verb.as_str(), file.as_str())
                };
                let detail = self.add_str(&detail_str)?;
                self.push_entry(
                    Entry::new(
                        Opcode::ShellExec,
                        [v, f, p, show_cmd.to_i32(), mask as i32, detail],
                    ),
                    false,
                );
            }

            IrInstruction::Execute {
                command_line,
                wait,
                exit_code_output,
            } => {
                let cmd = self.add_str(command_line.as_str())?;
                let out_v = match exit_code_output {
                    Some(v) => self.var_i32(v)?,
                    None => -1,
                };
                let wait_flag = if *wait || exit_code_output.is_some() {
                    1
                } else {
                    0
                };
                self.push_entry(
                    Entry::new(Opcode::Execute, [cmd, out_v, wait_flag, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::GetFileTime {
                file,
                high_output,
                low_output,
            } => {
                let hi = self.var_i32(high_output)?;
                let lo = self.var_i32(low_output)?;
                let f = self.add_str(file.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::GetFileTime, [hi, lo, f, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::GetDllVersion {
                file,
                high_output,
                low_output,
                product_version,
            } => {
                let hi = self.var_i32(high_output)?;
                let lo = self.var_i32(low_output)?;
                let f = self.add_str(file.as_str())?;
                let pv = if *product_version { 2 } else { 0 };
                self.push_entry(
                    Entry::new(Opcode::GetDllVersion, [hi, lo, f, pv, 0, 0]),
                    false,
                );
            }

            IrInstruction::RegisterDll {
                dll_path,
                function,
                mode,
                no_unload,
                use_loaded_module,
            } => {
                let dll = self.add_str(dll_path.as_str())?;
                let func = self.add_str(function.as_str())?;
                let mode_param = match mode {
                    DllCallMode::Register => {
                        self.planner.define_inner_lang_string(NlfStringId::Registering)?
                    }
                    DllCallMode::Unregister => self
                        .planner
                        .define_inner_lang_string(NlfStringId::Unregistering)?,
                    DllCallMode::PluginCall => 0,
                };
                self.push_entry(
                    Entry::new(
                        Opcode::RegisterDll,
                        [
                            dll,
                            func,
                            mode_param,
                            i32::from(*no_unload),
                            i32::from(*use_loaded_module),
                            0,
                        ],
                    ),
                    false,
                );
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
                let lnk = self.add_str(link_path.as_str())?;
                let tgt = self.add_str(target_path.as_str())?;
                let parms = match parameters {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let icon = match icon_file {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let mut packed: u32 = u32::from(*icon_index);
                if *no_working_dir {
                    packed |= CS_NWD;
                }
                if let Some(sc) = show_cmd {
                    packed |= ((sc.to_i32() as u32) & 0x7) << CS_SC_SHIFT;
                }
                packed |= u32::from(*hotkey) << CS_HK_SHIFT;

                let desc = match description {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                self.push_entry(
                    Entry::new(
                        Opcode::CreateShortcut,
                        [lnk, tgt, parms, icon, packed as i32, desc],
                    ),
                    false,
                );
            }

            IrInstruction::CopyFiles {
                source,
                dest,
                silent,
                files_only,
                size_kb,
            } => {
                let s = self.add_str(source.as_str())?;
                let d = self.add_str(dest.as_str())?;
                let mut flags = FOF_NOCONFIRMATION | FOF_NOCONFIRMMKDIR | FOF_NOERRORUI;
                flags |= if *silent {
                    FOF_SILENT
                } else {
                    FOF_SIMPLEPROGRESS
                };
                if *files_only {
                    flags |= FOF_FILESONLY;
                }
                let detail = self.add_str(&format!("$(^CopyTo){}", dest.as_str()))?;
                if let Some(kb) = size_kb {
                    *added_size_kb += i64::from(*kb);
                }
                self.push_entry(
                    Entry::new(Opcode::CopyFiles, [s, d, flags, detail, 0, 0]),
                    false,
                );
            }

            IrInstruction::Reboot => {
                // Exact `script.cpp:4698-4706`: EW_REBOOT(0xbadf00d) + EW_QUIT
                self.push_entry(
                    Entry::new(Opcode::Reboot, [REBOOT_MAGIC, 0, 0, 0, 0, 0]),
                    false,
                );
                self.push_entry(Entry::new(Opcode::Quit, [0; 6]), true);
                self.planner
                    .define_inner_lang_string(NlfStringId::InstCorrupted)?;
            }

            IrInstruction::WriteIni { ini_file, action } => {
                let file = self.add_str(ini_file.as_str())?;
                let offsets = match action {
                    IniWriteAction::WriteStr {
                        section,
                        key,
                        value,
                    } => {
                        let sec = self.add_str(section.as_str())?;
                        let k = self.add_str(key.as_str())?;
                        let v = self.add_str(value.as_str())?;
                        [sec, k, v, file, 1, 0]
                    }
                    IniWriteAction::DeleteStr { section, key } => {
                        let sec = self.add_str(section.as_str())?;
                        let k = self.add_str(key.as_str())?;
                        [sec, k, 0, file, 0, 0]
                    }
                    IniWriteAction::DeleteSection { section } => {
                        let sec = self.add_str(section.as_str())?;
                        [sec, 0, 0, file, 0, 0]
                    }
                    IniWriteAction::Flush => [0, 0, 0, file, 0, 0],
                };
                self.push_entry(Entry::new(Opcode::WriteIni, offsets), false);
            }

            IrInstruction::ReadIniStr {
                output,
                ini_file,
                section,
                key,
            } => {
                let out_v = self.var_i32(output)?;
                let sec = self.add_str(section.as_str())?;
                let k = self.add_str(key.as_str())?;
                let f = self.add_str(ini_file.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::ReadIniStr, [out_v, sec, k, f, 0, 0]),
                    false,
                );
            }

            IrInstruction::DelReg {
                root,
                subkey,
                action,
            } => {
                let sk = self.add_str(subkey.as_str())?;
                let offsets = match action {
                    DelRegAction::Value(val_name) => {
                        let vn = self.add_str(val_name.as_str())?;
                        [0, root.to_nsis_i32(), sk, vn, DELREG_VALUE as i32, 0]
                    }
                    DelRegAction::Key {
                        only_if_no_subkeys,
                        only_if_no_values,
                    } => {
                        let mut flags = DELREG_KEY | (root.sam_view_bits() << DELREGKEYFLAGSSHIFT);
                        if *only_if_no_subkeys {
                            flags |= DELREGKEY_ONLYIFNOSUBKEYS << DELREGKEYFLAGSSHIFT;
                        }
                        if *only_if_no_values {
                            flags |= DELREGKEY_ONLYIFNOVALUES << DELREGKEYFLAGSSHIFT;
                        }
                        [0, root.base_raw() as i32, sk, 0, flags as i32, 0]
                    }
                };
                self.push_entry(Entry::new(Opcode::DelReg, offsets), false);
            }

            IrInstruction::WriteReg {
                root,
                subkey,
                value_name,
                value,
            } => {
                let sk = self.add_str(subkey.as_str())?;
                let vn = self.add_str(value_name.as_str())?;
                let (o3, reg_type, real_type) = match value {
                    RegWriteValue::Str(s) => (self.add_str(s.as_str())?, REG_SZ, REG_SZ),
                    RegWriteValue::ExpandStr(s) => {
                        (self.add_str(s.as_str())?, REG_SZ, REG_EXPAND_SZ)
                    }
                    RegWriteValue::Dword(s) => (self.add_str(s.as_str())?, REG_DWORD, REG_DWORD),
                    RegWriteValue::Binary(bin) => {
                        let off = self.pack_reg_binary(bin)?;
                        (off, REG_BINARY, REG_BINARY)
                    }
                    RegWriteValue::MultiStr(bin) => {
                        let off = self.pack_reg_binary(bin)?;
                        (off, REG_BINARY, REG_MULTI_SZ)
                    }
                    RegWriteValue::None(bin) => {
                        let off = self.pack_reg_binary(bin)?;
                        (off, REG_BINARY, REG_NONE)
                    }
                };
                self.push_entry(
                    Entry::new(
                        Opcode::WriteReg,
                        [root.to_nsis_i32(), sk, vn, o3, reg_type, real_type],
                    ),
                    false,
                );
            }

            IrInstruction::ReadRegStr {
                output,
                root,
                subkey,
                value_name,
                as_dword,
            } => {
                let out_v = self.var_i32(output)?;
                let sk = self.add_str(subkey.as_str())?;
                let vn = self.add_str(value_name.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::ReadRegStr,
                        [out_v, root.to_nsis_i32(), sk, vn, i32::from(*as_dword), 0],
                    ),
                    false,
                );
            }

            IrInstruction::RegEnum {
                output,
                root,
                subkey,
                index,
                enumerate_keys,
            } => {
                let out_v = self.var_i32(output)?;
                let sk = self.add_str(subkey.as_str())?;
                let idx_s = self.add_str(index.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::RegEnum,
                        [
                            out_v,
                            root.to_nsis_i32(),
                            sk,
                            idx_s,
                            i32::from(*enumerate_keys),
                            0,
                        ],
                    ),
                    false,
                );
            }

            IrInstruction::FileClose { handle } => {
                let h = self.var_i32(handle)?;
                self.push_entry(Entry::new(Opcode::FClose, [h, 0, 0, 0, 0, 0]), false);
            }

            IrInstruction::FileOpen {
                handle_output,
                path,
                mode,
            } => {
                let h = self.var_i32(handle_output)?;
                let (access, disposition) = mode.to_win32_modes();
                let p = self.add_str(path.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::FOpen,
                        [h, access as i32, disposition as i32, p, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::FileWrite {
                handle,
                data,
                write_byte,
            } => {
                let h = self.var_i32(handle)?;
                let d = self.add_str(data.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::FPuts, [h, d, i32::from(*write_byte), 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::FileRead {
                handle,
                output,
                max_len,
                read_byte,
            } => {
                let h = self.var_i32(handle)?;
                let out_v = self.var_i32(output)?;
                let ml = if *read_byte {
                    self.add_int(1)?
                } else if let Some(s) = max_len {
                    self.add_str(s.as_str())?
                } else {
                    self.add_int(1023)?
                };
                self.push_entry(
                    Entry::new(Opcode::FGets, [h, out_v, ml, i32::from(*read_byte), 0, 0]),
                    false,
                );
            }

            IrInstruction::FileSeek {
                handle,
                offset,
                origin,
                position_output,
            } => {
                let h = self.var_i32(handle)?;
                let pos = match position_output {
                    Some(v) => self.var_i32(v)?,
                    None => -1,
                };
                let off = self.add_str(offset.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::FSeek, [h, pos, off, origin.to_i32(), 0, 0]),
                    false,
                );
            }

            IrInstruction::FindClose { handle } => {
                let h = self.var_i32(handle)?;
                self.push_entry(Entry::new(Opcode::FindClose, [h, 0, 0, 0, 0, 0]), false);
            }

            IrInstruction::FindNext {
                handle,
                filename_output,
            } => {
                // `script.cpp`: offsets[0]=filename_output, offsets[1]=handle
                let fname = self.var_i32(filename_output)?;
                let h = self.var_i32(handle)?;
                self.push_entry(
                    Entry::new(Opcode::FindNext, [fname, h, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::FindFirst {
                handle_output,
                filename_output,
                filespec,
            } => {
                // `script.cpp`: offsets[0]=filename_output, offsets[1]=handle_output, offsets[2]=filespec
                let fname = self.var_i32(filename_output)?;
                let h = self.var_i32(handle_output)?;
                let spec = self.add_str(filespec.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::FindFirst, [fname, h, spec, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::WriteUninstaller { path } => {
                // `script.cpp:2583-2593`: offsets[0]=path, offsets[1..2] patched in uninstall_generate,
                // offsets[3]="$INSTDIR\\<path>"
                let p = self.add_str(path.as_str())?;
                let full = self.add_str(&format!("$INSTDIR\\{}", path.as_str()))?;
                self.planner
                    .define_inner_lang_string(NlfStringId::ErrCreating)?;
                self.planner
                    .define_inner_lang_string(NlfStringId::CreatedUninst)?;
                let idx = self.push_entry(
                    Entry::new(Opcode::WriteUninstaller, [p, 0, 0, full, 0, 0]),
                    false,
                );
                self.write_uninstaller_entries.push(idx);
            }

            IrInstruction::SectionSet { section, mode } => {
                let sec_str = match section {
                    SectionRef::Index(i) => self.add_int(checked_i32(*i, "section index")?)?,
                    SectionRef::Named(id) => {
                        let i = self.program.section_index_by_id(id).ok_or_else(|| {
                            CompileError::UnresolvedSymbol {
                                kind: "section",
                                name: id.clone(),
                                context: self.context.to_string(),
                            }
                        })?;
                        self.add_int(checked_i32(i, "section index")?)?
                    }
                    SectionRef::Dynamic(expr) => self.add_str(expr.as_str())?,
                };

                // Exact `script.cpp` SectionSet/Get encoding (`exec.c:1671-1695`):
                // offsets[0]=sec_idx_str, offsets[1]=val_str_or_out_var, offsets[2]=field_op,
                // offsets[3]=update_flags, offsets[4]=text_str
                let (o1, o2, o3, o4) = match mode {
                    SectionSetMode::GetText(v) => (self.var_i32(v)?, 0, 0, 0),
                    SectionSetMode::GetInstTypes(v) => (self.var_i32(v)?, 1, 0, 0),
                    SectionSetMode::GetFlags(v) => (self.var_i32(v)?, 2, 0, 0),
                    SectionSetMode::GetSize(v) => (self.var_i32(v)?, 5, 0, 0),
                    SectionSetMode::SetText(s) => (0, -1, 0, self.add_str(s.as_str())?),
                    SectionSetMode::SetInstTypes(s) => (self.add_str(s.as_str())?, -2, 0, 0),
                    SectionSetMode::SetFlags(s) => (self.add_str(s.as_str())?, -3, 1, 0),
                    SectionSetMode::SetSize(s) => (self.add_str(s.as_str())?, -6, 0, 0),
                };
                self.push_entry(
                    Entry::new(Opcode::SectionSet, [sec_str, o1, o2, o3, o4, 0]),
                    false,
                );
            }

            IrInstruction::InstTypeSet { mode } => {
                let offsets = match mode {
                    InstTypeSetMode::SetText { index, text } => {
                        let i = self.add_str(index.as_str())?;
                        let t = self.add_str(text.as_str())?;
                        [i, t, 1, 0, 0, 0]
                    }
                    InstTypeSetMode::GetText { index, output } => {
                        let i = self.add_str(index.as_str())?;
                        let v = self.var_i32(output)?;
                        [i, v, 0, 0, 0, 0]
                    }
                    InstTypeSetMode::SetCurrent { index } => {
                        let i = self.add_str(index.as_str())?;
                        [i, 0, 1, 1, 0, 0]
                    }
                    InstTypeSetMode::GetCurrent { output } => {
                        let v = self.var_i32(output)?;
                        [0, v, 0, 1, 0, 0]
                    }
                };
                self.push_entry(Entry::new(Opcode::InstTypeSet, offsets), false);
            }

            IrInstruction::GetOsInfo { output, op } => {
                let out_v = self.var_i32(output)?;
                let offsets = match op {
                    GetOsInfoOp::KnownFolderPath { folder_id } => {
                        let f = self.add_str(folder_id.as_str())?;
                        [0, out_v, f, GETOSINFO_KNOWNFOLDER, 0, 0]
                    }
                    GetOsInfoOp::WinVer(field) => {
                        // `script.cpp:4140-4156`: OsInfo layout = build@0(4), prod@4(1), sp@5(1), min@6(1), maj@7(1)
                        let (cb, field_ofs): (i32, usize) = match field {
                            WinVerField::Major => (1, 7),
                            WinVerField::Minor => (1, 6),
                            WinVerField::Build => (4, 0),
                            WinVerField::ServicePack => (1, 5),
                            WinVerField::Product => (1, 4),
                            WinVerField::NtddiMajMin => (2, 6),
                        };
                        let addr = self.add_int(ABI_OSINFOADDRESS as i32)?;
                        let spec = self.add_int(cb | (((ABI_OSINFOOFFSET + field_ofs) as i32) << 24))?;
                        [0, out_v, addr, GETOSINFO_READMEMORY, spec, 0]
                    }
                    GetOsInfoOp::ReadMemory { address, spec } => {
                        let a = self.add_str(address.as_str())?;
                        let sp = self.add_str(spec.as_str())?;
                        [0, out_v, a, GETOSINFO_READMEMORY, sp, 0]
                    }
                };
                self.push_entry(Entry::new(Opcode::GetOsInfo, offsets), false);
            }

            IrInstruction::ReservedOpcode { operands } => {
                self.push_entry(Entry::new(Opcode::ReservedOpcode, *operands), false);
            }

            IrInstruction::LockWindow { locked } => {
                // `script.cpp:5038` & `exec.c:1785`: on (locked)=0, off (unlocked)=1
                self.push_entry(
                    Entry::new(Opcode::LockWindow, [i32::from(!*locked), 0, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::FileWriteUtf16Le {
                handle,
                data,
                write_word,
                write_bom,
            } => {
                let h = self.var_i32(handle)?;
                let d = self.add_str(data.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::FPutWs,
                        [h, d, i32::from(*write_word), i32::from(*write_bom), 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::FileReadUtf16Le {
                handle,
                output,
                max_len,
                read_word,
            } => {
                let h = self.var_i32(handle)?;
                let out_v = self.var_i32(output)?;
                let ml = if *read_word {
                    self.add_int(1)?
                } else if let Some(s) = max_len {
                    self.add_str(s.as_str())?
                } else {
                    self.add_int(1023)?
                };
                self.push_entry(
                    Entry::new(
                        Opcode::FGetWs,
                        [h, out_v, ml, i32::from(*read_word), 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::GetLabelAddr { output, target } => {
                let out_v = resolve_var(self.vars, output, self.context)?;
                let idx = self.push_entry(Entry::new(Opcode::GetLabelAddr, [0; 6]), false);
                self.label_addr_fixups.push(GetLabelAddrFixup {
                    entry_idx: idx,
                    output_var: out_v,
                    target: target.clone(),
                    scope_idx: self.scope_idx,
                    context: self.context.to_string(),
                });
            }

            IrInstruction::GetFunctionAddr { output, function } => {
                let out_v = resolve_var(self.vars, output, self.context)?;
                let idx = self.push_entry(Entry::new(Opcode::GetFunctionAddr, [0; 6]), false);
                self.fn_addr_fixups.push(GetFunctionAddrFixup {
                    entry_idx: idx,
                    output_var: out_v,
                    function: function.clone(),
                    context: self.context.to_string(),
                });
            }
        }
        Ok(())
    }

    fn pack_reg_binary(&mut self, bin: &RegBinaryData) -> Result<i32, CompileError> {
        let off = match bin {
            RegBinaryData::Asset(asset_ref) => self.packer.asset_offset(*asset_ref)?,
            RegBinaryData::Inline(bytes) => self.packer.append_inline_bytes(bytes)?,
        };
        checked_i32(off as usize, "registry binary datablock offset")
    }
}

#[allow(clippy::too_many_arguments)]
fn build_pages(
    ir: &InstallerIr,
    program: &ProgramIr,
    header: &CommonHeader,
    function_addrs: &HashMap<String, usize>,
    vars: &VariableTable,
    pool: &mut StringPool,
    planner: &mut LangTablePlanner,
    is_uninstall: bool,
    used_dialogs: &mut UsedDialogs,
) -> Result<Vec<Page>, CompileError> {
    if (header.flags & (CH_FLAGS_SILENT | CH_FLAGS_SILENT_LOG)) != 0 {
        return Ok(Vec::new());
    }

    used_dialogs.main = true;
    planner.define_inner_lang_string(NlfStringId::Branding)?;

    let cfg = &ir.config;
    let prog_label = if is_uninstall { "uninstall" } else { "install" };

    // Build effective list of PageIr (default NSIS pages if empty; auto-append Completed after InstFiles)
    let effective_irs: Vec<PageIr> = if program.pages.is_empty() {
        let mut defaults = Vec::new();
        if is_uninstall {
            if cfg.uninstall_text.is_some() {
                defaults.push(PageIr::new(PageKind::UninstConfirm));
            }
            defaults.push(PageIr::new(PageKind::InstFiles));
            defaults.push(PageIr::new(PageKind::Completed));
        } else {
            if cfg.license_text.is_some() && ir.resources.license_data.is_some() {
                defaults.push(PageIr::new(PageKind::License));
            }
            if cfg.component_text.is_some() {
                defaults.push(PageIr::new(PageKind::Components));
            }
            if cfg.dir_text.is_some() {
                defaults.push(PageIr::new(PageKind::Directory));
            }
            defaults.push(PageIr::new(PageKind::InstFiles));
            defaults.push(PageIr::new(PageKind::Completed));
        }
        defaults
    } else {
        let mut expanded = Vec::with_capacity(program.pages.len() + 1);
        for (i, p) in program.pages.iter().enumerate() {
            expanded.push(p.clone());
            if p.kind == PageKind::InstFiles {
                let next_is_completed = program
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

    if effective_irs.is_empty() {
        return Ok(Vec::new());
    }

    let global_license_res_id: i32 = cfg
        .license_force_selection
        .as_ref()
        .map_or(IDD_LICENSE as i32, |lfs| lfs.dialog_id() as i32);

    let mut pages: Vec<Page> = Vec::with_capacity(effective_irs.len());

    // First pass: convert each PageIr into initial `Page` with explicit overrides
    for (idx, p_ir) in effective_irs.iter().enumerate() {
        let ctx = format!("{prog_label} page #{idx} ({:?})", p_ir.kind);

        let mut dlg_id = p_ir.effective_dlg_id();
        let mut flags = p_ir.flags;

        // Apply global LicenseForceSelection if page didn't set its own
        if p_ir.kind == PageKind::License
            && p_ir.dlg_id.is_none()
            && p_ir.license_force_selection.is_none()
            && (flags & (PF_LICENSE_FORCE_SELECTION | PF_LICENSE_NO_FORCE_SELECTION)) == 0
        {
            dlg_id = global_license_res_id;
        }
        if let Some(ref lfs) = p_ir.license_force_selection {
            match lfs {
                LicenseForceSelection::Off => {
                    flags |= PF_LICENSE_NO_FORCE_SELECTION;
                }
                LicenseForceSelection::Checkbox { .. }
                | LicenseForceSelection::RadioButtons { .. } => {
                    flags |= PF_LICENSE_FORCE_SELECTION;
                }
            }
        }
        if p_ir.dir_verify_mode == Some(DirVerifyMode::Leave) {
            flags |= PF_DIR_NO_BTN_DISABLE;
        }

        let prefunc = match p_ir.pre_func {
            Some(ref f) => checked_i32(
                resolve_function_addr(function_addrs, f.as_str(), &format!("{ctx} pre_func"))?,
                "page prefunc",
            )?,
            None => -1,
        };
        let showfunc = match p_ir.show_func {
            Some(ref f) => checked_i32(
                resolve_function_addr(function_addrs, f.as_str(), &format!("{ctx} show_func"))?,
                "page showfunc",
            )?,
            None => -1,
        };
        let leavefunc = match p_ir.leave_func {
            Some(ref f) => checked_i32(
                resolve_function_addr(function_addrs, f.as_str(), &format!("{ctx} leave_func"))?,
                "page leavefunc",
            )?,
            None => -1,
        };

        let caption = opt_str(p_ir.caption.as_deref(), pool, vars, planner)?;
        let back = opt_str(p_ir.back.as_deref(), pool, vars, planner)?;
        let next = opt_str(p_ir.next.as_deref(), pool, vars, planner)?;
        let clicknext = opt_str(p_ir.clicknext.as_deref(), pool, vars, planner)?;
        let cancel = opt_str(p_ir.cancel.as_deref(), pool, vars, planner)?;

        let mut parms = [0i32; 5];
        for (slot, val) in parms.iter_mut().zip(&p_ir.parms) {
            *slot = opt_str(val.as_deref(), pool, vars, planner)?;
        }

        // Per-page LicenseForceSelection text overrides (`parms[2]`, `parms[3]`)
        if let Some(ref lfs) = p_ir.license_force_selection {
            match lfs {
                LicenseForceSelection::Off => {}
                LicenseForceSelection::Checkbox { accept_text } => {
                    if parms[2] == 0 {
                        parms[2] = opt_str(accept_text.as_deref(), pool, vars, planner)?;
                    }
                }
                LicenseForceSelection::RadioButtons {
                    accept_text,
                    decline_text,
                } => {
                    if parms[2] == 0 {
                        parms[2] = opt_str(accept_text.as_deref(), pool, vars, planner)?;
                    }
                    if parms[3] == 0 {
                        parms[3] = opt_str(decline_text.as_deref(), pool, vars, planner)?;
                    }
                }
            }
        }

        // Per-page or global LicenseData (`parms[1]`)
        if p_ir.kind == PageKind::License && parms[1] == 0 {
            let effective_lic = p_ir
                .license_data
                .as_ref()
                .or(ir.resources.license_data.as_ref());
            if let Some(lic) = effective_lic {
                parms[1] = match lic {
                    LicenseData::Text(s) | LicenseData::Rtf(s) => {
                        if p_ir.license_data.is_some() {
                            pool.add_license_string(s, DEFAULT_ASCII_CODEPAGE)?
                        } else {
                            planner.define_inner_lang_string(NlfStringId::LicenseData)?
                        }
                    }
                    LicenseData::File(path) => {
                        if p_ir.license_data.is_some() {
                            let content = load_license_file(path)?;
                            pool.add_license_string(&content, DEFAULT_ASCII_CODEPAGE)?
                        } else {
                            planner.define_inner_lang_string(NlfStringId::LicenseData)?
                        }
                    }
                    LicenseData::LangString(name) => planner.define_lang_string(name)?,
                };
            }
        }

        // DirVar (`parms[4]` stores variable index for IDD_DIR / IDD_UNINST)
        if matches!(p_ir.kind, PageKind::Directory | PageKind::UninstConfirm) {
            let dir_var = p_ir.dir_verify_var.as_ref().or(cfg.dir_var.as_ref());
            let var_idx = match dir_var {
                Some(v) => resolve_var(vars, v, &ctx)? as i32,
                None => INST_INSTDIR as i32,
            };
            parms[4] = var_idx;
        }

        pages.push(Page {
            dlg_id,
            wndproc_id: p_ir.wndproc_id.to_i32(),
            prefunc,
            showfunc,
            leavefunc,
            flags,
            caption,
            back,
            next,
            clicknext,
            cancel,
            parms,
        });
    }

    // Second pass: NSIS `ProcessPages` default buttons, flags, captions, and parms (`build.cpp:1961-2189`)
    let mut instlog_used = false;
    let has_user_btn_license = cfg
        .license_text
        .as_ref()
        .is_some_and(|lt| lt.button_text.is_some());
    let has_user_comp_sub1 = cfg
        .component_text
        .as_ref()
        .is_some_and(|ct| ct.subtext1.is_some());
    let has_user_comp_sub2 = cfg
        .component_text
        .as_ref()
        .is_some_and(|ct| ct.subtext2.is_some());

    for i in 0..pages.len() {
        if i > 0 {
            let prev_wndproc = pages[i - 1].wndproc_id;
            let cur_wndproc = pages[i].wndproc_id;

            pages[i].flags |= PF_BACK_SHOW;
            if prev_wndproc != PWP_COMPLETED
                && cur_wndproc != PWP_COMPLETED
                && cur_wndproc != PWP_INSTFILES
            {
                pages[i].flags |= PF_BACK_ENABLE;
            }
            if pages[i].back == 0 {
                pages[i].back = planner.define_inner_lang_string(NlfStringId::BtnBack)?;
            }

            if pages[i - 1].next == 0 {
                let next_id = if prev_wndproc == PWP_LICENSE
                    && ((pages[i - 1].flags & PF_LICENSE_FORCE_SELECTION) == 0
                        || has_user_btn_license)
                {
                    NlfStringId::BtnLicense
                } else if cur_wndproc == PWP_INSTFILES {
                    if is_uninstall {
                        NlfStringId::BtnUninstall
                    } else {
                        NlfStringId::BtnInstall
                    }
                } else {
                    NlfStringId::BtnNext
                };
                pages[i - 1].next = planner.define_inner_lang_string(next_id)?;
            }

            if pages[i - 1].clicknext == 0 {
                let cn_id = if cur_wndproc == PWP_INSTFILES {
                    if is_uninstall {
                        NlfStringId::ClickUninstall
                    } else {
                        NlfStringId::ClickInstall
                    }
                } else {
                    NlfStringId::ClickNext
                };
                pages[i - 1].clicknext = planner.define_inner_lang_string(cn_id)?;
            }
        }

        let p = &mut pages[i];
        if p.wndproc_id != PWP_INSTFILES {
            p.flags |= PF_NEXT_ENABLE;
        }
        if p.cancel == 0 {
            p.cancel = planner.define_inner_lang_string(NlfStringId::BtnCancel)?;
        }
        if p.wndproc_id != PWP_INSTFILES && p.wndproc_id != PWP_COMPLETED {
            p.flags |= PF_CANCEL_ENABLE;
        }

        if p.caption == 0 && p.wndproc_id != PWP_CUSTOM {
            if let Some(wp) = PageWndProc::from_i32(p.wndproc_id) {
                let cap_id = match (wp, is_uninstall) {
                    (PageWndProc::License, _) => NlfStringId::SubCaptionLicense,
                    (PageWndProc::SelCom, false) => NlfStringId::SubCaptionOptions,
                    (PageWndProc::SelCom, true) => NlfStringId::UnSubCaptionOptions,
                    (PageWndProc::Dir, false) => NlfStringId::SubCaptionDir,
                    (PageWndProc::Dir, true) => NlfStringId::UnSubCaptionDir,
                    (PageWndProc::InstFiles, false) => NlfStringId::SubCaptionInstFiles,
                    (PageWndProc::InstFiles, true) => NlfStringId::UnSubCaptionInstFiles,
                    (PageWndProc::Uninst, _) => NlfStringId::UnSubCaptionConfirm,
                    (PageWndProc::Completed, false) => NlfStringId::SubCaptionCompleted,
                    (PageWndProc::Completed, true) => NlfStringId::UnSubCaptionCompleted,
                    (PageWndProc::Custom, _) => NlfStringId::Caption,
                };
                p.caption = planner.define_inner_lang_string(cap_id)?;
            }
        }

        match p.dlg_id as u16 {
            IDD_LICENSE | IDD_LICENSE_FSCB | IDD_LICENSE_FSRB => {
                p.flags |= PF_NO_NEXT_FOCUS;
                if p.parms[1] == 0 {
                    p.parms[1] = planner.define_inner_lang_string(NlfStringId::LicenseData)?;
                }
                match p.dlg_id as u16 {
                    IDD_LICENSE => {
                        if p.parms[0] == 0 {
                            p.parms[0] = planner.define_inner_lang_string(if is_uninstall {
                                NlfStringId::UnLicenseText
                            } else {
                                NlfStringId::LicenseText
                            })?;
                        }
                        used_dialogs.license_normal = true;
                    }
                    IDD_LICENSE_FSCB => {
                        p.flags |= PF_LICENSE_FORCE_SELECTION;
                        if p.parms[0] == 0 {
                            p.parms[0] = planner.define_inner_lang_string(if is_uninstall {
                                NlfStringId::UnLicenseTextFsCb
                            } else {
                                NlfStringId::LicenseTextFsCb
                            })?;
                        }
                        if p.parms[2] == 0 {
                            p.parms[2] =
                                planner.define_inner_lang_string(NlfStringId::BtnLicenseAgree)?;
                        }
                        used_dialogs.license_fscb = true;
                    }
                    IDD_LICENSE_FSRB => {
                        p.flags |= PF_LICENSE_FORCE_SELECTION;
                        if p.parms[0] == 0 {
                            p.parms[0] = planner.define_inner_lang_string(if is_uninstall {
                                NlfStringId::UnLicenseTextFsRb
                            } else {
                                NlfStringId::LicenseTextFsRb
                            })?;
                        }
                        if p.parms[2] == 0 {
                            p.parms[2] =
                                planner.define_inner_lang_string(NlfStringId::BtnLicenseAgree)?;
                        }
                        if p.parms[3] == 0 {
                            p.parms[3] = planner
                                .define_inner_lang_string(NlfStringId::BtnLicenseDisagree)?;
                        }
                        used_dialogs.license_fsrb = true;
                    }
                    _ => {}
                }
            }
            IDD_SELCOM => {
                if p.parms[0] == 0 {
                    p.parms[0] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnCompText
                    } else {
                        NlfStringId::CompText
                    })?;
                }
                if p.parms[1] == 0 {
                    p.parms[1] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnCompSubText1
                    } else {
                        NlfStringId::CompSubText1
                    })?;
                }
                if p.parms[2] == 0 {
                    p.parms[2] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnCompSubText2
                    } else {
                        NlfStringId::CompSubText2
                    })?;
                }
                if p.parms[3] == 0 && !is_uninstall && has_user_comp_sub1 {
                    p.parms[3] = p.parms[1];
                }
                if p.parms[4] == 0 && !is_uninstall && has_user_comp_sub2 {
                    p.parms[4] = p.parms[2];
                } else if p.parms[4] == 0 {
                    p.parms[4] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnCompSubText1NoInstTypes
                    } else {
                        NlfStringId::CompSubText1NoInstTypes
                    })?;
                }
                for id in [
                    NlfStringId::SpaceReq,
                    NlfStringId::Byte,
                    NlfStringId::Kilo,
                    NlfStringId::Mega,
                    NlfStringId::Giga,
                ] {
                    planner.define_inner_lang_string(id)?;
                }
                used_dialogs.selcom = true;
            }
            IDD_DIR => {
                if p.parms[0] == 0 {
                    p.parms[0] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnDirText
                    } else {
                        NlfStringId::DirText
                    })?;
                }
                if p.parms[1] == 0 {
                    p.parms[1] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnDirSubText
                    } else {
                        NlfStringId::DirSubText
                    })?;
                }
                if p.parms[2] == 0 {
                    p.parms[2] = planner.define_inner_lang_string(NlfStringId::BtnBrowse)?;
                }
                if p.parms[3] == 0 {
                    p.parms[3] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnDirBrowseText
                    } else {
                        NlfStringId::DirBrowseText
                    })?;
                }
                for id in [
                    NlfStringId::SpaceAvail,
                    NlfStringId::SpaceReq,
                    NlfStringId::Byte,
                    NlfStringId::Kilo,
                    NlfStringId::Mega,
                    NlfStringId::Giga,
                ] {
                    planner.define_inner_lang_string(id)?;
                }
                used_dialogs.dir = true;
            }
            IDD_INSTFILES => {
                if p.parms[1] == 0 {
                    p.parms[1] = planner.define_inner_lang_string(NlfStringId::BtnDetails)?;
                }
                if p.parms[2] == 0 {
                    p.parms[2] = planner.define_inner_lang_string(NlfStringId::Completed)?;
                }
                planner.define_inner_lang_string(NlfStringId::CopyDetails)?;
                used_dialogs.instlog = true;
                instlog_used = true;
            }
            IDD_UNINST => {
                if p.parms[0] == 0 {
                    p.parms[0] = planner.define_inner_lang_string(NlfStringId::UninstText)?;
                }
                if p.parms[1] == 0 {
                    p.parms[1] = planner.define_inner_lang_string(NlfStringId::UninstSubText)?;
                }
                used_dialogs.uninstconfirm = true;
            }
            _ => {}
        }

        p.flags &= !PF_PAGE_EX;
    }

    // Last page finalization (`build.cpp:2171-2189`)
    let last_idx = pages.len() - 1;
    if pages[last_idx].next == 0 {
        pages[last_idx].next = planner.define_inner_lang_string(NlfStringId::BtnClose)?;
    }
    if pages[last_idx].wndproc_id == PWP_COMPLETED && last_idx > 0 {
        pages[last_idx - 1].next = planner.define_inner_lang_string(NlfStringId::BtnClose)?;
    }
    let enable_cancel = if is_uninstall {
        cfg.uninst_enable_last_page_cancel
    } else {
        cfg.enable_last_page_cancel
    };
    if !enable_cancel && instlog_used {
        pages[last_idx].flags &= !PF_CANCEL_ENABLE;
    }

    Ok(pages)
}

#[allow(clippy::too_many_arguments)]
fn resolve_jump_target(
    target: &JumpTarget,
    entry_idx: usize,
    scope_idx: usize,
    scopes: &[ScopeInfo],
    global_labels: &HashMap<String, usize>,
    skip_map: &[bool],
    vars: &VariableTable,
    context: &str,
) -> Result<i32, CompileError> {
    match target {
        JumpTarget::Next | JumpTarget::Nop => Ok(0),
        JumpTarget::Return => {
            let ret_idx = scopes[scope_idx].end_ret_idx;
            checked_i32(ret_idx + 1, "return jump target")
        }
        JumpTarget::Var(v) => {
            let var_idx = resolve_var(vars, v, context)?;
            Ok(-(var_idx as i32) - 1)
        }
        JumpTarget::Label(lbl) => {
            let addr = resolve_label_index(lbl, scope_idx, scopes, global_labels, context)?;
            checked_i32(addr + 1, "label jump target")
        }
        JumpTarget::Relative(delta) => {
            // Exact `build.cpp:1419-1439` relative jump stepping across `skip_map`
            let maxoffs = skip_map.len() as isize;
            let mut offs = entry_idx as isize;
            let dir: isize = if *delta < 0 { -1 } else { 1 };
            let mut remaining = delta.unsigned_abs();
            while remaining > 0 {
                offs += dir;
                while offs >= 0 && offs < maxoffs && skip_map[offs as usize] {
                    offs += dir;
                }
                remaining -= 1;
            }
            if offs < 0 || offs >= maxoffs {
                return Err(CompileError::InvalidRelativeJump {
                    offset: *delta,
                    entry_index: entry_idx,
                    resolved: offs,
                    entry_count: skip_map.len(),
                    context: context.to_string(),
                });
            }
            checked_i32((offs as usize) + 1, "relative jump target")
        }
    }
}

fn resolve_label_index(
    label: &str,
    scope_idx: usize,
    scopes: &[ScopeInfo],
    global_labels: &HashMap<String, usize>,
    context: &str,
) -> Result<usize, CompileError> {
    let lower = label.to_ascii_lowercase();
    let found = if label.starts_with('.') {
        global_labels.get(&lower).copied()
    } else {
        scopes[scope_idx].local_labels.get(&lower).copied()
    };
    found.ok_or_else(|| CompileError::UnresolvedSymbol {
        kind: "label",
        name: label.to_string(),
        context: context.to_string(),
    })
}

fn resolve_function_addr(
    function_addrs: &HashMap<String, usize>,
    name: &str,
    context: &str,
) -> Result<usize, CompileError> {
    function_addrs
        .get(&name.to_ascii_lowercase())
        .copied()
        .ok_or_else(|| CompileError::UnresolvedSymbol {
            kind: "function",
            name: name.to_string(),
            context: context.to_string(),
        })
}

fn resolve_var(vars: &VariableTable, var: &VarRef, context: &str) -> Result<u16, CompileError> {
    vars.resolve(var).ok_or_else(|| CompileError::UnresolvedSymbol {
        kind: "variable",
        name: var.to_nsis_token(),
        context: context.to_string(),
    })
}

fn opt_str(
    s: Option<&str>,
    pool: &mut StringPool,
    vars: &VariableTable,
    planner: &mut LangTablePlanner,
) -> Result<i32, CompileError> {
    match s {
        Some(text) if !text.is_empty() => pool.add_string(text, vars, planner),
        _ => Ok(0),
    }
}

fn load_license_file(path: &Path) -> Result<String, CompileError> {
    let bytes = CompileError::read_file_bytes("license file", path)?;
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Ok(String::from_utf8_lossy(&bytes[3..]).into_owned());
    }
    if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len() >= 2 {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) && bytes.len() >= 2 {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    match std::str::from_utf8(&bytes) {
        Ok(s) => Ok(s.to_string()),
        Err(_) => {
            let (decoded, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(&bytes);
            Ok(decoded.into_owned())
        }
    }
}

#[inline]
fn checked_u32(val: usize, what: &str) -> Result<u32, CompileError> {
    u32::try_from(val)
        .map_err(|_| CompileError::Overflow(format!("{what} ({val}) exceeds u32::MAX")))
}

#[inline]
fn checked_i32(val: usize, what: &str) -> Result<i32, CompileError> {
    i32::try_from(val)
        .map_err(|_| CompileError::Overflow(format!("{what} ({val}) exceeds i32::MAX")))
}
