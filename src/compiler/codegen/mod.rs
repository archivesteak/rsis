//! Program lowering (`ProgramIr` -> `CommonHeader`, `Pages`, `Sections`, `Entries`,
//! `NB_STRINGS`, `NB_LANGTABLES`, `CtlColors`, `BgFont`) and `PrepareHeaders` binary serialization.
//!
//! Faithfully mirrors `CEXEBuild::resolve_coderefs`, `CEXEBuild::ProcessPages`,
//! `CEXEBuild::PrepareInstTypes`, `CEXEBuild::AddStandardStrings`, `CEXEBuild::GenerateLangTables`,
//! and `CEXEBuild::PrepareHeaders` from `ref/nsis/Source/build.cpp` & `Source/script.cpp`.

mod emit;
mod lang_prep;
mod pages;
mod resolve;

use std::collections::HashMap;

use crate::format::header::{
    BlockHeader, BlockKind, CommonHeader, BLOCKS_NUM, CH_FLAGS_NO_CUSTOM, COMMON_HEADER_SIZE,
    COMMON_HEADER_SIZE_64, NSIS_MAX_INST_TYPES,
};
use crate::format::opcode::{Entry, Opcode};
use crate::format::page::Page;
use crate::format::section::{Section, SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED};
use crate::format::ui::{BgFont, CtlColors};
use crate::ir::{
    detect_callback_kind, InstallColorsSpec, InstallerIr, IrInstruction, IrStmt, ProgramIr,
    RegBinaryData, RegWriteValue, VariableTable,
};
use crate::lang::{LangTablePlanner, LanguageCatalog, NlfStringId, ResolvedLangTables, TableMode};
use crate::pe::IDC_BRANDIMAGE;

use crate::compiler::codegen::emit::CodeEmitter;
use crate::compiler::codegen::pages::build_pages;
use crate::compiler::codegen::resolve::{
    resolve_all_fixups, CallFixup, GetFunctionAddrFixup, GetLabelAddrFixup, JumpFixup, ScopeInfo,
};
use crate::compiler::datablock::DatablockPacker;
use crate::compiler::error::CompileError;
use crate::compiler::options::ProgramReport;
use crate::compiler::strings::StringPool;
use crate::compiler::{checked_i32, checked_u31, checked_u32};

pub(crate) use lang_prep::prepare_language_catalog;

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
        let icon_i32 = checked_i32(unicon_size, "uninstaller icon data size")?;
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
            offset: checked_u31(hdr_size + blocks_buf.len(), "NB_PAGES offset")?,
            num: checked_u32(self.pages.len(), "NB_PAGES count")?,
        };
        for page in &self.pages {
            blocks_buf.extend_from_slice(&page.to_le_bytes());
        }

        // 1: NB_SECTIONS
        blocks[BlockKind::Sections.as_index()] = BlockHeader {
            offset: checked_u31(hdr_size + blocks_buf.len(), "NB_SECTIONS offset")?,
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
            offset: checked_u31(hdr_size + blocks_buf.len(), "NB_ENTRIES offset")?,
            num: checked_u32(self.entries.len(), "NB_ENTRIES count")?,
        };
        for ent in &self.entries {
            blocks_buf.extend_from_slice(&ent.to_le_bytes());
        }

        // 3: NB_STRINGS
        blocks[BlockKind::Strings.as_index()] = BlockHeader {
            offset: checked_u31(hdr_size + blocks_buf.len(), "NB_STRINGS offset")?,
            num: 0,
        };
        blocks_buf.extend_from_slice(self.string_pool.as_bytes());

        // 4: NB_LANGTABLES
        blocks[BlockKind::LangTables.as_index()] = BlockHeader {
            offset: checked_u31(hdr_size + blocks_buf.len(), "NB_LANGTABLES offset")?,
            num: checked_u32(self.resolved_lang_tables.tables.len(), "NB_LANGTABLES count")?,
        };
        blocks_buf.extend_from_slice(&self.nb_langtables_bytes);

        // 5: NB_CTLCOLORS (upstream `ref/nsis/Source/build.cpp:2364-2365` leaves `num = 0`)
        blocks[BlockKind::CtlColors.as_index()] = BlockHeader {
            offset: checked_u31(hdr_size + blocks_buf.len(), "NB_CTLCOLORS offset")?,
            num: 0,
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
                offset: checked_u31(hdr_size + blocks_buf.len(), "NB_BGFONT offset")?,
                num: 0,
            };
            if unicode {
                blocks_buf.extend_from_slice(&bg_font.to_le_bytes_unicode());
            } else {
                blocks_buf.extend_from_slice(&bg_font.to_le_bytes_ansi());
            }
        }

        // 7: NB_DATA stays { offset: 0, num: 0 } (populated at runtime by exehead)
        let total_len = hdr_size
            .checked_add(blocks_buf.len())
            .ok_or_else(|| CompileError::Overflow("header block length overflow".into()))?;
        checked_u31(total_len, "header block length")?;

        self.header.blocks = blocks;

        let mut out = Vec::with_capacity(total_len);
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

/// Shared mutable lowering state used across section and function emission.
struct LoweringState<'a> {
    program: &'a ProgramIr,
    vars: &'a VariableTable,
    is_64bit: bool,
    packer: &'a mut DatablockPacker,
    pool: StringPool,
    planner: LangTablePlanner,
    entries: Vec<Entry>,
    skip_map: Vec<bool>,
    scopes: Vec<ScopeInfo>,
    global_labels: HashMap<String, usize>,
    jump_fixups: Vec<JumpFixup>,
    call_fixups: Vec<CallFixup>,
    label_addr_fixups: Vec<GetLabelAddrFixup>,
    fn_addr_fixups: Vec<GetFunctionAddrFixup>,
    write_uninstaller_entries: Vec<usize>,
    branding_image_entries: Vec<usize>,
}

impl<'a> LoweringState<'a> {
    /// Emit a section or function body, append its implicit trailing `EW_RET`, record its
    /// [`ScopeInfo`], and return `(code_size, added_size_kb)`.
    fn emit_scope_body(
        &mut self,
        body: &[IrStmt],
        context: &str,
    ) -> Result<(i32, i64), CompileError> {
        let start = self.entries.len();
        let scope_idx = self.scopes.len();
        let mut local_labels: HashMap<String, usize> = HashMap::new();
        let mut added_size_kb: i64 = 0;

        {
            let mut emitter = CodeEmitter {
                program: self.program,
                vars: self.vars,
                is_64bit: self.is_64bit,
                packer: self.packer,
                pool: &mut self.pool,
                planner: &mut self.planner,
                entries: &mut self.entries,
                skip_map: &mut self.skip_map,
                jump_fixups: &mut self.jump_fixups,
                call_fixups: &mut self.call_fixups,
                label_addr_fixups: &mut self.label_addr_fixups,
                fn_addr_fixups: &mut self.fn_addr_fixups,
                write_uninstaller_entries: &mut self.write_uninstaller_entries,
                branding_image_entries: &mut self.branding_image_entries,
                scope_idx,
                context,
            };
            emitter.emit_body(
                body,
                &mut local_labels,
                &mut self.global_labels,
                &mut added_size_kb,
            )?;
        }

        let end_ret_idx = self.entries.len();
        let code_size = checked_i32(end_ret_idx - start, "scope code_size")?;
        self.entries.push(Entry::new(Opcode::Ret, [0; 6]));
        self.skip_map.push(false);
        self.scopes.push(ScopeInfo {
            local_labels,
            end_ret_idx,
        });

        Ok((code_size, added_size_kb))
    }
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

    let pool = StringPool::new(unicode, is_64bit, catalog.default_codepage())?;
    let planner = LangTablePlanner::new(mode);

    let mut state = LoweringState {
        program,
        vars,
        is_64bit,
        packer,
        pool,
        planner,
        entries: Vec::new(),
        skip_map: Vec::new(),
        scopes: Vec::new(),
        global_labels: HashMap::new(),
        jump_fixups: Vec::new(),
        call_fixups: Vec::new(),
        label_addr_fixups: Vec::new(),
        fn_addr_fixups: Vec::new(),
        write_uninstaller_entries: Vec::new(),
        branding_image_entries: Vec::new(),
    };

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
            header.install_directory_ptr = state.pool.add_string(dir, vars, &mut state.planner)?;
            if let Some(ref auto_append) = config.install_dir_auto_append {
                header.install_directory_auto_append =
                    state
                        .pool
                        .add_string(auto_append, vars, &mut state.planner)?;
            } else if !dir.ends_with('\\') {
                if let Some(pos) = dir.rfind('\\') {
                    let suffix = &dir[pos + 1..];
                    if !suffix.is_empty() {
                        header.install_directory_auto_append =
                            state.pool.add_string(suffix, vars, &mut state.planner)?;
                    }
                }
            }
        }
        if let Some(ref rk) = config.install_dir_reg_key {
            let default_cp = state.pool.default_codepage();
            header.install_reg_rootkey = rk.root.to_nsis_raw();
            header.install_reg_key_ptr = state.pool.add_unprocessed(&rk.subkey, default_cp)?;
            header.install_reg_value_ptr =
                state.pool.add_unprocessed(&rk.value_name, default_cp)?;
        }
    }

    // Standard caption inner string (matching `build.cpp:2615`)
    state.planner.define_inner_lang_string(if is_uninstall {
        NlfStringId::UninstallCaption
    } else {
        NlfStringId::Caption
    })?;

    // 2. Emit sections and functions sequentially into flat `Vec<Entry>`
    let mut sections: Vec<Section> = Vec::with_capacity(program.sections.len());
    let mut function_addrs: HashMap<String, usize> = HashMap::new();
    let prog_label = if is_uninstall { "uninstall" } else { "install" };

    // 2a. Sections
    for (sec_idx, sec) in program.sections.iter().enumerate() {
        let ctx = format!("{prog_label} section #{sec_idx} ('{}')", sec.name);
        let sec_start = state.entries.len();

        if (sec.flags & (SF_SECGRP | SF_SECGRPEND)) != 0 {
            let is_group_end = (sec.flags & SF_SECGRPEND) != 0;
            // Exact upstream `script.cpp:2673` & `build.cpp:1280-1333` parity:
            // `SectionGroupEnd` stores `name = "\x1F"` (non-empty) and `install_types = 0`
            // so `PrepareInstTypes` clears `SF_SELECTED` when `install_types[0] != 0`.
            let name_ptr = if is_group_end {
                let raw_name = if sec.name.is_empty() {
                    "\x1F"
                } else {
                    sec.name.as_str()
                };
                state.pool.add_string(raw_name, vars, &mut state.planner)?
            } else if sec.name.is_empty() {
                0
            } else {
                state.pool.add_string(&sec.name, vars, &mut state.planner)?
            };
            let install_types = if is_group_end { 0 } else { sec.inst_types_mask };

            state.entries.push(Entry::new(Opcode::Ret, [0; 6]));
            state.skip_map.push(false);
            state.scopes.push(ScopeInfo {
                local_labels: HashMap::new(),
                end_ret_idx: sec_start,
            });
            sections.push(Section {
                name_ptr,
                install_types,
                flags: sec.flags,
                code: checked_i32(sec_start, "section code offset")?,
                code_size: 0,
                size_kb: sec.extra_size_kb,
            });
            continue;
        }

        let name_ptr = if sec.name.is_empty() {
            0
        } else {
            state.pool.add_string(&sec.name, vars, &mut state.planner)?
        };

        let (code_size, added_size_kb) = state.emit_scope_body(&sec.body, &ctx)?;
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
        let fn_start = state.entries.len();

        function_addrs.insert(fn_key.to_ascii_lowercase(), fn_start);
        function_addrs.insert(func.name.to_ascii_lowercase(), fn_start);

        if let Some(cb) = func
            .callback
            .or_else(|| detect_callback_kind(&func.name, is_uninstall))
        {
            header.set_callback(cb, checked_i32(fn_start, "callback entry index")?);
        }

        let _ = state.emit_scope_body(&func.body, &ctx)?;
    }

    // 3. Resolve all jumps, calls, GetLabelAddress, GetFunctionAddress
    resolve_all_fixups(
        &mut state.entries,
        &state.scopes,
        &state.global_labels,
        &function_addrs,
        &state.skip_map,
        vars,
        &mut state.pool,
        &mut state.planner,
        state.jump_fixups,
        state.call_fixups,
        state.label_addr_fixups,
        state.fn_addr_fixups,
    )?;

    // 4. PrepareInstTypes (`build.cpp:2289-2322`)
    prepare_inst_types(
        program,
        &mut header,
        &mut sections,
        vars,
        &mut state.pool,
        &mut state.planner,
    )?;

    // 5. ProcessPages (`build.cpp:1886-2194`)
    let mut used_dialogs = UsedDialogs::default();
    let pages = build_pages(
        ir,
        program,
        catalog,
        &header,
        &function_addrs,
        vars,
        &mut state.pool,
        &mut state.planner,
        is_uninstall,
        &mut used_dialogs,
    )?;

    // 6. Standard strings (`AddStandardStrings`, `build.cpp:2324-2336`)
    if is_uninstall {
        header.str_uninstchild = state
            .pool
            .add_string("$TEMP\\Un.exe", vars, &mut state.planner)?;
        header.str_uninstcmd = state.pool.add_string(
            "\"$TEMP\\Un.exe\" $0 _?=$INSTDIR\\",
            vars,
            &mut state.planner,
        )?;
    }
    header.str_wininit = if is_64bit {
        0
    } else {
        state
            .pool
            .add_string("$WINDIR\\wininit.ini", vars, &mut state.planner)?
    };

    // 7. CtlColors (`program.ctl_colors` preserving indices, then deduplicated `page.ctl_colors`) & BgFont
    let mut ctl_colors: Vec<CtlColors> = program.ctl_colors.iter().map(|c| c.to_format()).collect();
    for page in &program.pages {
        for cc in &page.ctl_colors {
            let fmt_cc = cc.to_format();
            if !ctl_colors.contains(&fmt_cc) {
                ctl_colors.push(fmt_cc);
            }
        }
    }
    let bg_font = if header.has_bg_gradient() {
        Some(config.bg_font.clone().unwrap_or_default())
    } else {
        None
    };

    // 8. Finalize LangTables & pack `NB_LANGTABLES`
    let resolved_lang_tables = state.planner.finish(catalog)?;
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
            match state.pool.add_langtable_string(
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
        entries: state.entries,
        string_pool: state.pool,
        resolved_lang_tables,
        nb_langtables_bytes,
        ctl_colors,
        bg_font,
        used_dialogs,
        write_uninstaller_entries: state.write_uninstaller_entries,
        branding_image_entries: state.branding_image_entries,
    })
}

/// Exact port of `CEXEBuild::PrepareInstTypes` (`ref/nsis/Source/build.cpp:2289-2322`).
fn prepare_inst_types(
    program: &ProgramIr,
    header: &mut CommonHeader,
    sections: &mut [Section],
    vars: &VariableTable,
    pool: &mut StringPool,
    planner: &mut LangTablePlanner,
) -> Result<(), CompileError> {
    for (i, inst_type) in program
        .inst_types
        .iter()
        .take(NSIS_MAX_INST_TYPES)
        .enumerate()
    {
        header.install_types[i] = pool.add_string(inst_type, vars, planner)?;
    }

    // Always populate `install_types[NSIS_MAX_INST_TYPES]` when `CH_FLAGS_NO_CUSTOM` is clear
    // (even when `program.inst_types` is empty, since `InstTypeSetText` can populate types at runtime).
    if (header.flags & CH_FLAGS_NO_CUSTOM) == 0 {
        if let Some(ref custom) = program.custom_inst_type_text {
            header.install_types[NSIS_MAX_INST_TYPES] = pool.add_string(custom, vars, planner)?;
        } else {
            header.install_types[NSIS_MAX_INST_TYPES] =
                planner.define_inner_lang_string(NlfStringId::CompCustom)?;
        }
    }

    // Normalize install type bitmask for hidden/unnamed and read-only entries
    // (`build.cpp:1332`, `build.cpp:2294-2302`). `SF_SECGRPEND` retains `install_types = 0`
    // matching upstream `build.cpp:1280-1333`.
    for sec in sections.iter_mut() {
        if (sec.flags & SF_SECGRPEND) == 0
            && (sec.name_ptr == 0 || (sec.flags & SF_RO) != 0)
            && sec.install_types == 0
        {
            sec.install_types = u32::MAX;
        }
    }

    // Set selection to first InstType unless `/o` was explicitly used (`build.cpp:2305-2320`),
    // ignoring `SF_SECGRPEND` sentinels in the all-selected check.
    if header.install_types[0] != 0
        && sections
            .iter()
            .all(|s| (s.flags & SF_SECGRPEND) != 0 || (s.flags & SF_SELECTED) != 0)
    {
        for sec in sections.iter_mut() {
            if (sec.install_types & 1) == 0 {
                sec.flags &= !SF_SELECTED;
            }
        }
    }

    Ok(())
}
