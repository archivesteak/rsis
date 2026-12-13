//! Fluent pure-Rust builder API ([`InstallerIrBuilder`], [`ProgramBuilder`], [`PageBuilder`],
//! [`SectionBuilder`], [`CodeBuilder`]) for constructing complete multi-page, multi-section
//! installers and uninstallers with zero `.nsi` scripts and zero `.nlf` files.

use std::path::PathBuf;

use crate::compress::CompressionMethod;
use crate::format::exec_flags::ExecFlagId;
use crate::format::header::CallbackKind;
use crate::format::section::{SF_BOLD, SF_RO, SF_SELECTED};
use crate::format::ui::BgFont;
use crate::lang::{LanguageCatalog, LanguageSource, NlfStringId};
use crate::pe::{BrandingPosition, ExecutionLevel};

use crate::ir::config::{
    BgGradientSpec, BrandingTrimMode, ComponentTextSpec, CompressMode, CrcCheckMode, DirTextSpec,
    FileErrorText, FontSpec, InstProgressFlags, InstallColorsSpec, InstallDirRegKey,
    LicenseBgColor, LicenseTextSpec, MiscButtonText, ShowDetailsMode, SilentInstallMode,
    SilentUninstallMode, SpaceTexts, TargetArch, UninstallTextSpec,
};
use crate::ir::error::IrError;
use crate::ir::instruction::{
    CallTarget, DatablockRef, DelRegAction, DetailsPrintMode, DllCallMode, FileAttributes,
    FileOpenMode, FileSeekOrigin, FileTimestamp, FlagValue, FunctionRef, GetOsInfoOp, ImageControlTarget,
    ImageId, ImageType, IniWriteAction, InstTypeSetMode, IntCmpWidth, IntFmtMode, IntOpKind,
    IrInstruction, IrStmt, JumpTarget, MessageBoxFlags, MessageBoxReturn, OverwriteMode, PushPopOp,
    RegBinaryData, RegRoot, RegView, RegWriteValue, SectionRef, SectionSetMode, SendMessageParam,
    ShellVarContext, ShowWindowCmd, ShowWindowState, StringExpr, WinVerField,
};
use crate::ir::program::{
    callback_name, CtlColorsIr, DatablockAsset, DirVerifyMode, FunctionIr, InstallerIr,
    LicenseForceSelection, PageIr, PageKind, PluginSpec, ProgramIr, SectionIr,
};
use crate::ir::resource::{
    BrandingImageSpec, ExtraIconSpec, LicenseData, ManifestSpec, ResourcePatch, UiDialogOverride,
    UiDialogTarget, VersionInfoSpec,
};
use crate::ir::variable::{VarRef, VarScope};

/// Top-level fluent builder for constructing an [`InstallerIr`] purely in Rust.
#[derive(Debug, Clone)]
pub struct InstallerIrBuilder {
    ir: InstallerIr,
}

impl InstallerIrBuilder {
    /// Start building an installer with the given application `name` and output executable `out_file`.
    ///
    /// Automatically initializes [`LanguageCatalog::default_english`] so zero `.nlf` files are required.
    pub fn new(name: impl Into<String>, out_file: impl Into<PathBuf>) -> Self {
        Self {
            ir: InstallerIr::new(name, out_file),
        }
    }

    /// Wrap an existing [`InstallerIr`] for further modification.
    pub fn from_ir(ir: InstallerIr) -> Self {
        Self { ir }
    }

    // =========================================================================
    // Configuration setters
    // =========================================================================

    pub fn name_da(mut self, name_da: impl Into<String>) -> Self {
        let da = name_da.into();
        self.ir.config.name_da = Some(da.clone());
        let app_name = self.ir.config.name.clone();
        self.ir.languages.set_app_name(app_name, Some(da));
        self
    }

    pub fn caption(mut self, caption: impl Into<String>) -> Self {
        let caption = caption.into();
        self.ir
            .languages
            .set_inner_string(NlfStringId::Caption, caption.clone());
        self.ir.config.caption = Some(caption);
        self
    }

    pub fn unicode(mut self, unicode: bool) -> Self {
        self.ir.config.unicode = unicode;
        self
    }

    pub fn target_arch(mut self, arch: TargetArch) -> Self {
        self.ir.config.target_arch = arch;
        self
    }

    pub fn compression(mut self, method: CompressionMethod) -> Self {
        self.ir.config.compression = method;
        self
    }

    pub fn solid(mut self, solid: bool) -> Self {
        self.ir.config.solid = solid;
        self
    }

    pub fn compress_mode(mut self, mode: CompressMode) -> Self {
        self.ir.config.compress_mode = mode;
        self
    }

    pub fn compress_level(mut self, level: u32) -> Self {
        self.ir.config.compress_level = level;
        self
    }

    pub fn dict_size_mb(mut self, dict_size_mb: u32) -> Self {
        self.ir.config.dict_size_mb = dict_size_mb;
        self
    }

    pub fn datablock_optimize(mut self, optimize: bool) -> Self {
        self.ir.config.datablock_optimize = optimize;
        self
    }

    pub fn crc_check(mut self, mode: CrcCheckMode) -> Self {
        self.ir.config.crc_check = mode;
        self
    }

    pub fn silent_install(mut self, mode: SilentInstallMode) -> Self {
        self.ir.config.silent_install = mode;
        self
    }

    pub fn silent_uninstall(mut self, mode: SilentUninstallMode) -> Self {
        self.ir.config.silent_uninstall = mode;
        self
    }

    pub fn auto_close(mut self, auto_close: bool) -> Self {
        self.ir.config.auto_close = auto_close;
        self
    }

    pub fn show_inst_details(mut self, mode: ShowDetailsMode) -> Self {
        self.ir.config.show_inst_details = mode;
        self
    }

    pub fn show_uninst_details(mut self, mode: ShowDetailsMode) -> Self {
        self.ir.config.show_uninst_details = mode;
        self
    }

    pub fn allow_root_dir(mut self, allow: bool) -> Self {
        self.ir.config.allow_root_dir = allow;
        self
    }

    pub fn allow_skip_files(mut self, allow: bool) -> Self {
        self.ir.config.allow_skip_files = allow;
        self
    }

    pub fn date_save(mut self, date_save: bool) -> Self {
        self.ir.config.date_save = date_save;
        self
    }

    pub fn default_overwrite(mut self, overwrite: OverwriteMode) -> Self {
        self.ir.config.default_overwrite = overwrite;
        self
    }

    pub fn install_dir(mut self, path: impl Into<String>) -> Self {
        self.ir.config.install_dir = Some(path.into());
        self
    }

    pub fn install_dir_auto_append(mut self, suffix: impl Into<String>) -> Self {
        self.ir.config.install_dir_auto_append = Some(suffix.into());
        self
    }

    pub fn install_dir_reg_key(
        mut self,
        root: RegRoot,
        subkey: impl Into<String>,
        value_name: impl Into<String>,
    ) -> Self {
        let value_name = value_name.into();
        self.ir.config.install_reg_val_name = Some(value_name.clone());
        self.ir.config.install_dir_reg_key = Some(InstallDirRegKey {
            root,
            subkey: subkey.into(),
            value_name,
        });
        self
    }

    pub fn bg_gradient(mut self, top_color: u32, bottom_color: u32, text_color: Option<u32>) -> Self {
        self.ir.config.bg_gradient = Some(BgGradientSpec {
            top_color,
            bottom_color,
            text_color,
        });
        self
    }

    pub fn bg_font(mut self, font: BgFont) -> Self {
        self.ir.config.bg_font = Some(font);
        self
    }

    pub fn install_colors(mut self, colors: InstallColorsSpec) -> Self {
        self.ir.config.install_colors = Some(colors);
        self
    }

    pub fn license_bg(mut self, bg: LicenseBgColor) -> Self {
        self.ir.config.license_bg = Some(bg);
        self
    }

    pub fn inst_progress_flags(mut self, smooth: bool, colored: bool) -> Self {
        self.ir.config.inst_progress_flags = InstProgressFlags { smooth, colored };
        self
    }

    pub fn window_icon(mut self, show: bool) -> Self {
        self.ir.config.window_icon = show;
        self
    }

    pub fn xp_style(mut self, enabled: bool) -> Self {
        self.ir.config.xp_style = enabled;
        self.ir.resources.manifest.xp_style = enabled;
        self
    }

    pub fn set_font(mut self, face_name: impl Into<String>, size: u32) -> Self {
        let face = face_name.into();
        self.ir.languages.set_global_font(face.clone(), size);
        self.ir.config.set_font = Some(FontSpec {
            face_name: face,
            size,
        });
        self
    }

    pub fn lang_font(mut self, lang_id: u16, face_name: impl Into<String>, size: u32) -> Self {
        self.ir.config.lang_fonts.insert(
            lang_id,
            FontSpec {
                face_name: face_name.into(),
                size,
            },
        );
        self
    }

    pub fn common_flags(mut self, flags: u32) -> Self {
        self.ir.config.common_flags |= flags;
        self
    }

    pub fn branding_text(mut self, text: impl Into<String>) -> Self {
        let text = text.into();
        self.ir
            .languages
            .set_inner_string(NlfStringId::Branding, text.clone());
        self.ir.config.branding_text = Some(text);
        self
    }

    pub fn branding_text_trimmed(
        mut self,
        text: impl Into<String>,
        trim: BrandingTrimMode,
    ) -> Self {
        let text = text.into();
        self.ir
            .languages
            .set_inner_string(NlfStringId::Branding, text.clone());
        self.ir.config.branding_text = Some(text);
        self.ir.config.branding_text_trim = trim;
        self
    }

    pub fn misc_button_text(mut self, text: MiscButtonText) -> Self {
        self.ir.config.misc_button_text = Some(text);
        self
    }

    pub fn install_button_text(mut self, text: impl Into<String>) -> Self {
        let text = text.into();
        self.ir
            .languages
            .set_inner_string(NlfStringId::BtnInstall, text.clone());
        self.ir.config.install_button_text = Some(text);
        self
    }

    pub fn uninstall_button_text(mut self, text: impl Into<String>) -> Self {
        let text = text.into();
        self.ir
            .languages
            .set_inner_string(NlfStringId::BtnUninstall, text.clone());
        self.ir.config.uninstall_button_text = Some(text);
        self
    }

    pub fn space_texts(mut self, space_texts: SpaceTexts) -> Self {
        if matches!(space_texts, SpaceTexts::Disabled) {
            self.ir.languages.set_no_space_texts(true);
        }
        self.ir.config.space_texts = Some(space_texts);
        self
    }

    pub fn file_error_text(mut self, text: FileErrorText) -> Self {
        self.ir.config.file_error_text = Some(text);
        self
    }

    pub fn details_button_text(mut self, text: impl Into<String>) -> Self {
        self.ir.config.details_button_text = Some(text.into());
        self
    }

    pub fn completed_text(mut self, text: impl Into<String>) -> Self {
        self.ir.config.completed_text = Some(text.into());
        self
    }

    pub fn uninstall_text(mut self, text: impl Into<String>, subtext: Option<String>) -> Self {
        self.ir.config.uninstall_text = Some(UninstallTextSpec {
            text: text.into(),
            subtext,
        });
        self
    }

    pub fn uninstall_caption(mut self, caption: impl Into<String>) -> Self {
        let caption = caption.into();
        self.ir
            .languages
            .set_inner_string(NlfStringId::UninstallCaption, caption.clone());
        self.ir.config.uninstall_caption = Some(caption);
        self
    }

    pub fn subcaption(mut self, page_index: usize, text: impl Into<String>) -> Self {
        if let Some(slot) = self.ir.config.subcaptions.get_mut(page_index) {
            *slot = Some(text.into());
        }
        self
    }

    pub fn uninstall_subcaption(mut self, page_index: usize, text: impl Into<String>) -> Self {
        if let Some(slot) = self.ir.config.uninstall_subcaptions.get_mut(page_index) {
            *slot = Some(text.into());
        }
        self
    }

    pub fn dir_text(mut self, spec: DirTextSpec) -> Self {
        self.ir.config.dir_text = Some(spec);
        self
    }

    pub fn component_text(mut self, spec: ComponentTextSpec) -> Self {
        self.ir.config.component_text = Some(spec);
        self
    }

    pub fn license_text_config(mut self, text: impl Into<String>, button: Option<String>) -> Self {
        self.ir.config.license_text = Some(LicenseTextSpec {
            text: text.into(),
            button_text: button,
        });
        self
    }

    pub fn license_force_selection(mut self, mode: LicenseForceSelection) -> Self {
        self.ir.config.license_force_selection = Some(mode);
        self
    }

    pub fn dir_var(mut self, var: impl Into<VarRef>) -> Self {
        self.ir.config.dir_var = Some(var.into());
        self
    }

    pub fn enable_last_page_cancel(mut self, enabled: bool) -> Self {
        self.ir.config.enable_last_page_cancel = enabled;
        self
    }

    pub fn uninst_enable_last_page_cancel(mut self, enabled: bool) -> Self {
        self.ir.config.uninst_enable_last_page_cancel = enabled;
        self
    }

    pub fn no_custom_inst_type(mut self, disabled: bool) -> Self {
        self.ir.config.no_custom_inst_type = disabled;
        self
    }

    pub fn components_only_on_custom(mut self, enabled: bool) -> Self {
        self.ir.config.components_only_on_custom = enabled;
        self
    }

    pub fn file_buf_size_mb(mut self, size_mb: u32) -> Self {
        self.ir.config.file_buf_size_mb = Some(size_mb);
        self
    }

    pub fn pe_dll_characteristics(mut self, add: u16, remove: u16) -> Self {
        self.ir.config.pe_dll_characteristics_add = add;
        self.ir.config.pe_dll_characteristics_remove = remove;
        self
    }

    pub fn pe_subsys_version(mut self, major: u16, minor: u16) -> Self {
        self.ir.config.pe_subsys_version = Some((major, minor));
        self
    }

    // =========================================================================
    // PE resources
    // =========================================================================

    pub fn ui_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.ir.resources.ui_file = Some(path.into());
        self
    }

    pub fn change_ui(mut self, target: UiDialogTarget, ui_file: impl Into<PathBuf>) -> Self {
        self.ir.resources.ui_dialog_overrides.push(UiDialogOverride {
            target,
            ui_file: ui_file.into(),
        });
        self
    }

    pub fn icon(mut self, path: impl Into<PathBuf>) -> Self {
        self.ir.resources.icon = Some(path.into());
        self
    }

    pub fn uninstall_icon(mut self, path: impl Into<PathBuf>) -> Self {
        self.ir.resources.uninstall_icon = Some(path.into());
        self
    }

    pub fn check_bitmap(mut self, path: impl Into<PathBuf>) -> Self {
        self.ir.resources.check_bitmap = Some(path.into());
        self
    }

    pub fn version_info(mut self, spec: VersionInfoSpec) -> Self {
        self.ir.resources.version_info = Some(spec);
        self
    }

    pub fn manifest(mut self, spec: ManifestSpec) -> Self {
        self.ir.config.xp_style = spec.xp_style;
        self.ir.resources.manifest = spec;
        self
    }

    pub fn request_execution_level(mut self, level: ExecutionLevel) -> Self {
        self.ir.resources.manifest.execution_level = level;
        self
    }

    pub fn add_branding_image(
        mut self,
        position: BrandingPosition,
        size: u16,
        padding: Option<u16>,
    ) -> Self {
        self.ir.resources.branding_images.push(BrandingImageSpec {
            position,
            size,
            padding,
        });
        self
    }

    pub fn license_text(mut self, text: impl Into<String>) -> Self {
        self.ir.resources.license_data = Some(LicenseData::Text(text.into()));
        self
    }

    pub fn license_rtf(mut self, rtf: impl Into<String>) -> Self {
        self.ir.resources.license_data = Some(LicenseData::Rtf(rtf.into()));
        self
    }

    pub fn license_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.ir.resources.license_data = Some(LicenseData::File(path.into()));
        self
    }

    pub fn license_lang_string(mut self, name: impl Into<String>) -> Self {
        self.ir.resources.license_data = Some(LicenseData::LangString(name.into()));
        self
    }

    pub fn extra_icon(mut self, resource_id: u16, path: impl Into<PathBuf>, lang_id: Option<u16>) -> Self {
        self.ir.resources.extra_icons.push(ExtraIconSpec {
            resource_id,
            path: path.into(),
            lang_id,
        });
        self
    }

    pub fn resource_patch(mut self, patch: ResourcePatch) -> Self {
        self.ir.resources.resource_patches.push(patch);
        self
    }

    // =========================================================================
    // Languages (NLF-agnostic via LanguageCatalog / LanguageSource)
    // =========================================================================

    pub fn with_languages(mut self, catalog: LanguageCatalog) -> Self {
        self.ir.languages = catalog;
        self
    }

    pub fn add_language_source(&mut self, source: &impl LanguageSource) -> Result<u16, IrError> {
        Ok(self.ir.languages.add_source(source)?)
    }

    pub fn upsert_language_source(&mut self, source: &impl LanguageSource) -> Result<u16, IrError> {
        Ok(self.ir.languages.upsert_source(source)?)
    }

    pub fn define_lang_string(
        &mut self,
        name: impl Into<String>,
        lang_id: u16,
        text: impl Into<String>,
    ) -> &mut Self {
        self.ir.languages.define_lang_string(name, lang_id, text);
        self
    }

    pub fn define_license_lang_string(
        &mut self,
        name: impl Into<String>,
        lang_id: u16,
        data: impl Into<String>,
    ) -> &mut Self {
        self.ir
            .languages
            .define_license_lang_string(name, lang_id, data);
        self
    }

    pub fn set_inner_string(
        &mut self,
        id: NlfStringId,
        value: impl Into<String>,
    ) -> &mut Self {
        self.ir.languages.set_inner_string(id, value);
        self
    }

    pub fn languages_mut(&mut self) -> &mut LanguageCatalog {
        &mut self.ir.languages
    }

    // =========================================================================
    // Variables, datablock assets, and plugins
    // =========================================================================

    pub fn declare_var(&mut self, name: impl Into<String>, scope: VarScope) -> Result<u16, IrError> {
        self.ir.variables.declare(name, scope)
    }

    pub fn declare_global_var(&mut self, name: impl Into<String>) -> Result<u16, IrError> {
        self.ir.variables.declare(name, VarScope::Global)
    }

    pub fn declare_section_var(&mut self, name: impl Into<String>) -> Result<u16, IrError> {
        self.ir.variables.declare(name, VarScope::Section)
    }

    pub fn add_asset(&mut self, asset: DatablockAsset) -> DatablockRef {
        self.ir.add_asset(asset)
    }

    pub fn add_asset_bytes(&mut self, bytes: impl Into<Vec<u8>>) -> DatablockRef {
        self.ir.add_asset_bytes(bytes)
    }

    pub fn add_asset_bytes_reserved(&mut self, bytes: impl Into<Vec<u8>>) -> DatablockRef {
        let mut asset = DatablockAsset::from_bytes(bytes);
        asset.reserve = true;
        self.ir.add_asset(asset)
    }

    pub fn add_asset_path(&mut self, path: impl Into<PathBuf>) -> DatablockRef {
        self.ir.add_asset_path(path)
    }

    pub fn add_plugin(&mut self, plugin: PluginSpec) -> &mut Self {
        self.ir.plugins.push(plugin);
        self
    }

    // =========================================================================
    // Installer & uninstaller program builders
    // =========================================================================

    /// Configure the main installer program (`pages`, `sections`, `functions`, `callbacks`, `inst_types`, `ctl_colors`).
    pub fn install<F>(&mut self, build: F) -> &mut Self
    where
        F: FnOnce(&mut ProgramBuilder<'_>),
    {
        let mut pb = ProgramBuilder {
            program: &mut self.ir.install,
            is_uninstall: false,
        };
        build(&mut pb);
        self
    }

    /// Configure the uninstaller program (creates `Some(ProgramIr)` on first call).
    pub fn uninstall<F>(&mut self, build: F) -> &mut Self
    where
        F: FnOnce(&mut ProgramBuilder<'_>),
    {
        let uninst = self.ir.uninstall.get_or_insert_with(ProgramIr::new);
        let mut pb = ProgramBuilder {
            program: uninst,
            is_uninstall: true,
        };
        build(&mut pb);
        self
    }

    /// Consume the builder and return the unvalidated [`InstallerIr`].
    pub fn build(self) -> InstallerIr {
        self.ir
    }

    /// Consume the builder, run [`InstallerIr::validate`], and return the validated [`InstallerIr`].
    pub fn build_validated(self) -> Result<InstallerIr, IrError> {
        self.ir.validate()?;
        Ok(self.ir)
    }
}

/// Fluent builder for an installer or uninstaller [`ProgramIr`].
pub struct ProgramBuilder<'a> {
    program: &'a mut ProgramIr,
    is_uninstall: bool,
}

impl<'a> ProgramBuilder<'a> {
    /// Add a wizard page from a [`PageBuilder`] or [`PageIr`].
    pub fn page(&mut self, page: impl Into<PageIr>) -> &mut Self {
        self.program.pages.push(page.into());
        self
    }

    /// Add an install type name (`InstType`, up to 32).
    pub fn inst_type(&mut self, name: impl Into<String>) -> &mut Self {
        self.program.inst_types.push(name.into());
        self
    }

    /// Override the "Custom" install type label (`InstType /CUSTOMSTRING=...`).
    pub fn custom_inst_type_text(&mut self, text: impl Into<String>) -> &mut Self {
        self.program.custom_inst_type_text = Some(text.into());
        self
    }

    /// Register (or deduplicate) a [`CtlColorsIr`] entry and return its index for `set_ctl_colors`.
    pub fn add_ctl_colors(&mut self, colors: CtlColorsIr) -> usize {
        self.program.add_ctl_colors(colors)
    }

    /// Add a section configured via a [`SectionBuilder`] closure.
    pub fn section<F>(&mut self, name: impl Into<String>, build: F) -> &mut Self
    where
        F: FnOnce(&mut SectionBuilder),
    {
        let mut sb = SectionBuilder::new(name);
        build(&mut sb);
        self.program.sections.push(sb.build());
        self
    }

    /// Add a hidden (unnamed, always selected) section.
    pub fn hidden_section<F>(&mut self, build: F) -> &mut Self
    where
        F: FnOnce(&mut SectionBuilder),
    {
        self.section("", build)
    }

    /// Push a `SectionGroup` start marker (`SF_SECGRP`).
    pub fn section_group_start(&mut self, name: impl Into<String>, expanded: bool) -> &mut Self {
        self.program
            .sections
            .push(SectionIr::group_start(name, expanded));
        self
    }

    /// Push a `SectionGroupEnd` closing marker (`SF_SECGRPEND`).
    pub fn section_group_end(&mut self) -> &mut Self {
        self.program.sections.push(SectionIr::group_end());
        self
    }

    /// Add a balanced `SectionGroup` containing nested sections configured by `build`.
    pub fn section_group<F>(
        &mut self,
        name: impl Into<String>,
        expanded: bool,
        build: F,
    ) -> &mut Self
    where
        F: FnOnce(&mut ProgramBuilder<'_>),
    {
        self.section_group_start(name, expanded);
        build(self);
        self.section_group_end();
        self
    }

    /// Add or replace a named function with statements configured via [`CodeBuilder`].
    pub fn function<F>(&mut self, name: impl Into<String>, build: F) -> &mut Self
    where
        F: FnOnce(&mut CodeBuilder),
    {
        let mut func = FunctionIr::new(name);
        let mut cb = CodeBuilder::new();
        build(&mut cb);
        func.body = cb.build();
        self.program.functions.insert(func.name.clone(), func);
        self
    }

    /// Add a standard NSIS callback function (`.onInit` / `un.onInit`, `.onGUIInit`, etc.).
    pub fn callback<F>(&mut self, kind: CallbackKind, build: F) -> &mut Self
    where
        F: FnOnce(&mut CodeBuilder),
    {
        let name = callback_name(kind, self.is_uninstall);
        let mut func = FunctionIr::new_callback(kind, self.is_uninstall);
        let mut cb = CodeBuilder::new();
        build(&mut cb);
        func.body = cb.build();
        self.program.functions.insert(name.to_string(), func);
        self
    }
}

/// Fluent builder for a [`PageIr`].
#[derive(Debug, Clone)]
pub struct PageBuilder {
    page: PageIr,
}

impl PageBuilder {
    pub fn new(kind: PageKind) -> Self {
        Self {
            page: PageIr::new(kind),
        }
    }

    pub fn license() -> Self {
        Self::new(PageKind::License)
    }

    pub fn components() -> Self {
        Self::new(PageKind::Components)
    }

    pub fn directory() -> Self {
        Self::new(PageKind::Directory)
    }

    pub fn inst_files() -> Self {
        Self::new(PageKind::InstFiles)
    }

    pub fn uninst_confirm() -> Self {
        Self::new(PageKind::UninstConfirm)
    }

    pub fn completed() -> Self {
        Self::new(PageKind::Completed)
    }

    pub fn custom(creator_fn: impl Into<FunctionRef>) -> Self {
        Self::new(PageKind::Custom).pre_func(creator_fn)
    }

    pub fn dlg_id(mut self, dlg_id: i32) -> Self {
        self.page.dlg_id = Some(dlg_id);
        self
    }

    pub fn pre_func(mut self, func: impl Into<FunctionRef>) -> Self {
        self.page.pre_func = Some(func.into());
        self
    }

    pub fn show_func(mut self, func: impl Into<FunctionRef>) -> Self {
        self.page.show_func = Some(func.into());
        self
    }

    pub fn leave_func(mut self, func: impl Into<FunctionRef>) -> Self {
        self.page.leave_func = Some(func.into());
        self
    }

    pub fn caption(mut self, caption: impl Into<String>) -> Self {
        self.page.caption = Some(caption.into());
        self
    }

    pub fn back(mut self, text: impl Into<String>) -> Self {
        self.page.back = Some(text.into());
        self
    }

    pub fn next(mut self, text: impl Into<String>) -> Self {
        self.page.next = Some(text.into());
        self
    }

    pub fn clicknext(mut self, text: impl Into<String>) -> Self {
        self.page.clicknext = Some(text.into());
        self
    }

    pub fn cancel(mut self, text: impl Into<String>) -> Self {
        self.page.cancel = Some(text.into());
        self
    }

    pub fn license_force_selection(mut self, mode: LicenseForceSelection) -> Self {
        self.page.license_force_selection = Some(mode);
        self
    }

    pub fn checkbox_accept(mut self, accept_text: impl Into<String>) -> Self {
        self.page.license_force_selection = Some(LicenseForceSelection::Checkbox {
            accept_text: Some(accept_text.into()),
        });
        self
    }

    pub fn radio_accept(
        mut self,
        accept_text: impl Into<String>,
        decline_text: impl Into<String>,
    ) -> Self {
        self.page.license_force_selection = Some(LicenseForceSelection::RadioButtons {
            accept_text: Some(accept_text.into()),
            decline_text: Some(decline_text.into()),
        });
        self
    }

    pub fn license_data(mut self, data: LicenseData) -> Self {
        self.page.license_data = Some(data);
        self
    }

    pub fn dir_var(mut self, var: impl Into<VarRef>) -> Self {
        self.page.dir_verify_var = Some(var.into());
        self
    }

    pub fn dir_verify(mut self, mode: DirVerifyMode) -> Self {
        self.page.dir_verify_mode = Some(mode);
        self
    }

    pub fn flags(mut self, flags: u32) -> Self {
        self.page.flags |= flags;
        self
    }

    pub fn parm(mut self, index: usize, value: impl Into<String>) -> Self {
        if let Some(slot) = self.page.parms.get_mut(index) {
            *slot = Some(value.into());
        }
        self
    }

    pub fn ctl_colors(mut self, colors: CtlColorsIr) -> Self {
        self.page.ctl_colors.push(colors);
        self
    }

    pub fn build(self) -> PageIr {
        self.page
    }
}

impl From<PageBuilder> for PageIr {
    fn from(builder: PageBuilder) -> Self {
        builder.build()
    }
}

/// Fluent builder for a [`SectionIr`].
#[derive(Debug, Clone)]
pub struct SectionBuilder {
    section: SectionIr,
}

impl SectionBuilder {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            section: SectionIr::new(name),
        }
    }

    pub fn id(&mut self, id: impl Into<String>) -> &mut Self {
        self.section.id = Some(id.into());
        self
    }

    pub fn flags(&mut self, flags: u32) -> &mut Self {
        self.section.flags = flags;
        self
    }

    /// Clear `SF_SELECTED` (equivalent to `Section /o`).
    pub fn optional(&mut self) -> &mut Self {
        self.section.flags &= !SF_SELECTED;
        self
    }

    /// Mark section read-only and selected (`SF_SELECTED | SF_RO`).
    pub fn read_only(&mut self) -> &mut Self {
        self.section.flags |= SF_SELECTED | SF_RO;
        self
    }

    /// Mark section bold in the components tree (`SF_BOLD`).
    pub fn bold(&mut self) -> &mut Self {
        self.section.flags |= SF_BOLD;
        self
    }

    /// Set `inst_types_mask` from zero-based install type indices (`0..32`).
    pub fn inst_types(&mut self, indices: &[usize]) -> &mut Self {
        let mut mask = 0u32;
        for &idx in indices {
            if idx < 32 {
                mask |= 1u32 << idx;
            }
        }
        self.section.inst_types_mask = mask;
        self
    }

    pub fn inst_types_mask(&mut self, mask: u32) -> &mut Self {
        self.section.inst_types_mask = mask;
        self
    }

    pub fn extra_size_kb(&mut self, kb: i32) -> &mut Self {
        self.section.extra_size_kb = kb;
        self
    }

    pub fn body<F>(&mut self, build: F) -> &mut Self
    where
        F: FnOnce(&mut CodeBuilder),
    {
        let mut cb = CodeBuilder::new();
        build(&mut cb);
        self.section.body.extend(cb.build());
        self
    }

    pub fn build(self) -> SectionIr {
        self.section
    }
}

/// Fluent instruction/label builder for section and function bodies.
#[derive(Debug, Clone, Default)]
pub struct CodeBuilder {
    stmts: Vec<IrStmt>,
}

impl CodeBuilder {
    pub fn new() -> Self {
        Self { stmts: Vec::new() }
    }

    pub fn build(self) -> Vec<IrStmt> {
        self.stmts
    }

    pub fn label(&mut self, name: impl Into<String>) -> &mut Self {
        self.stmts.push(IrStmt::Label(name.into()));
        self
    }

    pub fn emit(&mut self, inst: IrInstruction) -> &mut Self {
        self.stmts.push(IrStmt::Instruction(inst));
        self
    }

    pub fn nop(&mut self) -> &mut Self {
        self.emit(IrInstruction::Nop)
    }

    pub fn ret(&mut self) -> &mut Self {
        self.emit(IrInstruction::Ret)
    }

    pub fn goto(&mut self, target: JumpTarget) -> &mut Self {
        self.emit(IrInstruction::Goto { target })
    }

    pub fn goto_label(&mut self, label: impl Into<String>) -> &mut Self {
        self.goto(JumpTarget::Label(label.into()))
    }

    pub fn abort(&mut self, message: Option<&str>) -> &mut Self {
        self.emit(IrInstruction::Abort {
            message: message.map(StringExpr::from),
        })
    }

    pub fn quit(&mut self) -> &mut Self {
        self.emit(IrInstruction::Quit)
    }

    pub fn call_fn(&mut self, func: impl Into<FunctionRef>) -> &mut Self {
        self.emit(IrInstruction::Call {
            target: CallTarget::Function(func.into()),
        })
    }

    pub fn call_label(&mut self, label: impl Into<String>) -> &mut Self {
        self.emit(IrInstruction::Call {
            target: CallTarget::Label(label.into()),
        })
    }

    pub fn call_var(&mut self, var: impl Into<VarRef>) -> &mut Self {
        self.emit(IrInstruction::Call {
            target: CallTarget::Var(var.into()),
        })
    }

    pub fn detail_print(&mut self, text: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::DetailPrint {
            text: text.into(),
            update_flag: None,
        })
    }

    pub fn sleep(&mut self, duration_ms: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::Sleep {
            duration_ms: duration_ms.into(),
        })
    }

    pub fn bring_to_front(&mut self) -> &mut Self {
        self.emit(IrInstruction::BringToFront)
    }

    pub fn set_details_view_show(&mut self) -> &mut Self {
        self.emit(IrInstruction::set_details_view_show())
    }

    pub fn set_details_view_hide(&mut self) -> &mut Self {
        self.emit(IrInstruction::set_details_view_hide())
    }

    pub fn set_file_attributes(
        &mut self,
        path: impl Into<StringExpr>,
        attributes: FileAttributes,
    ) -> &mut Self {
        self.emit(IrInstruction::SetFileAttributes {
            path: path.into(),
            attributes,
        })
    }

    pub fn create_dir(&mut self, path: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::create_directory(path))
    }

    pub fn set_out_path(&mut self, path: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::set_out_path(path))
    }

    pub fn if_file_exists(
        &mut self,
        path: impl Into<StringExpr>,
        if_exists: JumpTarget,
        if_not_exists: JumpTarget,
    ) -> &mut Self {
        self.emit(IrInstruction::IfFileExists {
            path: path.into(),
            if_exists,
            if_not_exists,
        })
    }

    pub fn set_flag(&mut self, flag: ExecFlagId, value: FlagValue) -> &mut Self {
        self.emit(IrInstruction::SetFlag { flag, value })
    }

    pub fn if_flag(
        &mut self,
        flag: ExecFlagId,
        if_set: JumpTarget,
        if_not_set: JumpTarget,
        new_value_mask: i32,
    ) -> &mut Self {
        self.emit(IrInstruction::IfFlag {
            flag,
            if_set,
            if_not_set,
            new_value_mask,
        })
    }

    pub fn get_flag(&mut self, output: impl Into<VarRef>, flag: ExecFlagId) -> &mut Self {
        self.emit(IrInstruction::GetFlag {
            output: output.into(),
            flag,
        })
    }

    pub fn clear_errors(&mut self) -> &mut Self {
        self.emit(IrInstruction::clear_errors())
    }

    pub fn set_errors(&mut self) -> &mut Self {
        self.emit(IrInstruction::set_errors())
    }

    pub fn if_errors(&mut self, if_errors: JumpTarget, if_no_errors: JumpTarget) -> &mut Self {
        self.emit(IrInstruction::if_errors(if_errors, if_no_errors))
    }

    pub fn if_abort(&mut self, if_abort: JumpTarget, if_no_abort: JumpTarget) -> &mut Self {
        self.emit(IrInstruction::if_abort(if_abort, if_no_abort))
    }

    pub fn if_silent(&mut self, if_silent: JumpTarget, if_not_silent: JumpTarget) -> &mut Self {
        self.emit(IrInstruction::if_silent(if_silent, if_not_silent))
    }

    pub fn set_auto_close(&mut self, enabled: bool) -> &mut Self {
        self.emit(IrInstruction::set_auto_close(enabled))
    }

    pub fn set_silent(&mut self, silent: bool) -> &mut Self {
        self.emit(IrInstruction::set_silent(silent))
    }

    pub fn set_reboot_flag(&mut self, reboot: bool) -> &mut Self {
        self.emit(IrInstruction::set_reboot_flag(reboot))
    }

    pub fn set_shell_var_context(&mut self, ctx: ShellVarContext) -> &mut Self {
        self.emit(IrInstruction::set_shell_var_context(ctx))
    }

    pub fn set_reg_view(&mut self, view: RegView) -> &mut Self {
        self.emit(IrInstruction::set_reg_view(view))
    }

    pub fn set_details_print(&mut self, mode: DetailsPrintMode) -> &mut Self {
        self.emit(IrInstruction::set_details_print(mode))
    }

    pub fn set_error_level(&mut self, level: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::set_error_level(level))
    }

    pub fn rename(
        &mut self,
        source: impl Into<StringExpr>,
        dest: impl Into<StringExpr>,
        reboot_ok: bool,
    ) -> &mut Self {
        self.emit(IrInstruction::Rename {
            source: source.into(),
            dest: dest.into(),
            reboot_ok,
        })
    }

    pub fn get_full_path_name(
        &mut self,
        output: impl Into<VarRef>,
        input: impl Into<StringExpr>,
        short_name: bool,
    ) -> &mut Self {
        self.emit(IrInstruction::GetFullPathName {
            output: output.into(),
            input: input.into(),
            short_name,
        })
    }

    pub fn search_path(
        &mut self,
        output: impl Into<VarRef>,
        filename: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::SearchPath {
            output: output.into(),
            filename: filename.into(),
        })
    }

    pub fn get_temp_file_name(
        &mut self,
        output: impl Into<VarRef>,
        base_dir: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::GetTempFileName {
            output: output.into(),
            base_dir: base_dir.into(),
        })
    }

    pub fn extract_file(
        &mut self,
        output_name: impl Into<StringExpr>,
        asset: DatablockRef,
        overwrite: OverwriteMode,
    ) -> &mut Self {
        self.emit(IrInstruction::ExtractFile {
            output_name: output_name.into(),
            asset,
            overwrite,
            allow_skip_files: true,
            timestamp: None,
        })
    }

    pub fn extract_file_with(
        &mut self,
        output_name: impl Into<StringExpr>,
        asset: DatablockRef,
        overwrite: OverwriteMode,
        allow_skip_files: bool,
        timestamp: Option<FileTimestamp>,
    ) -> &mut Self {
        self.emit(IrInstruction::ExtractFile {
            output_name: output_name.into(),
            asset,
            overwrite,
            allow_skip_files,
            timestamp,
        })
    }

    pub fn delete_file(&mut self, path: impl Into<StringExpr>, reboot_ok: bool) -> &mut Self {
        self.emit(IrInstruction::DeleteFile {
            path: path.into(),
            reboot_ok,
        })
    }

    pub fn message_box(
        &mut self,
        flags: MessageBoxFlags,
        text: impl Into<StringExpr>,
        on_return1: Option<(MessageBoxReturn, JumpTarget)>,
        on_return2: Option<(MessageBoxReturn, JumpTarget)>,
    ) -> &mut Self {
        self.emit(IrInstruction::MessageBox {
            flags,
            text: text.into(),
            silent_default: None,
            on_return1,
            on_return2,
        })
    }

    pub fn rm_dir(
        &mut self,
        path: impl Into<StringExpr>,
        recursive: bool,
        reboot_ok: bool,
    ) -> &mut Self {
        self.emit(IrInstruction::RmDir {
            path: path.into(),
            recursive,
            reboot_ok,
        })
    }

    pub fn str_len(&mut self, output: impl Into<VarRef>, input: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::StrLen {
            output: output.into(),
            input: input.into(),
        })
    }

    pub fn str_cpy(
        &mut self,
        target: impl Into<VarRef>,
        value: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::AssignVar {
            target: target.into(),
            value: value.into(),
            max_len: None,
            start_offset: None,
            unsafe_write: false,
        })
    }

    pub fn str_cpy_slice(
        &mut self,
        target: impl Into<VarRef>,
        value: impl Into<StringExpr>,
        max_len: Option<StringExpr>,
        start_offset: Option<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::AssignVar {
            target: target.into(),
            value: value.into(),
            max_len,
            start_offset,
            unsafe_write: false,
        })
    }

    pub fn str_cmp(
        &mut self,
        lhs: impl Into<StringExpr>,
        rhs: impl Into<StringExpr>,
        if_equal: JumpTarget,
        if_not_equal: JumpTarget,
    ) -> &mut Self {
        self.emit(IrInstruction::StrCmp {
            lhs: lhs.into(),
            rhs: rhs.into(),
            if_equal,
            if_not_equal,
            case_sensitive: false,
        })
    }

    pub fn str_cmp_s(
        &mut self,
        lhs: impl Into<StringExpr>,
        rhs: impl Into<StringExpr>,
        if_equal: JumpTarget,
        if_not_equal: JumpTarget,
    ) -> &mut Self {
        self.emit(IrInstruction::StrCmp {
            lhs: lhs.into(),
            rhs: rhs.into(),
            if_equal,
            if_not_equal,
            case_sensitive: true,
        })
    }

    pub fn read_env_str(
        &mut self,
        output: impl Into<VarRef>,
        name: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::ReadEnvStr {
            output: output.into(),
            input: name.into(),
            fail_if_unexpanded: true,
        })
    }

    pub fn expand_env_strings(
        &mut self,
        output: impl Into<VarRef>,
        input: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::ReadEnvStr {
            output: output.into(),
            input: input.into(),
            fail_if_unexpanded: false,
        })
    }

    pub fn int_cmp(
        &mut self,
        lhs: impl Into<StringExpr>,
        rhs: impl Into<StringExpr>,
        if_equal: JumpTarget,
        if_less: JumpTarget,
        if_greater: JumpTarget,
    ) -> &mut Self {
        self.emit(IrInstruction::IntCmp {
            lhs: lhs.into(),
            rhs: rhs.into(),
            if_equal,
            if_less,
            if_greater,
            unsigned: false,
            width: IntCmpWidth::Bits32,
        })
    }

    pub fn int_op(
        &mut self,
        output: impl Into<VarRef>,
        lhs: impl Into<StringExpr>,
        op: IntOpKind,
        rhs: Option<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::IntOp {
            output: output.into(),
            lhs: lhs.into(),
            rhs,
            op,
        })
    }

    pub fn int_fmt(
        &mut self,
        output: impl Into<VarRef>,
        format: impl Into<StringExpr>,
        input: impl Into<StringExpr>,
        mode: IntFmtMode,
    ) -> &mut Self {
        self.emit(IrInstruction::IntFmt {
            output: output.into(),
            format: format.into(),
            input: input.into(),
            mode,
        })
    }

    pub fn push(&mut self, value: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::PushPop(PushPopOp::Push(value.into())))
    }

    pub fn pop(&mut self, output: impl Into<VarRef>) -> &mut Self {
        self.emit(IrInstruction::PushPop(PushPopOp::Pop(output.into())))
    }

    pub fn exch(&mut self, depth: u32) -> &mut Self {
        self.emit(IrInstruction::PushPop(PushPopOp::ExchStack(depth)))
    }

    pub fn exch_var(&mut self, var: impl Into<VarRef>) -> &mut Self {
        self.emit(IrInstruction::PushPop(PushPopOp::ExchVar(var.into())))
    }

    pub fn find_window(
        &mut self,
        output: impl Into<VarRef>,
        class: impl Into<StringExpr>,
        title: Option<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::FindWindow {
            output: output.into(),
            class: class.into(),
            title,
            parent: None,
            after: None,
        })
    }

    pub fn send_message(
        &mut self,
        hwnd: impl Into<StringExpr>,
        msg: impl Into<StringExpr>,
        wparam: SendMessageParam,
        lparam: SendMessageParam,
        output: Option<VarRef>,
        timeout_ms: Option<u32>,
    ) -> &mut Self {
        self.emit(IrInstruction::SendMessage {
            output,
            hwnd: hwnd.into(),
            msg: msg.into(),
            wparam,
            lparam,
            timeout_ms,
        })
    }

    pub fn is_window(
        &mut self,
        hwnd: impl Into<StringExpr>,
        if_window: JumpTarget,
        if_not_window: JumpTarget,
    ) -> &mut Self {
        self.emit(IrInstruction::IsWindow {
            hwnd: hwnd.into(),
            if_window,
            if_not_window,
        })
    }

    pub fn get_dlg_item(
        &mut self,
        output: impl Into<VarRef>,
        dialog: impl Into<StringExpr>,
        item_id: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::GetDlgItem {
            output: output.into(),
            dialog: dialog.into(),
            item_id: item_id.into(),
        })
    }

    pub fn set_ctl_colors(&mut self, hwnd: impl Into<StringExpr>, colors_index: usize) -> &mut Self {
        self.emit(IrInstruction::SetCtlColors {
            hwnd: hwnd.into(),
            colors_index,
        })
    }

    pub fn load_and_set_image(
        &mut self,
        control: ImageControlTarget,
        image_type: ImageType,
        lr_flags: u32,
        image_id: ImageId,
        output: Option<VarRef>,
    ) -> &mut Self {
        self.emit(IrInstruction::LoadAndSetImage {
            control,
            image_type,
            lr_flags,
            image_id,
            exe_resource: false,
            fit_width: false,
            fit_height: false,
            output,
        })
    }

    pub fn create_font(
        &mut self,
        output: impl Into<VarRef>,
        face_name: impl Into<StringExpr>,
        height: Option<StringExpr>,
        weight: Option<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::CreateFont {
            output: output.into(),
            face_name: face_name.into(),
            height,
            weight,
            italic: false,
            underline: false,
            strike_out: false,
        })
    }

    pub fn show_window(&mut self, hwnd: impl Into<StringExpr>, cmd: ShowWindowCmd) -> &mut Self {
        self.emit(IrInstruction::ShowWindow {
            hwnd: hwnd.into(),
            state: ShowWindowState::Cmd(cmd),
            is_hide_window: false,
            enable_window: false,
        })
    }

    pub fn hide_window(&mut self) -> &mut Self {
        self.emit(IrInstruction::hide_window())
    }

    pub fn enable_window(
        &mut self,
        hwnd: impl Into<StringExpr>,
        enable: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::enable_window(hwnd, enable))
    }

    pub fn exec_shell(
        &mut self,
        verb: impl Into<StringExpr>,
        file: impl Into<StringExpr>,
        parameters: Option<StringExpr>,
        show_cmd: ShowWindowCmd,
    ) -> &mut Self {
        self.emit(IrInstruction::ShellExec {
            verb: verb.into(),
            file: file.into(),
            parameters,
            show_cmd,
            wait: false,
            see_mask_flags: 0,
        })
    }

    pub fn exec_shell_wait(
        &mut self,
        verb: impl Into<StringExpr>,
        file: impl Into<StringExpr>,
        parameters: Option<StringExpr>,
        show_cmd: ShowWindowCmd,
    ) -> &mut Self {
        self.emit(IrInstruction::ShellExec {
            verb: verb.into(),
            file: file.into(),
            parameters,
            show_cmd,
            wait: true,
            see_mask_flags: 0,
        })
    }

    pub fn exec(&mut self, command_line: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::Execute {
            command_line: command_line.into(),
            wait: false,
            exit_code_output: None,
        })
    }

    pub fn exec_wait(
        &mut self,
        command_line: impl Into<StringExpr>,
        exit_code_output: Option<VarRef>,
    ) -> &mut Self {
        self.emit(IrInstruction::Execute {
            command_line: command_line.into(),
            wait: true,
            exit_code_output,
        })
    }

    pub fn get_file_time(
        &mut self,
        file: impl Into<StringExpr>,
        high_output: impl Into<VarRef>,
        low_output: impl Into<VarRef>,
    ) -> &mut Self {
        self.emit(IrInstruction::GetFileTime {
            file: file.into(),
            high_output: high_output.into(),
            low_output: low_output.into(),
        })
    }

    pub fn get_dll_version(
        &mut self,
        file: impl Into<StringExpr>,
        high_output: impl Into<VarRef>,
        low_output: impl Into<VarRef>,
        product_version: bool,
    ) -> &mut Self {
        self.emit(IrInstruction::GetDllVersion {
            file: file.into(),
            high_output: high_output.into(),
            low_output: low_output.into(),
            product_version,
        })
    }

    pub fn reg_dll(
        &mut self,
        dll_path: impl Into<StringExpr>,
        function: Option<&str>,
    ) -> &mut Self {
        self.emit(IrInstruction::RegisterDll {
            dll_path: dll_path.into(),
            function: StringExpr::from(function.unwrap_or("DllRegisterServer")),
            mode: DllCallMode::Register,
            no_unload: false,
            use_loaded_module: false,
        })
    }

    pub fn unreg_dll(&mut self, dll_path: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::RegisterDll {
            dll_path: dll_path.into(),
            function: StringExpr::from("DllUnregisterServer"),
            mode: DllCallMode::Unregister,
            no_unload: false,
            use_loaded_module: false,
        })
    }

    pub fn call_inst_dll(
        &mut self,
        dll_path: impl Into<StringExpr>,
        function: impl Into<StringExpr>,
        no_unload: bool,
    ) -> &mut Self {
        self.emit(IrInstruction::RegisterDll {
            dll_path: dll_path.into(),
            function: function.into(),
            mode: DllCallMode::PluginCall,
            no_unload,
            use_loaded_module: false,
        })
    }

    pub fn create_shortcut(
        &mut self,
        link_path: impl Into<StringExpr>,
        target_path: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::CreateShortcut {
            link_path: link_path.into(),
            target_path: target_path.into(),
            parameters: None,
            icon_file: None,
            icon_index: 0,
            show_cmd: None,
            hotkey: 0,
            description: None,
            no_working_dir: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_shortcut_full(
        &mut self,
        link_path: impl Into<StringExpr>,
        target_path: impl Into<StringExpr>,
        parameters: Option<StringExpr>,
        icon_file: Option<StringExpr>,
        icon_index: u16,
        show_cmd: Option<ShowWindowCmd>,
        hotkey: u16,
        description: Option<StringExpr>,
        no_working_dir: bool,
    ) -> &mut Self {
        self.emit(IrInstruction::CreateShortcut {
            link_path: link_path.into(),
            target_path: target_path.into(),
            parameters,
            icon_file,
            icon_index,
            show_cmd,
            hotkey,
            description,
            no_working_dir,
        })
    }

    pub fn copy_files(
        &mut self,
        source: impl Into<StringExpr>,
        dest: impl Into<StringExpr>,
        silent: bool,
        files_only: bool,
        size_kb: Option<u32>,
    ) -> &mut Self {
        self.emit(IrInstruction::CopyFiles {
            source: source.into(),
            dest: dest.into(),
            silent,
            files_only,
            size_kb,
        })
    }

    pub fn reboot(&mut self) -> &mut Self {
        self.emit(IrInstruction::Reboot)
    }

    pub fn write_ini_str(
        &mut self,
        ini_file: impl Into<StringExpr>,
        section: impl Into<StringExpr>,
        key: impl Into<StringExpr>,
        value: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::WriteIni {
            ini_file: ini_file.into(),
            action: IniWriteAction::WriteStr {
                section: section.into(),
                key: key.into(),
                value: value.into(),
            },
        })
    }

    pub fn delete_ini_str(
        &mut self,
        ini_file: impl Into<StringExpr>,
        section: impl Into<StringExpr>,
        key: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::WriteIni {
            ini_file: ini_file.into(),
            action: IniWriteAction::DeleteStr {
                section: section.into(),
                key: key.into(),
            },
        })
    }

    pub fn delete_ini_sec(
        &mut self,
        ini_file: impl Into<StringExpr>,
        section: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::WriteIni {
            ini_file: ini_file.into(),
            action: IniWriteAction::DeleteSection {
                section: section.into(),
            },
        })
    }

    pub fn flush_ini(&mut self, ini_file: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::WriteIni {
            ini_file: ini_file.into(),
            action: IniWriteAction::Flush,
        })
    }

    pub fn read_ini_str(
        &mut self,
        output: impl Into<VarRef>,
        ini_file: impl Into<StringExpr>,
        section: impl Into<StringExpr>,
        key: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::ReadIniStr {
            output: output.into(),
            ini_file: ini_file.into(),
            section: section.into(),
            key: key.into(),
        })
    }

    pub fn delete_reg_value(
        &mut self,
        root: RegRoot,
        subkey: impl Into<StringExpr>,
        value_name: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::DelReg {
            root,
            subkey: subkey.into(),
            action: DelRegAction::Value(value_name.into()),
        })
    }

    pub fn delete_reg_key(
        &mut self,
        root: RegRoot,
        subkey: impl Into<StringExpr>,
        only_if_no_subkeys: bool,
        only_if_no_values: bool,
    ) -> &mut Self {
        self.emit(IrInstruction::DelReg {
            root,
            subkey: subkey.into(),
            action: DelRegAction::Key {
                only_if_no_subkeys,
                only_if_no_values,
            },
        })
    }

    pub fn write_reg_str(
        &mut self,
        root: RegRoot,
        subkey: impl Into<StringExpr>,
        value_name: impl Into<StringExpr>,
        value: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::WriteReg {
            root,
            subkey: subkey.into(),
            value_name: value_name.into(),
            value: RegWriteValue::Str(value.into()),
        })
    }

    pub fn write_reg_expand_str(
        &mut self,
        root: RegRoot,
        subkey: impl Into<StringExpr>,
        value_name: impl Into<StringExpr>,
        value: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::WriteReg {
            root,
            subkey: subkey.into(),
            value_name: value_name.into(),
            value: RegWriteValue::ExpandStr(value.into()),
        })
    }

    pub fn write_reg_dword(
        &mut self,
        root: RegRoot,
        subkey: impl Into<StringExpr>,
        value_name: impl Into<StringExpr>,
        value: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::WriteReg {
            root,
            subkey: subkey.into(),
            value_name: value_name.into(),
            value: RegWriteValue::Dword(value.into()),
        })
    }

    pub fn write_reg_bin(
        &mut self,
        root: RegRoot,
        subkey: impl Into<StringExpr>,
        value_name: impl Into<StringExpr>,
        data: RegBinaryData,
    ) -> &mut Self {
        self.emit(IrInstruction::WriteReg {
            root,
            subkey: subkey.into(),
            value_name: value_name.into(),
            value: RegWriteValue::Binary(data),
        })
    }

    pub fn read_reg_str(
        &mut self,
        output: impl Into<VarRef>,
        root: RegRoot,
        subkey: impl Into<StringExpr>,
        value_name: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::ReadRegStr {
            output: output.into(),
            root,
            subkey: subkey.into(),
            value_name: value_name.into(),
            as_dword: false,
        })
    }

    pub fn read_reg_dword(
        &mut self,
        output: impl Into<VarRef>,
        root: RegRoot,
        subkey: impl Into<StringExpr>,
        value_name: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::ReadRegStr {
            output: output.into(),
            root,
            subkey: subkey.into(),
            value_name: value_name.into(),
            as_dword: true,
        })
    }

    pub fn enum_reg_key(
        &mut self,
        output: impl Into<VarRef>,
        root: RegRoot,
        subkey: impl Into<StringExpr>,
        index: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::RegEnum {
            output: output.into(),
            root,
            subkey: subkey.into(),
            index: index.into(),
            enumerate_keys: true,
        })
    }

    pub fn enum_reg_value(
        &mut self,
        output: impl Into<VarRef>,
        root: RegRoot,
        subkey: impl Into<StringExpr>,
        index: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::RegEnum {
            output: output.into(),
            root,
            subkey: subkey.into(),
            index: index.into(),
            enumerate_keys: false,
        })
    }

    pub fn file_open(
        &mut self,
        handle_output: impl Into<VarRef>,
        path: impl Into<StringExpr>,
        mode: FileOpenMode,
    ) -> &mut Self {
        self.emit(IrInstruction::FileOpen {
            handle_output: handle_output.into(),
            path: path.into(),
            mode,
        })
    }

    pub fn file_close(&mut self, handle: impl Into<VarRef>) -> &mut Self {
        self.emit(IrInstruction::FileClose {
            handle: handle.into(),
        })
    }

    pub fn file_write(
        &mut self,
        handle: impl Into<VarRef>,
        data: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::FileWrite {
            handle: handle.into(),
            data: data.into(),
            write_byte: false,
        })
    }

    pub fn file_write_byte(
        &mut self,
        handle: impl Into<VarRef>,
        byte: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::FileWrite {
            handle: handle.into(),
            data: byte.into(),
            write_byte: true,
        })
    }

    pub fn file_read(
        &mut self,
        handle: impl Into<VarRef>,
        output: impl Into<VarRef>,
        max_len: Option<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::FileRead {
            handle: handle.into(),
            output: output.into(),
            max_len,
            read_byte: false,
        })
    }

    pub fn file_read_byte(
        &mut self,
        handle: impl Into<VarRef>,
        output: impl Into<VarRef>,
    ) -> &mut Self {
        self.emit(IrInstruction::FileRead {
            handle: handle.into(),
            output: output.into(),
            max_len: None,
            read_byte: true,
        })
    }

    pub fn file_seek(
        &mut self,
        handle: impl Into<VarRef>,
        offset: impl Into<StringExpr>,
        origin: FileSeekOrigin,
        position_output: Option<VarRef>,
    ) -> &mut Self {
        self.emit(IrInstruction::FileSeek {
            handle: handle.into(),
            offset: offset.into(),
            origin,
            position_output,
        })
    }

    pub fn file_write_utf16le(
        &mut self,
        handle: impl Into<VarRef>,
        data: impl Into<StringExpr>,
        write_bom: bool,
    ) -> &mut Self {
        self.emit(IrInstruction::FileWriteUtf16Le {
            handle: handle.into(),
            data: data.into(),
            write_word: false,
            write_bom,
        })
    }

    pub fn file_read_utf16le(
        &mut self,
        handle: impl Into<VarRef>,
        output: impl Into<VarRef>,
        max_len: Option<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::FileReadUtf16Le {
            handle: handle.into(),
            output: output.into(),
            max_len,
            read_word: false,
        })
    }

    pub fn find_first(
        &mut self,
        handle_output: impl Into<VarRef>,
        filename_output: impl Into<VarRef>,
        filespec: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::FindFirst {
            handle_output: handle_output.into(),
            filename_output: filename_output.into(),
            filespec: filespec.into(),
        })
    }

    pub fn find_next(
        &mut self,
        handle: impl Into<VarRef>,
        filename_output: impl Into<VarRef>,
    ) -> &mut Self {
        self.emit(IrInstruction::FindNext {
            handle: handle.into(),
            filename_output: filename_output.into(),
        })
    }

    pub fn find_close(&mut self, handle: impl Into<VarRef>) -> &mut Self {
        self.emit(IrInstruction::FindClose {
            handle: handle.into(),
        })
    }

    pub fn write_uninstaller(&mut self, path: impl Into<StringExpr>) -> &mut Self {
        self.emit(IrInstruction::WriteUninstaller { path: path.into() })
    }

    pub fn section_set(&mut self, section: SectionRef, mode: SectionSetMode) -> &mut Self {
        self.emit(IrInstruction::SectionSet { section, mode })
    }

    pub fn inst_type_set(&mut self, mode: InstTypeSetMode) -> &mut Self {
        self.emit(IrInstruction::InstTypeSet { mode })
    }

    pub fn get_known_folder_path(
        &mut self,
        output: impl Into<VarRef>,
        folder_id: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::GetOsInfo {
            output: output.into(),
            op: GetOsInfoOp::KnownFolderPath {
                folder_id: folder_id.into(),
            },
        })
    }

    pub fn get_win_ver(&mut self, output: impl Into<VarRef>, field: WinVerField) -> &mut Self {
        self.emit(IrInstruction::GetOsInfo {
            output: output.into(),
            op: GetOsInfoOp::WinVer(field),
        })
    }

    pub fn read_memory(
        &mut self,
        output: impl Into<VarRef>,
        address: impl Into<StringExpr>,
        spec: impl Into<StringExpr>,
    ) -> &mut Self {
        self.emit(IrInstruction::GetOsInfo {
            output: output.into(),
            op: GetOsInfoOp::ReadMemory {
                address: address.into(),
                spec: spec.into(),
            },
        })
    }

    pub fn lock_window(&mut self, locked: bool) -> &mut Self {
        self.emit(IrInstruction::LockWindow { locked })
    }

    pub fn get_label_addr(&mut self, output: impl Into<VarRef>, target: JumpTarget) -> &mut Self {
        self.emit(IrInstruction::GetLabelAddr {
            output: output.into(),
            target,
        })
    }

    pub fn get_function_addr(
        &mut self,
        output: impl Into<VarRef>,
        function: impl Into<FunctionRef>,
    ) -> &mut Self {
        self.emit(IrInstruction::GetFunctionAddr {
            output: output.into(),
            function: function.into(),
        })
    }
}
