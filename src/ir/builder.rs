//! Fluent pure-Rust builder API ([`InstallerIrBuilder`], [`ProgramBuilder`], [`PageBuilder`],
//! [`SectionBuilder`], [`CodeBuilder`]) for constructing complete multi-page, multi-section
//! installers and uninstallers with zero `.nsi` scripts and zero `.nlf` files.
//!
//! # Fluent API Convention
//! - Top-level value-configuration setters on [`InstallerIrBuilder`] and [`PageBuilder`] take
//!   `mut self -> Self` for ergonomic chained initialization (`InstallerIrBuilder::new(...).unicode(true)...`).
//! - Imperative registration methods that return IDs/results or accept closures
//!   (`declare_*`, `add_asset_*`, `add_language_source`, `install`, `uninstall`, and all methods on
//!   [`ProgramBuilder`], [`SectionBuilder`], and [`CodeBuilder`]) take `&mut self`.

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
    FileOpenMode, FileSeekOrigin, FileTimestamp, FlagValue, FunctionRef, GetOsInfoOp,
    ImageControlTarget, ImageId, ImageType, IniWriteAction, InstTypeSetMode, IntCmpWidth,
    IntFmtMode, IntOpKind, IrInstruction, IrStmt, JumpTarget, MessageBoxFlags, MessageBoxReturn,
    OverwriteMode, PushPopOp, RegBinaryData, RegRoot, RegView, RegWriteValue, SectionRef,
    SectionSetMode, SendMessageParam, ShellVarContext, ShowWindowCmd, ShowWindowState, StringExpr,
    WinVerField,
};
use crate::ir::program::{
    callback_name, CtlColorsIr, DatablockAsset, DirVerifyMode, FunctionIr, InstallerIr,
    LicenseForceSelection, PageIr, PageKind, PluginSpec, ProgramIr, SectionIr,
};
use crate::ir::resource::{
    BrandingImageSpec, ExtraIconSpec, LayoutUnit, LicenseData, ManifestSpec, ResourcePatch,
    UiDialogOverride, UiDialogTarget, VersionInfoSpec,
};
use crate::ir::variable::{VarRef, VarScope};

macro_rules! builder_setters {
    // Set `self.$root.$sub.$field = $arg;`
    (direct $root:ident . $sub:ident : $( $fn_name:ident ( $arg:ident : $ty:ty ) => $field:ident; )*) => {
        $(
            pub fn $fn_name(mut self, $arg: $ty) -> Self {
                self.$root.$sub.$field = $arg;
                self
            }
        )*
    };
    // Set `self.$root.$sub.$field = Some($arg.into());`
    (some_into $root:ident . $sub:ident : $( $fn_name:ident ( $arg:ident : $ty:ty ) => $field:ident; )*) => {
        $(
            pub fn $fn_name(mut self, $arg: $ty) -> Self {
                self.$root.$sub.$field = Some($arg.into());
                self
            }
        )*
    };
    // Set `self.$root.$field = Some($arg.into());`
    (some_into $root:ident : $( $fn_name:ident ( $arg:ident : $ty:ty ) => $field:ident; )*) => {
        $(
            pub fn $fn_name(mut self, $arg: $ty) -> Self {
                self.$root.$field = Some($arg.into());
                self
            }
        )*
    };
}

macro_rules! emit_inst {
    // Emit a unit instruction variant (`IrInstruction::$variant`)
    (unit: $(
        $(#[$meta:meta])*
        $fn_name:ident => $variant:ident;
    )*) => {
        $(
            $(#[$meta])*
            pub fn $fn_name(&mut self) -> &mut Self {
                self.emit(IrInstruction::$variant)
            }
        )*
    };
    // Forward to an `IrInstruction::$helper(...)` convenience constructor
    (helper: $(
        $(#[$meta:meta])*
        $fn_name:ident ( $($arg:ident : $ty:ty),* $(,)? ) => $helper:ident ( $($call_arg:expr),* $(,)? );
    )*) => {
        $(
            $(#[$meta])*
            pub fn $fn_name(&mut self, $($arg: $ty),*) -> &mut Self {
                self.emit(IrInstruction::$helper($($call_arg),*))
            }
        )*
    };
    // Emit a struct instruction variant (`IrInstruction::$variant { ... }`)
    (struct: $(
        $(#[$meta:meta])*
        $fn_name:ident ( $($arg:ident : $ty:ty),* $(,)? ) => $variant:ident { $($field:ident $(: $val:expr)?),* $(,)? };
    )*) => {
        $(
            $(#[$meta])*
            pub fn $fn_name(&mut self, $($arg: $ty),*) -> &mut Self {
                self.emit(IrInstruction::$variant { $($field $(: $val)?),* })
            }
        )*
    };
    // Emit an arbitrary `IrInstruction` expression
    (expr: $(
        $(#[$meta:meta])*
        $fn_name:ident ( $($arg:ident : $ty:ty),* $(,)? ) => $inst:expr;
    )*) => {
        $(
            $(#[$meta])*
            pub fn $fn_name(&mut self, $($arg: $ty),*) -> &mut Self {
                self.emit($inst)
            }
        )*
    };
}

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
    // Configuration setters (chaining `mut self -> Self`)
    // =========================================================================

    builder_setters!(direct ir.config:
        unicode(unicode: bool) => unicode;
        target_arch(arch: TargetArch) => target_arch;
        compression(method: CompressionMethod) => compression;
        solid(solid: bool) => solid;
        compress_mode(mode: CompressMode) => compress_mode;
        compress_level(level: u32) => compress_level;
        dict_size_mb(dict_size_mb: u32) => dict_size_mb;
        datablock_optimize(optimize: bool) => datablock_optimize;
        crc_check(mode: CrcCheckMode) => crc_check;
        silent_install(mode: SilentInstallMode) => silent_install;
        silent_uninstall(mode: SilentUninstallMode) => silent_uninstall;
        auto_close(auto_close: bool) => auto_close;
        show_inst_details(mode: ShowDetailsMode) => show_inst_details;
        show_uninst_details(mode: ShowDetailsMode) => show_uninst_details;
        allow_root_dir(allow: bool) => allow_root_dir;
        allow_skip_files(allow: bool) => allow_skip_files;
        window_icon(show: bool) => window_icon;
        enable_last_page_cancel(enabled: bool) => enable_last_page_cancel;
        uninst_enable_last_page_cancel(enabled: bool) => uninst_enable_last_page_cancel;
        no_custom_inst_type(disabled: bool) => no_custom_inst_type;
        components_only_on_custom(enabled: bool) => components_only_on_custom;
    );

    builder_setters!(some_into ir.config:
        file_buf_size_mb(size_mb: u32) => file_buf_size_mb;
        source_date_epoch(epoch: i64) => source_date_epoch;
        install_dir(path: impl Into<String>) => install_dir;
        install_dir_auto_append(suffix: impl Into<String>) => install_dir_auto_append;
        bg_font(font: BgFont) => bg_font;
        install_colors(colors: InstallColorsSpec) => install_colors;
        license_bg(bg: LicenseBgColor) => license_bg;
        misc_button_text(text: MiscButtonText) => misc_button_text;
        file_error_text(text: FileErrorText) => file_error_text;
        details_button_text(text: impl Into<String>) => details_button_text;
        completed_text(text: impl Into<String>) => completed_text;
        dir_text(spec: DirTextSpec) => dir_text;
        component_text(spec: ComponentTextSpec) => component_text;
        license_force_selection(mode: LicenseForceSelection) => license_force_selection;
        dir_var(var: impl Into<VarRef>) => dir_var;
    );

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

    pub fn install_dir_reg_key(
        mut self,
        root: RegRoot,
        subkey: impl Into<String>,
        value_name: impl Into<String>,
    ) -> Self {
        self.ir.config.install_dir_reg_key = Some(InstallDirRegKey {
            root,
            subkey: subkey.into(),
            value_name: value_name.into(),
        });
        self
    }

    pub fn bg_gradient(
        mut self,
        top_color: u32,
        bottom_color: u32,
        text_color: Option<u32>,
    ) -> Self {
        self.ir.config.bg_gradient = Some(BgGradientSpec {
            top_color,
            bottom_color,
            text_color,
        });
        self
    }

    pub fn inst_progress_flags(mut self, smooth: bool, colored: bool) -> Self {
        self.ir.config.inst_progress_flags = InstProgressFlags { smooth, colored };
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

    pub fn license_text_config(mut self, text: impl Into<String>, button: Option<String>) -> Self {
        self.ir.config.license_text = Some(LicenseTextSpec {
            text: text.into(),
            button_text: button,
        });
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

    builder_setters!(some_into ir.resources:
        ui_file(path: impl Into<PathBuf>) => ui_file;
        icon(path: impl Into<PathBuf>) => icon;
        uninstall_icon(path: impl Into<PathBuf>) => uninstall_icon;
        check_bitmap(path: impl Into<PathBuf>) => check_bitmap;
        version_info(spec: VersionInfoSpec) => version_info;
    );

    pub fn change_ui(mut self, target: UiDialogTarget, ui_file: impl Into<PathBuf>) -> Self {
        self.ir.resources.ui_dialog_overrides.push(UiDialogOverride {
            target,
            ui_file: ui_file.into(),
        });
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
            unit: LayoutUnit::Pixels,
        });
        self
    }

    pub fn add_branding_image_with_unit(
        mut self,
        position: BrandingPosition,
        size: u16,
        padding: Option<u16>,
        unit: LayoutUnit,
    ) -> Self {
        self.ir.resources.branding_images.push(BrandingImageSpec {
            position,
            size,
            padding,
            unit,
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

    pub fn extra_icon(
        mut self,
        resource_id: u16,
        path: impl Into<PathBuf>,
        lang_id: Option<u16>,
    ) -> Self {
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

    /// Add a hidden (unnamed, always selected, `inst_types_mask = u32::MAX`) section.
    pub fn hidden_section<F>(&mut self, build: F) -> &mut Self
    where
        F: FnOnce(&mut SectionBuilder),
    {
        let mut sb = SectionBuilder::hidden();
        build(&mut sb);
        self.program.sections.push(sb.build());
        self
    }

    /// Push a `SectionGroup` start marker (`SF_SECGRP`).
    pub fn section_group_start(&mut self, name: impl Into<String>, expanded: bool) -> &mut Self {
        self.program
            .sections
            .push(SectionIr::group_start(name, expanded));
        self
    }

    /// Push a `SectionGroupEnd` closing marker (`SF_SELECTED | SF_SECGRPEND`).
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

    builder_setters!(some_into page:
        dlg_id(dlg_id: i32) => dlg_id;
        pre_func(func: impl Into<FunctionRef>) => pre_func;
        show_func(func: impl Into<FunctionRef>) => show_func;
        leave_func(func: impl Into<FunctionRef>) => leave_func;
        caption(caption: impl Into<String>) => caption;
        back(text: impl Into<String>) => back;
        next(text: impl Into<String>) => next;
        clicknext(text: impl Into<String>) => clicknext;
        cancel(text: impl Into<String>) => cancel;
        license_force_selection(mode: LicenseForceSelection) => license_force_selection;
        license_data(data: LicenseData) => license_data;
        dir_var(var: impl Into<VarRef>) => dir_verify_var;
        dir_verify(mode: DirVerifyMode) => dir_verify_mode;
    );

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

    pub fn hidden() -> Self {
        Self {
            section: SectionIr::hidden(),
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

    emit_inst!(unit:
        nop => Nop;
        ret => Ret;
        quit => Quit;
        bring_to_front => BringToFront;
        reboot => Reboot;
    );

    emit_inst!(helper:
        set_details_view_show() => set_details_view_show();
        set_details_view_hide() => set_details_view_hide();
        create_dir(path: impl Into<StringExpr>) => create_directory(path);
        set_out_path(path: impl Into<StringExpr>) => set_out_path(path);
        clear_errors() => clear_errors();
        set_errors() => set_errors();
        if_errors(if_errors: JumpTarget, if_no_errors: JumpTarget) => if_errors(if_errors, if_no_errors);
        if_abort(if_abort: JumpTarget, if_no_abort: JumpTarget) => if_abort(if_abort, if_no_abort);
        if_silent(if_silent: JumpTarget, if_not_silent: JumpTarget) => if_silent(if_silent, if_not_silent);
        set_auto_close(enabled: bool) => set_auto_close(enabled);
        set_silent(silent: bool) => set_silent(silent);
        set_reboot_flag(reboot: bool) => set_reboot_flag(reboot);
        set_shell_var_context(ctx: ShellVarContext) => set_shell_var_context(ctx);
        set_reg_view(view: RegView) => set_reg_view(view);
        set_details_print(mode: DetailsPrintMode) => set_details_print(mode);
        set_error_level(level: impl Into<StringExpr>) => set_error_level(level);
        hide_window() => hide_window();
        enable_window(hwnd: impl Into<StringExpr>, enable: impl Into<StringExpr>) => enable_window(hwnd, enable);
    );

    emit_inst!(expr:
        push(value: impl Into<StringExpr>) => IrInstruction::PushPop(PushPopOp::Push(value.into()));
        pop(output: impl Into<VarRef>) => IrInstruction::PushPop(PushPopOp::Pop(output.into()));
        exch(depth: u32) => IrInstruction::PushPop(PushPopOp::ExchStack(depth));
        exch_var(var: impl Into<VarRef>) => IrInstruction::PushPop(PushPopOp::ExchVar(var.into()));
    );

    emit_inst!(struct:
        goto(target: JumpTarget) => Goto { target };
        goto_label(label: impl Into<String>) => Goto { target: JumpTarget::Label(label.into()) };
        abort(message: Option<&str>) => Abort { message: message.map(StringExpr::from) };
        call_fn(func: impl Into<FunctionRef>) => Call { target: CallTarget::Function(func.into()) };
        call_label(label: impl Into<String>) => Call { target: CallTarget::Label(label.into()) };
        call_relative(offset: i32) => Call { target: CallTarget::Relative(offset) };
        call_var(var: impl Into<VarRef>) => Call { target: CallTarget::Var(var.into()) };
        detail_print(text: impl Into<StringExpr>) => DetailPrint { text: text.into(), update_flag: None };
        sleep(duration_ms: impl Into<StringExpr>) => Sleep { duration_ms: duration_ms.into() };
        set_file_attributes(path: impl Into<StringExpr>, attributes: FileAttributes) => SetFileAttributes { path: path.into(), attributes };
        if_file_exists(path: impl Into<StringExpr>, if_exists: JumpTarget, if_not_exists: JumpTarget) => IfFileExists { path: path.into(), if_exists, if_not_exists };
        set_flag(flag: ExecFlagId, value: FlagValue) => SetFlag { flag, value };
        if_flag(flag: ExecFlagId, if_set: JumpTarget, if_not_set: JumpTarget, new_value_mask: i32) => IfFlag { flag, if_set, if_not_set, new_value_mask };
        get_flag(output: impl Into<VarRef>, flag: ExecFlagId) => GetFlag { output: output.into(), flag };
        rename(source: impl Into<StringExpr>, dest: impl Into<StringExpr>, reboot_ok: bool) => Rename { source: source.into(), dest: dest.into(), reboot_ok };
        get_full_path_name(output: impl Into<VarRef>, input: impl Into<StringExpr>, short_name: bool) => GetFullPathName { output: output.into(), input: input.into(), short_name };
        search_path(output: impl Into<VarRef>, filename: impl Into<StringExpr>) => SearchPath { output: output.into(), filename: filename.into() };
        get_temp_file_name(output: impl Into<VarRef>, base_dir: impl Into<StringExpr>) => GetTempFileName { output: output.into(), base_dir: base_dir.into() };
        extract_file(output_name: impl Into<StringExpr>, asset: DatablockRef, overwrite: OverwriteMode) => ExtractFile {
            output_name: output_name.into(), asset, overwrite, allow_skip_files: true, timestamp: None, add_size: true
        };
        extract_file_with(
            output_name: impl Into<StringExpr>,
            asset: DatablockRef,
            overwrite: OverwriteMode,
            allow_skip_files: bool,
            timestamp: Option<FileTimestamp>,
        ) => ExtractFile {
            output_name: output_name.into(), asset, overwrite, allow_skip_files, timestamp, add_size: true
        };
        delete_file(path: impl Into<StringExpr>, reboot_ok: bool) => DeleteFile { path: path.into(), reboot_ok };
        message_box(
            flags: MessageBoxFlags,
            text: impl Into<StringExpr>,
            on_return1: Option<(MessageBoxReturn, JumpTarget)>,
            on_return2: Option<(MessageBoxReturn, JumpTarget)>,
        ) => MessageBox { flags, text: text.into(), silent_default: None, on_return1, on_return2 };
        rm_dir(path: impl Into<StringExpr>, recursive: bool, reboot_ok: bool) => RmDir { path: path.into(), recursive, reboot_ok };
        str_len(output: impl Into<VarRef>, input: impl Into<StringExpr>) => StrLen { output: output.into(), input: input.into() };
        str_cpy(target: impl Into<VarRef>, value: impl Into<StringExpr>) => AssignVar {
            target: target.into(), value: value.into(), max_len: None, start_offset: None, unsafe_write: false
        };
        str_cpy_slice(
            target: impl Into<VarRef>,
            value: impl Into<StringExpr>,
            max_len: Option<StringExpr>,
            start_offset: Option<StringExpr>,
        ) => AssignVar {
            target: target.into(), value: value.into(), max_len, start_offset, unsafe_write: false
        };
        str_cmp(lhs: impl Into<StringExpr>, rhs: impl Into<StringExpr>, if_equal: JumpTarget, if_not_equal: JumpTarget) => StrCmp {
            lhs: lhs.into(), rhs: rhs.into(), if_equal, if_not_equal, case_sensitive: false
        };
        str_cmp_s(lhs: impl Into<StringExpr>, rhs: impl Into<StringExpr>, if_equal: JumpTarget, if_not_equal: JumpTarget) => StrCmp {
            lhs: lhs.into(), rhs: rhs.into(), if_equal, if_not_equal, case_sensitive: true
        };
        read_env_str(output: impl Into<VarRef>, name: impl Into<StringExpr>) => ReadEnvStr {
            output: output.into(), input: name.into(), fail_if_unexpanded: true
        };
        expand_env_strings(output: impl Into<VarRef>, input: impl Into<StringExpr>) => ReadEnvStr {
            output: output.into(), input: input.into(), fail_if_unexpanded: false
        };
        int_cmp(lhs: impl Into<StringExpr>, rhs: impl Into<StringExpr>, if_equal: JumpTarget, if_less: JumpTarget, if_greater: JumpTarget) => IntCmp {
            lhs: lhs.into(), rhs: rhs.into(), if_equal, if_less, if_greater, unsigned: false, width: IntCmpWidth::Bits32
        };
        int_op(output: impl Into<VarRef>, lhs: impl Into<StringExpr>, op: IntOpKind, rhs: Option<StringExpr>) => IntOp {
            output: output.into(), lhs: lhs.into(), rhs, op
        };
        int_fmt(output: impl Into<VarRef>, format: impl Into<StringExpr>, input: impl Into<StringExpr>, mode: IntFmtMode) => IntFmt {
            output: output.into(), format: format.into(), input: input.into(), mode
        };
        find_window(output: impl Into<VarRef>, class: impl Into<StringExpr>, title: Option<StringExpr>) => FindWindow {
            output: output.into(), class: class.into(), title, parent: None, after: None
        };
        send_message(
            hwnd: impl Into<StringExpr>,
            msg: impl Into<StringExpr>,
            wparam: SendMessageParam,
            lparam: SendMessageParam,
            output: Option<VarRef>,
            timeout_ms: Option<u32>,
        ) => SendMessage { output, hwnd: hwnd.into(), msg: msg.into(), wparam, lparam, timeout_ms };
        is_window(hwnd: impl Into<StringExpr>, if_window: JumpTarget, if_not_window: JumpTarget) => IsWindow {
            hwnd: hwnd.into(), if_window, if_not_window
        };
        get_dlg_item(output: impl Into<VarRef>, dialog: impl Into<StringExpr>, item_id: impl Into<StringExpr>) => GetDlgItem {
            output: output.into(), dialog: dialog.into(), item_id: item_id.into()
        };
        set_ctl_colors(hwnd: impl Into<StringExpr>, colors_index: usize) => SetCtlColors { hwnd: hwnd.into(), colors_index };
        load_and_set_image(
            control: ImageControlTarget,
            image_type: ImageType,
            lr_flags: u32,
            image_id: ImageId,
            output: Option<VarRef>,
        ) => LoadAndSetImage {
            control, image_type, lr_flags, image_id, exe_resource: false, fit_width: false, fit_height: false, output
        };
        create_font(output: impl Into<VarRef>, face_name: impl Into<StringExpr>, height: Option<StringExpr>, weight: Option<StringExpr>) => CreateFont {
            output: output.into(), face_name: face_name.into(), height, weight, italic: false, underline: false, strike_out: false
        };
        show_window(hwnd: impl Into<StringExpr>, cmd: ShowWindowCmd) => ShowWindow {
            hwnd: hwnd.into(), state: ShowWindowState::Cmd(cmd), is_hide_window: false, enable_window: false
        };
        exec_shell(verb: impl Into<StringExpr>, file: impl Into<StringExpr>, parameters: Option<StringExpr>, show_cmd: ShowWindowCmd) => ShellExec {
            verb: verb.into(), file: file.into(), parameters, show_cmd, wait: false, see_mask_flags: 0, allow_error_ui: false
        };
        exec_shell_wait(verb: impl Into<StringExpr>, file: impl Into<StringExpr>, parameters: Option<StringExpr>, show_cmd: ShowWindowCmd) => ShellExec {
            verb: verb.into(), file: file.into(), parameters, show_cmd, wait: true, see_mask_flags: 0, allow_error_ui: false
        };
        exec(command_line: impl Into<StringExpr>) => Execute { command_line: command_line.into(), wait: false, exit_code_output: None };
        exec_wait(command_line: impl Into<StringExpr>, exit_code_output: Option<VarRef>) => Execute {
            command_line: command_line.into(), wait: true, exit_code_output
        };
        get_file_time(file: impl Into<StringExpr>, high_output: impl Into<VarRef>, low_output: impl Into<VarRef>) => GetFileTime {
            file: file.into(), high_output: high_output.into(), low_output: low_output.into()
        };
        get_dll_version(file: impl Into<StringExpr>, high_output: impl Into<VarRef>, low_output: impl Into<VarRef>, product_version: bool) => GetDllVersion {
            file: file.into(), high_output: high_output.into(), low_output: low_output.into(), product_version
        };
        reg_dll(dll_path: impl Into<StringExpr>, function: Option<&str>) => RegisterDll {
            dll_path: dll_path.into(),
            function: StringExpr::from(function.unwrap_or("DllRegisterServer")),
            mode: DllCallMode::Register,
            no_unload: false,
            use_loaded_module: false,
        };
        unreg_dll(dll_path: impl Into<StringExpr>) => RegisterDll {
            dll_path: dll_path.into(),
            function: StringExpr::from("DllUnregisterServer"),
            mode: DllCallMode::Unregister,
            no_unload: false,
            use_loaded_module: false,
        };
        call_inst_dll(dll_path: impl Into<StringExpr>, function: impl Into<StringExpr>, no_unload: bool) => RegisterDll {
            dll_path: dll_path.into(),
            function: function.into(),
            mode: DllCallMode::PluginCall,
            no_unload,
            use_loaded_module: false,
        };
        create_shortcut(link_path: impl Into<StringExpr>, target_path: impl Into<StringExpr>) => CreateShortcut {
            link_path: link_path.into(),
            target_path: target_path.into(),
            parameters: None,
            icon_file: None,
            icon_index: 0,
            show_cmd: None,
            hotkey: 0,
            description: None,
            no_working_dir: false,
        };
        #[allow(clippy::too_many_arguments)]
        create_shortcut_full(
            link_path: impl Into<StringExpr>,
            target_path: impl Into<StringExpr>,
            parameters: Option<StringExpr>,
            icon_file: Option<StringExpr>,
            icon_index: u16,
            show_cmd: Option<ShowWindowCmd>,
            hotkey: u16,
            description: Option<StringExpr>,
            no_working_dir: bool,
        ) => CreateShortcut {
            link_path: link_path.into(),
            target_path: target_path.into(),
            parameters,
            icon_file,
            icon_index,
            show_cmd,
            hotkey,
            description,
            no_working_dir,
        };
        copy_files(source: impl Into<StringExpr>, dest: impl Into<StringExpr>, silent: bool, files_only: bool, size_kb: Option<u32>) => CopyFiles {
            source: source.into(), dest: dest.into(), silent, files_only, size_kb
        };
        write_ini_str(ini_file: impl Into<StringExpr>, section: impl Into<StringExpr>, key: impl Into<StringExpr>, value: impl Into<StringExpr>) => WriteIni {
            ini_file: ini_file.into(),
            action: IniWriteAction::WriteStr { section: section.into(), key: key.into(), value: value.into() },
        };
        delete_ini_str(ini_file: impl Into<StringExpr>, section: impl Into<StringExpr>, key: impl Into<StringExpr>) => WriteIni {
            ini_file: ini_file.into(),
            action: IniWriteAction::DeleteStr { section: section.into(), key: key.into() },
        };
        delete_ini_sec(ini_file: impl Into<StringExpr>, section: impl Into<StringExpr>) => WriteIni {
            ini_file: ini_file.into(),
            action: IniWriteAction::DeleteSection { section: section.into() },
        };
        flush_ini(ini_file: impl Into<StringExpr>) => WriteIni { ini_file: ini_file.into(), action: IniWriteAction::Flush };
        read_ini_str(output: impl Into<VarRef>, ini_file: impl Into<StringExpr>, section: impl Into<StringExpr>, key: impl Into<StringExpr>) => ReadIniStr {
            output: output.into(), ini_file: ini_file.into(), section: section.into(), key: key.into()
        };
        delete_reg_value(root: RegRoot, subkey: impl Into<StringExpr>, value_name: impl Into<StringExpr>) => DelReg {
            root, subkey: subkey.into(), action: DelRegAction::Value(value_name.into())
        };
        delete_reg_key(root: RegRoot, subkey: impl Into<StringExpr>, only_if_no_subkeys: bool, only_if_no_values: bool) => DelReg {
            root, subkey: subkey.into(), action: DelRegAction::Key { only_if_no_subkeys, only_if_no_values }
        };
        write_reg_str(root: RegRoot, subkey: impl Into<StringExpr>, value_name: impl Into<StringExpr>, value: impl Into<StringExpr>) => WriteReg {
            root, subkey: subkey.into(), value_name: value_name.into(), value: RegWriteValue::Str(value.into())
        };
        write_reg_expand_str(root: RegRoot, subkey: impl Into<StringExpr>, value_name: impl Into<StringExpr>, value: impl Into<StringExpr>) => WriteReg {
            root, subkey: subkey.into(), value_name: value_name.into(), value: RegWriteValue::ExpandStr(value.into())
        };
        write_reg_dword(root: RegRoot, subkey: impl Into<StringExpr>, value_name: impl Into<StringExpr>, value: impl Into<StringExpr>) => WriteReg {
            root, subkey: subkey.into(), value_name: value_name.into(), value: RegWriteValue::Dword(value.into())
        };
        write_reg_bin(root: RegRoot, subkey: impl Into<StringExpr>, value_name: impl Into<StringExpr>, data: RegBinaryData) => WriteReg {
            root, subkey: subkey.into(), value_name: value_name.into(), value: RegWriteValue::Binary(data)
        };
        read_reg_str(output: impl Into<VarRef>, root: RegRoot, subkey: impl Into<StringExpr>, value_name: impl Into<StringExpr>) => ReadRegStr {
            output: output.into(), root, subkey: subkey.into(), value_name: value_name.into(), as_dword: false
        };
        read_reg_dword(output: impl Into<VarRef>, root: RegRoot, subkey: impl Into<StringExpr>, value_name: impl Into<StringExpr>) => ReadRegStr {
            output: output.into(), root, subkey: subkey.into(), value_name: value_name.into(), as_dword: true
        };
        enum_reg_key(output: impl Into<VarRef>, root: RegRoot, subkey: impl Into<StringExpr>, index: impl Into<StringExpr>) => RegEnum {
            output: output.into(), root, subkey: subkey.into(), index: index.into(), enumerate_keys: true
        };
        enum_reg_value(output: impl Into<VarRef>, root: RegRoot, subkey: impl Into<StringExpr>, index: impl Into<StringExpr>) => RegEnum {
            output: output.into(), root, subkey: subkey.into(), index: index.into(), enumerate_keys: false
        };
        file_open(handle_output: impl Into<VarRef>, path: impl Into<StringExpr>, mode: FileOpenMode) => FileOpen {
            handle_output: handle_output.into(), path: path.into(), mode
        };
        file_close(handle: impl Into<VarRef>) => FileClose { handle: handle.into() };
        file_write(handle: impl Into<VarRef>, data: impl Into<StringExpr>) => FileWrite {
            handle: handle.into(), data: data.into(), write_byte: false
        };
        file_write_byte(handle: impl Into<VarRef>, byte: impl Into<StringExpr>) => FileWrite {
            handle: handle.into(), data: byte.into(), write_byte: true
        };
        file_read(handle: impl Into<VarRef>, output: impl Into<VarRef>, max_len: Option<StringExpr>) => FileRead {
            handle: handle.into(), output: output.into(), max_len, read_byte: false
        };
        file_read_byte(handle: impl Into<VarRef>, output: impl Into<VarRef>) => FileRead {
            handle: handle.into(), output: output.into(), max_len: None, read_byte: true
        };
        file_seek(handle: impl Into<VarRef>, offset: impl Into<StringExpr>, origin: FileSeekOrigin, position_output: Option<VarRef>) => FileSeek {
            handle: handle.into(), offset: offset.into(), origin, position_output
        };
        file_write_utf16le(handle: impl Into<VarRef>, data: impl Into<StringExpr>, write_bom: bool) => FileWriteUtf16Le {
            handle: handle.into(), data: data.into(), write_word: false, write_bom
        };
        file_read_utf16le(handle: impl Into<VarRef>, output: impl Into<VarRef>, max_len: Option<StringExpr>) => FileReadUtf16Le {
            handle: handle.into(), output: output.into(), max_len, read_word: false
        };
        find_first(handle_output: impl Into<VarRef>, filename_output: impl Into<VarRef>, filespec: impl Into<StringExpr>) => FindFirst {
            handle_output: handle_output.into(), filename_output: filename_output.into(), filespec: filespec.into()
        };
        find_next(handle: impl Into<VarRef>, filename_output: impl Into<VarRef>) => FindNext {
            handle: handle.into(), filename_output: filename_output.into()
        };
        find_close(handle: impl Into<VarRef>) => FindClose { handle: handle.into() };
        write_uninstaller(path: impl Into<StringExpr>) => WriteUninstaller { path: path.into() };
        section_set(section: SectionRef, mode: SectionSetMode) => SectionSet { section, mode };
        inst_type_set(mode: InstTypeSetMode) => InstTypeSet { mode };
        get_known_folder_path(output: impl Into<VarRef>, folder_id: impl Into<StringExpr>) => GetOsInfo {
            output: output.into(), op: GetOsInfoOp::KnownFolderPath { folder_id: folder_id.into() }
        };
        get_win_ver(output: impl Into<VarRef>, field: WinVerField) => GetOsInfo {
            output: output.into(), op: GetOsInfoOp::WinVer(field)
        };
        read_memory(output: impl Into<VarRef>, address: impl Into<StringExpr>, spec: impl Into<StringExpr>) => GetOsInfo {
            output: output.into(), op: GetOsInfoOp::ReadMemory { address: address.into(), spec: spec.into() }
        };
        lock_window(locked: bool) => LockWindow { locked };
        get_label_addr(output: impl Into<VarRef>, target: JumpTarget) => GetLabelAddr { output: output.into(), target };
        get_function_addr(output: impl Into<VarRef>, function: impl Into<FunctionRef>) => GetFunctionAddr {
            output: output.into(), function: function.into()
        };
    );
}
