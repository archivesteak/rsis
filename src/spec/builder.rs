//! Fluent Pure-Rust installer builder ([`Installer`], [`SectionBuilder`], [`UiBuilder`],
//! [`ScreenBuilder`], [`LayoutBuilder`], [`ControlBuilder`], [`PeBuilder`], [`UpgradeBuilder`],
//! [`ArpBuilder`], [`UninstallBuilder`]).
//!
//! Enables constructing, validating, lowering, and compiling RSIS installers directly from Rust
//! code with zero `.nsi`, `.nlf`, or external schema files.

use std::path::{Path, PathBuf};

use crate::spec::ast::Stmt;
use crate::spec::build_unit::{BuildUnit, UninstallerPayloadMode};
use crate::spec::error::SpecError;
use crate::spec::lower::lower_spec_with_base_dir;
use crate::spec::model::{
    ArpSpec, CallbackAction, CompressionCodecSpec, CrcCheckSpec, CustomControlKindSpec,
    DpiAwareSpec, EnvScopeSpec, EnvVarSpec, ExecutionLevelSpec, FileEntrySpec, FileGlobSpec,
    FinishPageSpec, ImageFitSpec, IniEntrySpec, InstallerSpec, LayoutAlignSpec,
    LayoutJustifySpec, LayoutNodeKindSpec, LegacyMigrationPolicySpec, LicensePageSpec,
    LongPathAwareSpec, OverwriteModeSpec, PageKindSpec, PeSpec, RegEntrySpec, RegRootSpec,
    RegValueKindSpec, ShortcutSpec, SpecBranding, SpecCustomControl, SpecEdges, SpecFunction,
    SpecInstallDirRegKey, SpecLanguage, SpecLayoutContainer, SpecLayoutNode, SpecPage, SpecSection,
    SpecVersionInfo, StartMenuSpec, TargetArchSpec, UiBackdropSpec, UiColorSchemeSpec,
    UiCornerPreferenceSpec, UiSpec, UiTheme, UiWindowSizeSpec, UninstallSpec,
    UpgradeFailurePolicySpec, UpgradeModeSpec, UpgradeSpec, WelcomePageSpec,
};
use crate::spec::script::ScriptBuilder;

/// Fluent Pure-Rust builder for [`InstallerSpec`].
#[derive(Debug, Clone)]
pub struct Installer {
    spec: InstallerSpec,
    next_synth_id: usize,
}

impl Installer {
    /// Start building a new installer with display `name`.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            spec: InstallerSpec::new(name),
            next_synth_id: 0,
        }
    }

    /// Start building from an existing [`InstallerSpec`].
    pub fn from_spec(spec: InstallerSpec) -> Self {
        Self {
            spec,
            next_synth_id: 0,
        }
    }

    /// Set permanent canonical application identifier (e.g. `"org.prismlauncher.PrismLauncher"`).
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.spec.id = Some(id.into());
        self
    }

    /// Set application version string (e.g. `"1.2.3"` or `"1.2.3.0"`).
    pub fn version(mut self, version: impl Into<String>) -> Self {
        self.spec.version = Some(version.into());
        self
    }

    /// Set publisher / vendor name.
    pub fn publisher(mut self, publisher: impl Into<String>) -> Self {
        self.spec.publisher = Some(publisher.into());
        self
    }

    /// Set short application description.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.spec.description = Some(description.into());
        self
    }

    /// Set output installer `.exe` path.
    pub fn out_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.spec.out_file = path.into();
        self
    }

    /// Set target CPU architecture (`X86`, `X64`, `Arm64`).
    pub fn arch(mut self, arch: TargetArchSpec) -> Self {
        self.spec.arch = arch;
        self
    }

    /// Set default installation directory (`$INSTDIR`, e.g. `"$PROGRAMFILES64\\MyApp"`).
    pub fn install_dir(mut self, dir: impl Into<String>) -> Self {
        self.spec.install_dir = Some(dir.into());
        self
    }

    /// Set base host directory for resolving relative paths in `file()` / `files_glob()`.
    pub fn base_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.spec.base_dir = Some(dir.into());
        self
    }

    /// Pin `SOURCE_DATE_EPOCH` for byte-reproducible installer output.
    pub fn source_date_epoch(mut self, epoch: i64) -> Self {
        self.spec.source_date_epoch = Some(epoch);
        self
    }

    /// Configure compression codec and optional level (`Zstd` `1..=22`, `Lzma` `0..=9`, `None`).
    pub fn compression(mut self, codec: CompressionCodecSpec, level: Option<u32>) -> Self {
        self.spec.compression.codec = codec;
        self.spec.compression.level = level;
        self
    }

    /// Enable or disable solid archive compression.
    pub fn solid(mut self, solid: bool) -> Self {
        self.spec.compression.solid = solid;
        self
    }

    /// Set LZMA dictionary size in MiB (capped at `<= 256` MiB, `<= 128` MiB on x86).
    pub fn dict_size_mb(mut self, mb: u32) -> Self {
        self.spec.compression.dict_size_mb = mb;
        self
    }

    /// Set UAC `RequestExecutionLevel`.
    pub fn execution_level(mut self, level: ExecutionLevelSpec) -> Self {
        self.spec.pe.request_execution_level = level;
        self
    }

    /// Set installer integrity check policy (`On`, `Off`, `Force`).
    pub fn crc_check(mut self, mode: CrcCheckSpec) -> Self {
        self.spec.pe.crc_check = mode;
        self
    }

    /// Set installer icon (`.ico`).
    pub fn icon(mut self, path: impl Into<PathBuf>) -> Self {
        self.spec.pe.icon = Some(path.into());
        self
    }

    /// Set uninstaller icon (`.ico`).
    pub fn uninstall_icon(mut self, path: impl Into<PathBuf>) -> Self {
        self.spec.pe.uninstall_icon = Some(path.into());
        self
    }

    /// Set PE `VS_VERSIONINFO` specification.
    pub fn version_info(mut self, info: SpecVersionInfo) -> Self {
        self.spec.pe.version_info = Some(info);
        self
    }

    /// Set bottom branding text.
    pub fn branding(mut self, text: impl Into<String>) -> Self {
        let b = self.spec.pe.branding.get_or_insert_with(SpecBranding::default);
        b.text = Some(text.into());
        self
    }

    /// Fluently configure [`PeSpec`] manifest, version info, icons, branding, and hardening.
    pub fn pe_config(mut self, configure: impl FnOnce(PeBuilder) -> PeBuilder) -> Self {
        self.spec.pe = configure(PeBuilder { pe: self.spec.pe }).pe;
        self
    }

    /// Alias for [`Self::pe_config`] matching the uniform `with_*` sub-builder naming.
    pub fn with_pe(self, configure: impl FnOnce(PeBuilder) -> PeBuilder) -> Self {
        self.pe_config(configure)
    }

    /// Replace the full [`UiSpec`] configuration.
    pub fn ui(mut self, ui: UiSpec) -> Self {
        self.spec.ui = ui;
        self
    }

    /// Fluently configure [`UiSpec`] theme, backdrop, dark mode, window size, welcome, license, finish.
    pub fn ui_config(mut self, configure: impl FnOnce(UiBuilder) -> UiBuilder) -> Self {
        self.spec.ui = configure(UiBuilder { ui: self.spec.ui }).ui;
        self
    }

    /// Alias for [`Self::ui_config`] matching the uniform `with_*` sub-builder naming.
    pub fn with_ui(self, configure: impl FnOnce(UiBuilder) -> UiBuilder) -> Self {
        self.ui_config(configure)
    }

    /// Set UI preset theme (`Classic`, `Mui2`, `Silent`).
    pub fn ui_theme(mut self, theme: UiTheme) -> Self {
        self.spec.ui.theme = theme;
        self
    }

    /// Configure the Welcome wizard page.
    pub fn welcome(mut self, title: impl Into<String>, text: impl Into<String>) -> Self {
        self.spec.ui.welcome = Some(WelcomePageSpec {
            title: Some(title.into()),
            text: Some(text.into()),
            next_button_text: None,
        });
        self
    }

    /// Configure a license agreement page from a host file.
    pub fn license_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.spec.ui.license = Some(LicensePageSpec {
            file: Some(path.into()),
            ..LicensePageSpec::default()
        });
        self
    }

    /// Configure a license agreement page from inline text.
    pub fn license_text(mut self, text: impl Into<String>) -> Self {
        self.spec.ui.license = Some(LicensePageSpec {
            text: Some(text.into()),
            ..LicensePageSpec::default()
        });
        self
    }

    /// Configure Start Menu folder selection.
    pub fn start_menu(mut self, default_folder: impl Into<String>) -> Self {
        self.spec.ui.start_menu = Some(StartMenuSpec {
            default_folder: Some(default_folder.into()),
            ..StartMenuSpec::default()
        });
        self
    }

    /// Configure the Finish wizard page.
    pub fn finish(mut self, finish: FinishPageSpec) -> Self {
        self.spec.ui.finish = Some(finish);
        self
    }

    /// Append an explicit wizard page (`Classic`, `Custom`, `Welcome`, `Finish`, `NativeCustom`).
    pub fn page(mut self, page: SpecPage) -> Self {
        self.spec.ui.pages.push(page);
        self
    }

    /// Append a standard wizard page by [`PageKindSpec`] shorthand.
    pub fn page_kind(self, kind: PageKindSpec) -> Self {
        self.page(SpecPage::new(kind))
    }

    /// Append a standard Welcome wizard page.
    pub fn welcome_page(self) -> Self {
        self.page_kind(PageKindSpec::Welcome)
    }

    /// Append a standard Components selection page.
    pub fn components_page(self) -> Self {
        self.page_kind(PageKindSpec::Components)
    }

    /// Append a standard Directory selection page.
    pub fn directory_page(self) -> Self {
        self.page_kind(PageKindSpec::Directory)
    }

    /// Append a standard InstFiles progress page.
    pub fn inst_files_page(self) -> Self {
        self.page_kind(PageKindSpec::InstFiles)
    }

    /// Append a standard Finish wizard page.
    pub fn finish_page(self) -> Self {
        self.page_kind(PageKindSpec::Finish)
    }

    /// Append a declarative MUI2 / Direct2D / Flex / Card / Canvas screen and register all
    /// inline synthesized handlers (`on_show`, `on_click`, `on_change`, `run_background`).
    pub fn screen(mut self, configure: impl FnOnce(ScreenBuilder) -> ScreenBuilder) -> Self {
        let b = configure(ScreenBuilder::new_with_id(self.next_synth_id));
        let (page, synth_fns, next_id) = b.finish();
        self.next_synth_id = next_id;
        self.spec.functions.extend(synth_fns);
        self.spec.ui.pages.push(page);
        self
    }

    /// Register a language definition.
    pub fn language(mut self, lang: SpecLanguage) -> Self {
        self.spec.languages.push(lang);
        self
    }

    /// Define a localized user `LangString` value for `(name, lang_id)`.
    pub fn lang_string(
        mut self,
        name: impl Into<String>,
        lang_id: u16,
        text: impl Into<String>,
    ) -> Self {
        self.spec
            .lang_strings
            .entry(name.into())
            .or_default()
            .insert(lang_id, text.into());
        self
    }

    /// Add an install type display name (e.g. `"Full"`, `"Minimal"`).
    pub fn install_type(mut self, name: impl Into<String>) -> Self {
        self.spec.install_types.push(name.into());
        self
    }

    /// Add an installable component section using a closure configuring [`SectionBuilder`].
    pub fn section(
        mut self,
        name: impl Into<String>,
        configure: impl FnOnce(SectionBuilder) -> SectionBuilder,
    ) -> Self {
        let builder = configure(SectionBuilder::new_with_id(name, self.next_synth_id));
        let (sec, synth_fns, next_id) = builder.build_with_fns();
        self.next_synth_id = next_id;
        self.spec.functions.extend(synth_fns);
        self.spec.sections.push(sec);
        self
    }

    /// Append a pre-built [`BuiltSection`] (preserving all synthesized callback functions).
    pub fn add_section(mut self, built: BuiltSection) -> Self {
        self.spec.functions.extend(built.synth_fns);
        self.spec.sections.push(built.section);
        self
    }

    /// Add a top-level file entry from a host path.
    pub fn file(mut self, source: impl Into<PathBuf>, dest: impl Into<String>) -> Self {
        self.spec.files.push(FileEntrySpec {
            source: Some(source.into()),
            inline_bytes: None,
            inline_text: None,
            dest: dest.into(),
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
            compress_level: None,
            attributes: None,
        });
        self
    }

    /// Add a top-level in-memory file payload.
    pub fn file_bytes(mut self, bytes: impl Into<Vec<u8>>, dest: impl Into<String>) -> Self {
        self.spec.files.push(FileEntrySpec {
            source: None,
            inline_bytes: Some(bytes.into()),
            inline_text: None,
            dest: dest.into(),
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
            compress_level: None,
            attributes: None,
        });
        self
    }

    /// Add a top-level UTF-8 text file payload (`inlineText`).
    pub fn file_text(mut self, text: impl Into<String>, dest: impl Into<String>) -> Self {
        self.spec.files.push(FileEntrySpec {
            source: None,
            inline_bytes: None,
            inline_text: Some(text.into()),
            dest: dest.into(),
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
            compress_level: None,
            attributes: None,
        });
        self
    }

    /// Add a top-level deterministic file glob rule.
    pub fn files_glob(
        mut self,
        base_dir: impl Into<PathBuf>,
        include: impl IntoIterator<Item = impl Into<String>>,
        dest_dir: impl Into<String>,
    ) -> Self {
        self.spec.files_glob.push(FileGlobSpec {
            base_dir: base_dir.into(),
            include: include.into_iter().map(Into::into).collect(),
            exclude: Vec::new(),
            dest_dir: dest_dir.into(),
            preserve_structure: true,
            fail_if_empty: true,
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
        });
        self
    }

    /// Add a top-level file glob rule configured via [`FileGlobBuilder`].
    pub fn files_glob_with(
        mut self,
        base_dir: impl Into<PathBuf>,
        configure: impl FnOnce(FileGlobBuilder) -> FileGlobBuilder,
    ) -> Self {
        self.spec
            .files_glob
            .push(configure(FileGlobBuilder::new(base_dir)).build());
        self
    }

    /// Create a top-level directory.
    pub fn dir(mut self, path: impl Into<String>) -> Self {
        self.spec.dirs.push(path.into());
        self
    }

    /// Add a top-level Windows `.lnk` shortcut.
    pub fn shortcut(mut self, link: impl Into<String>, target: impl Into<String>) -> Self {
        self.spec.shortcuts.push(ShortcutSpec {
            link: link.into(),
            target: target.into(),
            parameters: None,
            icon_file: None,
            icon_index: 0,
            show_cmd: None,
            hotkey: 0,
            description: None,
            no_working_dir: false,
            remove_on_uninstall: true,
        });
        self
    }

    /// Add a top-level Windows `.lnk` shortcut configured via [`ShortcutBuilder`].
    pub fn shortcut_with(
        mut self,
        link: impl Into<String>,
        target: impl Into<String>,
        configure: impl FnOnce(ShortcutBuilder) -> ShortcutBuilder,
    ) -> Self {
        self.spec
            .shortcuts
            .push(configure(ShortcutBuilder::new(link, target)).build());
        self
    }

    /// Add a top-level string registry value.
    pub fn reg_str(
        mut self,
        root: RegRootSpec,
        subkey: impl Into<String>,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.spec.registry.push(RegEntrySpec {
            root,
            subkey: subkey.into(),
            name: name.into(),
            kind: RegValueKindSpec::Sz,
            value: value.into(),
            remove_on_uninstall: true,
        });
        self
    }

    /// Add a top-level DWORD registry value.
    pub fn reg_dword(
        mut self,
        root: RegRootSpec,
        subkey: impl Into<String>,
        name: impl Into<String>,
        value: u32,
    ) -> Self {
        self.spec.registry.push(RegEntrySpec {
            root,
            subkey: subkey.into(),
            name: name.into(),
            kind: RegValueKindSpec::Dword,
            value: value.to_string(),
            remove_on_uninstall: true,
        });
        self
    }

    /// Add a top-level INI key-value entry.
    pub fn ini_str(
        mut self,
        file: impl Into<String>,
        section: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.spec.ini.push(IniEntrySpec {
            file: file.into(),
            section: section.into(),
            key: key.into(),
            value: value.into(),
            remove_on_uninstall: true,
        });
        self
    }

    /// Add a top-level environment variable.
    pub fn env_var(
        mut self,
        scope: EnvScopeSpec,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.spec.env_vars.push(EnvVarSpec {
            scope,
            name: name.into(),
            value: value.into(),
            append_path: false,
            prepend_path: false,
            remove_on_uninstall: true,
        });
        self
    }

    /// Append a directory to user or machine `PATH`.
    pub fn env_path(mut self, scope: EnvScopeSpec, dir: impl Into<String>) -> Self {
        self.spec.env_vars.push(EnvVarSpec {
            scope,
            name: "PATH".to_string(),
            value: dir.into(),
            append_path: true,
            prepend_path: false,
            remove_on_uninstall: true,
        });
        self
    }

    /// Configure Add/Remove Programs (ARP) registry metadata.
    pub fn arp(mut self, arp: ArpSpec) -> Self {
        self.spec.arp = Some(arp);
        self
    }

    /// Fluently configure Add/Remove Programs (ARP) registry metadata.
    pub fn arp_config(mut self, configure: impl FnOnce(ArpBuilder) -> ArpBuilder) -> Self {
        let initial = self.spec.arp.unwrap_or_default();
        self.spec.arp = Some(configure(ArpBuilder { arp: initial }).arp);
        self
    }

    /// Alias for [`Self::arp_config`] matching uniform `with_*` naming.
    pub fn with_arp(self, configure: impl FnOnce(ArpBuilder) -> ArpBuilder) -> Self {
        self.arp_config(configure)
    }

    /// Configure `installDirRegKey` (reads on startup and auto-persists/cleans up by default).
    pub fn install_dir_reg_key(
        mut self,
        root: RegRootSpec,
        subkey: impl Into<String>,
        value_name: impl Into<String>,
    ) -> Self {
        self.spec.install_dir_reg_key = Some(SpecInstallDirRegKey {
            root,
            subkey: subkey.into(),
            value_name: value_name.into(),
            auto_write: true,
        });
        self
    }

    /// Configure first-class declarative upgrade, reinstall, and process-shutdown behavior.
    pub fn upgrade(mut self, upgrade: UpgradeSpec) -> Self {
        self.spec.upgrade = Some(upgrade);
        self
    }

    /// Fluently configure upgrade, reinstall, Authenticode SPKI verification, and process shutdown.
    pub fn upgrade_config(
        mut self,
        configure: impl FnOnce(UpgradeBuilder) -> UpgradeBuilder,
    ) -> Self {
        let initial = self.spec.upgrade.unwrap_or_default();
        self.spec.upgrade = Some(configure(UpgradeBuilder { upgrade: initial }).upgrade);
        self
    }

    /// Alias for [`Self::upgrade_config`] matching uniform `with_*` naming.
    pub fn with_upgrade(self, configure: impl FnOnce(UpgradeBuilder) -> UpgradeBuilder) -> Self {
        self.upgrade_config(configure)
    }

    /// Enable or disable automatic uninstaller + cleanup + ARP synthesis (`autoUninstall`).
    ///
    /// When set to `false` on an installer with an explicit `uninstall` configuration, disables
    /// automatic cleanup synthesis while keeping `uninstall.enabled` intact (matching
    /// `InstallerSpec::effective_uninstall`).
    pub fn auto_uninstall(mut self, enabled: bool) -> Self {
        self.spec.auto_uninstall = Some(enabled);
        if enabled {
            let u = self.spec.uninstall.get_or_insert_with(UninstallSpec::default);
            u.enabled = true;
            u.auto_uninstall = true;
        } else if let Some(ref mut u) = self.spec.uninstall {
            u.auto_uninstall = false;
        }
        self
    }

    /// Restrict compile-time host file reads during lowering to canonical paths inside `roots`.
    pub fn allowed_read_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.spec.allowed_read_roots = roots;
        self
    }

    /// Configure the embedded uninstaller payload mode (`Compact` or `Standalone`).
    pub fn uninstaller_payload(mut self, mode: UninstallerPayloadMode) -> Self {
        let u = self.spec.uninstall.get_or_insert_with(UninstallSpec::default);
        u.enabled = true;
        u.payload = mode;
        self
    }

    /// Fluently configure the embedded uninstaller and custom uninstall script steps.
    pub fn uninstall_config(
        mut self,
        configure: impl FnOnce(UninstallBuilder) -> UninstallBuilder,
    ) -> Self {
        let initial = self.spec.uninstall.unwrap_or_default();
        let builder = configure(UninstallBuilder {
            uninstall: initial,
            synth_fns: Vec::new(),
            next_synth_id: self.next_synth_id,
        });
        self.next_synth_id = builder.next_synth_id;
        self.spec.uninstall_functions.extend(builder.synth_fns);
        self.spec.uninstall = Some(builder.uninstall);
        self
    }

    /// Alias for [`Self::uninstall_config`] matching uniform `with_*` naming.
    pub fn with_uninstall(
        self,
        configure: impl FnOnce(UninstallBuilder) -> UninstallBuilder,
    ) -> Self {
        self.uninstall_config(configure)
    }

    /// Attach a pre-built [`BuiltUninstall`] (preserving all synthesized uninstaller functions).
    pub fn add_uninstall(mut self, built: BuiltUninstall) -> Self {
        self.spec.uninstall_functions.extend(built.synth_fns);
        self.spec.uninstall = Some(built.uninstall);
        self
    }

    /// Declare a global variable with an initial string value.
    pub fn variable(mut self, name: impl Into<String>, default_value: impl Into<String>) -> Self {
        self.spec.variables.insert(name.into(), default_value.into());
        self
    }

    /// Add a typed declarative VM function.
    pub fn function(
        mut self,
        name: impl Into<String>,
        params: impl IntoIterator<Item = impl Into<String>>,
        body: Vec<Stmt>,
    ) -> Self {
        self.spec.functions.push(SpecFunction {
            name: name.into(),
            params: params.into_iter().map(Into::into).collect(),
            body,
        });
        self
    }

    /// Add a typed declarative uninstaller VM function.
    pub fn uninstall_function(
        mut self,
        name: impl Into<String>,
        params: impl IntoIterator<Item = impl Into<String>>,
        body: Vec<Stmt>,
    ) -> Self {
        self.spec.uninstall_functions.push(SpecFunction {
            name: name.into(),
            params: params.into_iter().map(Into::into).collect(),
            body,
        });
        self
    }

    /// Fluently configure all 10 installer lifecycle callbacks (`on_init`, `on_inst_success`,
    /// `on_inst_failed`, `on_user_abort`, `on_gui_init`, `on_gui_end`, `on_mouse_over_section`,
    /// `on_verify_inst_dir`, `on_sel_change`, `on_reboot_failed`).
    pub fn callbacks(
        mut self,
        configure: impl FnOnce(CallbacksBuilder) -> CallbacksBuilder,
    ) -> Self {
        let cb = configure(CallbacksBuilder::new(self.spec.callbacks, self.next_synth_id));
        self.next_synth_id = cb.next_synth_id;
        self.spec.functions.extend(cb.synth_fns);
        self.spec.callbacks = cb.callbacks;
        self
    }

    /// Fluently configure all 10 uninstaller lifecycle callbacks.
    pub fn uninstall_callbacks(
        mut self,
        configure: impl FnOnce(CallbacksBuilder) -> CallbacksBuilder,
    ) -> Self {
        let cb = configure(CallbacksBuilder::new(
            self.spec.uninstall_callbacks,
            self.next_synth_id,
        ));
        self.next_synth_id = cb.next_synth_id;
        self.spec.uninstall_functions.extend(cb.synth_fns);
        self.spec.uninstall_callbacks = cb.callbacks;
        self
    }

    /// Register inline statements for the `onInit` lifecycle callback.
    pub fn on_init(mut self, body: Vec<Stmt>) -> Self {
        self.spec.callbacks.on_init = Some(CallbackAction::Statements(body));
        self
    }

    /// Register `onInit` lifecycle callback using [`ScriptBuilder`].
    pub fn callbacks_on_init(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, synth_fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.spec.functions.extend(synth_fns);
        self.spec.callbacks.on_init = Some(CallbackAction::Statements(stmts));
        self
    }

    /// Harmonized alias for [`Self::callbacks_on_init`].
    pub fn on_init_fn(self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks_on_init(f)
    }

    /// Register inline statements for the `onInstSuccess` lifecycle callback.
    pub fn on_inst_success(mut self, body: Vec<Stmt>) -> Self {
        self.spec.callbacks.on_inst_success = Some(CallbackAction::Statements(body));
        self
    }

    /// Register `onInstSuccess` lifecycle callback using [`ScriptBuilder`].
    pub fn on_inst_success_fn(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, synth_fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.spec.functions.extend(synth_fns);
        self.spec.callbacks.on_inst_success = Some(CallbackAction::Statements(stmts));
        self
    }

    pub fn on_inst_failed_fn(self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks(|c| c.on_inst_failed(f))
    }

    pub fn on_user_abort_fn(self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks(|c| c.on_user_abort(f))
    }

    pub fn on_gui_init_fn(self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks(|c| c.on_gui_init(f))
    }

    pub fn on_gui_end_fn(self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks(|c| c.on_gui_end(f))
    }

    pub fn on_mouse_over_section_fn(self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks(|c| c.on_mouse_over_section(f))
    }

    pub fn on_verify_inst_dir_fn(self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks(|c| c.on_verify_inst_dir(f))
    }

    pub fn on_sel_change_fn(self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks(|c| c.on_sel_change(f))
    }

    pub fn on_reboot_failed_fn(self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks(|c| c.on_reboot_failed(f))
    }

    /// Append a top-level declarative statement.
    pub fn step(mut self, stmt: Stmt) -> Self {
        self.spec.steps.push(stmt);
        self
    }

    /// Append top-level declarative statements built via [`ScriptBuilder`].
    pub fn run(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, synth_fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.spec.functions.extend(synth_fns);
        self.spec.steps.extend(stmts);
        self
    }

    /// Validate and return the finished [`InstallerSpec`].
    pub fn build(self) -> Result<InstallerSpec, SpecError> {
        self.spec.validate()?;
        Ok(self.spec)
    }

    /// Return the underlying [`InstallerSpec`] without running validation.
    pub fn build_unchecked(self) -> InstallerSpec {
        self.spec
    }

    /// Serialize this installer definition as an `rsis-sdk/v1` [`crate::sdk::SdkRequest`].
    pub fn to_sdk_request(&self) -> Result<crate::sdk::SdkRequest, crate::sdk::SdkError> {
        let spec_json = serde_json::to_value(&self.spec)?;
        Ok(crate::sdk::SdkRequest {
            protocol: crate::sdk::SDK_PROTOCOL_V1.to_string(),
            sdk: Some(crate::sdk::SdkMetadata {
                language: "rust".to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }),
            options: crate::sdk::SdkBuildOptions::default(),
            spec: spec_json,
        })
    }

    /// Invoke an external `rsis` binary using `rsis sdk build --stdin` and return its JSON report.
    pub fn build_via_cli(
        &self,
        rsis_exe: Option<&Path>,
        out: Option<&Path>,
        stub_dir: Option<&Path>,
    ) -> Result<serde_json::Value, SpecError> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut req = self
            .to_sdk_request()
            .map_err(|e| SpecError::Lower(e.to_string()))?;
        if let Some(o) = out {
            req.options.out = Some(o.to_path_buf());
        }
        if let Some(sd) = stub_dir {
            req.options.stub_dir = Some(sd.to_path_buf());
        }
        let body = serde_json::to_vec(&req)?;
        let exe_owned = rsis_exe
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("RSIS_BIN").map(PathBuf::from))
            .or_else(|| std::env::var_os("RSIS_EXECUTABLE").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("rsis"));

        let mut child = Command::new(&exe_owned)
            .args(["sdk", "build", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| {
                SpecError::io(
                    format!("launching '{}' for sdk build", exe_owned.display()),
                    err,
                )
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&body)
                .map_err(|err| SpecError::io("writing rsis-sdk/v1 request to stdin", err))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|err| SpecError::io("waiting for rsis sdk build", err))?;
        let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|_| {
            SpecError::Lower(format!(
                "rsis sdk build failed (status {}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        })?;
        if !output.status.success() || parsed.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            let msg = parsed
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown sdk build error");
            return Err(SpecError::Lower(msg.to_string()));
        }
        Ok(parsed)
    }

    /// Validate and lower directly into a [`BuildUnit`].
    pub fn lower(self) -> Result<BuildUnit, SpecError> {
        let spec = self.build()?;
        let base = spec.base_dir.clone();
        lower_spec_with_base_dir(&spec, base.as_deref())
    }
}

// ============================================================================
// `SectionBuilder`
// ============================================================================

/// Fluent builder for an individual [`SpecSection`].
#[derive(Debug, Clone)]
pub struct SectionBuilder {
    section: SpecSection,
    synth_fns: Vec<SpecFunction>,
    next_synth_id: usize,
}

impl SectionBuilder {
    /// Create a new selected section builder.
    pub fn new(name: impl Into<String>) -> Self {
        Self::new_with_id(name, 0)
    }

    pub(crate) fn new_with_id(name: impl Into<String>, start_id: usize) -> Self {
        Self {
            section: SpecSection::new(name),
            synth_fns: Vec::new(),
            next_synth_id: start_id,
        }
    }

    /// Set symbolic section ID.
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.section.id = Some(id.into());
        self
    }

    /// Set component description shown in the Components page.
    pub fn description(mut self, desc: impl Into<String>) -> Self {
        self.section.description = Some(desc.into());
        self
    }

    /// Mark section initially unselected (optional).
    pub fn optional(mut self) -> Self {
        self.section.selected = false;
        self
    }

    /// Mark section required/read-only.
    pub fn read_only(mut self) -> Self {
        self.section.selected = true;
        self.section.read_only = true;
        self
    }

    /// Display section title in bold.
    pub fn bold(mut self) -> Self {
        self.section.bold = true;
        self
    }

    /// Hide section from component tree (always runs).
    pub fn hidden(mut self) -> Self {
        self.section.hidden = true;
        self
    }

    /// Assign 1-based install types that include this section.
    pub fn install_types(mut self, types: impl IntoIterator<Item = usize>) -> Self {
        self.section.install_types = types.into_iter().collect();
        self
    }

    /// Add a host file to this section.
    pub fn file(mut self, source: impl Into<PathBuf>, dest: impl Into<String>) -> Self {
        self.section.files.push(FileEntrySpec {
            source: Some(source.into()),
            inline_bytes: None,
            inline_text: None,
            dest: dest.into(),
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
            compress_level: None,
            attributes: None,
        });
        self
    }

    /// Add an inline byte payload to this section.
    pub fn file_bytes(mut self, bytes: impl Into<Vec<u8>>, dest: impl Into<String>) -> Self {
        self.section.files.push(FileEntrySpec {
            source: None,
            inline_bytes: Some(bytes.into()),
            inline_text: None,
            dest: dest.into(),
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
            compress_level: None,
            attributes: None,
        });
        self
    }

    /// Add an inline UTF-8 text payload (`inlineText`) to this section.
    pub fn file_text(mut self, text: impl Into<String>, dest: impl Into<String>) -> Self {
        self.section.files.push(FileEntrySpec {
            source: None,
            inline_bytes: None,
            inline_text: Some(text.into()),
            dest: dest.into(),
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
            compress_level: None,
            attributes: None,
        });
        self
    }

    /// Add a deterministic file glob rule to this section.
    pub fn files_glob(
        mut self,
        base_dir: impl Into<PathBuf>,
        include: impl IntoIterator<Item = impl Into<String>>,
        dest_dir: impl Into<String>,
    ) -> Self {
        self.section.files_glob.push(FileGlobSpec {
            base_dir: base_dir.into(),
            include: include.into_iter().map(Into::into).collect(),
            exclude: Vec::new(),
            dest_dir: dest_dir.into(),
            preserve_structure: true,
            fail_if_empty: true,
            overwrite: OverwriteModeSpec::On,
            reserve: false,
            no_compress: false,
        });
        self
    }

    /// Create a directory inside this section.
    pub fn dir(mut self, path: impl Into<String>) -> Self {
        self.section.dirs.push(path.into());
        self
    }

    /// Write a string registry value.
    pub fn reg_str(
        mut self,
        root: RegRootSpec,
        subkey: impl Into<String>,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.section.registry.push(RegEntrySpec {
            root,
            subkey: subkey.into(),
            name: name.into(),
            kind: RegValueKindSpec::Sz,
            value: value.into(),
            remove_on_uninstall: true,
        });
        self
    }

    /// Write a DWORD registry value.
    pub fn reg_dword(
        mut self,
        root: RegRootSpec,
        subkey: impl Into<String>,
        name: impl Into<String>,
        value: u32,
    ) -> Self {
        self.section.registry.push(RegEntrySpec {
            root,
            subkey: subkey.into(),
            name: name.into(),
            kind: RegValueKindSpec::Dword,
            value: value.to_string(),
            remove_on_uninstall: true,
        });
        self
    }

    /// Write an INI key-value entry.
    pub fn ini_str(
        mut self,
        file: impl Into<String>,
        section: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.section.ini.push(IniEntrySpec {
            file: file.into(),
            section: section.into(),
            key: key.into(),
            value: value.into(),
            remove_on_uninstall: true,
        });
        self
    }

    /// Create a `.lnk` shortcut.
    pub fn shortcut(mut self, link: impl Into<String>, target: impl Into<String>) -> Self {
        self.section.shortcuts.push(ShortcutSpec {
            link: link.into(),
            target: target.into(),
            parameters: None,
            icon_file: None,
            icon_index: 0,
            show_cmd: None,
            hotkey: 0,
            description: None,
            no_working_dir: false,
            remove_on_uninstall: true,
        });
        self
    }

    /// Append a directory to `PATH`.
    pub fn env_path(mut self, scope: EnvScopeSpec, dir: impl Into<String>) -> Self {
        self.section.env_vars.push(EnvVarSpec {
            scope,
            name: "PATH".to_string(),
            value: dir.into(),
            append_path: true,
            prepend_path: false,
            remove_on_uninstall: true,
        });
        self
    }

    /// Add a nested child section (automatically turns this section into a `SectionGroup`).
    pub fn child(
        mut self,
        name: impl Into<String>,
        configure: impl FnOnce(SectionBuilder) -> SectionBuilder,
    ) -> Self {
        self.section.group = true;
        let child_b = configure(SectionBuilder::new_with_id(name, self.next_synth_id));
        let (child_sec, child_fns, next_id) = child_b.build_with_fns();
        self.next_synth_id = next_id;
        self.synth_fns.extend(child_fns);
        self.section.children.push(child_sec);
        self
    }

    /// Append a typed declarative statement.
    pub fn stmt(mut self, stmt: Stmt) -> Self {
        self.section.steps.push(stmt);
        self
    }

    /// Append typed declarative statements built via [`ScriptBuilder`].
    pub fn run(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, synth_fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.synth_fns.extend(synth_fns);
        self.section.steps.extend(stmts);
        self
    }

    /// Lossless built bundle containing both the [`SpecSection`] and any synthesized functions.
    /// Pass directly to [`Installer::add_section`].
    pub fn build_bundle(self) -> BuiltSection {
        BuiltSection {
            section: self.section,
            synth_fns: self.synth_fns,
        }
    }

    /// Losslessly unwrap the built [`SpecSection`] together with any synthesized functions.
    pub fn into_parts(self) -> (SpecSection, Vec<SpecFunction>) {
        (self.section, self.synth_fns)
    }

    /// Finish building the [`SpecSection`], returning an error if synthesized functions would be dropped.
    pub fn try_build(self) -> Result<SpecSection, SpecError> {
        if !self.synth_fns.is_empty() {
            return Err(SpecError::Lower(format!(
                "SectionBuilder::try_build cannot drop {} synthesized function(s); use build_bundle() + Installer::add_section() or into_parts()",
                self.synth_fns.len()
            )));
        }
        Ok(self.section)
    }

    /// Finish building the [`SpecSection`] (note: drops any synthesized inline functions;
    /// prefer [`Self::build_bundle`] or [`Self::into_parts`] when using background/callback helpers).
    pub fn build(self) -> SpecSection {
        self.section
    }

    pub(crate) fn build_with_fns(self) -> (SpecSection, Vec<SpecFunction>, usize) {
        (self.section, self.synth_fns, self.next_synth_id)
    }
}

/// Lossless built section carrying both [`SpecSection`] and synthesized VM functions.
#[derive(Debug, Clone)]
pub struct BuiltSection {
    pub section: SpecSection,
    pub synth_fns: Vec<SpecFunction>,
}

/// Lossless built uninstaller carrying both [`UninstallSpec`] and synthesized VM functions.
#[derive(Debug, Clone)]
pub struct BuiltUninstall {
    pub uninstall: UninstallSpec,
    pub synth_fns: Vec<SpecFunction>,
}

/// Lossless built custom control carrying both [`SpecCustomControl`] and synthesized VM functions.
#[derive(Debug, Clone)]
pub struct BuiltControl {
    pub control: SpecCustomControl,
    pub synth_fns: Vec<SpecFunction>,
}

/// Fluent builder for all 10 installer or uninstaller lifecycle callbacks.
#[derive(Debug, Clone, Default)]
pub struct CallbacksBuilder {
    callbacks: crate::spec::model::SpecCallbacks,
    synth_fns: Vec<SpecFunction>,
    next_synth_id: usize,
}

impl CallbacksBuilder {
    pub(crate) fn new(callbacks: crate::spec::model::SpecCallbacks, next_synth_id: usize) -> Self {
        Self {
            callbacks,
            synth_fns: Vec::new(),
            next_synth_id,
        }
    }

    fn build_slot(&mut self, f: impl FnOnce(&mut ScriptBuilder)) -> CallbackAction {
        let (stmts, fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        CallbackAction::Statements(stmts)
    }

    pub fn on_init(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks.on_init = Some(self.build_slot(f));
        self
    }
    pub fn on_inst_success(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks.on_inst_success = Some(self.build_slot(f));
        self
    }
    pub fn on_inst_failed(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks.on_inst_failed = Some(self.build_slot(f));
        self
    }
    pub fn on_user_abort(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks.on_user_abort = Some(self.build_slot(f));
        self
    }
    pub fn on_gui_init(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks.on_gui_init = Some(self.build_slot(f));
        self
    }
    pub fn on_gui_end(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks.on_gui_end = Some(self.build_slot(f));
        self
    }
    pub fn on_mouse_over_section(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks.on_mouse_over_section = Some(self.build_slot(f));
        self
    }
    pub fn on_verify_inst_dir(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks.on_verify_inst_dir = Some(self.build_slot(f));
        self
    }
    pub fn on_sel_change(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks.on_sel_change = Some(self.build_slot(f));
        self
    }
    pub fn on_reboot_failed(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        self.callbacks.on_reboot_failed = Some(self.build_slot(f));
        self
    }
}

/// Fluent builder for [`FileGlobSpec`].
#[derive(Debug, Clone)]
pub struct FileGlobBuilder {
    glob: FileGlobSpec,
}

impl FileGlobBuilder {
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            glob: FileGlobSpec {
                base_dir: base_dir.into(),
                include: Vec::new(),
                exclude: Vec::new(),
                dest_dir: "$INSTDIR".to_string(),
                preserve_structure: true,
                fail_if_empty: true,
                overwrite: OverwriteModeSpec::On,
                reserve: false,
                no_compress: false,
            },
        }
    }

    pub fn include(mut self, patterns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.glob.include.extend(patterns.into_iter().map(Into::into));
        self
    }

    pub fn exclude(mut self, patterns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.glob.exclude.extend(patterns.into_iter().map(Into::into));
        self
    }

    pub fn dest_dir(mut self, dir: impl Into<String>) -> Self {
        self.glob.dest_dir = dir.into();
        self
    }

    pub fn preserve_structure(mut self, preserve: bool) -> Self {
        self.glob.preserve_structure = preserve;
        self
    }

    pub fn fail_if_empty(mut self, fail: bool) -> Self {
        self.glob.fail_if_empty = fail;
        self
    }

    pub fn overwrite(mut self, mode: OverwriteModeSpec) -> Self {
        self.glob.overwrite = mode;
        self
    }

    pub fn reserve(mut self, reserve: bool) -> Self {
        self.glob.reserve = reserve;
        self
    }

    pub fn no_compress(mut self, no_compress: bool) -> Self {
        self.glob.no_compress = no_compress;
        self
    }

    pub fn build(self) -> FileGlobSpec {
        self.glob
    }
}

/// Fluent builder for [`ShortcutSpec`].
#[derive(Debug, Clone)]
pub struct ShortcutBuilder {
    shortcut: ShortcutSpec,
}

impl ShortcutBuilder {
    pub fn new(link: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            shortcut: ShortcutSpec {
                link: link.into(),
                target: target.into(),
                parameters: None,
                icon_file: None,
                icon_index: 0,
                show_cmd: None,
                hotkey: 0,
                description: None,
                no_working_dir: false,
                remove_on_uninstall: true,
            },
        }
    }

    pub fn parameters(mut self, params: impl Into<String>) -> Self {
        self.shortcut.parameters = Some(params.into());
        self
    }

    pub fn icon(mut self, file: impl Into<String>, index: u16) -> Self {
        self.shortcut.icon_file = Some(file.into());
        self.shortcut.icon_index = index;
        self
    }

    pub fn description(mut self, desc: impl Into<String>) -> Self {
        self.shortcut.description = Some(desc.into());
        self
    }

    pub fn no_working_dir(mut self, v: bool) -> Self {
        self.shortcut.no_working_dir = v;
        self
    }

    pub fn remove_on_uninstall(mut self, v: bool) -> Self {
        self.shortcut.remove_on_uninstall = v;
        self
    }

    pub fn build(self) -> ShortcutSpec {
        self.shortcut
    }
}

// ============================================================================
// `UiBuilder`, `FinishPageBuilder`, `PeBuilder`, `UpgradeBuilder`, `ArpBuilder`, `UninstallBuilder`
// ============================================================================

/// Fluent builder for [`UiSpec`].
#[derive(Debug, Clone, Default)]
pub struct UiBuilder {
    ui: UiSpec,
}

impl UiBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn theme(mut self, theme: UiTheme) -> Self {
        self.ui.theme = theme;
        self
    }

    pub fn mui2(self) -> Self {
        self.theme(UiTheme::Mui2)
    }

    pub fn classic(self) -> Self {
        self.theme(UiTheme::Classic)
    }

    pub fn silent(self) -> Self {
        self.theme(UiTheme::Silent)
    }

    pub fn color_scheme(mut self, scheme: UiColorSchemeSpec) -> Self {
        self.ui.color_scheme = scheme;
        self
    }

    pub fn backdrop(mut self, backdrop: UiBackdropSpec) -> Self {
        self.ui.backdrop = backdrop;
        self
    }

    pub fn corner_preference(mut self, corner: UiCornerPreferenceSpec) -> Self {
        self.ui.corner_preference = corner;
        self
    }

    pub fn accent_color(mut self, rgb: u32) -> Self {
        self.ui.accent_color = Some(rgb);
        self
    }

    pub fn bg_color(mut self, rgb: u32) -> Self {
        self.ui.bg_color = Some(rgb);
        self
    }

    pub fn text_color(mut self, rgb: u32) -> Self {
        self.ui.text_color = Some(rgb);
        self
    }

    pub fn window_size(mut self, width: i16, height: i16) -> Self {
        self.ui.window_size = Some(UiWindowSizeSpec { width, height });
        self
    }

    pub fn resizable(mut self, enabled: bool) -> Self {
        self.ui.resizable = enabled;
        self
    }

    pub fn caption(mut self, caption: impl Into<String>) -> Self {
        self.ui.caption = Some(caption.into());
        self
    }

    pub fn header_bitmap(mut self, path: impl Into<PathBuf>, right: bool) -> Self {
        self.ui.header_bitmap = Some(path.into());
        self.ui.header_bitmap_right = right;
        self
    }

    pub fn welcome_bitmap(mut self, path: impl Into<PathBuf>) -> Self {
        self.ui.welcome_bitmap = Some(path.into());
        self
    }

    pub fn welcome(mut self, title: impl Into<String>, text: impl Into<String>) -> Self {
        self.ui.welcome = Some(WelcomePageSpec {
            title: Some(title.into()),
            text: Some(text.into()),
            next_button_text: None,
        });
        self
    }

    pub fn license_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.ui.license = Some(LicensePageSpec {
            file: Some(path.into()),
            ..LicensePageSpec::default()
        });
        self
    }

    pub fn license_text(mut self, text: impl Into<String>) -> Self {
        self.ui.license = Some(LicensePageSpec {
            text: Some(text.into()),
            ..LicensePageSpec::default()
        });
        self
    }

    pub fn start_menu(mut self, default_folder: impl Into<String>) -> Self {
        self.ui.start_menu = Some(StartMenuSpec {
            default_folder: Some(default_folder.into()),
            ..StartMenuSpec::default()
        });
        self
    }

    pub fn finish(mut self, configure: impl FnOnce(FinishPageBuilder) -> FinishPageBuilder) -> Self {
        let b = configure(FinishPageBuilder::default());
        self.ui.finish = Some(b.finish);
        self
    }

    pub fn build(self) -> UiSpec {
        self.ui
    }
}

/// Fluent builder for [`FinishPageSpec`].
#[derive(Debug, Clone, Default)]
pub struct FinishPageBuilder {
    finish: FinishPageSpec,
}

impl FinishPageBuilder {
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.finish.title = Some(title.into());
        self
    }

    pub fn text(mut self, text: impl Into<String>) -> Self {
        self.finish.text = Some(text.into());
        self
    }

    pub fn run(mut self, path: impl Into<String>, params: Option<&str>, checked: bool) -> Self {
        self.finish.run = Some(path.into());
        self.finish.run_parameters = params.map(str::to_string);
        self.finish.run_checked = checked;
        self
    }

    pub fn run_text(mut self, text: impl Into<String>) -> Self {
        self.finish.run_text = Some(text.into());
        self
    }

    pub fn show_readme(mut self, path: impl Into<String>, checked: bool) -> Self {
        self.finish.show_readme = Some(path.into());
        self.finish.show_readme_checked = checked;
        self
    }

    pub fn link(mut self, text: impl Into<String>, url: impl Into<String>) -> Self {
        self.finish.link_text = Some(text.into());
        self.finish.link_location = Some(url.into());
        self
    }

    pub fn reboot_support(mut self, enabled: bool) -> Self {
        self.finish.reboot_support = enabled;
        self
    }

    pub fn build(self) -> FinishPageSpec {
        self.finish
    }
}

/// Fluent builder for [`PeSpec`].
#[derive(Debug, Clone, Default)]
pub struct PeBuilder {
    pe: PeSpec,
}

impl PeBuilder {
    pub fn execution_level(mut self, level: ExecutionLevelSpec) -> Self {
        self.pe.request_execution_level = level;
        self
    }

    pub fn dpi_aware(mut self, mode: DpiAwareSpec) -> Self {
        self.pe.dpi_aware = mode;
        self
    }

    pub fn dpi_awareness(mut self, value: impl Into<String>) -> Self {
        self.pe.dpi_awareness = Some(value.into());
        self
    }

    pub fn long_path_aware(mut self, mode: LongPathAwareSpec) -> Self {
        self.pe.long_path_aware = mode;
        self
    }

    pub fn crc_check(mut self, mode: CrcCheckSpec) -> Self {
        self.pe.crc_check = mode;
        self
    }

    pub fn allow_skip_files(mut self, allow: bool) -> Self {
        self.pe.allow_skip_files = allow;
        self
    }

    pub fn icon(mut self, path: impl Into<PathBuf>) -> Self {
        self.pe.icon = Some(path.into());
        self
    }

    pub fn uninstall_icon(mut self, path: impl Into<PathBuf>) -> Self {
        self.pe.uninstall_icon = Some(path.into());
        self
    }

    pub fn branding_text(mut self, text: impl Into<String>) -> Self {
        self.pe.branding.get_or_insert_with(SpecBranding::default).text = Some(text.into());
        self
    }

    pub fn version_info(mut self, info: SpecVersionInfo) -> Self {
        self.pe.version_info = Some(info);
        self
    }

    pub fn segment_heap(mut self, enabled: bool) -> Self {
        self.pe.segment_heap = enabled;
        self
    }

    pub fn build(self) -> PeSpec {
        self.pe
    }
}

/// Fluent builder for [`UpgradeSpec`].
#[derive(Debug, Clone, Default)]
pub struct UpgradeBuilder {
    upgrade: UpgradeSpec,
}

impl UpgradeBuilder {
    pub fn mode(mut self, mode: UpgradeModeSpec) -> Self {
        self.upgrade.mode = mode;
        self
    }

    pub fn on_failure(mut self, policy: UpgradeFailurePolicySpec) -> Self {
        self.upgrade.on_failure = policy;
        self
    }

    pub fn verify_publisher(mut self, enabled: bool) -> Self {
        self.upgrade.verify_publisher = enabled;
        self
    }

    pub fn authorized_key(mut self, spki_sha256: impl Into<String>) -> Self {
        self.upgrade.authorized_keys.push(spki_sha256.into());
        self
    }

    pub fn allow_downgrade(mut self, allow: bool) -> Self {
        self.upgrade.allow_downgrade = allow;
        self
    }

    pub fn min_upgrade_version(mut self, version: impl Into<String>) -> Self {
        self.upgrade.min_upgrade_version = Some(version.into());
        self
    }

    pub fn legacy_migration(mut self, policy: LegacyMigrationPolicySpec) -> Self {
        self.upgrade.legacy_migration = policy;
        self
    }

    pub fn verify_target(mut self, rel_path: impl Into<String>) -> Self {
        self.upgrade.verify_target = Some(rel_path.into());
        self
    }

    pub fn close_process(mut self, image_name: impl Into<String>) -> Self {
        self.upgrade.close_processes.push(image_name.into());
        self
    }

    pub fn registry_key(mut self, root: RegRootSpec, subkey: impl Into<String>) -> Self {
        self.upgrade.registry_root = Some(root);
        self.upgrade.registry_key = Some(subkey.into());
        self
    }

    pub fn process_close_timeout_ms(mut self, ms: u32) -> Self {
        self.upgrade.process_close_timeout_ms = Some(ms);
        self
    }

    pub fn build(self) -> UpgradeSpec {
        self.upgrade
    }
}

/// Fluent builder for [`ArpSpec`].
#[derive(Debug, Clone, Default)]
pub struct ArpBuilder {
    arp: ArpSpec,
}

impl ArpBuilder {
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.arp.enabled = enabled;
        self
    }

    pub fn registry_root(mut self, root: RegRootSpec) -> Self {
        self.arp.registry_root = Some(root);
        self
    }

    pub fn registry_key(mut self, key: impl Into<String>) -> Self {
        self.arp.registry_key = Some(key.into());
        self
    }

    pub fn display_name(mut self, name: impl Into<String>) -> Self {
        self.arp.display_name = Some(name.into());
        self
    }

    pub fn display_version(mut self, version: impl Into<String>) -> Self {
        self.arp.display_version = Some(version.into());
        self
    }

    pub fn publisher(mut self, publisher: impl Into<String>) -> Self {
        self.arp.publisher = Some(publisher.into());
        self
    }

    pub fn display_icon(mut self, icon: impl Into<String>) -> Self {
        self.arp.display_icon = Some(icon.into());
        self
    }

    pub fn url_info_about(mut self, url: impl Into<String>) -> Self {
        self.arp.url_info_about = Some(url.into());
        self
    }

    pub fn help_link(mut self, url: impl Into<String>) -> Self {
        self.arp.help_link = Some(url.into());
        self
    }

    pub fn comments(mut self, text: impl Into<String>) -> Self {
        self.arp.comments = Some(text.into());
        self
    }

    pub fn no_modify(mut self, v: bool) -> Self {
        self.arp.no_modify = v;
        self
    }

    pub fn no_repair(mut self, v: bool) -> Self {
        self.arp.no_repair = v;
        self
    }

    pub fn build(self) -> ArpSpec {
        self.arp
    }
}

/// Fluent builder for [`UninstallSpec`].
#[derive(Debug, Clone, Default)]
pub struct UninstallBuilder {
    uninstall: UninstallSpec,
    synth_fns: Vec<SpecFunction>,
    next_synth_id: usize,
}

impl UninstallBuilder {
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.uninstall.enabled = enabled;
        self
    }

    pub fn auto_uninstall(mut self, enabled: bool) -> Self {
        self.uninstall.auto_uninstall = enabled;
        self
    }

    pub fn filename(mut self, filename: impl Into<String>) -> Self {
        self.uninstall.filename = filename.into();
        self
    }

    pub fn payload(mut self, mode: UninstallerPayloadMode) -> Self {
        self.uninstall.payload = mode;
        self
    }

    pub fn delete_install_dir(mut self, delete: bool) -> Self {
        self.uninstall.delete_install_dir = delete;
        self
    }

    pub fn run(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, synth_fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.synth_fns.extend(synth_fns);
        self.uninstall.steps.extend(stmts);
        self
    }

    pub fn build_bundle(self) -> BuiltUninstall {
        BuiltUninstall {
            uninstall: self.uninstall,
            synth_fns: self.synth_fns,
        }
    }

    pub fn into_parts(self) -> (UninstallSpec, Vec<SpecFunction>) {
        (self.uninstall, self.synth_fns)
    }

    pub fn try_build(self) -> Result<UninstallSpec, SpecError> {
        if !self.synth_fns.is_empty() {
            return Err(SpecError::Lower(format!(
                "UninstallBuilder::try_build cannot drop {} synthesized function(s); use build_bundle() + Installer::add_uninstall() or into_parts()",
                self.synth_fns.len()
            )));
        }
        Ok(self.uninstall)
    }

    pub fn build(self) -> UninstallSpec {
        self.uninstall
    }
}

// ============================================================================
// Declarative MUI2 / Direct2D Screen, Layout, and Control Builders
// ============================================================================

/// Fluent builder for a declarative [`SpecPage`] (`NativeCustom` by default).
#[derive(Debug, Clone)]
pub struct ScreenBuilder {
    page: SpecPage,
    synth_fns: Vec<SpecFunction>,
    next_synth_id: usize,
}

impl ScreenBuilder {
    pub fn new() -> Self {
        Self::new_with_id(0)
    }

    pub(crate) fn new_with_id(start_id: usize) -> Self {
        Self {
            page: SpecPage::new(PageKindSpec::NativeCustom),
            synth_fns: Vec::new(),
            next_synth_id: start_id,
        }
    }

    pub fn kind(mut self, kind: PageKindSpec) -> Self {
        self.page.kind = kind;
        self
    }

    pub fn caption(mut self, caption: impl Into<String>) -> Self {
        self.page.caption = Some(caption.into());
        self
    }

    pub fn header(mut self, title: impl Into<String>, subtitle: impl Into<String>) -> Self {
        self.page.header_title = Some(title.into());
        self.page.header_subtitle = Some(subtitle.into());
        self
    }

    pub fn full_window(mut self, full: bool) -> Self {
        self.page.full_window = full;
        self
    }

    pub fn back_text(mut self, text: impl Into<String>) -> Self {
        self.page.back_text = Some(text.into());
        self
    }

    pub fn next_text(mut self, text: impl Into<String>) -> Self {
        self.page.next_text = Some(text.into());
        self
    }

    pub fn cancel_text(mut self, text: impl Into<String>) -> Self {
        self.page.cancel_text = Some(text.into());
        self
    }

    pub fn on_create(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        self.page.on_create.extend(stmts);
        self
    }

    pub fn on_leave(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        self.page.on_leave.extend(stmts);
        self
    }

    pub fn on_show(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        let name = format!("__rs_page_show_{}", self.next_synth_id);
        self.next_synth_id += 1;
        self.synth_fns.push(SpecFunction {
            name: name.clone(),
            params: Vec::new(),
            body: stmts,
        });
        self.page.show_func = Some(name);
        self
    }

    /// Append inline statements directly to [`SpecPage::on_show`] without synthesizing a named function.
    pub fn on_show_inline(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        self.page.on_show.extend(stmts);
        self
    }

    pub fn control(
        mut self,
        id: impl Into<String>,
        kind: CustomControlKindSpec,
        configure: impl FnOnce(ControlBuilder) -> ControlBuilder,
    ) -> Self {
        let cb = configure(ControlBuilder::new_with_id(id, kind, self.next_synth_id));
        let (ctrl, fns, next_id) = cb.finish();
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        self.page.controls.push(ctrl);
        self
    }

    /// Append a pre-built [`BuiltControl`] (preserving its synthesized `on_click`/`on_change` handlers).
    pub fn add_control(mut self, built: BuiltControl) -> Self {
        self.synth_fns.extend(built.synth_fns);
        self.page.controls.push(built.control);
        self
    }

    /// Set the root layout container with an explicit [`LayoutNodeKindSpec`] (no implicit outer `Column`).
    pub fn layout_kind(
        mut self,
        kind: LayoutNodeKindSpec,
        configure: impl FnOnce(LayoutBuilder) -> LayoutBuilder,
    ) -> Self {
        let lb = configure(LayoutBuilder::new_with_id(kind, self.next_synth_id));
        let (node, fns, next_id) = lb.finish();
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        self.page.layout = Some(node);
        self
    }

    /// Set a `Column` root layout container directly (shorthand for `layout_kind(Column, ...)`).
    pub fn column(self, configure: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        self.layout_kind(LayoutNodeKindSpec::Column, configure)
    }

    /// Set a `Row` root layout container directly.
    pub fn row(self, configure: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        self.layout_kind(LayoutNodeKindSpec::Row, configure)
    }

    /// Set a `Grid` root layout container directly.
    pub fn grid(self, columns: u8, configure: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        self.layout_kind(LayoutNodeKindSpec::Grid, |b| configure(b.columns(columns)))
    }

    /// Set a `Card` root layout container directly.
    pub fn card(self, configure: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        self.layout_kind(LayoutNodeKindSpec::Card, configure)
    }

    /// Set a `Stack` root layout container directly.
    pub fn stack(self, configure: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        self.layout_kind(LayoutNodeKindSpec::Stack, configure)
    }

    /// Configure the root layout container (defaults to `Column`, and automatically unwraps
    /// a redundant anonymous default outer `Column` when the closure only adds a single child container
    /// such as `.layout(|l| l.column(...))`).
    pub fn layout(mut self, configure: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        let lb = configure(LayoutBuilder::new_with_id(
            LayoutNodeKindSpec::Column,
            self.next_synth_id,
        ));
        let (mut node, fns, next_id) = lb.finish();
        // Prevent silent double-nested root `Column { children: [Column { ... }] }` trap
        if let SpecLayoutNode::Container(ref c) = node {
            let is_default_wrapper = c.node_type == LayoutNodeKindSpec::Column
                && c.id.is_none()
                && c.gap == 0
                && c.padding.is_none()
                && c.margin.is_none()
                && c.align == LayoutAlignSpec::Stretch
                && c.justify == LayoutJustifySpec::Start
                && c.columns == 0
                && c.flex == 0
                && c.width == 0
                && c.height == 0
                && c.min_width == 0
                && c.min_height == 0
                && c.bg_color.is_none()
                && c.border_color.is_none()
                && c.border_radius == 0
                && c.gradient_to.is_none()
                && c.children.len() == 1
                && matches!(c.children[0], SpecLayoutNode::Container(_));
            if is_default_wrapper {
                if let SpecLayoutNode::Container(mut outer) = node {
                    node = outer.children.remove(0);
                }
            }
        }
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        self.page.layout = Some(node);
        self
    }

    pub(crate) fn finish(self) -> (SpecPage, Vec<SpecFunction>, usize) {
        (self.page, self.synth_fns, self.next_synth_id)
    }
}

impl Default for ScreenBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Fluent builder for declarative Flex/Row/Column/Grid/Stack/Card/Spacer auto-layout trees.
#[derive(Debug, Clone)]
pub struct LayoutBuilder {
    container: SpecLayoutContainer,
    synth_fns: Vec<SpecFunction>,
    next_synth_id: usize,
}

impl LayoutBuilder {
    pub fn new(kind: LayoutNodeKindSpec) -> Self {
        Self::new_with_id(kind, 0)
    }

    pub(crate) fn new_with_id(kind: LayoutNodeKindSpec, start_id: usize) -> Self {
        Self {
            container: SpecLayoutContainer {
                node_type: kind,
                id: None,
                gap: 0,
                padding: None,
                margin: None,
                align: LayoutAlignSpec::Stretch,
                justify: LayoutJustifySpec::Start,
                columns: 0,
                flex: 0,
                width: 0,
                height: 0,
                min_width: 0,
                min_height: 0,
                max_width: 0,
                max_height: 0,
                col_span: 0,
                bg_color: None,
                border_color: None,
                border_radius: 0,
                gradient_to: None,
                gradient_angle: 0,
                children: Vec::new(),
            },
            synth_fns: Vec::new(),
            next_synth_id: start_id,
        }
    }

    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.container.id = Some(id.into());
        self
    }

    pub fn gap(mut self, gap: i16) -> Self {
        self.container.gap = gap;
        self
    }

    pub fn padding(mut self, all: i16) -> Self {
        self.container.padding = Some(SpecEdges::All(all));
        self
    }

    pub fn padding_edges(mut self, edges: SpecEdges) -> Self {
        self.container.padding = Some(edges);
        self
    }

    pub fn margin(mut self, all: i16) -> Self {
        self.container.margin = Some(SpecEdges::All(all));
        self
    }

    pub fn margin_edges(mut self, edges: SpecEdges) -> Self {
        self.container.margin = Some(edges);
        self
    }

    pub fn min_size(mut self, min_width: i16, min_height: i16) -> Self {
        self.container.min_width = min_width;
        self.container.min_height = min_height;
        self
    }

    pub fn gradient(mut self, from_rgb: u32, to_rgb: u32, angle: u16) -> Self {
        self.container.bg_color = Some(from_rgb);
        self.container.gradient_to = Some(to_rgb);
        self.container.gradient_angle = angle;
        self
    }

    pub fn align(mut self, align: LayoutAlignSpec) -> Self {
        self.container.align = align;
        self
    }

    pub fn justify(mut self, justify: LayoutJustifySpec) -> Self {
        self.container.justify = justify;
        self
    }

    pub fn columns(mut self, cols: u8) -> Self {
        self.container.columns = cols;
        self
    }

    pub fn flex(mut self, flex: u16) -> Self {
        self.container.flex = flex;
        self
    }

    pub fn size(mut self, width: i16, height: i16) -> Self {
        self.container.width = width;
        self.container.height = height;
        self
    }

    pub fn bg_color(mut self, rgb: u32) -> Self {
        self.container.bg_color = Some(rgb);
        self
    }

    pub fn border_color(mut self, rgb: u32) -> Self {
        self.container.border_color = Some(rgb);
        self
    }

    pub fn border_radius(mut self, r: u16) -> Self {
        self.container.border_radius = r;
        self
    }

    pub fn column(self, f: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        self.child_container(LayoutNodeKindSpec::Column, f)
    }

    pub fn row(self, f: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        self.child_container(LayoutNodeKindSpec::Row, f)
    }

    pub fn grid(self, columns: u8, f: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        self.child_container(LayoutNodeKindSpec::Grid, |b| f(b.columns(columns)))
    }

    pub fn card(self, f: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        self.child_container(LayoutNodeKindSpec::Card, f)
    }

    pub fn stack(self, f: impl FnOnce(LayoutBuilder) -> LayoutBuilder) -> Self {
        self.child_container(LayoutNodeKindSpec::Stack, f)
    }

    pub fn spacer(mut self, flex: u16) -> Self {
        let mut child = LayoutBuilder::new_with_id(LayoutNodeKindSpec::Spacer, self.next_synth_id);
        child.container.flex = flex;
        self.container
            .children
            .push(SpecLayoutNode::Container(child.container));
        self
    }

    pub fn child_container(
        mut self,
        kind: LayoutNodeKindSpec,
        f: impl FnOnce(LayoutBuilder) -> LayoutBuilder,
    ) -> Self {
        let child = f(LayoutBuilder::new_with_id(kind, self.next_synth_id));
        let (node, fns, next_id) = child.finish();
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        self.container.children.push(node);
        self
    }

    pub fn control(
        mut self,
        id: impl Into<String>,
        kind: CustomControlKindSpec,
        f: impl FnOnce(ControlBuilder) -> ControlBuilder,
    ) -> Self {
        let cb = f(ControlBuilder::new_with_id(id, kind, self.next_synth_id));
        let (ctrl, fns, next_id) = cb.finish();
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        self.container
            .children
            .push(SpecLayoutNode::Control(Box::new(ctrl)));
        self
    }

    /// Append a pre-built [`BuiltControl`] inside this layout container (preserving synthesized handlers).
    pub fn add_control(mut self, built: BuiltControl) -> Self {
        self.synth_fns.extend(built.synth_fns);
        self.container
            .children
            .push(SpecLayoutNode::Control(Box::new(built.control)));
        self
    }

    pub fn label(self, id: impl Into<String>, text: impl Into<String>) -> Self {
        self.control(id, CustomControlKindSpec::Label, |c| c.text(text))
    }

    pub fn checkbox(
        self,
        id: impl Into<String>,
        text: impl Into<String>,
        checked: bool,
    ) -> Self {
        self.control(id, CustomControlKindSpec::Checkbox, |c| {
            c.text(text).checked(checked)
        })
    }

    pub fn button(
        self,
        id: impl Into<String>,
        text: impl Into<String>,
        on_click: impl FnOnce(&mut ScriptBuilder),
    ) -> Self {
        self.control(id, CustomControlKindSpec::Button, |c| {
            c.text(text).on_click(on_click)
        })
    }

    pub fn canvas(self, id: impl Into<String>, height: i16) -> Self {
        self.control(id, CustomControlKindSpec::Canvas, |c| c.size(0, height))
    }

    pub(crate) fn finish(self) -> (SpecLayoutNode, Vec<SpecFunction>, usize) {
        (
            SpecLayoutNode::Container(self.container),
            self.synth_fns,
            self.next_synth_id,
        )
    }
}

/// Fluent builder for an individual [`SpecCustomControl`].
#[derive(Debug, Clone)]
pub struct ControlBuilder {
    ctrl: SpecCustomControl,
    synth_fns: Vec<SpecFunction>,
    next_synth_id: usize,
}

impl ControlBuilder {
    pub fn new(id: impl Into<String>, kind: CustomControlKindSpec) -> Self {
        Self::new_with_id(id, kind, 0)
    }

    pub(crate) fn new_with_id(
        id: impl Into<String>,
        kind: CustomControlKindSpec,
        start_id: usize,
    ) -> Self {
        Self {
            ctrl: SpecCustomControl {
                id: id.into(),
                kind,
                ..SpecCustomControl::default()
            },
            synth_fns: Vec::new(),
            next_synth_id: start_id,
        }
    }

    pub fn text(mut self, text: impl Into<String>) -> Self {
        self.ctrl.text = text.into();
        self
    }

    pub fn bounds(mut self, x: i16, y: i16, width: i16, height: i16) -> Self {
        self.ctrl.x = x;
        self.ctrl.y = y;
        self.ctrl.width = width;
        self.ctrl.height = height;
        self
    }

    pub fn size(mut self, width: i16, height: i16) -> Self {
        self.ctrl.width = width;
        self.ctrl.height = height;
        self
    }

    pub fn bind_var(mut self, var: impl Into<String>) -> Self {
        self.ctrl.bind_var = Some(var.into());
        self
    }

    pub fn options(mut self, opts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.ctrl.options = opts.into_iter().map(Into::into).collect();
        self
    }

    pub fn checked(mut self, checked: bool) -> Self {
        self.ctrl.checked = checked;
        self
    }

    pub fn placeholder(mut self, text: impl Into<String>) -> Self {
        self.ctrl.placeholder = Some(text.into());
        self
    }

    pub fn tooltip(mut self, text: impl Into<String>) -> Self {
        self.ctrl.tooltip = Some(text.into());
        self
    }

    pub fn font(mut self, name: impl Into<String>, size: u16, bold: bool) -> Self {
        self.ctrl.font_name = Some(name.into());
        self.ctrl.font_size = size;
        self.ctrl.bold = bold;
        self
    }

    pub fn colors(mut self, fg_rgb: Option<u32>, bg_rgb: Option<u32>) -> Self {
        self.ctrl.color = fg_rgb;
        self.ctrl.bg_color = bg_rgb;
        self
    }

    pub fn border_radius(mut self, r: u16) -> Self {
        self.ctrl.border_radius = r;
        self
    }

    pub fn bg_transparent(mut self, transparent: bool) -> Self {
        self.ctrl.bg_transparent = transparent;
        self
    }

    pub fn border_color(mut self, rgb: u32) -> Self {
        self.ctrl.border_color = Some(rgb);
        self
    }

    pub fn gradient(mut self, from_rgb: u32, to_rgb: u32, angle: u16) -> Self {
        self.ctrl.bg_color = Some(from_rgb);
        self.ctrl.gradient_to = Some(to_rgb);
        self.ctrl.gradient_angle = angle;
        self
    }

    pub fn margin(mut self, edges: SpecEdges) -> Self {
        self.ctrl.margin = Some(edges);
        self
    }

    pub fn min_size(mut self, min_width: i16, min_height: i16) -> Self {
        self.ctrl.min_width = min_width;
        self.ctrl.min_height = min_height;
        self
    }

    pub fn flags(mut self, flags: u32) -> Self {
        self.ctrl.flags = flags;
        self
    }

    pub fn src(mut self, path: impl Into<PathBuf>, fit: ImageFitSpec) -> Self {
        self.ctrl.src = Some(path.into());
        self.ctrl.fit = fit;
        self
    }

    pub fn progress(mut self, value: i32, min: i32, max: i32, marquee: bool) -> Self {
        self.ctrl.value = value;
        self.ctrl.min = min;
        self.ctrl.max = max;
        self.ctrl.marquee = marquee;
        self
    }

    pub fn flex(mut self, flex: u16) -> Self {
        self.ctrl.flex = flex;
        self
    }

    pub fn disabled(mut self, disabled: bool) -> Self {
        self.ctrl.disabled = disabled;
        self
    }

    pub fn hidden(mut self, hidden: bool) -> Self {
        self.ctrl.hidden = hidden;
        self
    }

    pub fn on_click(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        let name = format!("__rs_ctrl_click_{}", self.next_synth_id);
        self.next_synth_id += 1;
        self.synth_fns.push(SpecFunction {
            name: name.clone(),
            params: Vec::new(),
            body: stmts,
        });
        self.ctrl.on_click = Some(name);
        self
    }

    pub fn on_change(mut self, f: impl FnOnce(&mut ScriptBuilder)) -> Self {
        let (stmts, fns, next_id) = ScriptBuilder::build_with_id(self.next_synth_id, f);
        self.next_synth_id = next_id;
        self.synth_fns.extend(fns);
        let name = format!("__rs_ctrl_change_{}", self.next_synth_id);
        self.next_synth_id += 1;
        self.synth_fns.push(SpecFunction {
            name: name.clone(),
            params: Vec::new(),
            body: stmts,
        });
        self.ctrl.on_change = Some(name);
        self
    }

    pub fn build_bundle(self) -> BuiltControl {
        BuiltControl {
            control: self.ctrl,
            synth_fns: self.synth_fns,
        }
    }

    pub fn into_parts(self) -> (SpecCustomControl, Vec<SpecFunction>) {
        (self.ctrl, self.synth_fns)
    }

    pub fn try_build(self) -> Result<SpecCustomControl, SpecError> {
        if !self.synth_fns.is_empty() {
            return Err(SpecError::Lower(format!(
                "ControlBuilder::try_build cannot drop {} synthesized function(s); use build_bundle() + add_control() or into_parts()",
                self.synth_fns.len()
            )));
        }
        Ok(self.ctrl)
    }

    pub fn build(self) -> SpecCustomControl {
        self.ctrl
    }

    pub(crate) fn finish(self) -> (SpecCustomControl, Vec<SpecFunction>, usize) {
        (self.ctrl, self.synth_fns, self.next_synth_id)
    }
}
