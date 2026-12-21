"""High-level fluent and context-manager RSIS `Installer` and `Section` builders."""

from __future__ import annotations

from enum import Enum
import json
import os
from typing import Any, Mapping, Sequence, Union

from . import cli
from .enums import (
    Arch,
    Backdrop,
    ColorScheme,
    CompressMode,
    CompressionCodec,
    CornerPreference,
    CrcCheck,
    DpiAware,
    EnvScope,
    ExecutionLevel,
    LegacyMigrationPolicy,
    LongPathAware,
    OverwriteMode,
    PageKind,
    RegRoot,
    RegValueKind,
    ShowDetails,
    ShowWindowCmd,
    SilentInstall,
    SilentUninstall,
    UiTheme,
    UninstallerPayloadMode,
    UpgradeFailurePolicy,
    UpgradeMode,
)
from .expr import is_script_block
from .script import CallbackLike, FunctionRegistry, ScriptBuilder
from .ui import Page, build_ui_config

RunSlot = Union[CallbackLike, None]


def _enum_val(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


def _drop_none(data: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}


class _PayloadMixin:
    """Shared asset, registry, INI, shortcut, env-var, and `run()` methods for `Installer`/`Section`."""

    _registry: FunctionRegistry
    _files: list[dict[str, Any]]
    _files_glob: list[dict[str, Any]]
    _dirs: list[str]
    _reg_entries: list[dict[str, Any]]
    _ini_entries: list[dict[str, Any]]
    _shortcuts: list[dict[str, Any]]
    _env_vars: list[dict[str, Any]]
    _steps: list[dict[str, Any]]
    _run_script: dict[str, Any] | None

    def file(
        self,
        source: str | os.PathLike[str],
        dest: str = "$INSTDIR",
        *,
        overwrite: OverwriteMode | str = OverwriteMode.ON,
        reserve: bool = False,
        no_compress: bool = False,
        compress_level: int | None = None,
        attributes: int | None = None,
    ) -> Any:
        entry = _drop_none(
            {
                "source": os.fspath(source),
                "dest": dest,
                "overwrite": _enum_val(overwrite),
                "reserve": bool(reserve),
                "noCompress": bool(no_compress),
                "compressLevel": compress_level,
                "attributes": attributes,
            }
        )
        self._files.append(entry)
        return self

    def inline_file(
        self,
        content: str | bytes | bytearray,
        dest: str,
        *,
        overwrite: OverwriteMode | str = OverwriteMode.ON,
        reserve: bool = False,
        no_compress: bool = False,
        compress_level: int | None = None,
        attributes: int | None = None,
    ) -> Any:
        entry: dict[str, Any] = _drop_none(
            {
                "dest": dest,
                "overwrite": _enum_val(overwrite),
                "reserve": bool(reserve),
                "noCompress": bool(no_compress),
                "compressLevel": compress_level,
                "attributes": attributes,
            }
        )
        if isinstance(content, (bytes, bytearray)):
            entry["inlineBytes"] = list(content)
        elif isinstance(content, str):
            entry["inlineText"] = content
        else:
            raise TypeError(f"inline_file content must be str or bytes, got {type(content).__name__}")
        self._files.append(entry)
        return self

    def files_glob(
        self,
        base_dir: str | os.PathLike[str],
        include: Sequence[str] | str,
        *,
        exclude: Sequence[str] | str = (),
        dest_dir: str = "$INSTDIR",
        preserve_structure: bool = True,
        fail_if_empty: bool = True,
        overwrite: OverwriteMode | str = OverwriteMode.ON,
        reserve: bool = False,
        no_compress: bool = False,
    ) -> Any:
        inc = [include] if isinstance(include, str) else list(include)
        exc = [exclude] if isinstance(exclude, str) else list(exclude)
        self._files_glob.append(
            {
                "baseDir": os.fspath(base_dir),
                "include": inc,
                "exclude": exc,
                "destDir": dest_dir,
                "preserveStructure": bool(preserve_structure),
                "failIfEmpty": bool(fail_if_empty),
                "overwrite": _enum_val(overwrite),
                "reserve": bool(reserve),
                "noCompress": bool(no_compress),
            }
        )
        return self

    def dir(self, path: str) -> Any:
        self._dirs.append(path)
        return self

    def dirs(self, *paths: str) -> Any:
        self._dirs.extend(paths)
        return self

    def registry(
        self,
        root: RegRoot | str,
        subkey: str,
        name: str,
        value: str | int,
        *,
        kind: RegValueKind | str = RegValueKind.SZ,
        remove_on_uninstall: bool = True,
    ) -> Any:
        self._reg_entries.append(
            {
                "root": _enum_val(root),
                "subkey": subkey,
                "name": name,
                "kind": _enum_val(kind),
                "value": str(value),
                "removeOnUninstall": bool(remove_on_uninstall),
            }
        )
        return self

    def ini(
        self,
        file: str,
        section: str,
        key: str,
        value: str,
        *,
        remove_on_uninstall: bool = True,
    ) -> Any:
        self._ini_entries.append(
            {
                "file": file,
                "section": section,
                "key": key,
                "value": value,
                "removeOnUninstall": bool(remove_on_uninstall),
            }
        )
        return self

    def shortcut(
        self,
        link: str,
        target: str,
        *,
        parameters: str | None = None,
        icon_file: str | None = None,
        icon_index: int = 0,
        show_cmd: ShowWindowCmd | str | None = None,
        hotkey: int = 0,
        description: str | None = None,
        no_working_dir: bool = False,
        remove_on_uninstall: bool = True,
    ) -> Any:
        self._shortcuts.append(
            _drop_none(
                {
                    "link": link,
                    "target": target,
                    "parameters": parameters,
                    "iconFile": icon_file,
                    "iconIndex": int(icon_index),
                    "showCmd": _enum_val(show_cmd) if show_cmd is not None else None,
                    "hotkey": int(hotkey),
                    "description": description,
                    "noWorkingDir": bool(no_working_dir),
                    "removeOnUninstall": bool(remove_on_uninstall),
                }
            )
        )
        return self

    def env_var(
        self,
        name: str,
        value: str,
        *,
        scope: EnvScope | str = EnvScope.USER,
        append_path: bool = False,
        prepend_path: bool = False,
        remove_on_uninstall: bool = True,
    ) -> Any:
        self._env_vars.append(
            {
                "scope": _enum_val(scope),
                "name": name,
                "value": value,
                "appendPath": bool(append_path),
                "prependPath": bool(prepend_path),
                "removeOnUninstall": bool(remove_on_uninstall),
            }
        )
        return self

    def run(self, handler: RunSlot = None) -> Any:
        """Attach install statements via `with obj.run() as ctx:`, callback, `Stmt[]`, or `$script`."""
        if handler is None:
            if self._run_script is not None:
                raise ValueError("Cannot mix statement steps with an existing $script block.")
            return ScriptBuilder(registry=self._registry, target_list=self._steps)
        if is_script_block(handler):
            if self._run_script is not None or self._steps:
                raise ValueError(
                    "Cannot assign a $script block when steps or another $script block are already present."
                )
            self._run_script = dict(handler)  # type: ignore[arg-type]
            return self
        if callable(handler):
            if self._run_script is not None:
                raise ValueError("Cannot mix statement steps with an existing $script block.")
            builder = ScriptBuilder(registry=self._registry, target_list=self._steps)
            handler(builder)
            return self
        if isinstance(handler, Sequence) and not isinstance(handler, (str, bytes)):
            if self._run_script is not None:
                raise ValueError("Cannot mix statement steps with an existing $script block.")
            self._steps.extend(dict(stmt) for stmt in handler)
            return self
        raise TypeError(
            f"Unsupported run() handler type: {type(handler).__name__}. "
            "Expected None (context manager), callable, Stmt list, or script_block()."
        )


class Section(_PayloadMixin):
    """Installable component section or nested section group (`SpecSection`)."""

    def __init__(
        self,
        registry: FunctionRegistry,
        name: str,
        *,
        section_id: str | None = None,
        description: str | None = None,
        selected: bool | None = None,
        optional: bool = False,
        read_only: bool = False,
        bold: bool = False,
        hidden: bool = False,
        expanded: bool = False,
        group: bool = False,
        install_types: Sequence[int] = (),
        extra_size_kb: int = 0,
    ) -> None:
        self._registry = registry
        self.name = name
        self.id = section_id
        self._description = description
        self._selected = (not optional) if selected is None else bool(selected)
        self._read_only = bool(read_only)
        self._bold = bool(bold)
        self._hidden = bool(hidden)
        self._expanded = bool(expanded)
        self._group = bool(group)
        self._install_types = [int(i) for i in install_types]
        self._extra_size_kb = int(extra_size_kb)
        self._children: list[Section] = []
        self._files: list[dict[str, Any]] = []
        self._files_glob: list[dict[str, Any]] = []
        self._dirs: list[str] = []
        self._reg_entries: list[dict[str, Any]] = []
        self._ini_entries: list[dict[str, Any]] = []
        self._shortcuts: list[dict[str, Any]] = []
        self._env_vars: list[dict[str, Any]] = []
        self._steps: list[dict[str, Any]] = []
        self._run_script: dict[str, Any] | None = None

    def __enter__(self) -> Section:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def child(
        self,
        name: str,
        *,
        id: str | None = None,
        description: str | None = None,
        selected: bool | None = None,
        optional: bool = False,
        read_only: bool = False,
        bold: bool = False,
        hidden: bool = False,
        expanded: bool = False,
        group: bool = False,
        install_types: Sequence[int] = (),
        extra_size_kb: int = 0,
    ) -> Section:
        """Add a nested child section (automatically marks this section as a group)."""
        self._group = True
        sub = Section(
            self._registry,
            name,
            section_id=id,
            description=description,
            selected=selected,
            optional=optional,
            read_only=read_only,
            bold=bold,
            hidden=hidden,
            expanded=expanded,
            group=group,
            install_types=install_types,
            extra_size_kb=extra_size_kb,
        )
        self._children.append(sub)
        return sub

    def to_dict(self) -> dict[str, Any]:
        out = _drop_none(
            {
                "id": self.id,
                "name": self.name,
                "description": self._description,
                "selected": self._selected,
                "readOnly": self._read_only,
                "bold": self._bold,
                "hidden": self._hidden,
                "expanded": self._expanded,
                "group": bool(self._group or self._children),
                "installTypes": self._install_types,
                "extraSizeKb": self._extra_size_kb,
                "children": [c.to_dict() for c in self._children],
                "files": list(self._files),
                "filesGlob": list(self._files_glob),
                "dirs": list(self._dirs),
                "registry": list(self._reg_entries),
                "ini": list(self._ini_entries),
                "shortcuts": list(self._shortcuts),
                "envVars": list(self._env_vars),
                "steps": list(self._steps),
            }
        )
        if self._run_script is not None:
            out["run"] = dict(self._run_script)
        return out


class Installer(_PayloadMixin):
    """Top-level fluent and context-manager builder for RSIS `InstallerSpec`."""

    def __init__(
        self,
        name: str,
        *,
        id: str | None = None,
        version: str | None = None,
        publisher: str | None = None,
        description: str | None = None,
        out_file: str | os.PathLike[str] = "setup.exe",
        arch: Arch | str = Arch.X64,
        install_dir: str | None = None,
        install_dir_auto_append: str | None = None,
        base_dir: str | os.PathLike[str] | None = None,
        source_date_epoch: int | None = None,
        silent_install: SilentInstall | str = SilentInstall.NORMAL,
        silent_uninstall: SilentUninstall | str = SilentUninstall.NORMAL,
        auto_close: bool = False,
        show_inst_details: ShowDetails | str = ShowDetails.HIDE,
        show_uninst_details: ShowDetails | str = ShowDetails.HIDE,
        allow_root_dir: bool = False,
        file_buf_size_mb: int | None = None,
        auto_uninstall: bool | None = None,
        name_da: str | None = None,
        custom_install_type_text: str | None = None,
        no_custom_install_type: bool = False,
        components_only_on_custom: bool = False,
    ) -> None:
        self._registry = FunctionRegistry()
        self._uninst_registry = FunctionRegistry()
        self._name = name
        self._id = id
        self._name_da = name_da
        self._version = version
        self._publisher = publisher
        self._description = description
        self._out_file = os.fspath(out_file)
        self._arch = _enum_val(arch)
        self._install_dir = install_dir
        self._install_dir_auto_append = install_dir_auto_append
        self._install_dir_reg_key: dict[str, Any] | None = None
        self._base_dir = os.fspath(base_dir) if base_dir is not None else None
        self._source_date_epoch = source_date_epoch
        self._silent_install = _enum_val(silent_install)
        self._silent_uninstall = _enum_val(silent_uninstall)
        self._auto_close = bool(auto_close)
        self._show_inst_details = _enum_val(show_inst_details)
        self._show_uninst_details = _enum_val(show_uninst_details)
        self._allow_root_dir = bool(allow_root_dir)
        self._file_buf_size_mb = file_buf_size_mb
        self._auto_uninstall = auto_uninstall
        self._custom_install_type_text = custom_install_type_text
        self._no_custom_install_type = bool(no_custom_install_type)
        self._components_only_on_custom = bool(components_only_on_custom)

        self._compression: dict[str, Any] | None = None
        self._pe: dict[str, Any] | None = None
        self._ui: dict[str, Any] = {}
        self._pages: list[Page] = []
        self._languages: list[dict[str, Any]] = []
        self._lang_strings: dict[str, dict[str, str]] = {}
        self._license_lang_strings: dict[str, dict[str, str]] = {}
        self._install_types: list[str] = []
        self._sections: list[Section] = []
        self._files: list[dict[str, Any]] = []
        self._files_glob: list[dict[str, Any]] = []
        self._dirs: list[str] = []
        self._reg_entries: list[dict[str, Any]] = []
        self._ini_entries: list[dict[str, Any]] = []
        self._shortcuts: list[dict[str, Any]] = []
        self._env_vars: list[dict[str, Any]] = []
        self._steps: list[dict[str, Any]] = []
        self._run_script: dict[str, Any] | None = None
        self._arp: dict[str, Any] | None = None
        self._upgrade: dict[str, Any] | None = None
        self._uninstall: dict[str, Any] | None = None
        self._uninst_sections: list[Section] = []
        self._uninst_pages: list[Page] = []
        self._uninst_steps: list[dict[str, Any]] = []
        self._uninst_run_script: dict[str, Any] | None = None
        self._variables: dict[str, str] = {}
        self._callbacks: dict[str, Any] = {}
        self._uninstall_callbacks: dict[str, Any] = {}

    def __enter__(self) -> Installer:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    # ------------------------------------------------------------------
    # Configuration blocks
    # ------------------------------------------------------------------
    def compression(
        self,
        *,
        codec: CompressionCodec | str = CompressionCodec.ZSTD,
        solid: bool = False,
        mode: CompressMode | str = CompressMode.AUTO,
        level: int | None = None,
        dict_size_mb: int = 8,
        datablock_optimize: bool = True,
    ) -> Installer:
        self._compression = _drop_none(
            {
                "codec": _enum_val(codec),
                "solid": bool(solid),
                "mode": _enum_val(mode),
                "level": int(level) if level is not None else None,
                "dictSizeMb": int(dict_size_mb),
                "datablockOptimize": bool(datablock_optimize),
            }
        )
        return self

    def pe(
        self,
        *,
        request_execution_level: ExecutionLevel | str = ExecutionLevel.ADMIN,
        xp_style: bool = True,
        dpi_aware: DpiAware | str = DpiAware.NOT_SET,
        dpi_awareness: str | None = None,
        long_path_aware: LongPathAware | str = LongPathAware.NOT_SET,
        supported_os: str | Mapping[str, Any] = "default",
        max_version_tested: str | None = None,
        gdi_scaling: bool = False,
        disable_window_filtering: bool = False,
        segment_heap: bool = False,
        active_code_page: str | None = None,
        custom_manifest_appends: Sequence[Mapping[str, str]] = (),
        version_info: Mapping[str, Any] | None = None,
        icon: str | os.PathLike[str] | None = None,
        uninstall_icon: str | os.PathLike[str] | None = None,
        extra_icons: Sequence[Mapping[str, Any]] = (),
        branding: Mapping[str, Any] | None = None,
        crc_check: CrcCheck | str = CrcCheck.ON,
        allow_skip_files: bool = True,
        dll_characteristics_add: int = 0,
        dll_characteristics_remove: int = 0,
        subsystem_version: tuple[int, int] | None = None,
    ) -> Installer:
        self._pe = _drop_none(
            {
                "requestExecutionLevel": _enum_val(request_execution_level),
                "xpStyle": bool(xp_style),
                "dpiAware": _enum_val(dpi_aware),
                "dpiAwareness": dpi_awareness,
                "longPathAware": _enum_val(long_path_aware),
                "supportedOs": supported_os,
                "maxVersionTested": max_version_tested,
                "gdiScaling": bool(gdi_scaling),
                "disableWindowFiltering": bool(disable_window_filtering),
                "segmentHeap": bool(segment_heap),
                "activeCodePage": active_code_page,
                "customManifestAppends": [dict(a) for a in custom_manifest_appends],
                "versionInfo": dict(version_info) if version_info is not None else None,
                "icon": os.fspath(icon) if icon is not None else None,
                "uninstallIcon": os.fspath(uninstall_icon) if uninstall_icon is not None else None,
                "extraIcons": [dict(i) for i in extra_icons],
                "branding": dict(branding) if branding is not None else None,
                "crcCheck": _enum_val(crc_check),
                "allowSkipFiles": bool(allow_skip_files),
                "dllCharacteristicsAdd": int(dll_characteristics_add),
                "dllCharacteristicsRemove": int(dll_characteristics_remove),
                "subsystemVersion": list(subsystem_version) if subsystem_version is not None else None,
            }
        )
        return self

    def ui(
        self,
        *,
        theme: UiTheme | str = UiTheme.MUI2,
        ui_file: str | None = None,
        check_bitmap: str | None = None,
        window_icon: bool = True,
        header_bitmap: str | None = None,
        header_bitmap_right: bool = False,
        welcome_bitmap: str | None = None,
        unwelcome_bitmap: str | None = None,
        bg_color: int | None = None,
        text_color: int | None = None,
        header_transparent_text: bool = False,
        window_size: tuple[int, int] | Mapping[str, int] | None = None,
        resizable: bool = False,
        color_scheme: ColorScheme | str = ColorScheme.LIGHT,
        backdrop: Backdrop | str = Backdrop.NONE,
        corner_preference: CornerPreference | str = CornerPreference.DEFAULT,
        accent_color: int | None = None,
        font: tuple[str, int] | Mapping[str, Any] | None = None,
        bg_gradient: Mapping[str, Any] | None = None,
        bg_font: Mapping[str, Any] | None = None,
        install_colors: str | Mapping[str, Any] | None = None,
        license_bg: str | Mapping[str, Any] | None = None,
        progress_smooth: bool = False,
        progress_colored: bool = False,
        caption: str | None = None,
        uninstall_caption: str | None = None,
        completed_text: str | None = None,
        button_texts: Mapping[str, str] | None = None,
        space_texts: str | Mapping[str, Any] | None = None,
        file_error_text: Mapping[str, str] | None = None,
        welcome: Mapping[str, Any] | None = None,
        license: Mapping[str, Any] | None = None,
        start_menu: Mapping[str, Any] | None = None,
        finish: Mapping[str, Any] | None = None,
        enable_last_page_cancel: bool = False,
        uninst_enable_last_page_cancel: bool = False,
    ) -> Installer:
        self._ui = build_ui_config(
            theme=theme,
            ui_file=ui_file,
            check_bitmap=check_bitmap,
            window_icon=window_icon,
            header_bitmap=header_bitmap,
            header_bitmap_right=header_bitmap_right,
            welcome_bitmap=welcome_bitmap,
            unwelcome_bitmap=unwelcome_bitmap,
            bg_color=bg_color,
            text_color=text_color,
            header_transparent_text=header_transparent_text,
            window_size=window_size,
            resizable=resizable,
            color_scheme=color_scheme,
            backdrop=backdrop,
            corner_preference=corner_preference,
            accent_color=accent_color,
            font=font,
            bg_gradient=bg_gradient,
            bg_font=bg_font,
            install_colors=install_colors,
            license_bg=license_bg,
            progress_smooth=progress_smooth,
            progress_colored=progress_colored,
            caption=caption,
            uninstall_caption=uninstall_caption,
            completed_text=completed_text,
            button_texts=button_texts,
            space_texts=space_texts,
            file_error_text=file_error_text,
            welcome=welcome,
            license=license,
            start_menu=start_menu,
            finish=finish,
            enable_last_page_cancel=enable_last_page_cancel,
            uninst_enable_last_page_cancel=uninst_enable_last_page_cancel,
        )
        return self

    def install_dir_reg_key(
        self,
        root: RegRoot | str,
        subkey: str,
        value_name: str,
        *,
        auto_write: bool = True,
    ) -> Installer:
        self._install_dir_reg_key = {
            "root": _enum_val(root),
            "subkey": subkey,
            "valueName": value_name,
            "autoWrite": bool(auto_write),
        }
        return self

    def arp(
        self,
        *,
        enabled: bool = True,
        registry_root: RegRoot | str | None = None,
        registry_key: str | None = None,
        display_name: str | None = None,
        display_version: str | None = None,
        publisher: str | None = None,
        display_icon: str | None = None,
        install_location: str | None = None,
        uninstall_string: str | None = None,
        quiet_uninstall_string: str | None = None,
        url_info_about: str | None = None,
        help_link: str | None = None,
        url_update_info: str | None = None,
        contact: str | None = None,
        comments: str | None = None,
        estimated_size_kb: int | None = None,
        no_modify: bool = True,
        no_repair: bool = True,
    ) -> Installer:
        self._arp = _drop_none(
            {
                "enabled": bool(enabled),
                "registryRoot": _enum_val(registry_root) if registry_root is not None else None,
                "registryKey": registry_key,
                "displayName": display_name,
                "displayVersion": display_version,
                "publisher": publisher,
                "displayIcon": display_icon,
                "installLocation": install_location,
                "uninstallString": uninstall_string,
                "quietUninstallString": quiet_uninstall_string,
                "urlInfoAbout": url_info_about,
                "helpLink": help_link,
                "urlUpdateInfo": url_update_info,
                "contact": contact,
                "comments": comments,
                "estimatedSizeKb": estimated_size_kb,
                "noModify": bool(no_modify),
                "noRepair": bool(no_repair),
            }
        )
        return self

    def upgrade(
        self,
        *,
        mode: UpgradeMode | str = UpgradeMode.NONE,
        on_failure: UpgradeFailurePolicy | str = UpgradeFailurePolicy.PROMPT,
        verify_publisher: bool = True,
        authorized_keys: Sequence[str] = (),
        allow_downgrade: bool = False,
        min_upgrade_version: str | None = None,
        legacy_migration: LegacyMigrationPolicy | str = LegacyMigrationPolicy.AUTO,
        verify_target: str | None = None,
        close_processes: Sequence[str] = (),
        registry_root: RegRoot | str | None = None,
        registry_key: str | None = None,
        failure_prompt: str | None = None,
        process_close_timeout_ms: int | None = None,
    ) -> Installer:
        self._upgrade = _drop_none(
            {
                "mode": _enum_val(mode),
                "onFailure": _enum_val(on_failure),
                "verifyPublisher": bool(verify_publisher),
                "authorizedKeys": list(authorized_keys),
                "allowDowngrade": bool(allow_downgrade),
                "minUpgradeVersion": min_upgrade_version,
                "legacyMigration": _enum_val(legacy_migration),
                "verifyTarget": verify_target,
                "closeProcesses": list(close_processes),
                "registryRoot": _enum_val(registry_root) if registry_root is not None else None,
                "registryKey": registry_key,
                "failurePrompt": failure_prompt,
                "processCloseTimeoutMs": process_close_timeout_ms,
            }
        )
        return self

    def uninstall(
        self,
        *,
        enabled: bool = True,
        auto_uninstall: bool = True,
        filename: str = "uninstall.exe",
        payload: UninstallerPayloadMode | str = UninstallerPayloadMode.COMPACT,
        delete_install_dir: bool = True,
        run: RunSlot = None,
    ) -> Installer:
        self._uninstall = {
            "enabled": bool(enabled),
            "autoUninstall": bool(auto_uninstall),
            "filename": filename,
            "payload": _enum_val(payload),
            "deleteInstallDir": bool(delete_install_dir),
        }
        if run is not None:
            if is_script_block(run):
                self._uninst_run_script = dict(run)  # type: ignore[arg-type]
            elif callable(run):
                builder = ScriptBuilder(
                    registry=self._uninst_registry, target_list=self._uninst_steps
                )
                run(builder)
            elif isinstance(run, Sequence) and not isinstance(run, (str, bytes)):
                self._uninst_steps.extend(dict(s) for s in run)
            else:
                raise TypeError(f"Unsupported uninstall run handler: {type(run).__name__}")
        return self

    def uninstall_run(self, handler: RunSlot = None) -> Any:
        if self._uninstall is None:
            self.uninstall()
        if handler is None:
            return ScriptBuilder(registry=self._uninst_registry, target_list=self._uninst_steps)
        if is_script_block(handler):
            self._uninst_run_script = dict(handler)  # type: ignore[arg-type]
            return self
        if callable(handler):
            builder = ScriptBuilder(registry=self._uninst_registry, target_list=self._uninst_steps)
            handler(builder)
            return self
        if isinstance(handler, Sequence) and not isinstance(handler, (str, bytes)):
            self._uninst_steps.extend(dict(s) for s in handler)
            return self
        raise TypeError(f"Unsupported uninstall_run handler: {type(handler).__name__}")

    def uninstall_section(self, name: str, **kwargs: Any) -> Section:
        if self._uninstall is None:
            self.uninstall()
        section = Section(self._uninst_registry, name, **kwargs)
        self._uninst_sections.append(section)
        return section

    def uninstall_page(self, kind: PageKind | str | None = None, **kwargs: Any) -> Page:
        if self._uninstall is None:
            self.uninstall()
        page = Page(self._uninst_registry, kind, **kwargs)
        self._uninst_pages.append(page)
        return page

    # ------------------------------------------------------------------
    # Variables, localization, install types
    # ------------------------------------------------------------------
    def var(self, name: str, default: str = "") -> Installer:
        self._variables[name] = str(default)
        return self

    def vars(self, **mapping: str) -> Installer:
        for k, v in mapping.items():
            self._variables[k] = str(v)
        return self

    def variables(self, mapping: Mapping[str, str]) -> Installer:
        for k, v in mapping.items():
            self._variables[k] = str(v)
        return self

    def language(
        self,
        lang_id: int,
        *,
        name: str | None = None,
        font_name: str | None = None,
        font_size: int | None = None,
        rtl: bool = False,
        file: str | None = None,
        strings: Mapping[str, str] | None = None,
    ) -> Installer:
        self._languages.append(
            _drop_none(
                {
                    "langId": int(lang_id),
                    "name": name,
                    "fontName": font_name,
                    "fontSize": font_size,
                    "rtl": bool(rtl),
                    "file": file,
                    "strings": dict(strings) if strings is not None else {},
                }
            )
        )
        return self

    def lang_string(self, name: str, lang_id: int | str, text: str) -> Installer:
        self._lang_strings.setdefault(name, {})[str(lang_id)] = text
        return self

    def license_lang_string(self, name: str, lang_id: int | str, text: str) -> Installer:
        self._license_lang_strings.setdefault(name, {})[str(lang_id)] = text
        return self

    def install_types(self, *names: str) -> Installer:
        self._install_types.extend(names)
        return self

    # ------------------------------------------------------------------
    # Sections & Screens / Pages
    # ------------------------------------------------------------------
    def section(
        self,
        name: str,
        *,
        id: str | None = None,
        description: str | None = None,
        selected: bool | None = None,
        optional: bool = False,
        read_only: bool = False,
        bold: bool = False,
        hidden: bool = False,
        expanded: bool = False,
        group: bool = False,
        install_types: Sequence[int] = (),
        extra_size_kb: int = 0,
    ) -> Section:
        sec = Section(
            self._registry,
            name,
            section_id=id,
            description=description,
            selected=selected,
            optional=optional,
            read_only=read_only,
            bold=bold,
            hidden=hidden,
            expanded=expanded,
            group=group,
            install_types=install_types,
            extra_size_kb=extra_size_kb,
        )
        self._sections.append(sec)
        return sec

    def screen(
        self,
        kind: PageKind | str | None = None,
        *,
        full_window: bool = False,
        header_title: str | None = None,
        header_subtitle: str | None = None,
        caption: str | None = None,
        **kwargs: Any,
    ) -> Page:
        """Create and append a wizard page or native custom screen (supports `with` blocks)."""
        page = Page(
            self._registry,
            kind,
            full_window=full_window,
            header_title=header_title,
            header_subtitle=header_subtitle,
            caption=caption,
            **kwargs,
        )
        self._pages.append(page)
        return page

    def page(self, kind: PageKind | str, **kwargs: Any) -> Installer:
        self._pages.append(Page(self._registry, kind, **kwargs))
        return self

    def welcome_page(self, **kwargs: Any) -> Installer:
        return self.page(PageKind.WELCOME, **kwargs)

    def license_page(self, **kwargs: Any) -> Installer:
        return self.page(PageKind.LICENSE, **kwargs)

    def components_page(self, **kwargs: Any) -> Installer:
        return self.page(PageKind.COMPONENTS, **kwargs)

    def directory_page(self, **kwargs: Any) -> Installer:
        return self.page(PageKind.DIRECTORY, **kwargs)

    def inst_files_page(self, **kwargs: Any) -> Installer:
        return self.page(PageKind.INST_FILES, **kwargs)

    def uninst_confirm_page(self, **kwargs: Any) -> Installer:
        return self.page(PageKind.UNINST_CONFIRM, **kwargs)

    def completed_page(self, **kwargs: Any) -> Installer:
        return self.page(PageKind.COMPLETED, **kwargs)

    def finish_page(self, **kwargs: Any) -> Installer:
        return self.page(PageKind.FINISH, **kwargs)

    # ------------------------------------------------------------------
    # Functions & lifecycle callbacks
    # ------------------------------------------------------------------
    def function(
        self,
        name: str,
        body: CallbackLike | None = None,
        *,
        params: Sequence[str] = (),
    ) -> Any:
        """Register a named VM function (returns a `ScriptBuilder` when `body` is omitted)."""
        if body is None:
            stmts: list[dict[str, Any]] = []
            self._registry.add_named(name, stmts, params=params)
            return ScriptBuilder(registry=self._registry, target_list=stmts)
        if callable(body):
            builder = ScriptBuilder(registry=self._registry)
            body(builder)
            self._registry.add_named(name, builder.to_list(), params=params)
            return self
        if is_script_block(body):
            resolved_params = list(params) if params else list(body.get("params", []))  # type: ignore[union-attr]
            self._registry.add_named(name, body, params=resolved_params)  # type: ignore[arg-type]
            return self
        if isinstance(body, Sequence) and not isinstance(body, (str, bytes)):
            self._registry.add_named(name, body, params=params)
            return self
        raise TypeError(f"Unsupported function body type: {type(body).__name__}")

    def uninstall_function(
        self,
        name: str,
        body: CallbackLike | None = None,
        *,
        params: Sequence[str] = (),
    ) -> Any:
        if body is None:
            stmts: list[dict[str, Any]] = []
            self._uninst_registry.add_named(name, stmts, params=params)
            return ScriptBuilder(registry=self._uninst_registry, target_list=stmts)
        if callable(body):
            builder = ScriptBuilder(registry=self._uninst_registry)
            body(builder)
            self._uninst_registry.add_named(name, builder.to_list(), params=params)
            return self
        if is_script_block(body):
            resolved_params = list(params) if params else list(body.get("params", []))  # type: ignore[union-attr]
            self._uninst_registry.add_named(name, body, params=resolved_params)  # type: ignore[arg-type]
            return self
        if isinstance(body, Sequence) and not isinstance(body, (str, bytes)):
            self._uninst_registry.add_named(name, body, params=params)
            return self
        raise TypeError(f"Unsupported uninstall_function body type: {type(body).__name__}")

    def _set_callback(
        self,
        target: dict[str, Any],
        registry: FunctionRegistry,
        slot: str,
        handler: CallbackLike | None,
    ) -> Any:
        if handler is None:
            stmts: list[dict[str, Any]] = []
            target[slot] = stmts
            return ScriptBuilder(registry=registry, target_list=stmts)
        if isinstance(handler, str):
            target[slot] = handler
            return self
        if is_script_block(handler):
            target[slot] = dict(handler)  # type: ignore[arg-type]
            return self
        if callable(handler):
            builder = ScriptBuilder(registry=registry)
            handler(builder)
            target[slot] = builder.to_list()
            return self
        if isinstance(handler, Sequence) and not isinstance(handler, (str, bytes)):
            target[slot] = [dict(s) for s in handler]
            return self
        raise TypeError(f"Unsupported callback handler type: {type(handler).__name__}")

    def on_init(self, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._callbacks, self._registry, "onInit", handler)

    def on_inst_success(self, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._callbacks, self._registry, "onInstSuccess", handler)

    def on_inst_failed(self, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._callbacks, self._registry, "onInstFailed", handler)

    def on_user_abort(self, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._callbacks, self._registry, "onUserAbort", handler)

    def on_gui_init(self, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._callbacks, self._registry, "onGuiInit", handler)

    def on_gui_end(self, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._callbacks, self._registry, "onGuiEnd", handler)

    def on_mouse_over_section(self, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._callbacks, self._registry, "onMouseOverSection", handler)

    def on_verify_inst_dir(self, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._callbacks, self._registry, "onVerifyInstDir", handler)

    def on_sel_change(self, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._callbacks, self._registry, "onSelChange", handler)

    def on_reboot_failed(self, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._callbacks, self._registry, "onRebootFailed", handler)

    def uninstall_callback(self, slot: str, handler: CallbackLike | None = None) -> Any:
        return self._set_callback(self._uninstall_callbacks, self._uninst_registry, slot, handler)

    # ------------------------------------------------------------------
    # Serialization & CLI bridge shortcuts
    # ------------------------------------------------------------------
    def to_spec(self) -> dict[str, Any]:
        """Serialize this installer to canonical `InstallerSpec` JSON dict."""
        ui_dict = dict(self._ui)
        if self._pages:
            ui_dict["pages"] = [p.to_dict() for p in self._pages]

        spec: dict[str, Any] = _drop_none(
            {
                "schemaVersion": 1,
                "id": self._id,
                "name": self._name,
                "nameDa": self._name_da,
                "version": self._version,
                "publisher": self._publisher,
                "description": self._description,
                "outFile": self._out_file,
                "arch": self._arch,
                "installDir": self._install_dir,
                "installDirAutoAppend": self._install_dir_auto_append,
                "installDirRegKey": self._install_dir_reg_key,
                "baseDir": self._base_dir,
                "sourceDateEpoch": self._source_date_epoch,
                "silentInstall": self._silent_install,
                "silentUninstall": self._silent_uninstall,
                "autoClose": self._auto_close,
                "showInstDetails": self._show_inst_details,
                "showUninstDetails": self._show_uninst_details,
                "allowRootDir": self._allow_root_dir,
                "fileBufSizeMb": self._file_buf_size_mb,
                "autoUninstall": self._auto_uninstall,
                "customInstallTypeText": self._custom_install_type_text,
                "noCustomInstallType": self._no_custom_install_type,
                "componentsOnlyOnCustom": self._components_only_on_custom,
                "compression": self._compression,
                "pe": self._pe,
                "arp": self._arp,
                "upgrade": self._upgrade,
            }
        )
        if ui_dict:
            spec["ui"] = ui_dict
        if self._languages:
            spec["languages"] = list(self._languages)
        if self._lang_strings:
            spec["langStrings"] = {k: dict(v) for k, v in self._lang_strings.items()}
        if self._license_lang_strings:
            spec["licenseLangStrings"] = {
                k: dict(v) for k, v in self._license_lang_strings.items()
            }
        if self._install_types:
            spec["installTypes"] = list(self._install_types)
        if self._sections:
            spec["sections"] = [s.to_dict() for s in self._sections]
        if self._files:
            spec["files"] = list(self._files)
        if self._files_glob:
            spec["filesGlob"] = list(self._files_glob)
        if self._dirs:
            spec["dirs"] = list(self._dirs)
        if self._reg_entries:
            spec["registry"] = list(self._reg_entries)
        if self._ini_entries:
            spec["ini"] = list(self._ini_entries)
        if self._shortcuts:
            spec["shortcuts"] = list(self._shortcuts)
        if self._env_vars:
            spec["envVars"] = list(self._env_vars)
        if self._steps:
            spec["steps"] = list(self._steps)
        if self._run_script is not None:
            spec["run"] = dict(self._run_script)
        if self._uninstall is not None:
            uninst = dict(self._uninstall)
            if self._uninst_steps:
                uninst["steps"] = list(self._uninst_steps)
            if self._uninst_run_script is not None:
                uninst["run"] = dict(self._uninst_run_script)
            if self._uninst_sections:
                uninst["sections"] = [s.to_dict() for s in self._uninst_sections]
            if self._uninst_pages:
                uninst["pages"] = [p.to_dict() for p in self._uninst_pages]
            spec["uninstall"] = uninst
        if self._variables:
            spec["variables"] = dict(self._variables)
        fns = self._registry.to_list()
        if fns:
            spec["functions"] = fns
        uninst_fns = self._uninst_registry.to_list()
        if uninst_fns:
            spec["uninstallFunctions"] = uninst_fns
        if self._callbacks:
            spec["callbacks"] = dict(self._callbacks)
        if self._uninstall_callbacks:
            spec["uninstallCallbacks"] = dict(self._uninstall_callbacks)
        return spec

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_spec(), indent=indent, ensure_ascii=False)

    def to_sdk_request(self, **kwargs: Any) -> dict[str, Any]:
        return cli.to_sdk_request(self, **kwargs)

    def validate(self, **kwargs: Any) -> cli.ValidationReport:
        return cli.validate(self, **kwargs)

    def dump_ir(self, **kwargs: Any) -> Union[dict[str, Any], str]:
        return cli.dump_ir(self, **kwargs)

    def build(self, **kwargs: Any) -> cli.BuildReport:
        return cli.build(self, **kwargs)


__all__ = ["Installer", "Section"]
