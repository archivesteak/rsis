"""High-level fluent and context-manager RSIS `Installer` and `Section` builders."""

from __future__ import annotations

from enum import Enum
import json
import os
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence, TypeVar, Union, overload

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
from .ui import (
    Branding,
    ButtonTexts,
    ExtraIcon,
    FileErrorText,
    FinishPage,
    LicensePage,
    ManifestAppend,
    Page,
    StartMenu,
    VersionInfo,
    WelcomePage,
    _to_subconfig_dict,
    build_ui_config,
)

RunSlot = Union[CallbackLike, None]
_UNSET: Any = object()
_PayloadSelf = TypeVar("_PayloadSelf", bound="_PayloadMixin")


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
        self: _PayloadSelf,
        source: str | os.PathLike[str],
        dest: str | None = None,
        *,
        overwrite: OverwriteMode | str = OverwriteMode.ON,
        reserve: bool = False,
        no_compress: bool = False,
        compress_level: int | None = None,
        attributes: int | None = None,
    ) -> _PayloadSelf:
        source_str = os.fspath(source)
        resolved_dest = (
            dest if dest is not None else f"$INSTDIR\\{Path(source_str).name}"
        )
        entry = _drop_none(
            {
                "source": source_str,
                "dest": resolved_dest,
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
        self: _PayloadSelf,
        content: str | bytes | bytearray,
        dest: str,
        *,
        overwrite: OverwriteMode | str = OverwriteMode.ON,
        reserve: bool = False,
        no_compress: bool = False,
        compress_level: int | None = None,
        attributes: int | None = None,
    ) -> _PayloadSelf:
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

    def inline_base64(
        self: _PayloadSelf,
        base64_data: str,
        dest: str,
        *,
        overwrite: OverwriteMode | str = OverwriteMode.ON,
        reserve: bool = False,
        no_compress: bool = False,
        compress_level: int | None = None,
        attributes: int | None = None,
    ) -> _PayloadSelf:
        if not isinstance(base64_data, str):
            raise TypeError(
                f"inline_base64 expects a base64 string, got {type(base64_data).__name__}"
            )
        entry: dict[str, Any] = _drop_none(
            {
                "dest": dest,
                "inlineBase64": base64_data,
                "overwrite": _enum_val(overwrite),
                "reserve": bool(reserve),
                "noCompress": bool(no_compress),
                "compressLevel": compress_level,
                "attributes": attributes,
            }
        )
        self._files.append(entry)
        return self

    def files_glob(
        self: _PayloadSelf,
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
    ) -> _PayloadSelf:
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

    def dir(self: _PayloadSelf, path: str) -> _PayloadSelf:
        self._dirs.append(path)
        return self

    def dirs(self: _PayloadSelf, *paths: str) -> _PayloadSelf:
        self._dirs.extend(paths)
        return self

    def registry(
        self: _PayloadSelf,
        root: RegRoot | str,
        subkey: str,
        name: str,
        value: str | int,
        *,
        kind: RegValueKind | str = RegValueKind.SZ,
        remove_on_uninstall: bool = True,
    ) -> _PayloadSelf:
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
        self: _PayloadSelf,
        file: str,
        section: str,
        key: str,
        value: str,
        *,
        remove_on_uninstall: bool = True,
    ) -> _PayloadSelf:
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
        self: _PayloadSelf,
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
    ) -> _PayloadSelf:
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
        self: _PayloadSelf,
        name: str,
        value: str,
        *,
        scope: EnvScope | str = EnvScope.USER,
        append_path: bool = False,
        prepend_path: bool = False,
        remove_on_uninstall: bool = True,
    ) -> _PayloadSelf:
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

    @overload
    def run(self, handler: None = None) -> ScriptBuilder: ...

    @overload
    def run(self: _PayloadSelf, handler: CallbackLike) -> _PayloadSelf: ...

    def run(self: _PayloadSelf, handler: RunSlot = None) -> ScriptBuilder | _PayloadSelf:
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
        codec: CompressionCodec | str = _UNSET,
        solid: bool = _UNSET,
        mode: CompressMode | str = _UNSET,
        level: int | None = _UNSET,
        dict_size_mb: int = _UNSET,
        datablock_optimize: bool = _UNSET,
    ) -> Installer:
        if self._compression is None:
            self._compression = {
                "codec": _enum_val(CompressionCodec.ZSTD),
                "solid": False,
                "mode": _enum_val(CompressMode.AUTO),
                "dictSizeMb": 8,
                "datablockOptimize": True,
            }
        if codec is not _UNSET:
            self._compression["codec"] = _enum_val(codec)
        if solid is not _UNSET:
            self._compression["solid"] = bool(solid)
        if mode is not _UNSET:
            self._compression["mode"] = _enum_val(mode)
        if level is not _UNSET:
            if level is None:
                self._compression.pop("level", None)
            else:
                self._compression["level"] = int(level)
        if dict_size_mb is not _UNSET:
            self._compression["dictSizeMb"] = int(dict_size_mb)
        if datablock_optimize is not _UNSET:
            self._compression["datablockOptimize"] = bool(datablock_optimize)
        return self

    def pe(
        self,
        *,
        request_execution_level: ExecutionLevel | str = _UNSET,
        xp_style: bool = _UNSET,
        dpi_aware: DpiAware | str = _UNSET,
        dpi_awareness: str | None = _UNSET,
        long_path_aware: LongPathAware | str = _UNSET,
        supported_os: str | Mapping[str, Any] = _UNSET,
        max_version_tested: str | None = _UNSET,
        gdi_scaling: bool = _UNSET,
        disable_window_filtering: bool = _UNSET,
        segment_heap: bool = _UNSET,
        active_code_page: str | None = _UNSET,
        custom_manifest_appends: Sequence[ManifestAppend | Mapping[str, str]] = _UNSET,
        version_info: VersionInfo | Mapping[str, Any] | None = _UNSET,
        icon: str | os.PathLike[str] | None = _UNSET,
        uninstall_icon: str | os.PathLike[str] | None = _UNSET,
        extra_icons: Sequence[ExtraIcon | Mapping[str, Any]] = _UNSET,
        branding: Branding | Mapping[str, Any] | None = _UNSET,
        crc_check: CrcCheck | str = _UNSET,
        allow_skip_files: bool = _UNSET,
        dll_characteristics_add: int = _UNSET,
        dll_characteristics_remove: int = _UNSET,
        subsystem_version: tuple[int, int] | None = _UNSET,
    ) -> Installer:
        if self._pe is None:
            self._pe = {
                "requestExecutionLevel": _enum_val(ExecutionLevel.ADMIN),
                "xpStyle": True,
                "dpiAware": _enum_val(DpiAware.NOT_SET),
                "longPathAware": _enum_val(LongPathAware.NOT_SET),
                "supportedOs": "default",
                "gdiScaling": False,
                "disableWindowFiltering": False,
                "segmentHeap": False,
                "customManifestAppends": [],
                "extraIcons": [],
                "crcCheck": _enum_val(CrcCheck.ON),
                "allowSkipFiles": True,
                "dllCharacteristicsAdd": 0,
                "dllCharacteristicsRemove": 0,
            }
        updates: dict[str, Any] = {}
        if request_execution_level is not _UNSET:
            updates["requestExecutionLevel"] = _enum_val(request_execution_level)
        if xp_style is not _UNSET:
            updates["xpStyle"] = bool(xp_style)
        if dpi_aware is not _UNSET:
            updates["dpiAware"] = _enum_val(dpi_aware)
        if dpi_awareness is not _UNSET:
            updates["dpiAwareness"] = dpi_awareness
        if long_path_aware is not _UNSET:
            updates["longPathAware"] = _enum_val(long_path_aware)
        if supported_os is not _UNSET:
            updates["supportedOs"] = supported_os
        if max_version_tested is not _UNSET:
            updates["maxVersionTested"] = max_version_tested
        if gdi_scaling is not _UNSET:
            updates["gdiScaling"] = bool(gdi_scaling)
        if disable_window_filtering is not _UNSET:
            updates["disableWindowFiltering"] = bool(disable_window_filtering)
        if segment_heap is not _UNSET:
            updates["segmentHeap"] = bool(segment_heap)
        if active_code_page is not _UNSET:
            updates["activeCodePage"] = active_code_page
        if custom_manifest_appends is not _UNSET:
            updates["customManifestAppends"] = [
                _to_subconfig_dict(a) for a in custom_manifest_appends
            ]
        if version_info is not _UNSET:
            updates["versionInfo"] = _to_subconfig_dict(version_info)
        if icon is not _UNSET:
            updates["icon"] = os.fspath(icon) if icon is not None else None
        if uninstall_icon is not _UNSET:
            updates["uninstallIcon"] = (
                os.fspath(uninstall_icon) if uninstall_icon is not None else None
            )
        if extra_icons is not _UNSET:
            updates["extraIcons"] = [_to_subconfig_dict(i) for i in extra_icons]
        if branding is not _UNSET:
            updates["branding"] = _to_subconfig_dict(branding)
        if crc_check is not _UNSET:
            updates["crcCheck"] = _enum_val(crc_check)
        if allow_skip_files is not _UNSET:
            updates["allowSkipFiles"] = bool(allow_skip_files)
        if dll_characteristics_add is not _UNSET:
            updates["dllCharacteristicsAdd"] = int(dll_characteristics_add)
        if dll_characteristics_remove is not _UNSET:
            updates["dllCharacteristicsRemove"] = int(dll_characteristics_remove)
        if subsystem_version is not _UNSET:
            updates["subsystemVersion"] = (
                list(subsystem_version) if subsystem_version is not None else None
            )
        for k, v in updates.items():
            if v is None:
                self._pe.pop(k, None)
            else:
                self._pe[k] = v
        return self

    def ui(
        self,
        *,
        theme: UiTheme | str = _UNSET,
        ui_file: str | None = _UNSET,
        check_bitmap: str | None = _UNSET,
        window_icon: bool = _UNSET,
        header_bitmap: str | None = _UNSET,
        header_bitmap_right: bool = _UNSET,
        welcome_bitmap: str | None = _UNSET,
        unwelcome_bitmap: str | None = _UNSET,
        bg_color: int | None = _UNSET,
        text_color: int | None = _UNSET,
        header_transparent_text: bool = _UNSET,
        window_size: tuple[int, int] | Mapping[str, int] | None = _UNSET,
        resizable: bool = _UNSET,
        color_scheme: ColorScheme | str = _UNSET,
        backdrop: Backdrop | str = _UNSET,
        corner_preference: CornerPreference | str = _UNSET,
        accent_color: int | None = _UNSET,
        font: tuple[str, int] | Mapping[str, Any] | None = _UNSET,
        bg_gradient: Mapping[str, Any] | None = _UNSET,
        bg_font: Mapping[str, Any] | None = _UNSET,
        install_colors: str | Mapping[str, Any] | None = _UNSET,
        license_bg: str | Mapping[str, Any] | None = _UNSET,
        progress_smooth: bool = _UNSET,
        progress_colored: bool = _UNSET,
        caption: str | None = _UNSET,
        uninstall_caption: str | None = _UNSET,
        completed_text: str | None = _UNSET,
        button_texts: ButtonTexts | Mapping[str, str] | None = _UNSET,
        space_texts: str | Mapping[str, Any] | None = _UNSET,
        file_error_text: FileErrorText | Mapping[str, str] | None = _UNSET,
        welcome: WelcomePage | Mapping[str, Any] | None = _UNSET,
        license: LicensePage | Mapping[str, Any] | None = _UNSET,
        start_menu: StartMenu | Mapping[str, Any] | None = _UNSET,
        finish: FinishPage | Mapping[str, Any] | None = _UNSET,
        enable_last_page_cancel: bool = _UNSET,
        uninst_enable_last_page_cancel: bool = _UNSET,
    ) -> Installer:
        provided = {
            k: v
            for k, v in (
                ("theme", theme),
                ("ui_file", ui_file),
                ("check_bitmap", check_bitmap),
                ("window_icon", window_icon),
                ("header_bitmap", header_bitmap),
                ("header_bitmap_right", header_bitmap_right),
                ("welcome_bitmap", welcome_bitmap),
                ("unwelcome_bitmap", unwelcome_bitmap),
                ("bg_color", bg_color),
                ("text_color", text_color),
                ("header_transparent_text", header_transparent_text),
                ("window_size", window_size),
                ("resizable", resizable),
                ("color_scheme", color_scheme),
                ("backdrop", backdrop),
                ("corner_preference", corner_preference),
                ("accent_color", accent_color),
                ("font", font),
                ("bg_gradient", bg_gradient),
                ("bg_font", bg_font),
                ("install_colors", install_colors),
                ("license_bg", license_bg),
                ("progress_smooth", progress_smooth),
                ("progress_colored", progress_colored),
                ("caption", caption),
                ("uninstall_caption", uninstall_caption),
                ("completed_text", completed_text),
                ("button_texts", button_texts),
                ("space_texts", space_texts),
                ("file_error_text", file_error_text),
                ("welcome", welcome),
                ("license", license),
                ("start_menu", start_menu),
                ("finish", finish),
                ("enable_last_page_cancel", enable_last_page_cancel),
                ("uninst_enable_last_page_cancel", uninst_enable_last_page_cancel),
            )
            if v is not _UNSET
        }
        if not self._ui:
            self._ui = build_ui_config(**provided)
        else:
            key_map = {
                "theme": "theme",
                "ui_file": "uiFile",
                "check_bitmap": "checkBitmap",
                "window_icon": "windowIcon",
                "header_bitmap": "headerBitmap",
                "header_bitmap_right": "headerBitmapRight",
                "welcome_bitmap": "welcomeBitmap",
                "unwelcome_bitmap": "unwelcomeBitmap",
                "bg_color": "bgColor",
                "text_color": "textColor",
                "header_transparent_text": "headerTransparentText",
                "window_size": "windowSize",
                "resizable": "resizable",
                "color_scheme": "colorScheme",
                "backdrop": "backdrop",
                "corner_preference": "cornerPreference",
                "accent_color": "accentColor",
                "font": "font",
                "bg_gradient": "bgGradient",
                "bg_font": "bgFont",
                "install_colors": "installColors",
                "license_bg": "licenseBg",
                "progress_smooth": "progressSmooth",
                "progress_colored": "progressColored",
                "caption": "caption",
                "uninstall_caption": "uninstallCaption",
                "completed_text": "completedText",
                "button_texts": "buttonTexts",
                "space_texts": "spaceTexts",
                "file_error_text": "fileErrorText",
                "welcome": "welcome",
                "license": "license",
                "start_menu": "startMenu",
                "finish": "finish",
                "enable_last_page_cancel": "enableLastPageCancel",
                "uninst_enable_last_page_cancel": "uninstEnableLastPageCancel",
            }
            patch = build_ui_config(**provided)
            for py_key, val in provided.items():
                json_key = key_map[py_key]
                if val is None:
                    self._ui.pop(json_key, None)
                elif json_key in patch:
                    self._ui[json_key] = patch[json_key]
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
        enabled: bool = _UNSET,
        registry_root: RegRoot | str | None = _UNSET,
        registry_key: str | None = _UNSET,
        display_name: str | None = _UNSET,
        display_version: str | None = _UNSET,
        publisher: str | None = _UNSET,
        display_icon: str | None = _UNSET,
        install_location: str | None = _UNSET,
        uninstall_string: str | None = _UNSET,
        quiet_uninstall_string: str | None = _UNSET,
        url_info_about: str | None = _UNSET,
        help_link: str | None = _UNSET,
        url_update_info: str | None = _UNSET,
        contact: str | None = _UNSET,
        comments: str | None = _UNSET,
        estimated_size_kb: int | None = _UNSET,
        no_modify: bool = _UNSET,
        no_repair: bool = _UNSET,
    ) -> Installer:
        if self._arp is None:
            self._arp = {
                "enabled": True,
                "noModify": True,
                "noRepair": True,
            }
        updates: dict[str, Any] = {}
        if enabled is not _UNSET:
            updates["enabled"] = bool(enabled)
        if registry_root is not _UNSET:
            updates["registryRoot"] = (
                _enum_val(registry_root) if registry_root is not None else None
            )
        if registry_key is not _UNSET:
            updates["registryKey"] = registry_key
        if display_name is not _UNSET:
            updates["displayName"] = display_name
        if display_version is not _UNSET:
            updates["displayVersion"] = display_version
        if publisher is not _UNSET:
            updates["publisher"] = publisher
        if display_icon is not _UNSET:
            updates["displayIcon"] = display_icon
        if install_location is not _UNSET:
            updates["installLocation"] = install_location
        if uninstall_string is not _UNSET:
            updates["uninstallString"] = uninstall_string
        if quiet_uninstall_string is not _UNSET:
            updates["quietUninstallString"] = quiet_uninstall_string
        if url_info_about is not _UNSET:
            updates["urlInfoAbout"] = url_info_about
        if help_link is not _UNSET:
            updates["helpLink"] = help_link
        if url_update_info is not _UNSET:
            updates["urlUpdateInfo"] = url_update_info
        if contact is not _UNSET:
            updates["contact"] = contact
        if comments is not _UNSET:
            updates["comments"] = comments
        if estimated_size_kb is not _UNSET:
            updates["estimatedSizeKb"] = estimated_size_kb
        if no_modify is not _UNSET:
            updates["noModify"] = bool(no_modify)
        if no_repair is not _UNSET:
            updates["noRepair"] = bool(no_repair)
        for k, v in updates.items():
            if v is None:
                self._arp.pop(k, None)
            else:
                self._arp[k] = v
        return self

    def upgrade(
        self,
        *,
        mode: UpgradeMode | str = _UNSET,
        on_failure: UpgradeFailurePolicy | str = _UNSET,
        verify_publisher: bool = _UNSET,
        authorized_keys: Sequence[str] = _UNSET,
        allow_downgrade: bool = _UNSET,
        min_upgrade_version: str | None = _UNSET,
        legacy_migration: LegacyMigrationPolicy | str = _UNSET,
        verify_target: str | None = _UNSET,
        close_processes: Sequence[str] = _UNSET,
        registry_root: RegRoot | str | None = _UNSET,
        registry_key: str | None = _UNSET,
        failure_prompt: str | None = _UNSET,
        process_close_timeout_ms: int | None = _UNSET,
    ) -> Installer:
        if self._upgrade is None:
            self._upgrade = {
                "mode": _enum_val(UpgradeMode.NONE),
                "onFailure": _enum_val(UpgradeFailurePolicy.PROMPT),
                "verifyPublisher": True,
                "authorizedKeys": [],
                "allowDowngrade": False,
                "legacyMigration": _enum_val(LegacyMigrationPolicy.AUTO),
                "closeProcesses": [],
            }
        updates: dict[str, Any] = {}
        if mode is not _UNSET:
            updates["mode"] = _enum_val(mode)
        if on_failure is not _UNSET:
            updates["onFailure"] = _enum_val(on_failure)
        if verify_publisher is not _UNSET:
            updates["verifyPublisher"] = bool(verify_publisher)
        if authorized_keys is not _UNSET:
            updates["authorizedKeys"] = list(authorized_keys)
        if allow_downgrade is not _UNSET:
            updates["allowDowngrade"] = bool(allow_downgrade)
        if min_upgrade_version is not _UNSET:
            updates["minUpgradeVersion"] = min_upgrade_version
        if legacy_migration is not _UNSET:
            updates["legacyMigration"] = _enum_val(legacy_migration)
        if verify_target is not _UNSET:
            updates["verifyTarget"] = verify_target
        if close_processes is not _UNSET:
            updates["closeProcesses"] = list(close_processes)
        if registry_root is not _UNSET:
            updates["registryRoot"] = (
                _enum_val(registry_root) if registry_root is not None else None
            )
        if registry_key is not _UNSET:
            updates["registryKey"] = registry_key
        if failure_prompt is not _UNSET:
            updates["failurePrompt"] = failure_prompt
        if process_close_timeout_ms is not _UNSET:
            updates["processCloseTimeoutMs"] = process_close_timeout_ms
        for k, v in updates.items():
            if v is None:
                self._upgrade.pop(k, None)
            else:
                self._upgrade[k] = v
        return self

    def uninstall(
        self,
        *,
        enabled: bool = _UNSET,
        auto_uninstall: bool = _UNSET,
        filename: str = _UNSET,
        payload: UninstallerPayloadMode | str = _UNSET,
        delete_install_dir: bool = _UNSET,
        run: RunSlot = None,
    ) -> Installer:
        if run is not None:
            if is_script_block(run):
                if self._uninst_run_script is not None or self._uninst_steps:
                    raise ValueError(
                        "Cannot assign an uninstall $script block when uninstall steps or another $script block are already present."
                    )
            elif callable(run) or (isinstance(run, Sequence) and not isinstance(run, (str, bytes))):
                if self._uninst_run_script is not None:
                    raise ValueError(
                        "Cannot mix uninstall statement steps with an existing uninstall $script block."
                    )
            else:
                raise TypeError(f"Unsupported uninstall run handler: {type(run).__name__}")
        if self._uninstall is None:
            self._uninstall = {
                "enabled": True,
                "autoUninstall": True,
                "filename": "uninstall.exe",
                "payload": _enum_val(UninstallerPayloadMode.COMPACT),
                "deleteInstallDir": True,
            }
        if enabled is not _UNSET:
            self._uninstall["enabled"] = bool(enabled)
        if auto_uninstall is not _UNSET:
            self._uninstall["autoUninstall"] = bool(auto_uninstall)
        if filename is not _UNSET:
            self._uninstall["filename"] = filename
        if payload is not _UNSET:
            self._uninstall["payload"] = _enum_val(payload)
        if delete_install_dir is not _UNSET:
            self._uninstall["deleteInstallDir"] = bool(delete_install_dir)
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
        return self

    @overload
    def uninstall_run(self, handler: None = None) -> ScriptBuilder: ...

    @overload
    def uninstall_run(self, handler: CallbackLike) -> Installer: ...

    def uninstall_run(self, handler: RunSlot = None) -> ScriptBuilder | Installer:
        if self._uninstall is None:
            self.uninstall()
        if handler is None:
            if self._uninst_run_script is not None:
                raise ValueError(
                    "Cannot mix uninstall statement steps with an existing uninstall $script block."
                )
            return ScriptBuilder(registry=self._uninst_registry, target_list=self._uninst_steps)
        if is_script_block(handler):
            if self._uninst_run_script is not None or self._uninst_steps:
                raise ValueError(
                    "Cannot assign an uninstall $script block when uninstall steps or another $script block are already present."
                )
            self._uninst_run_script = dict(handler)  # type: ignore[arg-type]
            return self
        if callable(handler):
            if self._uninst_run_script is not None:
                raise ValueError(
                    "Cannot mix uninstall statement steps with an existing uninstall $script block."
                )
            builder = ScriptBuilder(registry=self._uninst_registry, target_list=self._uninst_steps)
            handler(builder)
            return self
        if isinstance(handler, Sequence) and not isinstance(handler, (str, bytes)):
            if self._uninst_run_script is not None:
                raise ValueError(
                    "Cannot mix uninstall statement steps with an existing uninstall $script block."
                )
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
    @overload
    def function(
        self,
        name: str,
        body: None = None,
        *,
        params: Sequence[str] = (),
    ) -> ScriptBuilder: ...

    @overload
    def function(
        self,
        name: str,
        body: CallbackLike,
        *,
        params: Sequence[str] = (),
    ) -> Installer: ...

    def function(
        self,
        name: str,
        body: CallbackLike | None = None,
        *,
        params: Sequence[str] = (),
    ) -> ScriptBuilder | Installer:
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

    @overload
    def uninstall_function(
        self,
        name: str,
        body: None = None,
        *,
        params: Sequence[str] = (),
    ) -> ScriptBuilder: ...

    @overload
    def uninstall_function(
        self,
        name: str,
        body: CallbackLike,
        *,
        params: Sequence[str] = (),
    ) -> Installer: ...

    def uninstall_function(
        self,
        name: str,
        body: CallbackLike | None = None,
        *,
        params: Sequence[str] = (),
    ) -> ScriptBuilder | Installer:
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
    ) -> ScriptBuilder | Installer:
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

    @overload
    def on_init(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_init(self, handler: CallbackLike) -> Installer: ...
    def on_init(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self._set_callback(self._callbacks, self._registry, "onInit", handler)

    @overload
    def on_inst_success(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_inst_success(self, handler: CallbackLike) -> Installer: ...
    def on_inst_success(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self._set_callback(self._callbacks, self._registry, "onInstSuccess", handler)

    @overload
    def on_inst_failed(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_inst_failed(self, handler: CallbackLike) -> Installer: ...
    def on_inst_failed(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self._set_callback(self._callbacks, self._registry, "onInstFailed", handler)

    @overload
    def on_user_abort(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_user_abort(self, handler: CallbackLike) -> Installer: ...
    def on_user_abort(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self._set_callback(self._callbacks, self._registry, "onUserAbort", handler)

    @overload
    def on_gui_init(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_gui_init(self, handler: CallbackLike) -> Installer: ...
    def on_gui_init(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self._set_callback(self._callbacks, self._registry, "onGuiInit", handler)

    @overload
    def on_gui_end(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_gui_end(self, handler: CallbackLike) -> Installer: ...
    def on_gui_end(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self._set_callback(self._callbacks, self._registry, "onGuiEnd", handler)

    @overload
    def on_mouse_over_section(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_mouse_over_section(self, handler: CallbackLike) -> Installer: ...
    def on_mouse_over_section(
        self, handler: CallbackLike | None = None
    ) -> ScriptBuilder | Installer:
        return self._set_callback(self._callbacks, self._registry, "onMouseOverSection", handler)

    @overload
    def on_verify_inst_dir(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_verify_inst_dir(self, handler: CallbackLike) -> Installer: ...
    def on_verify_inst_dir(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self._set_callback(self._callbacks, self._registry, "onVerifyInstDir", handler)

    @overload
    def on_sel_change(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_sel_change(self, handler: CallbackLike) -> Installer: ...
    def on_sel_change(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self._set_callback(self._callbacks, self._registry, "onSelChange", handler)

    @overload
    def on_reboot_failed(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_reboot_failed(self, handler: CallbackLike) -> Installer: ...
    def on_reboot_failed(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self._set_callback(self._callbacks, self._registry, "onRebootFailed", handler)

    @overload
    def uninstall_callback(self, slot: str, handler: None = None) -> ScriptBuilder: ...
    @overload
    def uninstall_callback(self, slot: str, handler: CallbackLike) -> Installer: ...
    def uninstall_callback(
        self, slot: str, handler: CallbackLike | None = None
    ) -> ScriptBuilder | Installer:
        return self._set_callback(self._uninstall_callbacks, self._uninst_registry, slot, handler)

    @overload
    def on_uninst_init(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_uninst_init(self, handler: CallbackLike) -> Installer: ...
    def on_uninst_init(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self.uninstall_callback("onInit", handler)

    @overload
    def on_uninst_success(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_uninst_success(self, handler: CallbackLike) -> Installer: ...
    def on_uninst_success(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self.uninstall_callback("onInstSuccess", handler)

    @overload
    def on_uninst_failed(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_uninst_failed(self, handler: CallbackLike) -> Installer: ...
    def on_uninst_failed(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self.uninstall_callback("onInstFailed", handler)

    @overload
    def on_uninst_user_abort(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_uninst_user_abort(self, handler: CallbackLike) -> Installer: ...
    def on_uninst_user_abort(
        self, handler: CallbackLike | None = None
    ) -> ScriptBuilder | Installer:
        return self.uninstall_callback("onUserAbort", handler)

    @overload
    def on_uninst_gui_init(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_uninst_gui_init(self, handler: CallbackLike) -> Installer: ...
    def on_uninst_gui_init(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self.uninstall_callback("onGuiInit", handler)

    @overload
    def on_uninst_gui_end(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_uninst_gui_end(self, handler: CallbackLike) -> Installer: ...
    def on_uninst_gui_end(self, handler: CallbackLike | None = None) -> ScriptBuilder | Installer:
        return self.uninstall_callback("onGuiEnd", handler)

    @overload
    def on_uninst_mouse_over_section(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_uninst_mouse_over_section(self, handler: CallbackLike) -> Installer: ...
    def on_uninst_mouse_over_section(
        self, handler: CallbackLike | None = None
    ) -> ScriptBuilder | Installer:
        return self.uninstall_callback("onMouseOverSection", handler)

    @overload
    def on_uninst_verify_inst_dir(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_uninst_verify_inst_dir(self, handler: CallbackLike) -> Installer: ...
    def on_uninst_verify_inst_dir(
        self, handler: CallbackLike | None = None
    ) -> ScriptBuilder | Installer:
        return self.uninstall_callback("onVerifyInstDir", handler)

    @overload
    def on_uninst_sel_change(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_uninst_sel_change(self, handler: CallbackLike) -> Installer: ...
    def on_uninst_sel_change(
        self, handler: CallbackLike | None = None
    ) -> ScriptBuilder | Installer:
        return self.uninstall_callback("onSelChange", handler)

    @overload
    def on_uninst_reboot_failed(self, handler: None = None) -> ScriptBuilder: ...
    @overload
    def on_uninst_reboot_failed(self, handler: CallbackLike) -> Installer: ...
    def on_uninst_reboot_failed(
        self, handler: CallbackLike | None = None
    ) -> ScriptBuilder | Installer:
        return self.uninstall_callback("onRebootFailed", handler)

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

    @overload
    def dump_ir(self, *, disasm: Literal[False] = False, **kwargs: Any) -> dict[str, Any]: ...

    @overload
    def dump_ir(self, *, disasm: Literal[True], **kwargs: Any) -> str: ...

    def dump_ir(self, **kwargs: Any) -> Union[dict[str, Any], str]:
        return cli.dump_ir(self, **kwargs)

    def build(self, **kwargs: Any) -> cli.BuildReport:
        return cli.build(self, **kwargs)


__all__ = ["Installer", "Section"]
