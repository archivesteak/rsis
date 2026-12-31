"""UI configuration, wizard pages, flex layout containers, and custom controls."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import os
from typing import Any, Mapping, Sequence, Union, overload

from .enums import (
    Backdrop,
    BrandingPosition,
    BrandingTrim,
    ColorScheme,
    ControlKind,
    CornerPreference,
    ImageFit,
    LayoutAlign,
    LayoutJustify,
    LayoutKind,
    PageKind,
    RegRoot,
    UiTheme,
)
from .expr import is_script_block
from .script import CallbackLike, FunctionRegistry, ScriptBuilder

EdgesLike = Union[int, tuple[int, int], tuple[int, int, int, int], list[int]]


def _enum_val(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


def _drop_none(data: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}


def _to_subconfig_dict(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return dict(value.to_dict())
    if isinstance(value, Mapping):
        return {k: _enum_val(v) if isinstance(v, Enum) else v for k, v in value.items()}
    raise TypeError(f"Expected typed config dataclass or mapping, got {type(value).__name__}")


@dataclass(frozen=True)
class WelcomePage:
    """Typed MUI2 welcome page configuration (`WelcomePageSpec`)."""

    title: str | None = None
    title_3lines: bool | None = None
    text: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _drop_none(
            {
                "title": self.title,
                "title3Lines": self.title_3lines,
                "text": self.text,
            }
        )


@dataclass(frozen=True)
class LicensePage:
    """Typed license page configuration (`LicensePageSpec`)."""

    file: str | os.PathLike[str] | None = None
    text: str | None = None
    checkbox: bool | None = None
    checkbox_text: str | None = None
    radio_buttons: bool | None = None
    radio_accept_text: str | None = None
    radio_decline_text: str | None = None
    force_selection: bool | None = None
    text_top: str | None = None
    text_bottom: str | None = None
    button_text: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _drop_none(
            {
                "file": os.fspath(self.file) if self.file is not None else None,
                "text": self.text,
                "checkbox": self.checkbox,
                "checkboxText": self.checkbox_text,
                "radioButtons": self.radio_buttons,
                "radioAcceptText": self.radio_accept_text,
                "radioDeclineText": self.radio_decline_text,
                "forceSelection": self.force_selection,
                "textTop": self.text_top,
                "textBottom": self.text_bottom,
                "buttonText": self.button_text,
            }
        )


@dataclass(frozen=True)
class StartMenu:
    """Typed Start Menu page configuration (`StartMenuSpec`)."""

    default_folder: str | None = None
    registry_root: RegRoot | str | None = None
    registry_key: str | None = None
    registry_value: str | None = None
    var_name: str | None = None
    no_disable: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return _drop_none(
            {
                "defaultFolder": self.default_folder,
                "registryRoot": _enum_val(self.registry_root)
                if self.registry_root is not None
                else None,
                "registryKey": self.registry_key,
                "registryValue": self.registry_value,
                "varName": self.var_name,
                "noDisable": self.no_disable,
            }
        )


@dataclass(frozen=True)
class FinishPage:
    """Typed MUI2 finish page configuration (`FinishPageSpec`)."""

    title: str | None = None
    title_3lines: bool | None = None
    text: str | None = None
    text_reboot: str | None = None
    run: str | None = None
    run_parameters: str | None = None
    run_text: str | None = None
    run_not_checked: bool | None = None
    show_readme: str | None = None
    show_readme_text: str | None = None
    show_readme_not_checked: bool | None = None
    link_text: str | None = None
    link_location: str | None = None
    no_reboot_support: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return _drop_none(
            {
                "title": self.title,
                "title3Lines": self.title_3lines,
                "text": self.text,
                "textReboot": self.text_reboot,
                "run": self.run,
                "runParameters": self.run_parameters,
                "runText": self.run_text,
                "runNotChecked": self.run_not_checked,
                "showReadme": self.show_readme,
                "showReadmeText": self.show_readme_text,
                "showReadmeNotChecked": self.show_readme_not_checked,
                "linkText": self.link_text,
                "linkLocation": self.link_location,
                "noRebootSupport": self.no_reboot_support,
            }
        )


@dataclass(frozen=True)
class ButtonTexts:
    """Typed wizard button label overrides (`ButtonTextsSpec`)."""

    next: str | None = None
    back: str | None = None
    cancel: str | None = None
    install: str | None = None
    uninstall: str | None = None
    close: str | None = None
    browse: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _drop_none(
            {
                "next": self.next,
                "back": self.back,
                "cancel": self.cancel,
                "install": self.install,
                "uninstall": self.uninstall,
                "close": self.close,
                "browse": self.browse,
            }
        )


@dataclass(frozen=True)
class FileErrorText:
    """Typed file extraction error prompt strings (`FileErrorTextSpec`)."""

    text: str | None = None
    no_ignore: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _drop_none({"text": self.text, "noIgnore": self.no_ignore})


@dataclass(frozen=True)
class VersionInfo:
    """Typed PE VS_VERSION_INFO metadata (`SpecVersionInfo`)."""

    product_version: str | None = None
    file_version: str | None = None
    company_name: str | None = None
    file_description: str | None = None
    legal_copyright: str | None = None
    product_name: str | None = None
    original_filename: str | None = None
    internal_name: str | None = None
    comments: str | None = None
    legal_trademarks: str | None = None
    private_build: str | None = None
    special_build: str | None = None
    lang_id: int | None = None
    codepage: int | None = None
    extra_keys: Mapping[str, str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _drop_none(
            {
                "productVersion": self.product_version,
                "fileVersion": self.file_version,
                "companyName": self.company_name,
                "fileDescription": self.file_description,
                "legalCopyright": self.legal_copyright,
                "productName": self.product_name,
                "originalFilename": self.original_filename,
                "internalName": self.internal_name,
                "comments": self.comments,
                "legalTrademarks": self.legal_trademarks,
                "privateBuild": self.private_build,
                "specialBuild": self.special_build,
                "langId": self.lang_id,
                "codepage": self.codepage,
                "extraKeys": dict(self.extra_keys) if self.extra_keys is not None else None,
            }
        )


@dataclass(frozen=True)
class BrandingImage:
    """Typed classic branding bitmap configuration (`BrandingImageSpec`)."""

    file: str | os.PathLike[str]
    position: BrandingPosition | str | None = None
    width: int | None = None
    height: int | None = None
    padding: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return _drop_none(
            {
                "file": os.fspath(self.file),
                "position": _enum_val(self.position) if self.position is not None else None,
                "width": self.width,
                "height": self.height,
                "padding": self.padding,
            }
        )


@dataclass(frozen=True)
class Branding:
    """Typed footer branding configuration (`BrandingSpec`)."""

    text: str | None = None
    trim: BrandingTrim | str | None = None
    image: BrandingImage | Mapping[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _drop_none(
            {
                "text": self.text,
                "trim": _enum_val(self.trim) if self.trim is not None else None,
                "image": _to_subconfig_dict(self.image),
            }
        )


@dataclass(frozen=True)
class ExtraIcon:
    """Typed extra PE icon resource (`ExtraIconSpec`)."""

    id: int
    file: str | os.PathLike[str]

    def to_dict(self) -> dict[str, Any]:
        return {"id": int(self.id), "file": os.fspath(self.file)}


@dataclass(frozen=True)
class ManifestAppend:
    """Typed custom PE manifest XML append entry (`ManifestAppendSpec`)."""

    xpath: str
    xml: str

    def to_dict(self) -> dict[str, Any]:
        return {"xpath": self.xpath, "xml": self.xml}


def _normalize_edges(edges: EdgesLike | None) -> int | list[int] | None:
    if edges is None:
        return None
    if isinstance(edges, bool):
        raise TypeError("Edges must be an int or sequence of 2 or 4 ints, not bool")
    if isinstance(edges, int):
        return edges
    items = list(edges)
    if len(items) not in (2, 4):
        raise ValueError(f"Edges sequence must have length 2 or 4, got {len(items)}")
    return [int(x) for x in items]


def _attach_handler(
    registry: FunctionRegistry,
    target: dict[str, Any],
    field: str,
    prefix: str,
    handler: CallbackLike | None,
) -> ScriptBuilder | None:
    """Wire a callback onto `target[field]`.

    - `handler is None`: synthesize a unique `SpecFunction` immediately and return a
      `ScriptBuilder` usable as `with obj.on_click() as ctx:`.
    - `handler` provided: resolve/synthesize immediately and return `None`.
    """
    if handler is None:
        name = registry.unique_name(prefix)
        stmts: list[dict[str, Any]] = []
        target[field] = name
        # Register immediately via the shared list reference so both `with` and non-`with` usage work.
        registry._entries.append({"name": name, "params": [], "body": stmts})
        return ScriptBuilder(registry=registry, target_list=stmts)

    fn_name = registry.register_callback(prefix, handler)
    target[field] = fn_name
    return None


class Control:
    """Leaf `SpecCustomControl` supporting inline/context-manager event handlers."""

    def __init__(
        self,
        registry: FunctionRegistry,
        control_id: str,
        kind: ControlKind | str,
        *,
        x: int = 0,
        y: int = 0,
        width: int = 0,
        height: int = 0,
        text: str = "",
        bind_var: str | None = None,
        options: Sequence[str] | None = None,
        checked: bool = False,
        flags: int = 0,
        on_change: CallbackLike | None = None,
        on_click: CallbackLike | None = None,
        font_name: str | None = None,
        font_size: int = 0,
        bold: bool = False,
        color: int | None = None,
        bg_color: int | None = None,
        bg_transparent: bool = False,
        placeholder: str | None = None,
        tooltip: str | None = None,
        border_radius: int = 0,
        border_color: int | None = None,
        gradient_to: int | None = None,
        gradient_angle: int = 0,
        src: str | None = None,
        fit: ImageFit | str = ImageFit.CONTAIN,
        value: int = 0,
        min_value: int = 0,
        max_value: int = 0,
        marquee: bool = False,
        disabled: bool = False,
        hidden: bool = False,
        flex: int = 0,
        min_width: int = 0,
        min_height: int = 0,
        max_width: int = 0,
        max_height: int = 0,
        col_span: int = 0,
        margin: EdgesLike | None = None,
    ) -> None:
        self._registry = registry
        self.id = control_id
        self._data: dict[str, Any] = _drop_none(
            {
                "id": control_id,
                "kind": _enum_val(kind),
                "x": x,
                "y": y,
                "width": width,
                "height": height,
                "text": text,
                "bindVar": bind_var,
                "options": list(options) if options is not None else [],
                "checked": checked,
                "flags": flags,
                "fontName": font_name,
                "fontSize": font_size,
                "bold": bold,
                "color": color,
                "bgColor": bg_color,
                "bgTransparent": bg_transparent,
                "placeholder": placeholder,
                "tooltip": tooltip,
                "borderRadius": border_radius,
                "borderColor": border_color,
                "gradientTo": gradient_to,
                "gradientAngle": gradient_angle,
                "src": src,
                "fit": _enum_val(fit),
                "value": value,
                "min": min_value,
                "max": max_value,
                "marquee": marquee,
                "disabled": disabled,
                "hidden": hidden,
                "flex": flex,
                "minWidth": min_width,
                "minHeight": min_height,
                "maxWidth": max_width,
                "maxHeight": max_height,
                "colSpan": col_span,
                "margin": _normalize_edges(margin),
            }
        )
        if on_click is not None:
            self.on_click(on_click)
        if on_change is not None:
            self.on_change(on_change)

    @overload
    def on_click(self, handler: None = None) -> ScriptBuilder: ...

    @overload
    def on_click(self, handler: CallbackLike) -> Control: ...

    def on_click(self, handler: CallbackLike | None = None) -> ScriptBuilder | Control:
        """Attach an `onClick` handler (context manager when omitted, fluent when passed)."""
        builder = _attach_handler(
            self._registry, self._data, "onClick", f"click_{self.id}", handler
        )
        return builder if builder is not None else self

    @overload
    def on_change(self, handler: None = None) -> ScriptBuilder: ...

    @overload
    def on_change(self, handler: CallbackLike) -> Control: ...

    def on_change(self, handler: CallbackLike | None = None) -> ScriptBuilder | Control:
        """Attach an `onChange` handler (context manager when omitted, fluent when passed)."""
        builder = _attach_handler(
            self._registry, self._data, "onChange", f"change_{self.id}", handler
        )
        return builder if builder is not None else self

    def to_dict(self) -> dict[str, Any]:
        return dict(self._data)


class _ControlHostMixin:
    """Shared factory methods for leaf controls on both `LayoutContainer` and `Page`."""

    _registry: FunctionRegistry

    def _add_control(self, control: Control) -> Control:
        raise NotImplementedError

    def control(self, control_id: str, kind: ControlKind | str, **kwargs: Any) -> Control:
        return self._add_control(Control(self._registry, control_id, kind, **kwargs))

    def label(self, control_id: str, text: str = "", **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.LABEL, text=text, **kwargs)

    def text_input(
        self,
        control_id: str,
        text: str = "",
        *,
        bind_var: str | None = None,
        placeholder: str | None = None,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.TEXT_INPUT,
            text=text,
            bind_var=bind_var,
            placeholder=placeholder,
            **kwargs,
        )

    def password_input(
        self,
        control_id: str,
        text: str = "",
        *,
        bind_var: str | None = None,
        placeholder: str | None = None,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.PASSWORD_INPUT,
            text=text,
            bind_var=bind_var,
            placeholder=placeholder,
            **kwargs,
        )

    def checkbox(
        self,
        control_id: str,
        text: str = "",
        *,
        checked: bool = False,
        bind_var: str | None = None,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.CHECKBOX,
            text=text,
            checked=checked,
            bind_var=bind_var,
            **kwargs,
        )

    def radio_button(
        self,
        control_id: str,
        text: str = "",
        *,
        checked: bool = False,
        bind_var: str | None = None,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.RADIO_BUTTON,
            text=text,
            checked=checked,
            bind_var=bind_var,
            **kwargs,
        )

    def combo_box(
        self,
        control_id: str,
        options: Sequence[str] = (),
        *,
        bind_var: str | None = None,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.COMBO_BOX,
            options=options,
            bind_var=bind_var,
            **kwargs,
        )

    def dir_picker(
        self,
        control_id: str,
        text: str = "",
        *,
        bind_var: str | None = None,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.DIR_PICKER,
            text=text,
            bind_var=bind_var,
            **kwargs,
        )

    def file_picker(
        self,
        control_id: str,
        text: str = "",
        *,
        bind_var: str | None = None,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.FILE_PICKER,
            text=text,
            bind_var=bind_var,
            **kwargs,
        )

    def group_box(self, control_id: str, text: str = "", **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.GROUP_BOX, text=text, **kwargs)

    def button(self, control_id: str, text: str = "", **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.BUTTON, text=text, **kwargs)

    def accent_button(self, control_id: str, text: str = "", **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.ACCENT_BUTTON, text=text, **kwargs)

    def link(self, control_id: str, text: str = "", **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.LINK, text=text, **kwargs)

    def progress_bar(
        self,
        control_id: str,
        *,
        value: int = 0,
        min_value: int = 0,
        max_value: int = 100,
        marquee: bool = False,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.PROGRESS_BAR,
            value=value,
            min_value=min_value,
            max_value=max_value,
            marquee=marquee,
            **kwargs,
        )

    def modern_progress(
        self,
        control_id: str,
        *,
        value: int = 0,
        min_value: int = 0,
        max_value: int = 100,
        marquee: bool = False,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.MODERN_PROGRESS,
            value=value,
            min_value=min_value,
            max_value=max_value,
            marquee=marquee,
            **kwargs,
        )

    def h_line(self, control_id: str, **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.H_LINE, **kwargs)

    def v_line(self, control_id: str, **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.V_LINE, **kwargs)

    def bitmap(self, control_id: str, src: str, **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.BITMAP, src=src, **kwargs)

    def icon(self, control_id: str, src: str, **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.ICON, src=src, **kwargs)

    def image(
        self,
        control_id: str,
        src: str,
        *,
        fit: ImageFit | str = ImageFit.CONTAIN,
        **kwargs: Any,
    ) -> Control:
        return self.control(control_id, ControlKind.IMAGE, src=src, fit=fit, **kwargs)

    def list_box(
        self,
        control_id: str,
        options: Sequence[str] = (),
        *,
        bind_var: str | None = None,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.LIST_BOX,
            options=options,
            bind_var=bind_var,
            **kwargs,
        )

    def rich_text(self, control_id: str, text: str = "", **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.RICH_TEXT, text=text, **kwargs)

    def card_control(self, control_id: str, text: str = "", **kwargs: Any) -> Control:
        return self.control(control_id, ControlKind.CARD, text=text, **kwargs)

    def canvas(
        self,
        control_id: str,
        *,
        height: int = 0,
        width: int = 0,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.CANVAS,
            width=width,
            height=height,
            **kwargs,
        )

    def slider(
        self,
        control_id: str,
        *,
        value: int = 0,
        min_value: int = 0,
        max_value: int = 100,
        bind_var: str | None = None,
        **kwargs: Any,
    ) -> Control:
        return self.control(
            control_id,
            ControlKind.SLIDER,
            value=value,
            min_value=min_value,
            max_value=max_value,
            bind_var=bind_var,
            **kwargs,
        )


class LayoutContainer(_ControlHostMixin):
    """Flex/grid/stack/card/spacer auto-layout container (`SpecLayoutContainer`)."""

    def __init__(
        self,
        registry: FunctionRegistry,
        kind: LayoutKind | str,
        *,
        node_id: str | None = None,
        gap: int = 0,
        padding: EdgesLike | None = None,
        margin: EdgesLike | None = None,
        align: LayoutAlign | str = LayoutAlign.STRETCH,
        justify: LayoutJustify | str = LayoutJustify.START,
        columns: int = 0,
        flex: int = 0,
        width: int = 0,
        height: int = 0,
        min_width: int = 0,
        min_height: int = 0,
        max_width: int = 0,
        max_height: int = 0,
        col_span: int = 0,
        bg_color: int | None = None,
        border_color: int | None = None,
        border_radius: int = 0,
        gradient_to: int | None = None,
        gradient_angle: int = 0,
    ) -> None:
        self._registry = registry
        self._children: list[LayoutContainer | Control] = []
        self._data: dict[str, Any] = _drop_none(
            {
                "type": _enum_val(kind),
                "id": node_id,
                "gap": gap,
                "padding": _normalize_edges(padding),
                "margin": _normalize_edges(margin),
                "align": _enum_val(align),
                "justify": _enum_val(justify),
                "columns": columns,
                "flex": flex,
                "width": width,
                "height": height,
                "minWidth": min_width,
                "minHeight": min_height,
                "maxWidth": max_width,
                "maxHeight": max_height,
                "colSpan": col_span,
                "bgColor": bg_color,
                "borderColor": border_color,
                "borderRadius": border_radius,
                "gradientTo": gradient_to,
                "gradientAngle": gradient_angle,
            }
        )

    def __enter__(self) -> LayoutContainer:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def _add_control(self, control: Control) -> Control:
        self._children.append(control)
        return control

    def _add_container(self, kind: LayoutKind | str, **kwargs: Any) -> LayoutContainer:
        if "id" in kwargs and "node_id" not in kwargs:
            kwargs["node_id"] = kwargs.pop("id")
        child = LayoutContainer(self._registry, kind, **kwargs)
        self._children.append(child)
        return child

    def column(self, **kwargs: Any) -> LayoutContainer:
        return self._add_container(LayoutKind.COLUMN, **kwargs)

    def row(self, **kwargs: Any) -> LayoutContainer:
        return self._add_container(LayoutKind.ROW, **kwargs)

    def grid(self, *, columns: int = 2, **kwargs: Any) -> LayoutContainer:
        return self._add_container(LayoutKind.GRID, columns=columns, **kwargs)

    def stack(self, **kwargs: Any) -> LayoutContainer:
        return self._add_container(LayoutKind.STACK, **kwargs)

    def card(self, **kwargs: Any) -> LayoutContainer:
        return self._add_container(LayoutKind.CARD, **kwargs)

    def spacer(self, *, flex: int = 1, **kwargs: Any) -> LayoutContainer:
        return self._add_container(LayoutKind.SPACER, flex=flex, **kwargs)

    def to_dict(self) -> dict[str, Any]:
        out = dict(self._data)
        out["children"] = [child.to_dict() for child in self._children]
        return out


class Page(_ControlHostMixin):
    """Wizard page or native custom screen (`SpecPage`)."""

    def __init__(
        self,
        registry: FunctionRegistry | None = None,
        kind: PageKind | str | None = None,
        *,
        dlg_id: int | None = None,
        pre_func: CallbackLike | None = None,
        show_func: CallbackLike | None = None,
        leave_func: CallbackLike | None = None,
        on_create: CallbackLike | None = None,
        on_show: CallbackLike | None = None,
        on_leave: CallbackLike | None = None,
        caption: str | None = None,
        header_title: str | None = None,
        header_subtitle: str | None = None,
        full_window: bool = False,
        finish_run_checked: bool | None = None,
        finish_readme_checked: bool | None = None,
        finish_link_url: str | None = None,
        back_text: str | None = None,
        next_text: str | None = None,
        click_next_text: str | None = None,
        cancel_text: str | None = None,
        dir_var: str | None = None,
        license: LicensePage | Mapping[str, Any] | None = None,
        flags: int = 0,
        parms: Sequence[str] = (),
    ) -> None:
        self._registry = registry if registry is not None else FunctionRegistry()
        self._kind: PageKind | str | None = kind
        self._controls: list[Control] = []
        self._layout: LayoutContainer | None = None
        self._has_on_create: bool = False
        self._data: dict[str, Any] = _drop_none(
            {
                "dlgId": dlg_id,
                "caption": caption,
                "headerTitle": header_title,
                "headerSubtitle": header_subtitle,
                "fullWindow": full_window,
                "finishRunChecked": finish_run_checked,
                "finishReadmeChecked": finish_readme_checked,
                "finishLinkUrl": finish_link_url,
                "backText": back_text,
                "nextText": next_text,
                "clickNextText": click_next_text,
                "cancelText": cancel_text,
                "dirVar": dir_var,
                "license": _to_subconfig_dict(license),
                "flags": flags,
                "parms": list(parms),
            }
        )
        if pre_func is not None:
            self.pre_func(pre_func)
        if show_func is not None:
            self.on_show(show_func)
        if on_show is not None:
            self.on_show(on_show)
        if on_create is not None:
            self.on_create(on_create)
        if leave_func is not None:
            self.leave_func(leave_func)
        if on_leave is not None:
            self.on_leave(on_leave)

    def __enter__(self) -> Page:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def _add_control(self, control: Control) -> Control:
        self._controls.append(control)
        return control

    def _set_layout(self, kind: LayoutKind | str, **kwargs: Any) -> LayoutContainer:
        if self._layout is not None:
            raise ValueError(
                "Page already has a root layout container; nest children inside it instead."
            )
        if "id" in kwargs and "node_id" not in kwargs:
            kwargs["node_id"] = kwargs.pop("id")
        container = LayoutContainer(self._registry, kind, **kwargs)
        self._layout = container
        return container

    def column(self, **kwargs: Any) -> LayoutContainer:
        return self._set_layout(LayoutKind.COLUMN, **kwargs)

    def row(self, **kwargs: Any) -> LayoutContainer:
        return self._set_layout(LayoutKind.ROW, **kwargs)

    def grid(self, *, columns: int = 2, **kwargs: Any) -> LayoutContainer:
        return self._set_layout(LayoutKind.GRID, columns=columns, **kwargs)

    def stack(self, **kwargs: Any) -> LayoutContainer:
        return self._set_layout(LayoutKind.STACK, **kwargs)

    def card(self, **kwargs: Any) -> LayoutContainer:
        return self._set_layout(LayoutKind.CARD, **kwargs)

    def spacer(self, *, flex: int = 1, **kwargs: Any) -> LayoutContainer:
        return self._set_layout(LayoutKind.SPACER, flex=flex, **kwargs)

    @overload
    def pre_func(self, handler: None = None) -> ScriptBuilder: ...

    @overload
    def pre_func(self, handler: CallbackLike) -> Page: ...

    def pre_func(self, handler: CallbackLike | None = None) -> ScriptBuilder | Page:
        builder = _attach_handler(self._registry, self._data, "preFunc", "page_pre", handler)
        return builder if builder is not None else self

    @overload
    def on_create(self, handler: None = None) -> ScriptBuilder: ...

    @overload
    def on_create(self, handler: CallbackLike) -> Page: ...

    def on_create(self, handler: CallbackLike | None = None) -> ScriptBuilder | Page:
        self._has_on_create = True
        if is_script_block(handler):
            self._data["onCreate"] = dict(handler)  # type: ignore[arg-type]
            return self
        builder = _attach_handler(self._registry, self._data, "preFunc", "page_create", handler)
        return builder if builder is not None else self

    @overload
    def on_show(self, handler: None = None) -> ScriptBuilder: ...

    @overload
    def on_show(self, handler: CallbackLike) -> Page: ...

    def on_show(self, handler: CallbackLike | None = None) -> ScriptBuilder | Page:
        if is_script_block(handler):
            self._data["onShow"] = dict(handler)  # type: ignore[arg-type]
            return self
        builder = _attach_handler(self._registry, self._data, "showFunc", "page_show", handler)
        return builder if builder is not None else self

    @overload
    def leave_func(self, handler: None = None) -> ScriptBuilder: ...

    @overload
    def leave_func(self, handler: CallbackLike) -> Page: ...

    def leave_func(self, handler: CallbackLike | None = None) -> ScriptBuilder | Page:
        builder = _attach_handler(self._registry, self._data, "leaveFunc", "page_leave", handler)
        return builder if builder is not None else self

    @overload
    def on_leave(self, handler: None = None) -> ScriptBuilder: ...

    @overload
    def on_leave(self, handler: CallbackLike) -> Page: ...

    def on_leave(self, handler: CallbackLike | None = None) -> ScriptBuilder | Page:
        if is_script_block(handler):
            self._data["onLeave"] = dict(handler)  # type: ignore[arg-type]
            return self
        builder = _attach_handler(self._registry, self._data, "leaveFunc", "page_leave", handler)
        return builder if builder is not None else self

    def to_dict(self) -> dict[str, Any]:
        out = dict(self._data)
        if self._kind is not None:
            out["kind"] = _enum_val(self._kind)
        elif self._controls or self._layout is not None:
            out["kind"] = PageKind.NATIVE_CUSTOM.value
        elif self._has_on_create or "onCreate" in out:
            out["kind"] = PageKind.CUSTOM.value
        else:
            out["kind"] = PageKind.NATIVE_CUSTOM.value
        out["controls"] = [ctrl.to_dict() for ctrl in self._controls]
        if self._layout is not None:
            out["layout"] = self._layout.to_dict()
        return out


def build_ui_config(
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
    button_texts: ButtonTexts | Mapping[str, str] | None = None,
    space_texts: str | Mapping[str, Any] | None = None,
    file_error_text: FileErrorText | Mapping[str, str] | None = None,
    welcome: WelcomePage | Mapping[str, Any] | None = None,
    license: LicensePage | Mapping[str, Any] | None = None,
    start_menu: StartMenu | Mapping[str, Any] | None = None,
    finish: FinishPage | Mapping[str, Any] | None = None,
    enable_last_page_cancel: bool = False,
    uninst_enable_last_page_cancel: bool = False,
) -> dict[str, Any]:
    """Build a partial/complete `UiSpec` dictionary omitting unset optional keys."""
    ws_dict: dict[str, int] | None = None
    if window_size is not None:
        if isinstance(window_size, Mapping):
            ws_dict = {"width": int(window_size["width"]), "height": int(window_size["height"])}
        else:
            ws_dict = {"width": int(window_size[0]), "height": int(window_size[1])}

    font_dict: dict[str, Any] | None = None
    if font is not None:
        if isinstance(font, Mapping):
            font_dict = dict(font)
        else:
            font_dict = {"faceName": str(font[0]), "size": int(font[1])}

    return _drop_none(
        {
            "theme": _enum_val(theme),
            "uiFile": ui_file,
            "checkBitmap": check_bitmap,
            "windowIcon": window_icon,
            "headerBitmap": header_bitmap,
            "headerBitmapRight": header_bitmap_right,
            "welcomeBitmap": welcome_bitmap,
            "unwelcomeBitmap": unwelcome_bitmap,
            "bgColor": bg_color,
            "textColor": text_color,
            "headerTransparentText": header_transparent_text,
            "windowSize": ws_dict,
            "resizable": resizable,
            "colorScheme": _enum_val(color_scheme),
            "backdrop": _enum_val(backdrop),
            "cornerPreference": _enum_val(corner_preference),
            "accentColor": accent_color,
            "font": font_dict,
            "bgGradient": dict(bg_gradient) if bg_gradient is not None else None,
            "bgFont": dict(bg_font) if bg_font is not None else None,
            "installColors": install_colors,
            "licenseBg": license_bg,
            "progressSmooth": progress_smooth,
            "progressColored": progress_colored,
            "caption": caption,
            "uninstallCaption": uninstall_caption,
            "completedText": completed_text,
            "buttonTexts": _to_subconfig_dict(button_texts),
            "spaceTexts": space_texts,
            "fileErrorText": _to_subconfig_dict(file_error_text),
            "welcome": _to_subconfig_dict(welcome),
            "license": _to_subconfig_dict(license),
            "startMenu": _to_subconfig_dict(start_menu),
            "finish": _to_subconfig_dict(finish),
            "enableLastPageCancel": enable_last_page_cancel,
            "uninstEnableLastPageCancel": uninst_enable_last_page_cancel,
        }
    )


__all__ = [
    "Branding",
    "BrandingImage",
    "ButtonTexts",
    "Control",
    "EdgesLike",
    "ExtraIcon",
    "FileErrorText",
    "FinishPage",
    "LayoutContainer",
    "LicensePage",
    "ManifestAppend",
    "Page",
    "StartMenu",
    "VersionInfo",
    "WelcomePage",
    "build_ui_config",
]
