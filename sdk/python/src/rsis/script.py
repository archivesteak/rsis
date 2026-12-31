"""Fluent and context-manager RSIS VM statement builder (`ScriptBuilder`)."""

from __future__ import annotations

from enum import Enum
from typing import Any, Callable, Iterable, Mapping, Sequence, Union, overload

from .enums import (
    ACCENT_SYSTEM,
    ACCENT_UNCHANGED,
    Backdrop,
    COLOR_DEFAULT,
    COLOR_TRANSPARENT,
    CanvasOp,
    ColorScheme,
    CornerPreference,
    EnvScope,
    NsDialogOp,
    OverwriteMode,
    RegRoot,
    RegValueKind,
    ShowWindowCmd,
    StartMenuOp,
    UiControlAction,
    UserInfoOp,
    WizardButton,
    WizardButtonAction,
)
from .expr import (
    CanvasArg,
    ExprLike,
    PathExprLike,
    is_script_block,
    to_canvas_expr,
    to_expr,
    to_path_expr,
)

CallbackLike = Union[
    str,
    Callable[["ScriptBuilder"], Any],
    Sequence[Mapping[str, Any]],
    Mapping[str, Any],
]


def _enum_val(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


def _expr_dict(value: ExprLike) -> dict[str, Any]:
    return to_expr(value).to_dict()


def _path_expr_dict(value: PathExprLike) -> dict[str, Any]:
    return to_path_expr(value).to_dict()


def _canvas_dict(value: CanvasArg) -> dict[str, Any]:
    return to_canvas_expr(value).to_dict()


def _fold_ascii(name: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in name)


_STMT_BODY_KEYS = frozenset(
    (
        "then_body",
        "thenBody",
        "else_body",
        "elseBody",
        "body",
        "try_body",
        "tryBody",
        "catch_body",
        "catchBody",
    )
)


def _rewrite_func_refs_in_expr(node: Any, rename_map: Mapping[str, str]) -> Any:
    if isinstance(node, list):
        return [_rewrite_func_refs_in_expr(item, rename_map) for item in node]
    if isinstance(node, dict):
        cloned = {
            k: _rewrite_func_refs_in_expr(v, rename_map)
            for k, v in node.items()
        }
        if cloned.get("type") == "call":
            func_name = cloned.get("func")
            if isinstance(func_name, str) and func_name in rename_map:
                cloned["func"] = rename_map[func_name]
        return cloned
    return node


def _rewrite_func_refs_in_stmts(stmts: Any, rename_map: Mapping[str, str]) -> Any:
    if not rename_map or not isinstance(stmts, list):
        return stmts
    out: list[Any] = []
    for stmt in stmts:
        if not isinstance(stmt, dict):
            out.append(stmt)
            continue
        cloned: dict[str, Any] = {}
        for k, v in stmt.items():
            if k in _STMT_BODY_KEYS:
                cloned[k] = _rewrite_func_refs_in_stmts(v, rename_map)
            else:
                cloned[k] = _rewrite_func_refs_in_expr(v, rename_map)
        st = cloned.get("type")
        if st == "uiRunAsync":
            for k in ("task_func", "taskFunc", "on_done_func", "onDoneFunc"):
                v = cloned.get(k)
                if isinstance(v, str) and v in rename_map:
                    cloned[k] = rename_map[v]
        elif st == "nsDialog":
            op = cloned.get("dialog_op") or cloned.get("dialogOp")
            args = cloned.get("args")
            if isinstance(args, list):
                new_args = list(args)
                if op in ("onClick", "onChange", "onNotify") and len(new_args) >= 2:
                    arg = new_args[1]
                    if isinstance(arg, dict) and arg.get("type") == "str" and arg.get("value") in rename_map:
                        new_args[1] = {**arg, "value": rename_map[arg["value"]]}
                elif op in ("onBack", "createTimer", "killTimer") and len(new_args) >= 1:
                    arg = new_args[0]
                    if isinstance(arg, dict) and arg.get("type") == "str" and arg.get("value") in rename_map:
                        new_args[0] = {**arg, "value": rename_map[arg["value"]]}
                cloned["args"] = new_args
        out.append(cloned)
    return out


class FunctionRegistry:
    """Tracks explicit and auto-synthesized `SpecFunction` entries without name collisions."""

    def __init__(self) -> None:
        self._entries: list[dict[str, Any]] = []
        self._used_names: set[str] = set()
        self._counter: int = 0

    def reserve(self, name: str) -> None:
        self._used_names.add(_fold_ascii(name))

    def unique_name(self, prefix: str = "fn") -> str:
        safe = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in prefix).strip("_") or "fn"
        while True:
            self._counter += 1
            candidate = f"__rsis_{safe}_{self._counter}"
            folded = _fold_ascii(candidate)
            if folded not in self._used_names:
                self._used_names.add(folded)
                return candidate

    def add_named(
        self,
        name: str,
        body: Sequence[Mapping[str, Any]] | Mapping[str, Any],
        params: Sequence[str] = (),
    ) -> str:
        folded = _fold_ascii(name)
        if folded in self._used_names:
            raise ValueError(f"Duplicate RSIS function name: {name!r} (ASCII case-insensitive)")
        self._used_names.add(folded)
        entry: dict[str, Any] = {
            "name": name,
            "params": list(params),
            "body": dict(body) if is_script_block(body) else [dict(s) for s in body],  # type: ignore[union-attr]
        }
        self._entries.append(entry)
        return name

    def register_callback(
        self,
        prefix: str,
        handler: CallbackLike,
        *,
        params: Sequence[str] = (),
    ) -> str:
        """Resolve a callback to a function name, auto-synthesizing a `SpecFunction` when inline."""
        if isinstance(handler, str):
            return handler
        name = self.unique_name(prefix)
        if callable(handler):
            builder = ScriptBuilder(registry=self)
            handler(builder)
            self._entries.append({"name": name, "params": list(params), "body": builder.to_list()})
            return name
        if is_script_block(handler):
            resolved_params = list(params) if params else list(handler.get("params", []))  # type: ignore[union-attr]
            self._entries.append({"name": name, "params": resolved_params, "body": dict(handler)})  # type: ignore[arg-type]
            return name
        if isinstance(handler, Sequence) and not isinstance(handler, (str, bytes)):
            self._entries.append(
                {"name": name, "params": list(params), "body": [dict(s) for s in handler]}
            )
            return name
        raise TypeError(
            f"Unsupported callback handler type: {type(handler).__name__}. "
            "Expected function name str, callable, Stmt list, or script_block()."
        )

    def extend_from(self, other: FunctionRegistry) -> None:
        """Merge entries synthesized inside a standalone builder into this registry."""
        rename_map: dict[str, str] = {}
        staged: list[dict[str, Any]] = []
        for entry in other._entries:
            name = str(entry["name"])
            folded = _fold_ascii(name)
            if folded not in self._used_names:
                self._used_names.add(folded)
                staged.append(dict(entry))
            else:
                new_name = self.unique_name(name)
                rename_map[name] = new_name
                staged.append(
                    {
                        "name": new_name,
                        "params": list(entry.get("params", [])),
                        "body": entry["body"],
                    }
                )
        for entry in staged:
            if rename_map and isinstance(entry.get("body"), list):
                entry["body"] = _rewrite_func_refs_in_stmts(entry["body"], rename_map)
            self._entries.append(entry)

    def to_list(self) -> list[dict[str, Any]]:
        return [dict(entry) for entry in self._entries]


class _BlockContext:
    """Context manager pushing and popping a nested statement list."""

    def __init__(
        self,
        builder: ScriptBuilder,
        target_list: list[dict[str, Any]],
        *,
        on_enter: Callable[[], None] | None = None,
        on_exit: Callable[[], None] | None = None,
    ) -> None:
        self._builder = builder
        self._target_list = target_list
        self._on_enter = on_enter
        self._on_exit = on_exit

    def __enter__(self) -> ScriptBuilder:
        if self._on_enter is not None:
            self._on_enter()
        self._builder._push_block(self._target_list)
        return self._builder

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._builder._pop_block()
        if self._on_exit is not None:
            self._on_exit()


class _CanvasTarget:
    """Scoped Direct2D Canvas handle bound to a single target control id."""

    def __init__(self, canvas: _CanvasNamespace, target: ExprLike) -> None:
        self._canvas = canvas
        self._target = target

    def __enter__(self) -> _CanvasTarget:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def op(self, opcode: CanvasOp | int, args: Iterable[CanvasArg] = ()) -> _CanvasTarget:
        self._canvas.op(self._target, opcode, args)
        return self

    def clear(self, color: CanvasArg, alpha: CanvasArg = 1) -> _CanvasTarget:
        self._canvas.clear(self._target, color, alpha)
        return self

    def fill_rect(
        self,
        x: CanvasArg,
        y: CanvasArg,
        w: CanvasArg,
        h: CanvasArg,
        color: CanvasArg,
        radius: CanvasArg = 0,
        alpha: CanvasArg = 1,
    ) -> _CanvasTarget:
        self._canvas.fill_rect(self._target, x, y, w, h, color, radius, alpha)
        return self

    def stroke_rect(
        self,
        x: CanvasArg,
        y: CanvasArg,
        w: CanvasArg,
        h: CanvasArg,
        color: CanvasArg,
        stroke_width: CanvasArg = 1,
        radius: CanvasArg = 0,
        alpha: CanvasArg = 1,
    ) -> _CanvasTarget:
        self._canvas.stroke_rect(self._target, x, y, w, h, color, stroke_width, radius, alpha)
        return self

    def fill_gradient(
        self,
        x: CanvasArg,
        y: CanvasArg,
        w: CanvasArg,
        h: CanvasArg,
        from_color: CanvasArg,
        to_color: CanvasArg,
        angle_deg: CanvasArg = 0,
        radius: CanvasArg = 0,
    ) -> _CanvasTarget:
        self._canvas.fill_gradient(
            self._target, x, y, w, h, from_color, to_color, angle_deg, radius
        )
        return self

    def fill_circle(
        self,
        cx: CanvasArg,
        cy: CanvasArg,
        r: CanvasArg,
        color: CanvasArg,
        alpha: CanvasArg = 1,
    ) -> _CanvasTarget:
        self._canvas.fill_circle(self._target, cx, cy, r, color, alpha)
        return self

    def stroke_circle(
        self,
        cx: CanvasArg,
        cy: CanvasArg,
        r: CanvasArg,
        color: CanvasArg,
        stroke_width: CanvasArg = 1,
        alpha: CanvasArg = 1,
    ) -> _CanvasTarget:
        self._canvas.stroke_circle(self._target, cx, cy, r, color, stroke_width, alpha)
        return self

    def draw_line(
        self,
        x1: CanvasArg,
        y1: CanvasArg,
        x2: CanvasArg,
        y2: CanvasArg,
        color: CanvasArg,
        stroke_width: CanvasArg = 1,
        alpha: CanvasArg = 1,
    ) -> _CanvasTarget:
        self._canvas.draw_line(self._target, x1, y1, x2, y2, color, stroke_width, alpha)
        return self

    def draw_text(
        self,
        text: CanvasArg,
        x: CanvasArg,
        y: CanvasArg,
        w: CanvasArg,
        h: CanvasArg,
        color: CanvasArg,
        font_size: CanvasArg = 14,
        bold: CanvasArg = False,
        font_name: CanvasArg = "Segoe UI",
        align: CanvasArg = "left",
    ) -> _CanvasTarget:
        self._canvas.draw_text(
            self._target, text, x, y, w, h, color, font_size, bold, font_name, align
        )
        return self

    def draw_image(
        self,
        src: CanvasArg,
        x: CanvasArg,
        y: CanvasArg,
        w: CanvasArg,
        h: CanvasArg,
        opacity: CanvasArg = 1,
    ) -> _CanvasTarget:
        self._canvas.draw_image(self._target, src, x, y, w, h, opacity)
        return self

    def flush(self) -> _CanvasTarget:
        self._canvas.flush(self._target)
        return self


class _CanvasNamespace:
    """Direct2D Canvas operations (`uiCanvas` opcodes `0..=9`), enforcing float-as-string."""

    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script

    def for_target(self, target: ExprLike) -> _CanvasTarget:
        """Return a scoped handle bound to `target` (usable directly or as a context manager)."""
        return _CanvasTarget(self, target)

    def target(self, target: ExprLike) -> _CanvasTarget:
        """Context-manager alias for `for_target(target)`."""
        return self.for_target(target)

    def op(self, target: ExprLike, opcode: CanvasOp | int, args: Iterable[CanvasArg] = ()) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "uiCanvas",
                "target": _expr_dict(target),
                "op": int(opcode),
                "args": [_canvas_dict(a) for a in args],
            }
        )

    def clear(self, target: ExprLike, color: CanvasArg, alpha: CanvasArg = 1) -> ScriptBuilder:
        return self.op(target, CanvasOp.CLEAR, [color, alpha])

    def fill_rect(
        self,
        target: ExprLike,
        x: CanvasArg,
        y: CanvasArg,
        w: CanvasArg,
        h: CanvasArg,
        color: CanvasArg,
        radius: CanvasArg = 0,
        alpha: CanvasArg = 1,
    ) -> ScriptBuilder:
        return self.op(target, CanvasOp.FILL_RECT, [x, y, w, h, color, radius, alpha])

    def stroke_rect(
        self,
        target: ExprLike,
        x: CanvasArg,
        y: CanvasArg,
        w: CanvasArg,
        h: CanvasArg,
        color: CanvasArg,
        stroke_width: CanvasArg = 1,
        radius: CanvasArg = 0,
        alpha: CanvasArg = 1,
    ) -> ScriptBuilder:
        return self.op(target, CanvasOp.STROKE_RECT, [x, y, w, h, color, stroke_width, radius, alpha])

    def fill_gradient(
        self,
        target: ExprLike,
        x: CanvasArg,
        y: CanvasArg,
        w: CanvasArg,
        h: CanvasArg,
        from_color: CanvasArg,
        to_color: CanvasArg,
        angle_deg: CanvasArg = 0,
        radius: CanvasArg = 0,
    ) -> ScriptBuilder:
        return self.op(
            target, CanvasOp.FILL_GRADIENT, [x, y, w, h, from_color, to_color, angle_deg, radius]
        )

    def fill_circle(
        self,
        target: ExprLike,
        cx: CanvasArg,
        cy: CanvasArg,
        r: CanvasArg,
        color: CanvasArg,
        alpha: CanvasArg = 1,
    ) -> ScriptBuilder:
        return self.op(target, CanvasOp.FILL_CIRCLE, [cx, cy, r, color, alpha])

    def stroke_circle(
        self,
        target: ExprLike,
        cx: CanvasArg,
        cy: CanvasArg,
        r: CanvasArg,
        color: CanvasArg,
        stroke_width: CanvasArg = 1,
        alpha: CanvasArg = 1,
    ) -> ScriptBuilder:
        return self.op(target, CanvasOp.STROKE_CIRCLE, [cx, cy, r, color, stroke_width, alpha])

    def draw_line(
        self,
        target: ExprLike,
        x1: CanvasArg,
        y1: CanvasArg,
        x2: CanvasArg,
        y2: CanvasArg,
        color: CanvasArg,
        stroke_width: CanvasArg = 1,
        alpha: CanvasArg = 1,
    ) -> ScriptBuilder:
        return self.op(target, CanvasOp.DRAW_LINE, [x1, y1, x2, y2, color, stroke_width, alpha])

    def draw_text(
        self,
        target: ExprLike,
        text: CanvasArg,
        x: CanvasArg,
        y: CanvasArg,
        w: CanvasArg,
        h: CanvasArg,
        color: CanvasArg,
        font_size: CanvasArg = 14,
        bold: CanvasArg = False,
        font_name: CanvasArg = "Segoe UI",
        align: CanvasArg = "left",
    ) -> ScriptBuilder:
        return self.op(
            target,
            CanvasOp.DRAW_TEXT,
            [text, x, y, w, h, color, font_size, bold, font_name, align],
        )

    def draw_image(
        self,
        target: ExprLike,
        src: CanvasArg,
        x: CanvasArg,
        y: CanvasArg,
        w: CanvasArg,
        h: CanvasArg,
        opacity: CanvasArg = 1,
    ) -> ScriptBuilder:
        return self.op(target, CanvasOp.DRAW_IMAGE, [src, x, y, w, h, opacity])

    def flush(self, target: ExprLike) -> ScriptBuilder:
        return self.op(target, CanvasOp.FLUSH, [])


class _UiNamespace:
    """UI control state (`0..=15`), wizard buttons (`0..=2`), theming, canvas, and async helpers."""

    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script
        self.canvas = _CanvasNamespace(script)

    def control_state(
        self,
        target: ExprLike,
        action: UiControlAction | int,
        args: Iterable[ExprLike] = (),
        *,
        result_var: str | None = None,
    ) -> ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "uiControlState",
            "target": _expr_dict(target),
            "action": int(action),
            "args": [_expr_dict(a) for a in args],
        }
        if result_var is not None:
            stmt["resultVar"] = result_var
        return self._s._emit(stmt)

    # All 16 UiControlState actions (0..=15)
    def set_enabled(self, target: ExprLike, enabled: ExprLike) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_ENABLED, [enabled])

    def set_visible(self, target: ExprLike, visible: ExprLike) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_VISIBLE, [visible])

    def get_state(self, target: ExprLike, result_var: str) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.GET_STATE, [], result_var=result_var)

    def set_state(self, target: ExprLike, checked: ExprLike) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_STATE, [checked])

    def set_colors(
        self,
        target: ExprLike,
        fg_rgb: ExprLike = COLOR_DEFAULT,
        bg_rgb: ExprLike = COLOR_TRANSPARENT,
    ) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_COLORS, [fg_rgb, bg_rgb])

    def set_font(
        self,
        target: ExprLike,
        face: ExprLike,
        size_pt: ExprLike,
        weight: ExprLike = 400,
    ) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_FONT, [face, size_pt, weight])

    def add_item(self, target: ExprLike, text: ExprLike) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.ADD_ITEM, [text])

    def get_selection(self, target: ExprLike, result_var: str) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.GET_SELECTION, [], result_var=result_var)

    def set_image(self, target: ExprLike, resource_or_path: ExprLike) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_IMAGE, [resource_or_path])

    def get_text(self, target: ExprLike, result_var: str) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.GET_TEXT, [], result_var=result_var)

    def set_text(self, target: ExprLike, text: ExprLike) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_TEXT, [text])

    def set_bounds(
        self,
        target: ExprLike,
        x: ExprLike,
        y: ExprLike,
        w: ExprLike,
        h: ExprLike,
        raw_px: ExprLike = False,
    ) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_BOUNDS, [x, y, w, h, raw_px])

    def set_placeholder(self, target: ExprLike, text: ExprLike) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_PLACEHOLDER, [text])

    def set_progress(
        self,
        target: ExprLike,
        value: ExprLike,
        max_value: ExprLike | None = None,
    ) -> ScriptBuilder:
        args: list[ExprLike] = [value] if max_value is None else [value, max_value]
        return self.control_state(target, UiControlAction.SET_PROGRESS, args)

    def set_marquee(
        self,
        target: ExprLike,
        enabled: ExprLike,
        speed_ms: ExprLike = 30,
    ) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_MARQUEE, [enabled, speed_ms])

    def set_tooltip(self, target: ExprLike, text: ExprLike) -> ScriptBuilder:
        return self.control_state(target, UiControlAction.SET_TOOLTIP, [text])

    # Wizard buttons (which: 0=Next, 1=Back, 2=Cancel; action: 0=enabled, 1=visible, 2=text)
    def wizard_button(
        self,
        which: WizardButton | int,
        action: WizardButtonAction | int,
        value: ExprLike,
    ) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "uiWizardButton",
                "which": int(which),
                "action": int(action),
                "value": _expr_dict(value),
            }
        )

    def set_next_enabled(self, enabled: ExprLike) -> ScriptBuilder:
        return self._s._emit({"type": "uiSetNextEnabled", "enabled": _expr_dict(enabled)})

    def set_back_enabled(self, enabled: ExprLike) -> ScriptBuilder:
        return self.wizard_button(WizardButton.BACK, WizardButtonAction.ENABLED, enabled)

    def set_cancel_enabled(self, enabled: ExprLike) -> ScriptBuilder:
        return self.wizard_button(WizardButton.CANCEL, WizardButtonAction.ENABLED, enabled)

    def set_next_visible(self, visible: ExprLike) -> ScriptBuilder:
        return self.wizard_button(WizardButton.NEXT, WizardButtonAction.VISIBLE, visible)

    def set_back_visible(self, visible: ExprLike) -> ScriptBuilder:
        return self.wizard_button(WizardButton.BACK, WizardButtonAction.VISIBLE, visible)

    def set_cancel_visible(self, visible: ExprLike) -> ScriptBuilder:
        return self.wizard_button(WizardButton.CANCEL, WizardButtonAction.VISIBLE, visible)

    def set_next_text(self, text: ExprLike) -> ScriptBuilder:
        return self.wizard_button(WizardButton.NEXT, WizardButtonAction.TEXT, text)

    def set_back_text(self, text: ExprLike) -> ScriptBuilder:
        return self.wizard_button(WizardButton.BACK, WizardButtonAction.TEXT, text)

    def set_cancel_text(self, text: ExprLike) -> ScriptBuilder:
        return self.wizard_button(WizardButton.CANCEL, WizardButtonAction.TEXT, text)

    def set_control(self, control_id: ExprLike, value: ExprLike) -> ScriptBuilder:
        return self._s._emit(
            {"type": "uiSetControl", "id": _expr_dict(control_id), "value": _expr_dict(value)}
        )

    def set_theme(
        self,
        *,
        color_scheme: ColorScheme | str | ExprLike = "",
        backdrop: Backdrop | str | ExprLike = "",
        corner: CornerPreference | str | ExprLike = "",
        accent_color: ExprLike | None = ACCENT_UNCHANGED,
        reset_accent: bool = False,
    ) -> ScriptBuilder:
        """Apply live window theme updates (`-2` keeps accent unchanged, `-1` resets to system)."""
        if reset_accent:
            if accent_color not in (None, ACCENT_UNCHANGED, ACCENT_SYSTEM):
                raise ValueError("Cannot pass both reset_accent=True and an explicit accent_color")
            resolved_accent: ExprLike = ACCENT_SYSTEM
        elif accent_color is None:
            resolved_accent = ACCENT_UNCHANGED
        else:
            resolved_accent = accent_color
        return self._s._emit(
            {
                "type": "uiSetTheme",
                "colorScheme": _expr_dict(_enum_val(color_scheme)),
                "backdrop": _expr_dict(_enum_val(backdrop)),
                "corner": _expr_dict(_enum_val(corner)),
                "accentColor": _expr_dict(resolved_accent),
            }
        )

    def send_message(
        self,
        target: ExprLike,
        msg: ExprLike,
        w_param: ExprLike = 0,
        l_param: ExprLike = 0,
        *,
        result_var: str | None = None,
    ) -> ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "uiSendMessage",
            "target": _expr_dict(target),
            "msg": _expr_dict(msg),
            "wParam": _expr_dict(w_param),
            "lParam": _expr_dict(l_param),
        }
        if result_var is not None:
            stmt["resultVar"] = result_var
        return self._s._emit(stmt)

    def run_background(
        self,
        task: CallbackLike,
        on_done: CallbackLike | None = None,
    ) -> ScriptBuilder:
        """Schedule a background task function with an optional completion callback."""
        task_name = self._s._registry.register_callback("async_task", task)
        stmt: dict[str, Any] = {"type": "uiRunAsync", "taskFunc": task_name}
        if on_done is not None:
            stmt["onDoneFunc"] = self._s._registry.register_callback("async_done", on_done)
        return self._s._emit(stmt)

    def detail_print(self, text: ExprLike) -> ScriptBuilder:
        return self._s.detail_print(text)

    def message_box(
        self,
        text: ExprLike,
        flags: int = 0,
        *,
        silent_default: int | None = None,
        result_var: str | None = None,
    ) -> ScriptBuilder:
        return self._s.message_box(
            text, flags=flags, silent_default=silent_default, result_var=result_var
        )

    def set_header(self, title: ExprLike, subtitle: ExprLike = "") -> ScriptBuilder:
        return self._s._emit(
            {"type": "uiSetHeader", "title": _expr_dict(title), "subtitle": _expr_dict(subtitle)}
        )

    def set_branding_text(self, text: ExprLike) -> ScriptBuilder:
        return self._s._emit({"type": "setBrandingText", "text": _expr_dict(text)})

    def set_window_title(self, title: ExprLike) -> ScriptBuilder:
        return self._s._emit({"type": "setWindowTitle", "title": _expr_dict(title)})


class _FsNamespace:
    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script

    def set_out_dir(self, path: PathExprLike) -> ScriptBuilder:
        return self._s._emit({"type": "setOutDir", "path": _path_expr_dict(path)})

    def create_dir(self, path: PathExprLike) -> ScriptBuilder:
        return self._s._emit({"type": "createDir", "path": _path_expr_dict(path)})

    def extract_file(
        self,
        source: str,
        dest: PathExprLike,
        *,
        overwrite: OverwriteMode | str = OverwriteMode.ON,
        reserve: bool = False,
        no_compress: bool = False,
    ) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "extractFile",
                "source": source,
                "dest": _path_expr_dict(dest),
                "overwrite": _enum_val(overwrite),
                "reserve": bool(reserve),
                "noCompress": bool(no_compress),
            }
        )

    def delete_file(self, path: PathExprLike, *, reboot_ok: bool = False) -> ScriptBuilder:
        return self._s._emit(
            {"type": "deleteFile", "path": _path_expr_dict(path), "rebootOk": bool(reboot_ok)}
        )

    def rm_dir(
        self,
        path: PathExprLike,
        *,
        recursive: bool = False,
        reboot_ok: bool = False,
    ) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "rmDir",
                "path": _path_expr_dict(path),
                "recursive": bool(recursive),
                "rebootOk": bool(reboot_ok),
            }
        )

    def rename(
        self,
        source: PathExprLike,
        dest: PathExprLike,
        *,
        reboot_ok: bool = False,
    ) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "rename",
                "source": _path_expr_dict(source),
                "dest": _path_expr_dict(dest),
                "rebootOk": bool(reboot_ok),
            }
        )

    def copy_files(
        self,
        source: PathExprLike,
        dest: PathExprLike,
        *,
        silent: bool = False,
        files_only: bool = False,
    ) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "copyFiles",
                "source": _path_expr_dict(source),
                "dest": _path_expr_dict(dest),
                "silent": bool(silent),
                "filesOnly": bool(files_only),
            }
        )

    def set_file_attributes(self, path: PathExprLike, attributes: int) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "setFileAttributes",
                "path": _path_expr_dict(path),
                "attributes": int(attributes),
            }
        )

    def write_text_file(self, path: PathExprLike, content: ExprLike) -> ScriptBuilder:
        return self._s._emit(
            {"type": "writeTextFile", "path": _path_expr_dict(path), "content": _expr_dict(content)}
        )

    def create_shortcut(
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
    ) -> ScriptBuilder:
        shortcut: dict[str, Any] = {
            "link": link,
            "target": target,
            "iconIndex": int(icon_index),
            "hotkey": int(hotkey),
            "noWorkingDir": bool(no_working_dir),
            "removeOnUninstall": bool(remove_on_uninstall),
        }
        if parameters is not None:
            shortcut["parameters"] = parameters
        if icon_file is not None:
            shortcut["iconFile"] = icon_file
        if show_cmd is not None:
            shortcut["showCmd"] = _enum_val(show_cmd)
        if description is not None:
            shortcut["description"] = description
        return self._s._emit({"type": "createShortcut", "shortcut": shortcut})


class _RegNamespace:
    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script

    def write(
        self,
        root: RegRoot | str,
        subkey: ExprLike,
        name: ExprLike,
        value: ExprLike,
        *,
        kind: RegValueKind | str = RegValueKind.SZ,
    ) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "regWrite",
                "root": _enum_val(root),
                "subkey": _expr_dict(subkey),
                "name": _expr_dict(name),
                "kind": _enum_val(kind),
                "value": _expr_dict(value),
            }
        )

    def write_str(
        self,
        root: RegRoot | str,
        subkey: ExprLike,
        name: ExprLike,
        value: ExprLike,
    ) -> ScriptBuilder:
        return self.write(root, subkey, name, value, kind=RegValueKind.SZ)

    def write_expand_str(
        self,
        root: RegRoot | str,
        subkey: ExprLike,
        name: ExprLike,
        value: ExprLike,
    ) -> ScriptBuilder:
        return self.write(root, subkey, name, value, kind=RegValueKind.EXPAND_SZ)

    def write_dword(
        self,
        root: RegRoot | str,
        subkey: ExprLike,
        name: ExprLike,
        value: ExprLike,
    ) -> ScriptBuilder:
        return self.write(root, subkey, name, value, kind=RegValueKind.DWORD)

    def write_qword(
        self,
        root: RegRoot | str,
        subkey: ExprLike,
        name: ExprLike,
        value: ExprLike,
    ) -> ScriptBuilder:
        return self.write(root, subkey, name, value, kind=RegValueKind.QWORD)

    def delete_value(self, root: RegRoot | str, subkey: ExprLike, name: ExprLike) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "regDeleteValue",
                "root": _enum_val(root),
                "subkey": _expr_dict(subkey),
                "name": _expr_dict(name),
            }
        )

    def delete_key(
        self,
        root: RegRoot | str,
        subkey: ExprLike,
        *,
        only_if_empty: bool = False,
    ) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "regDeleteKey",
                "root": _enum_val(root),
                "subkey": _expr_dict(subkey),
                "onlyIfEmpty": bool(only_if_empty),
            }
        )


class _IniNamespace:
    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script

    def write(
        self,
        file: PathExprLike,
        section: ExprLike,
        key: ExprLike,
        value: ExprLike,
    ) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "iniWrite",
                "file": _path_expr_dict(file),
                "section": _expr_dict(section),
                "key": _expr_dict(key),
                "value": _expr_dict(value),
            }
        )

    def delete_key(self, file: PathExprLike, section: ExprLike, key: ExprLike) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "iniDeleteKey",
                "file": _path_expr_dict(file),
                "section": _expr_dict(section),
                "key": _expr_dict(key),
            }
        )

    def delete_section(self, file: PathExprLike, section: ExprLike) -> ScriptBuilder:
        return self._s._emit(
            {"type": "iniDeleteSection", "file": _path_expr_dict(file), "section": _expr_dict(section)}
        )

    def flush(self, file: PathExprLike) -> ScriptBuilder:
        return self._s._emit({"type": "iniFlush", "file": _path_expr_dict(file)})


class _EnvNamespace:
    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script

    def set(
        self,
        name: ExprLike,
        value: ExprLike,
        *,
        scope: EnvScope | str = EnvScope.USER,
    ) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "envSet",
                "scope": _enum_val(scope),
                "name": _expr_dict(name),
                "value": _expr_dict(value),
            }
        )

    def delete(self, name: ExprLike, *, scope: EnvScope | str = EnvScope.USER) -> ScriptBuilder:
        return self._s._emit(
            {"type": "envDelete", "scope": _enum_val(scope), "name": _expr_dict(name)}
        )

    def path_add(
        self,
        directory: PathExprLike,
        *,
        scope: EnvScope | str = EnvScope.USER,
        prepend: bool = False,
    ) -> ScriptBuilder:
        return self._s._emit(
            {
                "type": "envPathAdd",
                "scope": _enum_val(scope),
                "dir": _path_expr_dict(directory),
                "prepend": bool(prepend),
            }
        )

    def path_remove(
        self,
        directory: PathExprLike,
        *,
        scope: EnvScope | str = EnvScope.USER,
    ) -> ScriptBuilder:
        return self._s._emit(
            {"type": "envPathRemove", "scope": _enum_val(scope), "dir": _path_expr_dict(directory)}
        )


class _ProcessNamespace:
    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script

    def kill(self, name: ExprLike) -> ScriptBuilder:
        return self._s._emit({"type": "processKill", "name": _expr_dict(name)})

    def exec(
        self,
        command: ExprLike,
        *,
        wait: bool = True,
        exit_code_var: str | None = None,
    ) -> ScriptBuilder:
        return self._s.exec(command, wait=wait, exit_code_var=exit_code_var)

    def shell_exec(
        self,
        verb: ExprLike,
        file: PathExprLike,
        *,
        params: ExprLike | None = None,
        show_cmd: ShowWindowCmd | str = ShowWindowCmd.SHOW_NORMAL,
        wait: bool = False,
    ) -> ScriptBuilder:
        return self._s.shell_exec(verb, file, params=params, show_cmd=show_cmd, wait=wait)


class _NsDialogsNamespace:
    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script

    def op(
        self,
        dialog_op: NsDialogOp | str,
        args: Iterable[ExprLike] = (),
        *,
        result_var: str | None = None,
    ) -> ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "nsDialog",
            "dialogOp": _enum_val(dialog_op),
            "args": [_expr_dict(a) for a in args],
        }
        if result_var is not None:
            stmt["resultVar"] = result_var
        return self._s._emit(stmt)

    def create(self, *args: ExprLike, result_var: str | None = None) -> ScriptBuilder:
        return self.op(NsDialogOp.CREATE, args, result_var=result_var)

    def create_control(self, *args: ExprLike, result_var: str | None = None) -> ScriptBuilder:
        return self.op(NsDialogOp.CREATE_CONTROL, args, result_var=result_var)

    def set_rtl(self, *args: ExprLike) -> ScriptBuilder:
        return self.op(NsDialogOp.SET_RTL, args)

    def show(self) -> ScriptBuilder:
        return self.op(NsDialogOp.SHOW)

    def on_click(self, control: ExprLike, handler: CallbackLike) -> ScriptBuilder:
        fn_name = self._s._registry.register_callback("nsd_click", handler)
        return self.op(NsDialogOp.ON_CLICK, [control, fn_name])

    def on_change(self, control: ExprLike, handler: CallbackLike) -> ScriptBuilder:
        fn_name = self._s._registry.register_callback("nsd_change", handler)
        return self.op(NsDialogOp.ON_CHANGE, [control, fn_name])

    def on_notify(self, control: ExprLike, handler: CallbackLike) -> ScriptBuilder:
        fn_name = self._s._registry.register_callback("nsd_notify", handler)
        return self.op(NsDialogOp.ON_NOTIFY, [control, fn_name])

    def on_back(self, handler: CallbackLike) -> ScriptBuilder:
        fn_name = self._s._registry.register_callback("nsd_back", handler)
        return self.op(NsDialogOp.ON_BACK, [fn_name])

    def set_user_data(self, control: ExprLike, data: ExprLike) -> ScriptBuilder:
        return self.op(NsDialogOp.SET_USER_DATA, [control, data])

    def get_user_data(self, control: ExprLike, result_var: str) -> ScriptBuilder:
        return self.op(NsDialogOp.GET_USER_DATA, [control], result_var=result_var)

    def create_timer(self, handler: CallbackLike, interval_ms: ExprLike) -> ScriptBuilder:
        fn_name = self._s._registry.register_callback("nsd_timer", handler)
        return self.op(NsDialogOp.CREATE_TIMER, [fn_name, interval_ms])

    def kill_timer(self, timer: ExprLike) -> ScriptBuilder:
        return self.op(NsDialogOp.KILL_TIMER, [timer])

    def select_file_dialog(self, *args: ExprLike, result_var: str | None = None) -> ScriptBuilder:
        return self.op(NsDialogOp.SELECT_FILE_DIALOG, args, result_var=result_var)

    def select_folder_dialog(self, *args: ExprLike, result_var: str | None = None) -> ScriptBuilder:
        return self.op(NsDialogOp.SELECT_FOLDER_DIALOG, args, result_var=result_var)


class _StartMenuNamespace:
    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script

    def op(
        self,
        menu_op: StartMenuOp | str,
        args: Iterable[ExprLike] = (),
        *,
        result_var: str | None = None,
    ) -> ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "startMenu",
            "menuOp": _enum_val(menu_op),
            "args": [_expr_dict(a) for a in args],
        }
        if result_var is not None:
            stmt["resultVar"] = result_var
        return self._s._emit(stmt)

    def init(self, *args: ExprLike, result_var: str | None = None) -> ScriptBuilder:
        return self.op(StartMenuOp.INIT, args, result_var=result_var)

    def show(self, *args: ExprLike, result_var: str | None = None) -> ScriptBuilder:
        return self.op(StartMenuOp.SHOW, args, result_var=result_var)


class _LangDllNamespace:
    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script

    def dialog(self, *args: ExprLike, result_var: str | None = None) -> ScriptBuilder:
        stmt: dict[str, Any] = {"type": "langDialog", "args": [_expr_dict(a) for a in args]}
        if result_var is not None:
            stmt["resultVar"] = result_var
        return self._s._emit(stmt)


class _UserInfoNamespace:
    def __init__(self, script: ScriptBuilder) -> None:
        self._s = script

    def op(
        self,
        info_op: UserInfoOp | str,
        *,
        result_var: str | None = None,
    ) -> ScriptBuilder:
        stmt: dict[str, Any] = {"type": "userInfo", "infoOp": _enum_val(info_op)}
        if result_var is not None:
            stmt["resultVar"] = result_var
        return self._s._emit(stmt)

    def get_account_type(self, *, result_var: str | None = None) -> ScriptBuilder:
        return self.op(UserInfoOp.GET_ACCOUNT_TYPE, result_var=result_var)

    def get_original_account_type(self, *, result_var: str | None = None) -> ScriptBuilder:
        return self.op(UserInfoOp.GET_ORIGINAL_ACCOUNT_TYPE, result_var=result_var)

    def get_name(self, *, result_var: str | None = None) -> ScriptBuilder:
        return self.op(UserInfoOp.GET_NAME, result_var=result_var)


class ScriptBuilder:
    """Builds a list of typed RSIS VM `Stmt` dicts using context managers or callbacks."""

    def __init__(
        self,
        *,
        registry: FunctionRegistry | None = None,
        target_list: list[dict[str, Any]] | None = None,
        on_exit: Callable[[ScriptBuilder], None] | None = None,
    ) -> None:
        self._registry = registry if registry is not None else FunctionRegistry()
        self._stmts: list[dict[str, Any]] = target_list if target_list is not None else []
        self._stack: list[list[dict[str, Any]]] = [self._stmts]
        self._last_if_stack: list[dict[str, Any] | None] = [None]
        self._last_try_stack: list[dict[str, Any] | None] = [None]
        self._on_exit = on_exit

        self.ui = _UiNamespace(self)
        self.fs = _FsNamespace(self)
        self.reg = _RegNamespace(self)
        self.ini = _IniNamespace(self)
        self.env = _EnvNamespace(self)
        self.process = _ProcessNamespace(self)
        self.ns_dialogs = _NsDialogsNamespace(self)
        self.start_menu = _StartMenuNamespace(self)
        self.lang_dll = _LangDllNamespace(self)
        self.user_info = _UserInfoNamespace(self)

    def __enter__(self) -> ScriptBuilder:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._on_exit is not None:
            self._on_exit(self)

    def _push_block(self, target: list[dict[str, Any]]) -> None:
        self._stack.append(target)
        self._last_if_stack.append(None)
        self._last_try_stack.append(None)

    def _pop_block(self) -> None:
        if len(self._stack) <= 1:
            raise RuntimeError("ScriptBuilder block stack underflow")
        self._stack.pop()
        self._last_if_stack.pop()
        self._last_try_stack.pop()

    def _emit(
        self,
        stmt: dict[str, Any],
        *,
        clear_chain: bool = True,
    ) -> ScriptBuilder:
        self._stack[-1].append(stmt)
        if clear_chain:
            self._last_if_stack[-1] = None
            self._last_try_stack[-1] = None
        return self

    def raw(self, stmt: Mapping[str, Any]) -> ScriptBuilder:
        """Append a pre-built raw `Stmt` dictionary."""
        return self._emit(dict(stmt))

    def to_list(self) -> list[dict[str, Any]]:
        return list(self._stmts)

    # ------------------------------------------------------------------
    # Variables & expressions
    # ------------------------------------------------------------------
    def let(self, name: str, value: ExprLike) -> ScriptBuilder:
        return self._emit({"type": "let", "name": name, "value": _expr_dict(value)})

    def set(self, name: str, value: ExprLike) -> ScriptBuilder:
        return self._emit({"type": "set", "name": name, "value": _expr_dict(value)})

    def expr(self, value: ExprLike) -> ScriptBuilder:
        return self._emit({"type": "expr", "expr": _expr_dict(value)})

    def call(self, func: str, *args: ExprLike) -> ScriptBuilder:
        return self._emit(
            {
                "type": "expr",
                "expr": {"type": "call", "func": func, "args": [_expr_dict(a) for a in args]},
            }
        )

    # ------------------------------------------------------------------
    # Control flow (context manager + optional callback form)
    # ------------------------------------------------------------------
    @overload
    def if_(
        self,
        cond: ExprLike,
        then_body: None = None,
        else_body: None = None,
    ) -> _BlockContext: ...

    @overload
    def if_(
        self,
        cond: ExprLike,
        then_body: Callable[[ScriptBuilder], Any],
        else_body: Callable[[ScriptBuilder], Any] | None = None,
    ) -> ScriptBuilder: ...

    def if_(
        self,
        cond: ExprLike,
        then_body: Callable[[ScriptBuilder], Any] | None = None,
        else_body: Callable[[ScriptBuilder], Any] | None = None,
    ) -> _BlockContext | ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "if",
            "cond": _expr_dict(cond),
            "thenBody": [],
            "elseBody": [],
        }
        self._emit(stmt, clear_chain=True)
        self._last_if_stack[-1] = stmt
        if then_body is not None:
            with _BlockContext(self, stmt["thenBody"]) as b:
                then_body(b)
            if else_body is not None:
                with _BlockContext(self, stmt["elseBody"]) as b:
                    else_body(b)
                self._last_if_stack[-1] = None
            return self
        return _BlockContext(self, stmt["thenBody"])

    @overload
    def elif_(
        self,
        cond: ExprLike,
        then_body: None = None,
    ) -> _BlockContext: ...

    @overload
    def elif_(
        self,
        cond: ExprLike,
        then_body: Callable[[ScriptBuilder], Any],
    ) -> ScriptBuilder: ...

    def elif_(
        self,
        cond: ExprLike,
        then_body: Callable[[ScriptBuilder], Any] | None = None,
    ) -> _BlockContext | ScriptBuilder:
        prev = self._last_if_stack[-1]
        if prev is None:
            raise RuntimeError("elif_() must immediately follow an if_() or elif_() block")
        nested: dict[str, Any] = {
            "type": "if",
            "cond": _expr_dict(cond),
            "thenBody": [],
            "elseBody": [],
        }
        prev["elseBody"].append(nested)
        self._last_if_stack[-1] = nested
        if then_body is not None:
            with _BlockContext(self, nested["thenBody"]) as b:
                then_body(b)
            return self
        return _BlockContext(self, nested["thenBody"])

    @overload
    def else_(self, body: None = None) -> _BlockContext: ...

    @overload
    def else_(self, body: Callable[[ScriptBuilder], Any]) -> ScriptBuilder: ...

    def else_(
        self,
        body: Callable[[ScriptBuilder], Any] | None = None,
    ) -> _BlockContext | ScriptBuilder:
        prev = self._last_if_stack[-1]
        if prev is None:
            raise RuntimeError("else_() must immediately follow an if_() or elif_() block")
        self._last_if_stack[-1] = None
        if body is not None:
            with _BlockContext(self, prev["elseBody"]) as b:
                body(b)
            return self
        return _BlockContext(self, prev["elseBody"])

    @overload
    def for_each(
        self,
        item_var: str,
        iterable: ExprLike,
        body: None = None,
    ) -> _BlockContext: ...

    @overload
    def for_each(
        self,
        item_var: str,
        iterable: ExprLike,
        body: Callable[[ScriptBuilder], Any],
    ) -> ScriptBuilder: ...

    def for_each(
        self,
        item_var: str,
        iterable: ExprLike,
        body: Callable[[ScriptBuilder], Any] | None = None,
    ) -> _BlockContext | ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "forEach",
            "itemVar": item_var,
            "iterable": _expr_dict(iterable),
            "body": [],
        }
        self._emit(stmt)
        if body is not None:
            with _BlockContext(self, stmt["body"]) as b:
                body(b)
            return self
        return _BlockContext(self, stmt["body"])

    @overload
    def while_(
        self,
        cond: ExprLike,
        body: None = None,
    ) -> _BlockContext: ...

    @overload
    def while_(
        self,
        cond: ExprLike,
        body: Callable[[ScriptBuilder], Any],
    ) -> ScriptBuilder: ...

    def while_(
        self,
        cond: ExprLike,
        body: Callable[[ScriptBuilder], Any] | None = None,
    ) -> _BlockContext | ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "while",
            "cond": _expr_dict(cond),
            "body": [],
        }
        self._emit(stmt)
        if body is not None:
            with _BlockContext(self, stmt["body"]) as b:
                body(b)
            return self
        return _BlockContext(self, stmt["body"])

    @overload
    def try_(
        self,
        catch_var: str | None = None,
        *,
        body: None = None,
        catch: None = None,
    ) -> _BlockContext: ...

    @overload
    def try_(
        self,
        catch_var: str | None = None,
        *,
        body: Callable[[ScriptBuilder], Any],
        catch: Callable[[ScriptBuilder], Any] | None = None,
    ) -> ScriptBuilder: ...

    def try_(
        self,
        catch_var: str | None = None,
        *,
        body: Callable[[ScriptBuilder], Any] | None = None,
        catch: Callable[[ScriptBuilder], Any] | None = None,
    ) -> _BlockContext | ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "try",
            "tryBody": [],
            "catchBody": [],
        }
        if catch_var is not None:
            stmt["catchVar"] = catch_var
        self._emit(stmt, clear_chain=True)
        self._last_try_stack[-1] = stmt
        if body is not None:
            with _BlockContext(self, stmt["tryBody"]) as b:
                body(b)
            if catch is not None:
                with _BlockContext(self, stmt["catchBody"]) as b:
                    catch(b)
                self._last_try_stack[-1] = None
            return self
        return _BlockContext(self, stmt["tryBody"])

    @overload
    def catch(
        self,
        catch_var: str | None = None,
        *,
        body: None = None,
    ) -> _BlockContext: ...

    @overload
    def catch(
        self,
        catch_var: str | None = None,
        *,
        body: Callable[[ScriptBuilder], Any],
    ) -> ScriptBuilder: ...

    def catch(
        self,
        catch_var: str | None = None,
        *,
        body: Callable[[ScriptBuilder], Any] | None = None,
    ) -> _BlockContext | ScriptBuilder:
        prev = self._last_try_stack[-1]
        if prev is None:
            raise RuntimeError("catch() must immediately follow a try_() block")
        if catch_var is not None:
            prev["catchVar"] = catch_var
        self._last_try_stack[-1] = None
        if body is not None:
            with _BlockContext(self, prev["catchBody"]) as b:
                body(b)
            return self
        return _BlockContext(self, prev["catchBody"])

    def ret(self, value: ExprLike | None = None) -> ScriptBuilder:
        stmt: dict[str, Any] = {"type": "return"}
        if value is not None:
            stmt["value"] = _expr_dict(value)
        return self._emit(stmt)

    return_ = ret

    def break_(self) -> ScriptBuilder:
        return self._emit({"type": "break"})

    def continue_(self) -> ScriptBuilder:
        return self._emit({"type": "continue"})

    def throw(self, value: ExprLike) -> ScriptBuilder:
        return self._emit({"type": "throw", "value": _expr_dict(value)})

    def abort(self, message: ExprLike | None = None) -> ScriptBuilder:
        stmt: dict[str, Any] = {"type": "abort"}
        if message is not None:
            stmt["message"] = _expr_dict(message)
        return self._emit(stmt)

    def quit(self) -> ScriptBuilder:
        return self._emit({"type": "quit"})

    def reboot(self) -> ScriptBuilder:
        return self._emit({"type": "reboot"})

    def assert_(self, cond: ExprLike, message: ExprLike) -> ScriptBuilder:
        return self._emit(
            {"type": "assert", "cond": _expr_dict(cond), "message": _expr_dict(message)}
        )

    # ------------------------------------------------------------------
    # Process / system / UI lifecycle helpers
    # ------------------------------------------------------------------
    def exec(
        self,
        command: ExprLike,
        *,
        wait: bool = True,
        exit_code_var: str | None = None,
    ) -> ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "exec",
            "command": _expr_dict(command),
            "wait": bool(wait),
        }
        if exit_code_var is not None:
            stmt["exitCodeVar"] = exit_code_var
        return self._emit(stmt)

    def shell_exec(
        self,
        verb: ExprLike,
        file: PathExprLike,
        *,
        params: ExprLike | None = None,
        show_cmd: ShowWindowCmd | str = ShowWindowCmd.SHOW_NORMAL,
        wait: bool = False,
    ) -> ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "shellExec",
            "verb": _expr_dict(verb),
            "file": _path_expr_dict(file),
            "showCmd": _enum_val(show_cmd),
            "wait": bool(wait),
        }
        if params is not None:
            stmt["params"] = _expr_dict(params)
        return self._emit(stmt)

    def reg_dll(self, path: PathExprLike, *, unregister: bool = False) -> ScriptBuilder:
        return self._emit(
            {"type": "regDll", "path": _path_expr_dict(path), "unregister": bool(unregister)}
        )

    def sleep(self, ms: ExprLike) -> ScriptBuilder:
        return self._emit({"type": "sleep", "ms": _expr_dict(ms)})

    def write_uninstaller(self, path: PathExprLike) -> ScriptBuilder:
        return self._emit({"type": "writeUninstaller", "path": _path_expr_dict(path)})

    def detail_print(self, text: ExprLike) -> ScriptBuilder:
        return self._emit({"type": "detailPrint", "text": _expr_dict(text)})

    def message_box(
        self,
        text: ExprLike,
        flags: int = 0,
        *,
        silent_default: int | None = None,
        result_var: str | None = None,
    ) -> ScriptBuilder:
        stmt: dict[str, Any] = {
            "type": "messageBox",
            "flags": int(flags),
            "text": _expr_dict(text),
        }
        if silent_default is not None:
            stmt["silentDefault"] = int(silent_default)
        if result_var is not None:
            stmt["resultVar"] = result_var
        return self._emit(stmt)


__all__ = ["CallbackLike", "FunctionRegistry", "ScriptBuilder"]
