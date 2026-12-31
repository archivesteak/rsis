"""Operator-overloaded RSIS VM expression AST (`Expr`) and portable `$script` helper."""

from __future__ import annotations

from decimal import Decimal
from copy import deepcopy
from enum import Enum
import math
import os
from typing import Any, Iterable, Mapping, Sequence, Union

from .enums import BuiltinVar, KnownFolder, RegRoot, UiControlAction, WinVerField

ExprLike = Union["Expr", str, int, bool, None, Sequence[Any], Mapping[str, Any]]
PathExprLike = Union[ExprLike, os.PathLike[str]]
CanvasArg = Union["Expr", str, int, float, bool, None]

_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1


def _enum_val(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


def _format_finite_float(value: float) -> str:
    if not math.isfinite(value):
        raise ValueError(f"Canvas numeric argument must be finite, got {value!r}")
    text = str(value)
    if "e" in text or "E" in text:
        text = format(Decimal(text), "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("", "-0") else text


def to_canvas_expr(value: CanvasArg) -> Expr:
    """Coerce a canvas argument honoring the RSIS float-as-string rule.

    Whole finite floats encode as `{"type": "int", "value": N}` and fractional
    finite floats encode as `{"type": "str", "value": "1.5"}`.
    """
    if isinstance(value, Expr):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Canvas numeric argument must be finite, got {value!r}")
        if value.is_integer():
            int_val = int(value)
            if _I64_MIN <= int_val <= _I64_MAX:
                return Expr.int_(int_val)
        return Expr.str_(_format_finite_float(value))
    return to_expr(value)


def to_expr(value: ExprLike) -> Expr:
    """Coerce a Python literal (`None`, `bool`, `int`, `str`, `list`, `tuple`, `dict`) to `Expr`."""
    if isinstance(value, Expr):
        return value
    if value is None:
        return Expr.null()
    if isinstance(value, bool):
        return Expr.bool_(value)
    if isinstance(value, int):
        return Expr.int_(value)
    if isinstance(value, Enum):
        raw = value.value
        if isinstance(raw, bool):
            return Expr.bool_(raw)
        if isinstance(raw, int):
            return Expr.int_(raw)
        if isinstance(raw, str):
            return Expr.str_(raw)
    if isinstance(value, str):
        return Expr.str_(value)
    if isinstance(value, (list, tuple)):
        return Expr.list_(*value)
    if isinstance(value, Mapping):
        return Expr.map_(value)
    raise TypeError(
        f"Cannot coerce {type(value).__name__} ({value!r}) to RSIS Expr; "
        "expected Expr, str, int, bool, None, list, tuple, or dict."
    )


def to_path_expr(value: PathExprLike) -> Expr:
    """Coerce a path argument to `Expr`, auto-templating plain strings containing `$`.

    Existing `Expr` instances (including explicit `expr.str_("$LITERAL")`) pass
    through untouched. Plain `str` and `os.PathLike[str]` values containing `$`
    encode as `{"type": "template", ...}`; those without `$` encode as `str`.
    """
    if isinstance(value, Expr):
        return value
    if isinstance(value, os.PathLike):
        raw = os.fspath(value)
        if not isinstance(raw, str):
            raise TypeError(
                f"PathLike path must resolve to str, got {type(raw).__name__} ({raw!r})"
            )
        return Expr.template(raw) if "$" in raw else Expr.str_(raw)
    if isinstance(value, str):
        return Expr.template(value) if "$" in value else Expr.str_(value)
    return to_expr(value)


def script_block(
    code: str,
    *,
    bindings: Mapping[str, Any] | None = None,
    params: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Create a portable RSIS `$script` block accepted in any statement or callback slot."""
    if not isinstance(code, str):
        raise TypeError("script_block code must be a string")
    payload: dict[str, Any] = {"$script": code}
    if params is not None:
        payload["params"] = list(params)
    if bindings is not None:
        payload["bindings"] = dict(bindings)
    return payload


def is_script_block(value: Any) -> bool:
    """Return True if `value` is a `$script` block dictionary."""
    return isinstance(value, Mapping) and "$script" in value


def _is_string_expr_node(node: Mapping[str, Any]) -> bool:
    t = node.get("type")
    if t in (
        "str",
        "template",
        "langStr",
        "knownFolder",
        "readTextFile",
        "getEnv",
        "expandEnv",
        "iniRead",
        "getOsVersion",
        "uiGetControl",
        "getFullPath",
        "getSignerPublicKeyHash",
        "getSignerThumbprint",
    ):
        return True
    if t == "binary" and node.get("op") == "concat":
        return True
    if t == "unary" and node.get("op") == "toStr":
        return True
    if t == "strOp" and node.get("op") in ("lower", "upper", "trim", "replace", "slice"):
        return True
    if t == "listOp" and node.get("op") == "join":
        return True
    if t == "regRead" and not node.get("asDword", node.get("as_dword", False)):
        return True
    return False


def _is_string_operand(value: Any) -> bool:
    if isinstance(value, str):
        return True
    if isinstance(value, Expr):
        return _is_string_expr_node(value._node)
    return False


def _guard_numeric_add(lhs: Any, rhs: Any) -> None:
    if _is_string_operand(lhs) or _is_string_operand(rhs):
        raise TypeError(
            "RSIS '+' performs 64-bit integer addition, not string concatenation. "
            "Use expr.concat(a, b) / a.concat(b) or expr.template(...) for strings, "
            "or call .to_int() / a.add(b) for explicit numeric addition."
        )


class Expr:
    """Typed, immutable RSIS VM expression node with Python operator overloading."""

    __slots__ = ("_node",)
    __hash__ = None  # type: ignore[assignment]

    def __init__(self, node: Mapping[str, Any]) -> None:
        self._node: dict[str, Any] = dict(node)

    def to_dict(self) -> dict[str, Any]:
        """Return a deep JSON-serializable AST dictionary."""
        return deepcopy(self._node)

    def __repr__(self) -> str:
        return f"Expr({self._node!r})"

    def __bool__(self) -> bool:
        raise TypeError(
            "RSIS Expr cannot be evaluated as a Python bool; "
            "use ctx.if_(expr), ~expr, (a & b), or (a | b)."
        )

    # ------------------------------------------------------------------
    # Unary / binary / index operators
    # ------------------------------------------------------------------
    def __invert__(self) -> Expr:
        return self.not_()

    def __neg__(self) -> Expr:
        return self.neg()

    def __eq__(self, other: object) -> Expr:  # type: ignore[override]
        return self.eq(other)  # type: ignore[arg-type]

    def __ne__(self, other: object) -> Expr:  # type: ignore[override]
        return self.ne(other)  # type: ignore[arg-type]

    def __lt__(self, other: ExprLike) -> Expr:
        return self.lt(other)

    def __le__(self, other: ExprLike) -> Expr:
        return self.le(other)

    def __gt__(self, other: ExprLike) -> Expr:
        return self.gt(other)

    def __ge__(self, other: ExprLike) -> Expr:
        return self.ge(other)

    def __add__(self, other: ExprLike) -> Expr:
        _guard_numeric_add(self, other)
        return _binary("add", self, other)

    def __radd__(self, other: ExprLike) -> Expr:
        _guard_numeric_add(other, self)
        return _binary("add", other, self)

    def __sub__(self, other: ExprLike) -> Expr:
        return _binary("sub", self, other)

    def __rsub__(self, other: ExprLike) -> Expr:
        return _binary("sub", other, self)

    def __mul__(self, other: ExprLike) -> Expr:
        return _binary("mul", self, other)

    def __rmul__(self, other: ExprLike) -> Expr:
        return _binary("mul", other, self)

    def __truediv__(self, other: ExprLike) -> Expr:
        return _binary("div", self, other)

    def __rtruediv__(self, other: ExprLike) -> Expr:
        return _binary("div", other, self)

    def __mod__(self, other: ExprLike) -> Expr:
        return _binary("mod", self, other)

    def __rmod__(self, other: ExprLike) -> Expr:
        return _binary("mod", other, self)

    def __and__(self, other: ExprLike) -> Expr:
        return self.and_(other)

    def __rand__(self, other: ExprLike) -> Expr:
        return _binary("and", other, self)

    def __or__(self, other: ExprLike) -> Expr:
        return self.or_(other)

    def __ror__(self, other: ExprLike) -> Expr:
        return _binary("or", other, self)

    def __getitem__(self, idx: ExprLike) -> Expr:
        return Expr({"type": "index", "target": self._node, "index": to_expr(idx)._node})

    # ------------------------------------------------------------------
    # Explicit comparison / logical / bitwise / conversion methods
    # ------------------------------------------------------------------
    def neg(self) -> Expr:
        return _unary("neg", self)

    def not_(self) -> Expr:
        return _unary("not", self)

    def bit_not(self) -> Expr:
        return _unary("bitNot", self)

    def to_int(self) -> Expr:
        return _unary("toInt", self)

    def to_str(self) -> Expr:
        return _unary("toStr", self)

    def add(self, other: ExprLike) -> Expr:
        """Explicit 64-bit integer addition (`add`)."""
        return _binary("add", self, other)

    def eq(self, other: ExprLike) -> Expr:
        return _binary("eq", self, other)

    def ne(self, other: ExprLike) -> Expr:
        return _binary("ne", self, other)

    def strict_eq(self, other: ExprLike) -> Expr:
        return _binary("strictEq", self, other)

    def strict_ne(self, other: ExprLike) -> Expr:
        return _binary("strictNe", self, other)

    def lt(self, other: ExprLike) -> Expr:
        return _binary("lt", self, other)

    def le(self, other: ExprLike) -> Expr:
        return _binary("le", self, other)

    def gt(self, other: ExprLike) -> Expr:
        return _binary("gt", self, other)

    def ge(self, other: ExprLike) -> Expr:
        return _binary("ge", self, other)

    def str_eq(self, other: ExprLike) -> Expr:
        return _binary("strEq", self, other)

    def str_ne(self, other: ExprLike) -> Expr:
        return _binary("strNe", self, other)

    def str_eq_ci(self, other: ExprLike) -> Expr:
        return _binary("strEqCi", self, other)

    def str_ne_ci(self, other: ExprLike) -> Expr:
        return _binary("strNeCi", self, other)

    def and_(self, other: ExprLike) -> Expr:
        return _binary("and", self, other)

    def or_(self, other: ExprLike) -> Expr:
        return _binary("or", self, other)

    def bit_and(self, other: ExprLike) -> Expr:
        return _binary("bitAnd", self, other)

    def bit_or(self, other: ExprLike) -> Expr:
        return _binary("bitOr", self, other)

    def bit_xor(self, other: ExprLike) -> Expr:
        return _binary("bitXor", self, other)

    def shl(self, other: ExprLike) -> Expr:
        return _binary("shl", self, other)

    def sar(self, other: ExprLike) -> Expr:
        return _binary("sar", self, other)

    def shr(self, other: ExprLike) -> Expr:
        return _binary("shr", self, other)

    def concat(self, *others: ExprLike) -> Expr:
        acc: Expr = self
        for part in others:
            acc = _binary("concat", acc, part)
        return acc

    # ------------------------------------------------------------------
    # String / list / map operations
    # ------------------------------------------------------------------
    def len(self) -> Expr:
        return _str_op("len", self)

    def list_len(self) -> Expr:
        return _list_op("len", self)

    def slice(self, start: ExprLike, end: ExprLike | None = None) -> Expr:
        if end is None:
            return _str_op("slice", self, start)
        return _str_op("slice", self, start, end)

    def lower(self) -> Expr:
        return _str_op("lower", self)

    def upper(self) -> Expr:
        return _str_op("upper", self)

    def trim(self) -> Expr:
        return _str_op("trim", self)

    def contains(self, substring: ExprLike) -> Expr:
        return _str_op("contains", self, substring)

    def starts_with(self, prefix: ExprLike) -> Expr:
        return _str_op("startsWith", self, prefix)

    def ends_with(self, suffix: ExprLike) -> Expr:
        return _str_op("endsWith", self, suffix)

    def replace(self, old: ExprLike, new: ExprLike) -> Expr:
        return _str_op("replace", self, old, new)

    def split(self, separator: ExprLike) -> Expr:
        return _str_op("split", self, separator)

    def index_of(self, substring: ExprLike) -> Expr:
        return _str_op("indexOf", self, substring)

    def push(self, item: ExprLike) -> Expr:
        return _list_op("push", self, item)

    def pop(self) -> Expr:
        return _list_op("pop", self)

    def join(self, separator: ExprLike = "") -> Expr:
        return _list_op("join", self, separator)

    def list_contains(self, item: ExprLike) -> Expr:
        return _list_op("contains", self, item)

    def map_keys(self) -> Expr:
        return _list_op("mapKeys", self)

    def map_has(self, key: ExprLike) -> Expr:
        return _list_op("mapHas", self, key)

    def map_delete(self, key: ExprLike) -> Expr:
        return _list_op("mapDelete", self, key)

    # ------------------------------------------------------------------
    # Static / class constructors mirroring module-level functions
    # ------------------------------------------------------------------
    @staticmethod
    def null() -> Expr:
        return Expr({"type": "null"})

    @staticmethod
    def bool_(value: bool) -> Expr:
        return Expr({"type": "bool", "value": bool(value)})

    @staticmethod
    def int_(value: int) -> Expr:
        if isinstance(value, bool):
            raise TypeError("Use Expr.bool_() for boolean values, not Expr.int_()")
        int_val = int(value)
        if int_val < _I64_MIN or int_val > _I64_MAX:
            raise ValueError(
                f"RSIS int value must fit in signed 64-bit integer range [{_I64_MIN}, {_I64_MAX}], got {int_val}"
            )
        return Expr({"type": "int", "value": int_val})

    @staticmethod
    def str_(value: str) -> Expr:
        return Expr({"type": "str", "value": str(value)})

    @staticmethod
    def template(value: str) -> Expr:
        return Expr({"type": "template", "value": str(value)})

    @staticmethod
    def path(value: str | os.PathLike[str]) -> Expr:
        text = os.fspath(value)
        if not isinstance(text, str):
            raise TypeError(
                f"path() expects str or os.PathLike[str], got {type(value).__name__}"
            )
        return Expr.template(text) if "$" in text else Expr.str_(text)

    @staticmethod
    def var(name: str) -> Expr:
        return Expr({"type": "var", "name": str(name)})

    @staticmethod
    def builtin(builtin_id: BuiltinVar | str) -> Expr:
        return Expr({"type": "builtin", "id": _enum_val(builtin_id)})

    @staticmethod
    def known_folder(folder_id: KnownFolder | str) -> Expr:
        return Expr({"type": "knownFolder", "id": _enum_val(folder_id)})

    @staticmethod
    def lang_str(name: str) -> Expr:
        return Expr({"type": "langStr", "name": str(name)})

    @staticmethod
    def list_(*items: ExprLike) -> Expr:
        return Expr({"type": "list", "items": [to_expr(item)._node for item in items]})

    @staticmethod
    def map_(entries: Mapping[str, ExprLike]) -> Expr:
        return Expr({"type": "map", "entries": {str(k): to_expr(v)._node for k, v in entries.items()}})

    @staticmethod
    def call(func: str, *args: ExprLike) -> Expr:
        return Expr({"type": "call", "func": str(func), "args": [to_expr(a)._node for a in args]})

    @staticmethod
    def is_admin() -> Expr:
        return Expr({"type": "isAdmin"})

    @staticmethod
    def is_wow64() -> Expr:
        return Expr({"type": "isWow64"})

    @staticmethod
    def win_ver(field: WinVerField | str) -> Expr:
        return Expr({"type": "getWinVer", "field": _enum_val(field)})

    @staticmethod
    def os_version() -> Expr:
        return Expr({"type": "getOsVersion"})

    @staticmethod
    def file_exists(path: PathExprLike) -> Expr:
        return Expr({"type": "fileExists", "path": to_path_expr(path)._node})

    @staticmethod
    def dir_exists(path: PathExprLike) -> Expr:
        return Expr({"type": "dirExists", "path": to_path_expr(path)._node})

    @staticmethod
    def file_size(path: PathExprLike) -> Expr:
        return Expr({"type": "getFileSize", "path": to_path_expr(path)._node})

    @staticmethod
    def full_path(path: PathExprLike, *, short_name: bool = False) -> Expr:
        return Expr(
            {
                "type": "getFullPath",
                "path": to_path_expr(path)._node,
                "shortName": bool(short_name),
            }
        )

    @staticmethod
    def read_text_file(path: PathExprLike) -> Expr:
        return Expr({"type": "readTextFile", "path": to_path_expr(path)._node})

    @staticmethod
    def read_dir(path: PathExprLike) -> Expr:
        return Expr({"type": "readDir", "path": to_path_expr(path)._node})

    @staticmethod
    def get_env(name: ExprLike) -> Expr:
        return Expr({"type": "getEnv", "name": to_expr(name)._node})

    @staticmethod
    def expand_env(input_text: ExprLike) -> Expr:
        return Expr({"type": "expandEnv", "input": to_expr(input_text)._node})

    @staticmethod
    def reg_read(
        root: RegRoot | str,
        subkey: ExprLike,
        name: ExprLike,
        *,
        as_dword: bool = False,
    ) -> Expr:
        return Expr(
            {
                "type": "regRead",
                "root": _enum_val(root),
                "subkey": to_expr(subkey)._node,
                "name": to_expr(name)._node,
                "asDword": bool(as_dword),
            }
        )

    @staticmethod
    def reg_read_str(root: RegRoot | str, subkey: ExprLike, name: ExprLike) -> Expr:
        return Expr.reg_read(root, subkey, name, as_dword=False)

    @staticmethod
    def reg_read_dword(root: RegRoot | str, subkey: ExprLike, name: ExprLike) -> Expr:
        return Expr.reg_read(root, subkey, name, as_dword=True)

    @staticmethod
    def ini_read(file: PathExprLike, section: ExprLike, key: ExprLike) -> Expr:
        return Expr(
            {
                "type": "iniRead",
                "file": to_path_expr(file)._node,
                "section": to_expr(section)._node,
                "key": to_expr(key)._node,
            }
        )

    @staticmethod
    def process_running(name: ExprLike) -> Expr:
        return Expr({"type": "processRunning", "name": to_expr(name)._node})

    @staticmethod
    def ui_get_control(control_id: ExprLike) -> Expr:
        return Expr({"type": "uiGetControl", "id": to_expr(control_id)._node})

    @staticmethod
    def ui_control_state(
        target: ExprLike,
        action: UiControlAction | int,
        args: Iterable[ExprLike] = (),
    ) -> Expr:
        return Expr(
            {
                "type": "uiControlState",
                "target": to_expr(target)._node,
                "action": int(action),
                "args": [to_expr(a)._node for a in args],
            }
        )

    @staticmethod
    def ui_get_state(target: ExprLike) -> Expr:
        return Expr.ui_control_state(target, UiControlAction.GET_STATE)

    @staticmethod
    def ui_get_selection(target: ExprLike) -> Expr:
        return Expr.ui_control_state(target, UiControlAction.GET_SELECTION)

    @staticmethod
    def ui_get_text(target: ExprLike) -> Expr:
        return Expr.ui_control_state(target, UiControlAction.GET_TEXT)

    @staticmethod
    def ui_send_message(
        target: ExprLike,
        msg: ExprLike,
        w_param: ExprLike = 0,
        l_param: ExprLike = 0,
    ) -> Expr:
        return Expr(
            {
                "type": "uiSendMessage",
                "target": to_expr(target)._node,
                "msg": to_expr(msg)._node,
                "wParam": to_expr(w_param)._node,
                "lParam": to_expr(l_param)._node,
            }
        )

    @staticmethod
    def verify_signature(
        path: PathExprLike,
        *,
        match_self: bool = False,
        spki_sha256: Iterable[ExprLike] = (),
        thumbprints: Iterable[ExprLike] = (),
        require_timestamp: bool = False,
    ) -> Expr:
        return Expr(
            {
                "type": "verifySignature",
                "path": to_path_expr(path)._node,
                "matchSelf": bool(match_self),
                "spkiSha256": [to_expr(x)._node for x in spki_sha256],
                "thumbprints": [to_expr(x)._node for x in thumbprints],
                "requireTimestamp": bool(require_timestamp),
            }
        )

    @staticmethod
    def signer_spki(path: PathExprLike) -> Expr:
        return Expr({"type": "getSignerPublicKeyHash", "path": to_path_expr(path)._node})

    @staticmethod
    def signer_thumbprint(path: PathExprLike) -> Expr:
        return Expr({"type": "getSignerThumbprint", "path": to_path_expr(path)._node})

    @staticmethod
    def installer_identity(path: PathExprLike) -> Expr:
        return Expr({"type": "getInstallerIdentity", "path": to_path_expr(path)._node})


def _unary(op: str, operand: ExprLike) -> Expr:
    return Expr({"type": "unary", "op": op, "expr": to_expr(operand)._node})


def _binary(op: str, lhs: ExprLike, rhs: ExprLike) -> Expr:
    return Expr({"type": "binary", "op": op, "lhs": to_expr(lhs)._node, "rhs": to_expr(rhs)._node})


def _str_op(op: str, *args: ExprLike) -> Expr:
    return Expr({"type": "strOp", "op": op, "args": [to_expr(a)._node for a in args]})


def _list_op(op: str, *args: ExprLike) -> Expr:
    return Expr({"type": "listOp", "op": op, "args": [to_expr(a)._node for a in args]})


# Module-level constructor aliases for ergonomic `from rsis import expr` usage.
null = Expr.null
bool_ = Expr.bool_
int_ = Expr.int_
str_ = Expr.str_
template = Expr.template
path = Expr.path
var = Expr.var
builtin = Expr.builtin
known_folder = Expr.known_folder
lang_str = Expr.lang_str
list_ = Expr.list_
map_ = Expr.map_
call = Expr.call
is_admin = Expr.is_admin
is_wow64 = Expr.is_wow64
win_ver = Expr.win_ver
os_version = Expr.os_version
file_exists = Expr.file_exists
dir_exists = Expr.dir_exists
file_size = Expr.file_size
full_path = Expr.full_path
read_text_file = Expr.read_text_file
read_dir = Expr.read_dir
get_env = Expr.get_env
expand_env = Expr.expand_env
reg_read = Expr.reg_read
reg_read_str = Expr.reg_read_str
reg_read_dword = Expr.reg_read_dword
ini_read = Expr.ini_read
process_running = Expr.process_running
ui_get_control = Expr.ui_get_control
ui_control_state = Expr.ui_control_state
ui_get_state = Expr.ui_get_state
ui_get_selection = Expr.ui_get_selection
ui_get_text = Expr.ui_get_text
ui_send_message = Expr.ui_send_message
verify_signature = Expr.verify_signature
signer_spki = Expr.signer_spki
signer_thumbprint = Expr.signer_thumbprint
installer_identity = Expr.installer_identity


def concat(*parts: ExprLike) -> Expr:
    """Concatenate one or more expressions left-to-right using binary `concat`."""
    items = list(parts)
    if not items:
        return Expr.str_("")
    acc = to_expr(items[0])
    for part in items[1:]:
        acc = _binary("concat", acc, part)
    return acc


__all__ = [
    "CanvasArg",
    "Expr",
    "ExprLike",
    "PathExprLike",
    "bool_",
    "builtin",
    "call",
    "concat",
    "dir_exists",
    "expand_env",
    "file_exists",
    "file_size",
    "full_path",
    "get_env",
    "ini_read",
    "installer_identity",
    "int_",
    "is_admin",
    "is_script_block",
    "is_wow64",
    "known_folder",
    "lang_str",
    "list_",
    "map_",
    "null",
    "os_version",
    "path",
    "process_running",
    "read_dir",
    "read_text_file",
    "reg_read",
    "reg_read_dword",
    "reg_read_str",
    "script_block",
    "signer_spki",
    "signer_thumbprint",
    "str_",
    "template",
    "to_canvas_expr",
    "to_expr",
    "to_path_expr",
    "ui_control_state",
    "ui_get_control",
    "ui_get_selection",
    "ui_get_state",
    "ui_get_text",
    "ui_send_message",
    "var",
    "verify_signature",
    "win_ver",
]
