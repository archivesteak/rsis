"""RSIS CLI discovery and `rsis-sdk/v1` subprocess bridge."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any, Literal, Mapping, Union, overload

PROTOCOL_VERSION = "rsis-sdk/v1"
SDK_LANGUAGE = "python"
SDK_VERSION = "0.1.0"


def _enum_val(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


def _path_str(value: str | os.PathLike[str] | None) -> str | None:
    if value is None:
        return None
    return os.fspath(value)


@dataclass(frozen=True)
class Diagnostic:
    path: str
    message: str


@dataclass(frozen=True)
class SectionReport:
    page_count: int
    section_count: int
    function_count: int
    instruction_count: int
    lang_count: int
    manifest_uncompressed_bytes: int
    const_count: int = 0
    code_target_count: int = 0
    ctl_colors_count: int = 0


ProgramReport = SectionReport


@dataclass(frozen=True)
class BuildReport:
    ok: bool
    frontend: str
    out_path: str
    target: str
    codec: str
    solid: bool
    stub_source: str
    total_size: int
    overlay_offset: int
    overlay_size: int
    payload_size: int
    uncompressed_total_size: int
    header_sha256: str
    body_sha256: str
    unique_assets: int
    deduplicated_assets: int
    install: SectionReport | None = None
    uninstall: SectionReport | None = None
    warnings: list[str] = field(default_factory=list)
    echoes: list[str] = field(default_factory=list)
    protocol: str = PROTOCOL_VERSION


@dataclass(frozen=True)
class ValidationReport:
    ok: bool
    protocol: str
    diagnostics: list[Diagnostic] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class DoctorReport:
    ok: bool
    version: str
    protocol: str
    executable: str
    stubs_dir: str | None
    available_stubs: list[str] = field(default_factory=list)
    supported_protocols: list[str] = field(default_factory=list)
    capabilities: dict[str, bool] = field(default_factory=dict)


class RsisSdkError(RuntimeError):
    """Raised when `rsis sdk` fails to run, returns invalid JSON, or reports an error."""

    def __init__(
        self,
        message: str,
        *,
        diagnostics: list[Diagnostic] | None = None,
        exit_code: int | None = None,
        raw_output: str = "",
        command: list[str] | None = None,
    ) -> None:
        self.diagnostics: list[Diagnostic] = list(diagnostics) if diagnostics else []
        self.exit_code: int | None = exit_code
        self.raw_output: str = raw_output
        self.command: list[str] = list(command) if command else []
        super().__init__(self._format_message(message))

    def _format_message(self, base: str) -> str:
        if not self.diagnostics:
            return base
        details = "; ".join(
            f"{d.path}: {d.message}" if d.path else d.message for d in self.diagnostics
        )
        return f"{base} ({details})"


def discover_rsis(rsis_path: str | os.PathLike[str] | None = None) -> str:
    """Resolve the `rsis` executable using the canonical PROTOCOL.md order.

    1. Explicit `rsis_path` argument
    2. `RSIS_BIN` environment variable
    3. `RSIS_EXECUTABLE` environment variable
    4. `rsis` (`rsis.exe` on Windows) on `PATH`
    """
    if rsis_path is not None:
        candidate = os.fspath(rsis_path).strip()
        if not candidate:
            raise RsisSdkError("Explicit rsis_path must not be empty")
        if not Path(candidate).is_file():
            raise RsisSdkError(f"Explicit rsis_path does not exist or is not a file: {candidate}")
        return str(Path(candidate))

    for env_name in ("RSIS_BIN", "RSIS_EXECUTABLE"):
        env_val = (os.environ.get(env_name) or "").strip()
        if env_val:
            if Path(env_val).is_file():
                return env_val
            has_sep = os.sep in env_val or (os.altsep is not None and os.altsep in env_val)
            if not has_sep:
                found_env = shutil.which(env_val)
                if found_env:
                    return found_env
            raise RsisSdkError(
                f"Environment variable {env_name} points to missing executable: {env_val}"
            )

    for name in ("rsis", "rsis.exe"):
        found = shutil.which(name)
        if found:
            return found

    raise RsisSdkError(
        "Could not locate the `rsis` CLI executable. Provide `rsis_path`, set RSIS_BIN or "
        "RSIS_EXECUTABLE, or add `rsis` to PATH."
    )


def _extract_spec(spec_or_installer: Any) -> dict[str, Any]:
    if hasattr(spec_or_installer, "to_spec") and callable(spec_or_installer.to_spec):
        return dict(spec_or_installer.to_spec())
    if isinstance(spec_or_installer, Mapping):
        return dict(spec_or_installer)
    raise TypeError(
        f"Expected an Installer or spec mapping, got {type(spec_or_installer).__name__}"
    )


def to_sdk_request(
    spec_or_installer: Any,
    *,
    out: str | os.PathLike[str] | None = None,
    base_dir: str | os.PathLike[str] | None = None,
    stub_dir: str | os.PathLike[str] | None = None,
    stub: str | os.PathLike[str] | None = None,
    arch: Any = None,
    compressor: Any = None,
    solid: bool | None = None,
    level: int | None = None,
    dict_size: int | None = None,
    reproducible: bool = False,
    warnings_as_errors: bool = False,
) -> dict[str, Any]:
    """Wrap an `Installer` or spec dict in the versioned `rsis-sdk/v1` request envelope."""
    options: dict[str, Any] = {}
    if out is not None:
        options["out"] = _path_str(out)
    if base_dir is not None:
        options["baseDir"] = _path_str(base_dir)
    if stub_dir is not None:
        options["stubDir"] = _path_str(stub_dir)
    if stub is not None:
        options["stub"] = _path_str(stub)
    if arch is not None:
        options["arch"] = _enum_val(arch)
    if compressor is not None:
        options["compressor"] = _enum_val(compressor)
    if solid is not None:
        options["solid"] = bool(solid)
    if level is not None:
        options["level"] = int(level)
    if dict_size is not None:
        options["dictSize"] = int(dict_size)
    if reproducible:
        options["reproducible"] = True
    if warnings_as_errors:
        options["warningsAsErrors"] = True

    return {
        "protocol": PROTOCOL_VERSION,
        "sdk": {
            "language": SDK_LANGUAGE,
            "version": SDK_VERSION,
        },
        "options": options,
        "spec": _extract_spec(spec_or_installer),
    }


def _parse_diagnostics(raw_items: Any) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    if isinstance(raw_items, list):
        for item in raw_items:
            if isinstance(item, Mapping):
                diagnostics.append(
                    Diagnostic(
                        path=str(item.get("path", "")),
                        message=str(item.get("message", "")),
                    )
                )
    return diagnostics


def _parse_section_report(data: Any) -> SectionReport | None:
    if not isinstance(data, Mapping):
        return None
    return SectionReport(
        page_count=int(data.get("page_count", 0)),
        section_count=int(data.get("section_count", 0)),
        function_count=int(data.get("function_count", 0)),
        instruction_count=int(data.get("instruction_count", 0)),
        lang_count=int(data.get("lang_count", 0)),
        manifest_uncompressed_bytes=int(data.get("manifest_uncompressed_bytes", 0)),
        const_count=int(data.get("const_count", 0)),
        code_target_count=int(data.get("code_target_count", 0)),
        ctl_colors_count=int(data.get("ctl_colors_count", 0)),
    )


def _run_cli(
    cmd: list[str],
    *,
    payload: Mapping[str, Any] | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[bytes]:
    stdin_bytes = (
        json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if payload is not None
        else None
    )
    try:
        return subprocess.run(
            cmd,
            input=stdin_bytes,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise RsisSdkError(
            f"Execution of {cmd[0]} timed out after {timeout}s",
            command=cmd,
        ) from exc
    except OSError as exc:
        raise RsisSdkError(f"Failed to execute {cmd[0]}: {exc}", command=cmd) from exc


def _decode_json(
    stdout_bytes: bytes,
    stderr_bytes: bytes,
    *,
    cmd: list[str],
    exit_code: int,
) -> dict[str, Any]:
    stdout_text = stdout_bytes.decode("utf-8", errors="replace").strip()
    stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()
    if not stdout_text:
        raise RsisSdkError(
            stderr_text or f"rsis exited with code {exit_code} and no stdout output",
            exit_code=exit_code,
            raw_output=stderr_text,
            command=cmd,
        )
    cleaned = stdout_text.lstrip("\ufeff")
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise RsisSdkError(
            f"Invalid JSON from rsis ({exc}): {stderr_text or stdout_text[:400]}",
            exit_code=exit_code,
            raw_output=stdout_text or stderr_text,
            command=cmd,
        ) from exc
    if not isinstance(parsed, dict):
        raise RsisSdkError(
            f"Expected JSON object from rsis, got {type(parsed).__name__}",
            exit_code=exit_code,
            raw_output=stdout_text,
            command=cmd,
        )
    return parsed


def _raise_from_error_payload(
    data: Mapping[str, Any],
    *,
    fallback: str,
    exit_code: int,
    raw_output: str,
    cmd: list[str],
) -> None:
    message = str(data.get("error") or fallback)
    diagnostics = _parse_diagnostics(data.get("diagnostics"))
    raise RsisSdkError(
        message,
        diagnostics=diagnostics,
        exit_code=exit_code,
        raw_output=raw_output,
        command=cmd,
    )


def build(
    spec_or_installer: Any,
    *,
    rsis_path: str | os.PathLike[str] | None = None,
    out: str | os.PathLike[str] | None = None,
    base_dir: str | os.PathLike[str] | None = None,
    stub_dir: str | os.PathLike[str] | None = None,
    stub: str | os.PathLike[str] | None = None,
    arch: Any = None,
    compressor: Any = None,
    solid: bool | None = None,
    level: int | None = None,
    dict_size: int | None = None,
    reproducible: bool = False,
    warnings_as_errors: bool = False,
    timeout: float | None = None,
) -> BuildReport:
    """Compile an `Installer` or spec dict via `rsis sdk build`."""
    exe = discover_rsis(rsis_path)
    request = to_sdk_request(
        spec_or_installer,
        out=out,
        base_dir=base_dir,
        stub_dir=stub_dir,
        stub=stub,
        arch=arch,
        compressor=compressor,
        solid=solid,
        level=level,
        dict_size=dict_size,
        reproducible=reproducible,
        warnings_as_errors=warnings_as_errors,
    )
    cmd = [exe, "sdk", "build", "--stdin"]
    if base_dir is not None:
        cmd.extend(["--base-dir", os.fspath(base_dir)])
    proc = _run_cli(cmd, payload=request, timeout=timeout)
    data = _decode_json(proc.stdout, proc.stderr, cmd=cmd, exit_code=proc.returncode)
    if proc.returncode != 0 or not data.get("ok", False):
        _raise_from_error_payload(
            data,
            fallback=f"rsis sdk build failed with exit code {proc.returncode}",
            exit_code=proc.returncode,
            raw_output=proc.stdout.decode("utf-8", errors="replace"),
            cmd=cmd,
        )
    return BuildReport(
        ok=True,
        protocol=str(data.get("protocol", PROTOCOL_VERSION)),
        frontend=str(data.get("frontend", "")),
        out_path=str(data.get("out_path", "")),
        target=str(data.get("target", "")),
        codec=str(data.get("codec", "")),
        solid=bool(data.get("solid", False)),
        stub_source=str(data.get("stub_source", "")),
        total_size=int(data.get("total_size", 0)),
        overlay_offset=int(data.get("overlay_offset", 0)),
        overlay_size=int(data.get("overlay_size", 0)),
        payload_size=int(data.get("payload_size", 0)),
        uncompressed_total_size=int(data.get("uncompressed_total_size", 0)),
        header_sha256=str(data.get("header_sha256", "")),
        body_sha256=str(data.get("body_sha256", "")),
        unique_assets=int(data.get("unique_assets", 0)),
        deduplicated_assets=int(data.get("deduplicated_assets", 0)),
        install=_parse_section_report(data.get("install")),
        uninstall=_parse_section_report(data.get("uninstall")),
        warnings=[str(w) for w in data.get("warnings", [])],
        echoes=[str(e) for e in data.get("echoes", [])],
    )


def validate(
    spec_or_installer: Any,
    *,
    rsis_path: str | os.PathLike[str] | None = None,
    base_dir: str | os.PathLike[str] | None = None,
    arch: Any = None,
    compressor: Any = None,
    solid: bool | None = None,
    level: int | None = None,
    dict_size: int | None = None,
    timeout: float | None = None,
) -> ValidationReport:
    """Validate an `Installer` or spec dict via `rsis sdk validate`."""
    exe = discover_rsis(rsis_path)
    request = to_sdk_request(
        spec_or_installer,
        base_dir=base_dir,
        arch=arch,
        compressor=compressor,
        solid=solid,
        level=level,
        dict_size=dict_size,
    )
    cmd = [exe, "sdk", "validate", "--stdin"]
    if base_dir is not None:
        cmd.extend(["--base-dir", os.fspath(base_dir)])
    proc = _run_cli(cmd, payload=request, timeout=timeout)
    if proc.returncode not in (0, 1):
        stdout_text = proc.stdout.decode("utf-8", errors="replace").lstrip("\ufeff")
        stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()
        if stdout_text.strip():
            try:
                parsed_err = json.loads(stdout_text)
            except json.JSONDecodeError:
                parsed_err = None
            if isinstance(parsed_err, Mapping):
                _raise_from_error_payload(
                    parsed_err,
                    fallback=f"rsis sdk validate failed with exit code {proc.returncode}",
                    exit_code=proc.returncode,
                    raw_output=stdout_text,
                    cmd=cmd,
                )
        raise RsisSdkError(
            stderr_text or stdout_text.strip() or f"rsis sdk validate exited {proc.returncode}",
            exit_code=proc.returncode,
            raw_output=stderr_text or stdout_text,
            command=cmd,
        )
    data = _decode_json(proc.stdout, proc.stderr, cmd=cmd, exit_code=proc.returncode)
    return ValidationReport(
        ok=bool(data.get("ok", False)) and proc.returncode == 0,
        protocol=str(data.get("protocol", PROTOCOL_VERSION)),
        diagnostics=_parse_diagnostics(data.get("diagnostics")),
        error=str(data["error"]) if data.get("error") is not None else None,
    )


@overload
def dump_ir(
    spec_or_installer: Any,
    *,
    rsis_path: str | os.PathLike[str] | None = None,
    base_dir: str | os.PathLike[str] | None = None,
    disasm: Literal[False] = False,
    out: str | os.PathLike[str] | None = None,
    arch: Any = None,
    compressor: Any = None,
    solid: bool | None = None,
    level: int | None = None,
    dict_size: int | None = None,
    timeout: float | None = None,
) -> dict[str, Any]: ...


@overload
def dump_ir(
    spec_or_installer: Any,
    *,
    rsis_path: str | os.PathLike[str] | None = None,
    base_dir: str | os.PathLike[str] | None = None,
    disasm: Literal[True],
    out: str | os.PathLike[str] | None = None,
    arch: Any = None,
    compressor: Any = None,
    solid: bool | None = None,
    level: int | None = None,
    dict_size: int | None = None,
    timeout: float | None = None,
) -> str: ...


def dump_ir(
    spec_or_installer: Any,
    *,
    rsis_path: str | os.PathLike[str] | None = None,
    base_dir: str | os.PathLike[str] | None = None,
    disasm: bool = False,
    out: str | os.PathLike[str] | None = None,
    arch: Any = None,
    compressor: Any = None,
    solid: bool | None = None,
    level: int | None = None,
    dict_size: int | None = None,
    timeout: float | None = None,
) -> Union[dict[str, Any], str]:
    """Lower a spec via `rsis sdk dump-ir` and return JSON IR or disassembly text."""
    exe = discover_rsis(rsis_path)
    request = to_sdk_request(
        spec_or_installer,
        base_dir=base_dir,
        arch=arch,
        compressor=compressor,
        solid=solid,
        level=level,
        dict_size=dict_size,
    )
    cmd = [exe, "sdk", "dump-ir", "--stdin"]
    if base_dir is not None:
        cmd.extend(["--base-dir", os.fspath(base_dir)])
    if disasm:
        cmd.append("--disasm")
    if out is not None:
        cmd.extend(["-o", os.fspath(out)])
    proc = _run_cli(cmd, payload=request, timeout=timeout)
    stdout_text = proc.stdout.decode("utf-8", errors="replace")
    stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()

    if proc.returncode != 0:
        if stdout_text.strip():
            try:
                parsed_err = json.loads(stdout_text.lstrip("\ufeff"))
            except json.JSONDecodeError:
                parsed_err = None
            if isinstance(parsed_err, Mapping):
                _raise_from_error_payload(
                    parsed_err,
                    fallback=f"rsis sdk dump-ir failed with exit code {proc.returncode}",
                    exit_code=proc.returncode,
                    raw_output=stdout_text,
                    cmd=cmd,
                )
        raise RsisSdkError(
            stderr_text or stdout_text.strip() or f"rsis sdk dump-ir exited {proc.returncode}",
            exit_code=proc.returncode,
            raw_output=stderr_text or stdout_text,
            command=cmd,
        )

    if out is not None:
        out_path = Path(out)
        try:
            text = out_path.read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise RsisSdkError(
                f"Failed to read dump-ir output file '{out_path}': {exc}",
                command=cmd,
            ) from exc
        if disasm:
            return text
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise RsisSdkError(
                f"Invalid JSON in dump-ir output file '{out_path}': {exc}",
                raw_output=text,
                command=cmd,
            ) from exc
    if disasm:
        return stdout_text
    return _decode_json(proc.stdout, proc.stderr, cmd=cmd, exit_code=proc.returncode)


def doctor(
    *,
    rsis_path: str | os.PathLike[str] | None = None,
    stub_dir: str | os.PathLike[str] | None = None,
    timeout: float | None = None,
) -> DoctorReport:
    """Inspect RSIS CLI availability and compiled stubs via `rsis sdk doctor`."""
    exe = discover_rsis(rsis_path)
    cmd = [exe, "sdk", "doctor"]
    if stub_dir is not None:
        cmd.extend(["--stub-dir", os.fspath(stub_dir)])
    proc = _run_cli(cmd, timeout=timeout)
    data = _decode_json(proc.stdout, proc.stderr, cmd=cmd, exit_code=proc.returncode)
    if proc.returncode != 0 or not data.get("ok", False):
        _raise_from_error_payload(
            data,
            fallback=f"rsis sdk doctor failed with exit code {proc.returncode}",
            exit_code=proc.returncode,
            raw_output=proc.stdout.decode("utf-8", errors="replace"),
            cmd=cmd,
        )
    raw_caps = data.get("capabilities")
    capabilities = (
        {str(k): bool(v) for k, v in raw_caps.items()} if isinstance(raw_caps, Mapping) else {}
    )
    raw_protos = data.get("supportedProtocols")
    supported_protocols = (
        [str(p) for p in raw_protos]
        if isinstance(raw_protos, list)
        else [str(data.get("protocol", PROTOCOL_VERSION))]
    )
    return DoctorReport(
        ok=bool(data.get("ok", False)),
        version=str(data.get("version", "")),
        protocol=str(data.get("protocol", PROTOCOL_VERSION)),
        executable=str(data.get("executable", exe)),
        stubs_dir=str(data["stubsDir"]) if data.get("stubsDir") is not None else None,
        available_stubs=[str(s) for s in data.get("availableStubs", [])],
        supported_protocols=supported_protocols,
        capabilities=capabilities,
    )


def schema(
    *,
    rsis_path: str | os.PathLike[str] | None = None,
    out: str | os.PathLike[str] | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Fetch the Draft 2020-12 JSON Schema emitted by `rsis sdk schema`.

    When `out` is provided, writes the schema to `out` via `-o` and reads back
    the parsed JSON dictionary consistently with `dump_ir(out=...)`.
    """
    exe = discover_rsis(rsis_path)
    cmd = [exe, "sdk", "schema"]
    if out is not None:
        cmd.extend(["-o", os.fspath(out)])
    proc = _run_cli(cmd, timeout=timeout)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RsisSdkError(
            err or f"rsis sdk schema failed with exit code {proc.returncode}",
            exit_code=proc.returncode,
            raw_output=err,
            command=cmd,
        )
    if out is not None:
        out_path = Path(out)
        try:
            text = out_path.read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise RsisSdkError(
                f"Failed to read schema output file '{out_path}': {exc}",
                command=cmd,
            ) from exc
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise RsisSdkError(
                f"Invalid JSON in schema output file '{out_path}': {exc}",
                raw_output=text,
                command=cmd,
            ) from exc
        if not isinstance(parsed, dict):
            raise RsisSdkError(
                f"Expected JSON object in schema file '{out_path}', got {type(parsed).__name__}",
                raw_output=text,
                command=cmd,
            )
        return parsed
    return _decode_json(proc.stdout, proc.stderr, cmd=cmd, exit_code=proc.returncode)


__all__ = [
    "BuildReport",
    "Diagnostic",
    "DoctorReport",
    "PROTOCOL_VERSION",
    "ProgramReport",
    "RsisSdkError",
    "SDK_LANGUAGE",
    "SDK_VERSION",
    "SectionReport",
    "ValidationReport",
    "build",
    "discover_rsis",
    "doctor",
    "dump_ir",
    "schema",
    "to_sdk_request",
    "validate",
]
