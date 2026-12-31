# RSIS Python SDK (`rsis-sdk`)

Zero-dependency Python SDK targeting the RSIS multi-language wire protocol (`rsis-sdk/v1`).

## Features

- **Zero third-party runtime dependencies** (Python `>=3.10` standard library only).
- **Fluent + context-manager DSL** for installers, sections, nested groups, MUI2 screens, flex layouts, and VM scripts.
- **Operator-overloaded `Expr`** with automatic coercion of Python `str`, `int`, `bool`, and `None` literals, plus automatic `$`-placeholder templating for path-taking helpers (`expr.path` / `expr.to_path_expr`).
- **Full `ScriptBuilder` namespaces**: `ui`, `ui.canvas` (including scoped `for_target(...)` / `with ui.canvas.target(id) as cv:`), `fs`, `reg`, `ini`, `env`, `process`, `ns_dialogs`, `start_menu`, `lang_dll`, and `user_info`.
- **Callback & `$script` ergonomics**: inline lambdas/callables, `with` blocks, and portable `script_block(...)` payloads with automatic unique `SpecFunction` synthesis.
- **CLI bridge**: `discover_rsis`, `to_sdk_request`, `validate`, `build`, `dump_ir`, `doctor`, and `schema` with typed dataclass reports and rich `RsisSdkError`.

## Quick Start (Classic Native Win32 MUI2 — Default)

Out of the box, RSIS builds classic native Win32 MUI2 installers matching NSIS's visual layout:

```python
from rsis import Arch, ExecutionLevel, FinishPage, Installer, WelcomePage, expr

inst = (
    Installer(
        "MyApp",
        id="com.example.myapp",
        version="1.0.0",
        publisher="Example Corp",
        out_file="dist/myapp-setup.exe",
        arch=Arch.X64,
        install_dir="$LOCALAPPDATA\\MyApp",
        auto_uninstall=True,
    )
    .compression(codec="zstd", level=6)
    .pe(request_execution_level=ExecutionLevel.USER)
    .ui(
        welcome=WelcomePage(title="Welcome to MyApp", text="Click Next to install."),
        finish=FinishPage(title="Setup Complete", text="MyApp has been installed."),
    )
    .welcome_page()
    .directory_page()
    .inst_files_page()
    .finish_page()
)

with inst.section("Core", read_only=True) as core:
    core.inline_file("Hello RSIS!\n", dest="$INSTDIR\\hello.txt")
    with core.run() as ctx:
        with ctx.if_(~expr.is_admin()):
            ctx.ui.detail_print("Installing in user mode")
        # Path-taking methods auto-template strings/Paths containing `$`;
        # wrap in `expr.str_("$LITERAL")` when you explicitly want a literal `$`.
        # Use `expr.concat(...)` for string concatenation (`+` is 64-bit integer addition).
        ctx.fs.write_text_file("$INSTDIR\\ready.txt", "ok")

report = inst.build()
print(report.protocol, report.out_path, report.total_size)
```

## Opt-In Modern Theme & Direct2D Canvas

Built-in Classic and MUI2 pages remain pure native Win32 by default. Installer authors who want a custom branded screen can opt in to Windows 11 DWM theming (`ColorScheme.DARK`, `Backdrop.MICA`) and custom Direct2D `canvas` controls:

```python
from rsis import Backdrop, ColorScheme

inst.ui(color_scheme=ColorScheme.DARK, backdrop=Backdrop.MICA)

with inst.screen(full_window=True, header_title="Welcome") as screen:
    with screen.on_show() as ctx:
        with ctx.ui.canvas.target("hero") as cv:
            cv.clear(0x0B1220, 1.0)
            cv.fill_gradient(0, 0, 460, 88, 0x0F172A, 0x1E293B, 135, 10)
            cv.flush()
    with screen.column(padding=12) as col:
        col.canvas("hero", height=64)
```

## Running Tests

```powershell
$env:PYTHONPATH = "sdk\python\src"
python -m unittest discover -s sdk\python\tests -v
```

## CLI Discovery Order

1. Explicit `rsis_path` argument
2. `RSIS_BIN` environment variable
3. `RSIS_EXECUTABLE` environment variable
4. `rsis` (`rsis.exe` on Windows) on `PATH`
