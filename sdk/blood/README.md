# RSIS Blood SDK

Pure-Blood, zero-FFI, zero-dependency SDK for building, validating, and inspecting RSIS Windows installers over the versioned [`rsis-sdk/v1`](../PROTOCOL.md) wire protocol.

## Install

Blood resolves third-party libraries directly from Git — no central registry required:

```sh
blood pkg add github:archivesteak/rsis@v0.1.0 --name rsis --path sdk/blood --caps Process,Env,Fs
```

Or add the dependency directly to your `package.blood`:

```blood
Package {
    name: "my_installer"
    entry: "my_installer.main"
    caps: [.Process, .Env, .Fs, .Stdio]
    deps: [
        Dep {
            name: "rsis"
            source: .Git {
                url: "https://github.com/archivesteak/rsis.git"
                tag: "v0.1.0"
                path: "sdk/blood"
            }
            caps: [.Process, .Env, .Fs]
        }
    ]
}
```

### Runtime Prerequisite

The Blood SDK speaks `rsis-sdk/v1` to the `rsis` CLI binary and its compiled Win32 stubs (`stubs/`). Install `rsis` from [GitHub Releases](https://github.com/archivesteak/rsis/releases) (or `cargo install rsis`) and place it on `PATH`, or pass `RSIS_BIN` / `RunOptions.rsis_path`.

## Quickstart

```blood
namespace my_installer

pub fn main() fails { rsis.Error, std.sys.IoError } {
    provide { std.sys.Host } {
        let inst = rsis.installer("MyApp")
        inst.id("com.example.myapp")
        inst.version("1.0.0")
        inst.publisher("Acme Corp")
        inst.out_file("myapp-setup.exe")
        inst.arch(.X64)
        inst.install_dir(r#"$LOCALAPPDATA\MyApp"#)
        inst.auto_uninstall(true)
        inst.section("Core") { mut s =>
            s.read_only(true)
            s.file_text("Hello from MyApp\n", r#"$INSTDIR\README.txt"#)
            s.steps { mut ctx =>
                ctx.detail_print(rsis.Expr.template(r#"Installing to $INSTDIR..."#))
            }
        }

        let report = inst.build(rsis.RunOptions.default())?
        std.sys.Stdio.write_out(std.bytes.of_str("Built ${report.out_path} (${report.total_size} bytes)\n").view_of())?
    }
}
```

## Features

- **100% `rsis-sdk/v1` parity**: All installer metadata, PE manifest/version info, Classic/MUI2/custom UI layouts, Direct2D canvas ops (opt-in), sections, globs, registry/INI/shortcuts/env vars, ARP, upgrades, uninstaller, localization, and all VM `Expr` / `Stmt` AST nodes.
- **Portable `$script` blocks**: Mix typed Blood AST builders with inline `{ "$script": "..." }` snippets via `rsis.script_block(code).with_str_binding(...)`.
- **Effect-tracked & testable**: Spec construction and `rsis.encode_request(...)` are pure (zero `needs`), while CLI calls explicitly require `needs { std.sys.Process, std.sys.Env, std.sys.Fs }`.
- **Executable discovery**: Follows `PROTOCOL.md` priority (`RunOptions.rsis_path` -> `RSIS_BIN` -> `RSIS_EXECUTABLE` -> `rsis`/`rsis.exe` on `PATH`).

## Running Tests

```sh
cd sdk/blood
blood check
blood test
```
