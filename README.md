<p align="center">
  <img src="assets/banner.png" alt="RSIS - Pure-Rust Windows installer" width="100%">
</p>

# RSIS

RSIS (Rustsoft Scriptable Install System) is a pure-Rust Windows installer builder with classic Win32 / MUI2 styling. Write your installer directly in Rust, TypeScript (no Node required), C#, Go, Python, C/C++ (CMake), Kotlin, or TOML, with no separate scripting language to learn.

[Quick start](#quick-start) · [Authoring](#authoring) · [Workspace](#workspace) · [Security](#security) · [Building](#building) · [License](#license)

## What it does

- Classic Win32 and MUI2 look with pixel-exact Windows 10 and 11 dialog geometry (PE subsystem `5.02` on x64, `5.01` on x86).
- Write installers in your project's own language over one shared protocol ([`rsis-sdk/v1`](sdk/PROTOCOL.md)), with no third-party runtime dependencies.
- Pure-Rust Zstd (default) and LZMA compression (solid or non-solid, `> 4 GiB`), with no C dependencies.
- Built-in `nsDialogs`, `StartMenu`, `LangDLL`, `UserInfo`, and allowlisted `System::Call` intrinsics instead of external `.dll` plugins.
- 512-byte-aligned `RSISPAK` v1 overlay verified with Win32 CNG SHA-256, reproducible builds, and `inspect`, `dump-ir`, and `diff` subcommands.

## Quick start

Build `rsis` and the six Win32 stubs (`zstd`, `lzma`, and universal for x64 and x86):

```powershell
cargo build --release --bin rsis
.\target\release\rsis.exe build-stubs --out-dir .\target\stubs --arches x64,x86 --universal
```

Create a starter project (templates: `ts`, `rust`, `csharp`, `go`, `python`, `cmake`, `kotlin`, `gradle`, `toml`):

```powershell
rsis init --template ts --name "MyApp" --dir .\my-ts-installer
rsis init --template toml --name "MyApp" --dir .\my-installer
```

Build an installer (frontend is detected from the file extension):

```powershell
rsis build installer.ts -o Setup.exe --stub-dir .\target\stubs
rsis build installer.toml -o Setup.exe --stub-dir .\target\stubs --reproducible --warnings-as-errors --stats
rsis cpack package.json --staging-dir .\stage --merge overlay.toml -o Setup.exe --stub-dir .\target\stubs
```

Inspect, disassemble, or compare compiled installers:

```powershell
rsis inspect Setup.exe --breakdown --disasm
rsis dump-ir installer.ts --disasm
rsis diff SetupA.exe SetupB.exe --json
```

Useful helpers:

```powershell
rsis schema -o rsis.schema.json
rsis sdk schema -o rsis-sdk.schema.json
rsis types -o rsis.d.ts
rsis sdk doctor --stub-dir .\target\stubs
```

## Authoring

Every SDK targets the shared [`rsis-sdk/v1`](sdk/PROTOCOL.md) protocol (`rsis sdk build|validate|dump-ir|doctor|schema`) with no third-party runtime dependencies.

| Format / Language | Docs & entry point | Init template |
| :--- | :--- | :--- |
| Rust | [`src/spec/builder.rs`](src/spec/builder.rs), [`src/spec/script.rs`](src/spec/script.rs) | `rust` |
| TypeScript / JS | [`src/ts/`](src/ts/) (built-in `oxc`), [`sdk/ts/README.md`](sdk/ts/README.md) (Node/Bun) | `ts` |
| C# / .NET | [`sdk/dotnet/README.md`](sdk/dotnet/README.md) | `csharp` |
| Go | [`sdk/go/README.md`](sdk/go/README.md) | `go` |
| Python | [`sdk/python/README.md`](sdk/python/README.md) | `python` |
| C / C++ (CMake) | [`cmake/README.md`](cmake/README.md) (DSL + CPack External `1.0`) | `cmake` |
| Kotlin / Gradle | [`sdk/kotlin/README.md`](sdk/kotlin/README.md) | `kotlin`, `gradle` |
| TOML | `rsis.toml` + Draft 2020-12 JSON Schema (`rsis schema`) | `toml` |

## Workspace

`pe-rs`, `rsis-core`, `nsi-rs`, and `rsis` all use `#![forbid(unsafe_code)]`.

| Path | Crate | What it covers |
| :--- | :--- | :--- |
| [`crates/pe-rs`](crates/pe-rs) | `pe-rs` | PE32/PE32+ parser, resource/dialog editor, icons, bitmaps, version info, manifests |
| [`crates/rsis-core`](crates/rsis-core) | `rsis-core` | `RSISPAK` v1 container format, Zstd/LZMA framing, stack VM ISA, shared UI constants |
| [`crates/nsi-rs`](crates/nsi-rs) | `nsi-rs` | `.nsi`/`.nsh` lexer, preprocessor, parser, `.nlf` localization, `InstallerIr` |
| [`crates/rsis-updater`](crates/rsis-updater) | `rsis-updater` | TUF-style signed auto-updater with Authenticode pinning and a C ABI |
| [`src/lib.rs`](src/lib.rs) | `rsis` | TOML, TS (`oxc`), and CPack frontends, compiler, `rsis` CLI, library re-exports |
| [`crates/rsis-stub`](crates/rsis-stub) | `rsis-stub` | Zero-CRT Win32 installer/uninstaller stub and built-in plugins |

## Security

Stubs link with `/DYNAMICBASE`, `/HIGHENTROPYVA` (x64/ARM64), `/NXCOMPAT`, `/GUARD:CF`, `/GUARD:EHCONT` (x64), `/CETCOMPAT` (x86/x64), `/TSAWARE`, and `/DEPENDENTLOADFLAG:0x800`, with static CRT (`/ENTRY:rsis_stub_entry`) and deterministic stripped PE output. At runtime they restrict DLL loads to `System32`, verify `RSISPAK` v1 `header_sha256` and `body_sha256` via Win32 CNG (ignoring `/NCRC` when `FLAG_FORCE_INTEGRITY` is set), cap decompressor memory, create temp dirs with `GetTempPath2W` / `BCryptGenRandom` / protected DACLs, block path traversal and symlink escapes during extraction and deletion, format integers without `wsprintf`, allowlist link URL schemes, and reject external plugin DLLs.

## NSIS compatibility

For backwards compatibility when migrating, RSIS also compiles existing `.nsi` / `.nsh` / `.nlf` scripts through [`crates/nsi-rs`](crates/nsi-rs):

```powershell
rsis init --template nsi --name "MyApp" --dir .\my-nsi-installer
rsis build legacy.nsi -o Setup.exe --stub-dir .\target\stubs --arch x64 --reproducible --warnings-as-errors --stats
```

## Building

Requires Rust `1.98+` (see [`Cargo.toml`](Cargo.toml)).

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p rsis-stub --all-targets --target x86_64-pc-windows-msvc -- -D warnings
cargo clippy -p rsis-stub --all-targets --target i686-pc-windows-msvc -- -D warnings

cargo test --workspace
cargo test -p rsis-stub --target x86_64-pc-windows-msvc
cargo test -p rsis-stub --target i686-pc-windows-msvc

cargo tree --workspace -i cc
```

## License

- RSIS and stub Rust code: [MIT](LICENSE)
- Vendored Win32 UI resources (`crates/rsis-stub/resources/`): [zlib/libpng](crates/rsis-stub/resources/LICENSE)
- Third-party crates: [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)
