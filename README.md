# RSIS — Rustsoft Scriptable Install System

> **The modern Windows installer choice conforming to the classic installer aesthetic — while improving everything underneath and making it faster, safer, and easier to build.**

**RSIS** (*Rustsoft Scriptable Install System*) is a clean-room Rust reimplementation of [NSIS](https://nsis.sourceforge.io/) (Nullsoft Scriptable Install System), covering both the installer compiler/toolchain (`rsis`) and the native Windows installer/uninstaller runtime (`stub`).

### What It Aims to Do

- **Keep the classic look & drop-in NSIS v3.12 compatibility**: Render the familiar native Win32 Classic UI and Modern UI 2 experience pixel-for-pixel while compiling existing `.nsi` scripts, `.nlf` language files, compression formats (`zlib`, `bzip2`, `lzma`, solid/non-solid), and NSIS plug-in DLLs with zero script rewrites.
- **Modernize safety & security under the hood**: Keep the entire compiler/CLI free of `unsafe` Rust (`#![forbid(unsafe_code)]`) while hardening compiled stubs against classic Windows installer vulnerabilities (DLL search-order hijacking, temp-dir planting, NTFS junction traversal, unguarded format strings, plus Control Flow Guard, ASLR, and DEP).
- **Make builds faster & reproducible**: Accelerate packing with modern Rust codecs, streaming assembly, and parallel non-solid compression, and generate byte-deterministic installers via `--reproducible` and `SOURCE_DATE_EPOCH`.
- **Make tooling easier & more modern**: Offer both a clean subcommand CLI (`build`, `dump-ir`, `inspect`, `diff`, `build-stubs`) and a `makensis`-compatible interface, plus frontend-agnostic JSON IR and JSON language catalogs so CI pipelines don't have to generate raw `.nsi` strings by hand.

---

## Features

- **NSIS v3.12 Script & CLI Compatibility**: Drop-in support for `.nsi` preprocessing/compilation (`SetCompress`, solid/non-solid blocks, multi-language strings, `ChangeUI`, `XPStyle`, `Uninstall`, `!packhdr` / `!uninstfinalize` / `!finalize` hooks) plus `makensis`-style invocations (`rsis /VERSION`, `rsis /HDRINFO`, `rsis /DFOO=1 /WX script.nsi`).
- **Frontend-Agnostic IR & Language Sources**: Export or build directly from structured `.ir.json` (`InstallerIr`) via `dump-ir` / `build --frontend ir-json`, with `.nlf` v6 or `.json` language catalogs (`--lang-file`, `--lang-source`).
- **All Four NSIS Codecs (`x86`, `x64`, `arm64`, Unicode & ANSI)**: Built-in support for `zlib` (`zlib-rs` / `miniz_oxide`), `bzip2` (custom NSIS bitstream), `lzma` (`lzma-rust2`, clamping dictionary sizes cleanly), and uncompressed (`none`), in both solid and non-solid modes, with per-asset compression scoping, cross-policy deduplication, parallel non-solid compression, and streaming assembly (`FileBufSize`).
- **Security Hardening & Authenticode Readiness**:
  - Rust stub binaries built with Control Flow Guard (`/GUARD:CF`, `-C control-flow-guard`), `/DYNAMICBASE`, `/HIGHENTROPYVA` (64-bit), `/NXCOMPAT`, `/TSAWARE`, `/DEPENDENTLOADFLAG:0x800`, static CRT (`+crt-static`), `/DEBUG:NONE`, `/BREPRO`, and remapped host paths (`--remap-path-prefix`).
  - Runtime defenses against DLL hijacking (`harden_dll_search_order`), `CreateProcess`/temp planting (`GetTempPath2W`, CSPRNG `~nsu` directories, `CREATE_NEW` solid cache, `SE_DACL_PROTECTED` ACLs without `FILE_DELETE_CHILD`), NTFS junction traversal on delete, `IntFmt` format-specifier injection (CWE-134), and unsafe `EN_LINK` URL schemes.
  - Synthetic stub PE hardening baseline and `WriteUninstaller` Authenticode `DataDirectory[4]` cleanup + PE checksum recalculation.
- **Reproducible Builds**: `--reproducible` and `SOURCE_DATE_EPOCH` determinism for installer payloads, timestamps (`FILETIME` & PE `TimeDateStamp`), and `/BREPRO` stubs.
- **Diagnostics & Binary Tooling**: `--warnings-as-errors` (`-Werror` / `/WX`), `--stats` size/compression breakdown, `rsis inspect` (`--breakdown`, `--disasm`, `--json`, `--ignore-crc`), and `rsis diff` (`--json`).

---

## Workspace Architecture

RSIS is split into two crates within one Cargo workspace ([Cargo.toml](Cargo.toml)):

| Path | Crate / Module | Role |
| :--- | :--- | :--- |
| [src/lib.rs](src/lib.rs) | `rsis` (`#![forbid(unsafe_code)]`) | Unified compiler library & CLI (`format`, `compress`, `pe`, `lang`, `ir`, `nsi`, `compiler`, `cli`). |
| [stub/](stub/Cargo.toml) | `stub` | Native Win32 installer/uninstaller runtime (`exehead` replacement): startup hardening, overlay reader, decompression, NSIS bytecode VM, Win32 Classic/MUI2 UI, and NSIS C-ABI plug-in loader. |
| [stub/resources/](stub/resources/) | Vendored UI Resources | NSIS `.rc` dialog templates, headers, and default icons/bitmaps compiled into the Win32 stubs via [stub/build.rs](stub/build.rs). |

---

## Quick Start

### 1. Build `rsis` and the Win32 Stubs

```powershell
# Build the compiler / CLI
cargo build --release --bin rsis

# Compile the Windows installer stub variants into target/stubs
# (builds x86 and x64 Unicode/ANSI + codec variants by default; add arm64 if desired)
.\target\release\rsis.exe build-stubs --out-dir .\target\stubs
```

### 2. Compile an Installer

```powershell
# Modern subcommand CLI
rsis build examples\Example2.nsi -o Setup.exe --stub-dir .\target\stubs

# With x64 target, reproducibility, warnings-as-errors, and size breakdown
rsis build examples\Example2.nsi -o Setup.exe --stub-dir .\target\stubs --arch x64 --reproducible --warnings-as-errors --stats

# Or invoke in makensis-compatible mode
rsis /V3 /DVERSION=1.0 /WX examples\Example2.nsi
```

### 3. Use Frontend-Agnostic JSON IR

```powershell
# Lower an .nsi script to JSON IR
rsis dump-ir script.nsi -o installer.ir.json

# Build directly from IR + JSON language files (zero .nsi / .nlf parsing)
rsis build installer.ir.json --frontend ir-json --lang-file en.json --lang-source json --stub-dir .\target\stubs
```

### 4. Inspect or Diff Compiled Installers

```powershell
# Inspect PE metadata, overlay, CRC32, size breakdown, and VM bytecode disassembly
rsis inspect Setup.exe --breakdown --disasm

# Structurally compare two NSIS/RSIS installers
rsis diff SetupA.exe SetupB.exe --json
```

---

## Cargo Features (`rsis`)

Feature flags in [Cargo.toml](Cargo.toml) allow building the full CLI/compiler or the minimal decoder core used by `stub`:

| Feature | Description |
| :--- | :--- |
| `default` | Enables `["full", "cli"]` (`compiler`, `nsi`, and the `rsis` binary). |
| `stub-core` | Minimal `format` + `compress` decoder slice with zero compiler/UI bloat. |
| `codec-zlib`, `codec-bzip2`, `codec-lzma` | Individual NSIS decompression codecs. |
| `encode` | Compression encoders (`flate2`, `lzma-rust2` encoder/optimization, BZip2 encoder). |
| `fast-crc` | SIMD-accelerated CRC32 (`crc32fast`). |
| `pe`, `lang`, `ir`, `nsi`, `compiler`, `cli` | Opt-in compiler pipeline stages and CLI frontend. |

---

## Development & Testing

```powershell
# Lint all workspace targets
cargo clippy --workspace --all-targets -- -D warnings

# Run all host unit, compiler, format, PE, CLI, differential, GUI parity, and E2E tests
cargo test --workspace

# Run stub unit/ABI tests on both 32-bit and 64-bit MSVC targets
cargo test -p stub --target i686-pc-windows-msvc
cargo test -p stub --target x86_64-pc-windows-msvc
```

---

## License

- **RSIS & Stub Rust Codebase**: Licensed under the **MIT License** — see [LICENSE](LICENSE).
- **Vendored NSIS Resources (`stub/resources/`)**: Retain their upstream **zlib/libpng (`Zlib`) License** — see [stub/resources/LICENSE](stub/resources/LICENSE).
- **Third-Party Components & Dependencies**: See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) (including NSIS BZip2 port attribution and Cargo dependency licenses).
