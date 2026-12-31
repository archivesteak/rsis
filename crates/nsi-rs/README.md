# nsi-rs

[![Crates.io](https://img.shields.io/crates/v/nsi-rs.svg)](https://crates.io/crates/nsi-rs)
[![Docs.rs](https://docs.rs/nsi-rs/badge.svg)](https://docs.rs/nsi-rs)
[![License: MIT](https://img.shields.io/crates/l/nsi-rs.svg)](https://github.com/archivesteak/rsis/blob/master/LICENSE)

Standalone pure-Rust NSIS (`.nsi` / `.nsh`) lexer, preprocessor, parser, `.nlf` localization engine, and `InstallerIr` frontend. Uses `#![forbid(unsafe_code)]`, has zero global mutable state (`Send + Sync`), checks `RSISDIR` / `RSIS_DIR` / `NSISDIR`, attaches `SourceSpan`s to `InstallerIr::validate()` diagnostics, and keeps `parse_str` / `preprocess_str` hermetic (`no_config = true` by default).

Part of [RSIS](https://github.com/archivesteak/rsis).

## Usage

```toml
[dependencies]
nsi-rs = "0.1"
```

## Example

```rust
let res = nsi_rs::parse_str(r#"
    Name "MyApp"
    OutFile "Setup.exe"
    Section "Core"
        DetailPrint "Installing..."
    SectionEnd
"#)?;

assert_eq!(res.ir.config.name, "MyApp");
assert_eq!(res.ir.install.sections.len(), 1);
# Ok::<(), nsi_rs::NsiError>(())
```

## Modules

- `lexer` / `tokens` — NSIS v3.12 line lexer and token table
- `preproc` — `!define`, `!if`/`!ifdef`, `!macro`, `!include`, `!searchparse`, safe mode
- `compiler` — attributes, pages, sections, functions, instructions
- `lang` — `.nlf` localization catalog and legacy codepage decoding
- `plugins` — built-in `nsDialogs`, `StartMenu`, `LangDLL`, `UserInfo`, safe `System` intrinsics
- `ir` — `InstallerIr`, `InstallerFrontend`, and `FrontendOptions`

## MSRV

Requires Rust `1.98+`.

## License

Licensed under the [MIT License](https://github.com/archivesteak/rsis/blob/master/LICENSE).
