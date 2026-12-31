# pe-rs

[![Crates.io](https://img.shields.io/crates/v/pe-rs.svg)](https://crates.io/crates/pe-rs)
[![Docs.rs](https://docs.rs/pe-rs/badge.svg)](https://docs.rs/pe-rs)
[![License: MIT](https://img.shields.io/crates/l/pe-rs.svg)](https://github.com/archivesteak/rsis/blob/master/LICENSE)

Pure-Rust Windows PE32/PE32+ parser, resource editor, dialog template editor, and icon, bitmap, version-info, and manifest patching library. Uses `#![forbid(unsafe_code)]`.

Part of [RSIS](https://github.com/archivesteak/rsis).

## Usage

```toml
[dependencies]
pe-rs = "0.1"
```

## Example

```rust,no_run
use pe_rs::{PeFile, ResourceEditor};

let bytes = std::fs::read("app.exe")?;
let pe = PeFile::parse(&bytes)?;
println!("{:?} {:?}", pe.format(), pe.machine());

let editor = ResourceEditor::from_pe(pe)?;
for entry in editor.list_resources() {
    println!("{} {} ({} bytes)", entry.res_type, entry.name, entry.size);
}
# Ok::<(), pe_rs::PeError>(())
```

## Modules

- `pe` — PE32/PE32+ headers, sections, RVA conversion, checksums
- `resource` — `.rsrc` tree inspection, update, deletion, serialization
- `dialog` / `mui2` — Win32 dialog templates and MUI2 page builders
- `icon` / `bitmap` — `.ico` and `.bmp` resource editing
- `version_info` / `manifest` — `VS_VERSION_INFO` and XML manifest builders

## MSRV

Requires Rust `1.98+`.

## License

Licensed under the [MIT License](https://github.com/archivesteak/rsis/blob/master/LICENSE).
