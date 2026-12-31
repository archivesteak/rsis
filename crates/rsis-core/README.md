# rsis-core

[![Crates.io](https://img.shields.io/crates/v/rsis-core.svg)](https://crates.io/crates/rsis-core)
[![Docs.rs](https://docs.rs/rsis-core/badge.svg)](https://docs.rs/rsis-core)
[![License: MIT](https://img.shields.io/crates/l/rsis-core.svg)](https://github.com/archivesteak/rsis/blob/master/LICENSE)

Core primitives for [RSIS](https://github.com/archivesteak/rsis): the `RSISPAK` v1 container format, 64-bit Zstd/LZMA stream framing, typed stack VM ISA and manifest types, and shared Win32 UI constants. Uses `#![forbid(unsafe_code)]`.

## Usage

No features are enabled by default so stubs stay minimal:

```toml
[dependencies]
rsis-core = { version = "0.1", features = ["codec-zstd", "sha2"] }
```

## Features

| Feature | Enables |
| :--- | :--- |
| `codec-zstd` | Pure-Rust Zstandard decompression (`mzstd`) |
| `codec-lzma` | Pure-Rust LZMA1 decompression (`lzma-rust2`) |
| `encode` | Compression support for enabled codecs |
| `sha2` | `RustSha256` hasher and `ed25519` module |
| `serde` | `Serialize` / `Deserialize` derives |
| `update` | TUF-style update metadata verification (`sha2`, `serde`, `serde_json`) |

## Example

```rust,no_run
use std::fs::File;
use rsis_core::pak::{find_overlay, RustSha256};

let mut file = File::open("Setup.exe")?;
let len = file.metadata()?.len();
let overlay = find_overlay(&mut file, len, None, RustSha256::new)?;
println!("offset={} flags=0x{:x}", overlay.offset, overlay.header.flags);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Modules

- `pak` — `RSISPAK` v1 header, pre-manifest TLV metadata (`RsisAppIdentity`), asset table, overlay scan, SHA-256 verification
- `compress` — solid and non-solid 64-bit framing (`none`, `zstd`, `lzma`)
- `vm` — typed stack VM ISA (shared `#[repr(u8)]` opcode/UI enums, strict equality), manifest v2, install receipt, UI string IDs
- `common` — cursors, layout solver, time helpers, Win32 constants
- `identity` / `ed25519` / `update` — app identity, Ed25519 signatures, update metadata

## MSRV

Requires Rust `1.98+`.

## License

Licensed under the [MIT License](https://github.com/archivesteak/rsis/blob/master/LICENSE).
