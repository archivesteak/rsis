# Third-Party Licenses

The Rust source code in this repository is licensed under the MIT License (see [LICENSE](LICENSE)), except where third-party assets or dependencies below retain their respective upstream licenses.

## Vendored Win32 UI Resources (`crates/rsis-stub/resources/`)

- `crates/rsis-stub/resources/resource.rc`, `resource.h`, `afxres.h`, `bitmap1.bmp`
- **License**: zlib/libpng License (`Zlib`) - see [crates/rsis-stub/resources/LICENSE](crates/rsis-stub/resources/LICENSE)

## Direct & Workspace Rust Crate Dependencies (`Cargo.toml` / `Cargo.lock`)

RSIS is 100% pure Rust with zero C build dependencies (`cc` is absent from the dependency tree). All direct workspace dependencies are permissively licensed:

| Crate | Version | License | Role |
| :--- | :--- | :--- | :--- |
| `mzstd` | `0.2.17` | `MIT OR Apache-2.0` | Pure-Rust Zstandard compression and decompression |
| `lzma-rust2` | `0.26.1` | `Apache-2.0` | Pure-Rust LZMA compression and decompression |
| `oxc_allocator` | `0.162.0` | `MIT` | Arena allocator for the TypeScript/JavaScript parser |
| `oxc_ast` | `0.162.0` | `MIT` | TypeScript/JavaScript AST definitions |
| `oxc_parser` | `0.162.0` | `MIT` | Pure-Rust TypeScript/JavaScript parser |
| `oxc_semantic` | `0.162.0` | `MIT` | TypeScript/JavaScript semantic analysis |
| `oxc_span` | `0.162.0` | `MIT` | Source span diagnostics (`file:line:col`) |
| `schemars` | `1.2.3` | `MIT` | Draft 2020-12 JSON Schema generation for `rsis.toml` |
| `toml` | `1.2.3+spec-1.1.0` | `MIT OR Apache-2.0` | Declarative `rsis.toml` parsing and serialization |
| `globset` | `0.4.22` | `Unlicense OR MIT` | Deterministic file glob matching |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | Deterministic directory traversal |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | Pure-Rust SHA-256 hashing (`RSISPAK` v1 & asset dedup) |
| `windows-sys` | `0.59` | `MIT OR Apache-2.0` | Raw Win32 FFI bindings for `rsis-stub` and Windows test harnesses |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | CLI argument parsing |
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | Serialization framework |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | JSON Schema, CPack `1.0` JSON, and CLI `--json` output |
| `indexmap` | `2.15.0` | `Apache-2.0 OR MIT` | Insertion-order-preserving maps |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | Legacy `.nlf`/`.nsi` codepage decoding |
| `chrono` | `0.4.46` | `MIT OR Apache-2.0` | Reproducible timestamp & `!define /date` formatting |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | Structured error types |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | Isolated temporary directories in integration tests |

All remaining transitive dependencies in `Cargo.lock` are permissively licensed (`MIT`, `Apache-2.0`, `MIT OR Apache-2.0`, `Unlicense OR MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `0BSD`, `Unicode-3.0`).
