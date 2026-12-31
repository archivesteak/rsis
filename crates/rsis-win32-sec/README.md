# rsis-win32-sec

[![Crates.io](https://img.shields.io/crates/v/rsis-win32-sec.svg)](https://crates.io/crates/rsis-win32-sec)
[![Docs.rs](https://docs.rs/rsis-win32-sec/badge.svg)](https://docs.rs/rsis-win32-sec)
[![License: MIT](https://img.shields.io/crates/l/rsis-win32-sec.svg)](https://github.com/archivesteak/rsis/blob/master/LICENSE)

Unified zero-CRT Win32 security primitives shared by `rsis-stub` and `rsis-updater` in [RSIS](https://github.com/archivesteak/rsis):

- Hardened System32-only DLL loading (`LOAD_LIBRARY_SEARCH_SYSTEM32` + explicit `%SystemRoot%\System32` fallback)
- Authenticode verification via `WinVerifyTrust` with leaf certificate SPKI SHA-256 extraction, `SGNR_TYPE_TIMESTAMP` inspection, and nested dual-signature (SHA-1 + SHA-256) timestamp support
- Cryptographically secure randomness via `BCryptGenRandom` with `RtlGenRandom` fallback
- `CommandLineToArgvW`-compliant Windows argument quoting

## MSRV

Requires Rust `1.98+`.

## License

Licensed under the [MIT License](https://github.com/archivesteak/rsis/blob/master/LICENSE).
