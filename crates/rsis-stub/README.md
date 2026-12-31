# rsis-stub

Internal Win32 installer/uninstaller stub executable for [RSIS](https://github.com/archivesteak/rsis). Not published to crates.io (`publish = false`).

Executes `RSISPAK` v1 payloads with classic Win32 / MUI2 dialogs, CNG SHA-256 verification, built-in plugins (`nsDialogs`, `StartMenu`, `LangDLL`, `UserInfo`, allowlisted `System` intrinsics), and hardened zero-CRT MSVC linking under `release-stub`.

## Building

From the workspace root:

```powershell
rsis build-stubs --out-dir .\target\stubs --arches x64,x86 --universal
```

Or build a single stub directly:

```powershell
cargo build -p rsis-stub --profile release-stub --target x86_64-pc-windows-msvc --no-default-features --features zstd
```

Requires the Windows SDK resource compiler (`rc.exe`), `llvm-rc`, or `windres` (invoked by `build.rs` for `resources/resource.rc`).

## Features

| Feature | Codec support |
| :--- | :--- |
| `zstd` *(default)* | Zstandard (`rsis-core/codec-zstd`) |
| `lzma` | LZMA1 (`rsis-core/codec-lzma`) |
| `all-codecs` | Both Zstandard and LZMA1 |

## Runtime flags

- `/S` — silent install
- `/NCRC` — skip integrity prompt (ignored when `FLAG_FORCE_INTEGRITY` is set)
- `/D=<dir>` — override target install directory (must be the final argument)

## License

- Rust code: [MIT License](../../LICENSE)
- Vendored Win32 UI resources (`resources/`): [zlib/libpng License](resources/LICENSE)
