# rsis-updater

[![Crates.io](https://img.shields.io/crates/v/rsis-updater.svg)](https://crates.io/crates/rsis-updater)
[![Docs.rs](https://docs.rs/rsis-updater/badge.svg)](https://docs.rs/rsis-updater)
[![License: MIT](https://img.shields.io/crates/l/rsis-updater.svg)](https://github.com/archivesteak/rsis/blob/master/LICENSE)

Embeddable authenticated updater library for [RSIS](https://github.com/archivesteak/rsis) with a Rust API and C99 ABI (`include/rsis_updater.h`). Verifies TUF-style signed metadata, SHA-256 digests, Windows Authenticode SPKI pinning, and rollback protection.

Builds as `rlib`, `staticlib`, and `cdylib`.

## Usage

```toml
[dependencies]
rsis-updater = "0.1"
```

## Example

```rust,no_run
use std::path::Path;
use rsis_updater::RsisUpdater;

# fn run(
#     pinned_root: rsis_updater::update::RootMetadata,
#     signed_release: rsis_updater::update::SignedEnvelope<rsis_updater::update::ReleaseMetadata>,
# ) -> Result<(), rsis_updater::UpdaterError> {
let updater = RsisUpdater::new(pinned_root, "1.0.0", "x64")?;
let release = updater.verify_signed_release(&signed_release)?;
let verified = updater.verify_installer_for_verified_release(&release, Path::new("Setup.exe"))?;
let _exit_code = updater.launch_verified(&verified, true, &[], true)?;
# Ok(())
# }
```

## Verification pipeline

1. TUF-style root rotation chain (`RootMetadata`, threshold Ed25519 signatures, expiry)
2. Signed `ReleaseMetadata` (channel binding, monotonic `metadata_version`, downgrade gate)
3. Locked `FILE_SHARE_READ` handle SHA-256 check, Authenticode (`WinVerifyTrust`), and SPKI pin
4. `RSISPAK` v1 integrity and `RsisAppIdentity` check, kept pinned through launch

## MSRV

Requires Rust `1.98+`.

## License

Licensed under the [MIT License](https://github.com/archivesteak/rsis/blob/master/LICENSE).
