//! Hardened Win32 runtime helpers for `rsis-stub`, decomposed into cohesive submodules:
//! - [`raii`]: Zero-cost `#[repr(transparent)]` RAII handles, `ComPtr`, and safe UI helpers
//! - [`sync`]: `Win32Mutex`, `OsInfo`, DLL search-order hardening, ACL constants, CSPRNG (`rsis_win32_sec`)
//! - [`fs`]: Canonical path / reparse-point guards, atomic temp files, safe delete (`Result<(), u32>`)
//! - [`reg`]: Registry, environment (`PATH` + `WM_SETTINGCHANGE`), and 47 `KnownFolderId` resolvers
//! - [`proc`]: Safe `CreateProcessW` / `ShellExecuteExW` / `IShellLinkW` / quoting (`rsis_win32_sec`)

pub mod raii;
mod fs;
mod proc;
mod reg;
mod sync;

// Delete flags (`my_delete`)
pub const DEL_DIR: u32 = 1 << 0;
pub const DEL_RECURSE: u32 = 1 << 1;
pub const DEL_REBOOT: u32 = 1 << 2;
pub const DEL_SIMPLE: u32 = 1 << 3;

// Registry delete flags
pub const DELREGKEY_ONLYIFNOSUBKEYS: u32 = 0x01;
pub const DELREGKEY_ONLYIFNOVALUES: u32 = 0x02;

pub use fs::*;
pub use proc::*;
pub use reg::*;
pub use sync::*;
