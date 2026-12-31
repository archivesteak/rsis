//! Full NSIS v3.12 preprocessor: symbols, macros, conditionals, expressions, file/text ops.
//!
//! Faithfully mirrors `ref/nsis/Source/scriptpp.cpp` and `ref/nsis/Source/script.cpp`
//! with zero `unsafe` code and zero global mutable state.

mod define_map;
mod directives;
mod expand;
mod expr;
mod fmt;
mod include;
mod state;
mod text_ops;
mod version;

pub use define_map::DefineMap;
pub use fmt::{format_intfmt, MAX_INTFMT_OUTPUT_BYTES, MAX_INTFMT_PRECISION, MAX_INTFMT_WIDTH};
pub(crate) use include::CheckedReadError;
pub(self) use state::WarningAction;
pub use state::{
    ExitCodeCmp, IfBlock, MacroDef, PackHdrSpec, PostBuildCmd, PreprocState, SavedFilePredefines,
    ScopePredefine,
};
pub use text_ops::{normalize_slashes, resolve_path_ci_fallback};
pub use version::read_pe_version_info;

/// Maximum nested `!include` depth (upstream NSIS uses 10; allow 32 for complex scripts).
pub const MAX_INCLUDE_DEPTH: usize = 32;
/// Maximum total `!include` expansions per compilation.
pub const MAX_INCLUDE_COUNT: usize = 4_096;
/// Maximum nested `!insertmacro` recursion depth (matches upstream `MAX_MACRORECURSION = 50`).
pub const MAX_MACRO_DEPTH: usize = 50;
/// Maximum nested macro invocations within a single top-level `!insertmacro`.
pub const MAX_MACRO_INVOCATIONS: usize = 10_000;
/// Maximum total macro invocations per compilation.
pub const MAX_TOTAL_MACRO_INVOCATIONS: usize = 100_000;
/// Maximum recursive `${...}` / `$%...%` expansion depth per line.
pub const MAX_EXPAND_DEPTH: usize = 64;
/// Maximum total `${...}` / `$%...%` expansion steps per line.
pub const MAX_EXPAND_STEPS: usize = 100_000;
/// Maximum total expanded bytes per line (including intermediate nested symbol names).
pub const MAX_EXPAND_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum bytes permitted in a single `!appendmemfile` buffer.
pub const MAX_MEMFILE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum cumulative bytes permitted across all `!appendmemfile` buffers.
pub const MAX_TOTAL_MEMFILE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum cumulative storage bytes permitted across all entries in [`DefineMap`].
pub const MAX_DEFINE_STORAGE_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum file size in bytes for compile-time file reads when `safe_mode` is enabled.
pub const DEFAULT_SAFE_MODE_MAX_READ_BYTES: u64 = 16 * 1024 * 1024;

/// NSIS version string matching `makensis /HDRINFO`.
pub const NSIS_VERSION_STR: &str = "v3.12";
/// Packed NSIS version matching `makensis /HDRINFO` (`0x03012000`).
pub const NSIS_PACKED_VERSION_STR: &str = "0x03012000";
