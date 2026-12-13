//! Unified RSIS installer toolchain library (`rsis`).
//!
//! Feature-gated modules allow both full-toolchain builds (`default = ["full", "cli"]`)
//! and ultra-lean Win32 exehead stub builds (`default-features = false, features = ["stub-core", ...]`).

#![forbid(unsafe_code)]

pub mod compress;
pub mod format;

#[cfg(feature = "pe")]
pub mod pe;

#[cfg(feature = "lang")]
pub mod lang;

#[cfg(feature = "ir")]
pub mod ir;

#[cfg(feature = "nsi")]
pub mod nsi;

#[cfg(feature = "compiler")]
pub mod compiler;

#[cfg(feature = "cli")]
pub mod cli;
