//! Core RSIS shared primitives, compression framing, `RSISPAK` v1 container format,
//! and typed stack VM ISA/manifest (`rsis-core`).
//!
//! Compiles with `default-features = false` for ultra-lean Win32 stub builds with zero
//! `serde`, `thiserror`, `sha2`, `mzstd/compression`, or C dependencies.

#![forbid(unsafe_code)]

pub mod common;
pub mod compress;
#[cfg(feature = "sha2")]
pub mod ed25519;
pub mod identity;
pub mod pak;
#[cfg(feature = "update")]
pub mod update;
pub mod vm;
