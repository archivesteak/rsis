//! Unified RSIS installer toolchain library (`rsis`).
//!
//! Re-exports the standalone workspace libraries (`rsis-core`, `pe-rs`, `nsi-rs`) alongside
//! the declarative TOML spec (`spec`), TypeScript/JavaScript frontend (`ts`), CPack converter
//! (`cpack`), unified `RSISPAK` v1 + PE compiler backend (`compiler`), and CLI (`cli`).

#![forbid(unsafe_code)]

pub use rsis_core::{common, compress, pak, vm};

#[cfg(feature = "pe")]
pub use pe_rs as pe;

#[cfg(feature = "lang")]
pub use nsi_rs::lang;

#[cfg(feature = "ir")]
pub use nsi_rs::ir;

#[cfg(feature = "nsi")]
pub use nsi_rs as nsi;

#[cfg(feature = "spec")]
pub mod spec;

#[cfg(feature = "spec")]
pub mod sdk;

#[cfg(feature = "ts")]
pub mod ts;

#[cfg(feature = "cpack")]
pub mod cpack;

#[cfg(feature = "compiler")]
pub mod compiler;

#[cfg(feature = "cli")]
pub mod cli;
