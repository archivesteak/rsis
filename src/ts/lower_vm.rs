//! Lowering of JavaScript / TypeScript callback, section, page, and `nsDialogs` function bodies
//! directly into typed [`crate::spec::Stmt`] and [`crate::spec::Expr`] VM AST nodes.
//!
//! Thin facade delegating implementation to modular submodules under `src/ts/lower/`.

#[path = "lower/mod.rs"]
mod lower;

pub use lower::{
    lower_arrow_body, lower_arrow_body_with_synth, lower_arrow_body_with_synth_ids,
    lower_function_body, lower_function_body_with_synth, lower_function_body_with_synth_ids,
    LowerContext, LoweredBodyWithSynth,
};

pub(crate) use lower::{
    property_key_static_name, string_lit_text, template_quasi_text, unwrap_ts_expr,
};
