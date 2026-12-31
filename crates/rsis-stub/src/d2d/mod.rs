//! Dynamic OS-native theme, WIC image decoding, and strictly opt-in Direct2D/DirectWrite
//! rendering engine for `rsis-stub`, cleanly separated into 3 layers:
//! - [`theme`]: OS theme detection, DWM backdrop/corners, UxTheme dark mode, `UiThemePalette`
//!   (pure Win32 safe — used by native screens without loading Direct2D)
//! - [`wic`]: Windows Imaging Component PNG/JPEG/BMP/GIF/TIFF decoder (using shared `ComPtr`)
//! - [`canvas`]: Strictly opt-in `RsisD2DCanvas` custom controls (lazily registered ONLY when
//!   an installer author creates a custom D2D control)

#![allow(dead_code)]

pub mod canvas;
pub mod theme;
pub mod wic;

pub use canvas::*;
pub use theme::*;
pub use wic::*;
