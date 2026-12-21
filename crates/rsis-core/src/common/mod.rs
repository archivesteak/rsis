//! Shared zero-`serde` types, bounds-checked cursors, Win32/UI constants, and time helpers.
//!
//! Compiles cleanly under `stub-core` with zero `serde` or `thiserror` dependencies.

pub mod cursor;
pub mod error;
pub mod layout;
pub mod time;
pub mod ui_const;

pub use cursor::{CursorReader, CursorWriter};
pub use error::{ContainerError, FormatError};
pub use layout::{
    solve_layout, LayoutAlign, LayoutJustify, LayoutKind, LayoutMetrics, LayoutNode, LayoutRect,
    PlacedControl, MAX_LAYOUT_CHILDREN, MAX_LAYOUT_DEPTH,
};
pub use time::{
    parse_source_date_epoch_env, resolve_source_date_epoch, system_time_to_filetime,
    unix_secs_to_filetime,
};
pub use ui_const::{
    colorref_from_nsis_rgb, colorref_rgb, BgFont, CallbackKind, CtlColorsSpec, CustomControlKind,
    ExecFlagId, FileTimestamp, IntWidth, MessageBoxFlags, MessageBoxReturn, OverwriteMode,
    PageKind, RegRoot, RegValueKind, RegView, ShowWindowCmd, BS_NULL, BS_SOLID, CC_BK, CC_BKB,
    CC_BK_SYS, CC_FLAGSMASK, CC_FLAGSSHIFTFORZERO, CC_TEXT, CC_TEXT_SYS, CH_FLAGS_AUTO_CLOSE,
    CH_FLAGS_COMP_ONLY_ON_CUSTOM, CH_FLAGS_DETAILS_NEVERSHOW, CH_FLAGS_DETAILS_SHOWDETAILS,
    CH_FLAGS_DIR_NO_SHOW, CH_FLAGS_MUI2, CH_FLAGS_NO_CUSTOM, CH_FLAGS_NO_ROOT_DIR,
    CH_FLAGS_PROGRESS_COLORED,
    CH_FLAGS_SILENT, CH_FLAGS_SILENT_LOG, CLIP_DEFAULT_PRECIS, COLOR_BTNFACE, COLOR_HOTLIGHT,
    COLOR_WINDOW, CS_II_MAX, DEFAULT_CHARSET, DEFAULT_LANG_ID, DEFAULT_PITCH, DEFAULT_QUALITY,
    FW_BOLD, FW_NORMAL, INSTDIR_ERROR_INVALID, INSTDIR_ERROR_NOT_ENOUGH_SPACE, LASIF_EXERES,
    LASIF_FITCTLH, LASIF_FITCTLW, LASIF_HWND, LASIF_LR_LOADFROMFILE, LASIF_STRID, LASIM_IMAGE,
    LASIM_LR, LASIS_FITCTLW, LF_FACESIZE, NSIS_MAX_INST_TYPES, OPAQUE, OUT_DEFAULT_PRECIS,
    PF_BACK_ENABLE, PF_BACK_SHOW, PF_CANCEL_ENABLE, PF_DIR_NO_BTN_DISABLE,
    PF_LICENSE_FORCE_SELECTION, PF_LICENSE_NO_FORCE_SELECTION, PF_LICENSE_SELECTED,
    PF_LICENSE_STREAM, PF_NEXT_ENABLE, PF_NO_NEXT_FOCUS, PF_PAGE_EX, REGROOTVIEW32, REGROOTVIEW64,
    SF_BOLD, SF_EXPAND, SF_NAMECHG, SF_PSELECTED, SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED,
    SF_TOGGLED, SHIFTJIS_CHARSET, TRANSPARENT,
};
