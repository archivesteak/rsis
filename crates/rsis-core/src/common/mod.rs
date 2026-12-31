//! Shared zero-`serde` types, bounds-checked cursors, Win32/UI constants, and time helpers.
//!
//! Compiles cleanly with `default-features = false` with zero `serde` or `thiserror` dependencies.

pub mod cursor;
pub mod error;
pub mod layout;
pub mod time;
pub mod ui_const;

/// Zeroize sensitive byte slices in place with a compiler optimization barrier
/// (`#![forbid(unsafe_code)]`, zero external dependencies).
#[inline]
pub fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(bytes);
}

pub use cursor::{CursorReader, CursorWriter, TLV_FLAG_CRITICAL, TLV_HEADER_SIZE};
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
    FW_BOLD, FW_NORMAL, IDB_BITMAP1, IDC_BACK, IDC_BRANDIMAGE, IDC_BROWSE, IDC_CHECK1,
    IDC_CHILDRECT, IDC_COMBO1, IDC_DIR, IDC_EDIT1, IDC_FINISH_LINK, IDC_FINISH_README,
    IDC_FINISH_RUN, IDC_FINISH_TITLE, IDC_INTROTEXT, IDC_LICENSEAGREE, IDC_LICENSEDISAGREE,
    IDC_LIST1, IDC_MUI_BRANDING_BG, IDC_MUI_DESC_FRAME, IDC_MUI_DESC_TEXT, IDC_MUI_FULLRECT,
    IDC_MUI_HEADER_BG, IDC_MUI_HEADER_BMP, IDC_MUI_HEADER_ICON, IDC_MUI_HEADER_SUBTEXT,
    IDC_MUI_HEADER_TEXT, IDC_MUI_LICENSE_TOP, IDC_MUI_LINE_FULL, IDC_MUI_LINE_HDR,
    IDC_MUI_LINE_STD, IDC_PROGRESS, IDC_SELDIRTEXT, IDC_SHOWDETAILS, IDC_SPACEAVAILABLE,
    IDC_SPACEREQUIRED, IDC_STR, IDC_TEXT1, IDC_TEXT2, IDC_TREE1, IDC_ULICON, IDC_UNINSTFROM,
    IDC_VERSTR, IDC_WELCOME_IMAGE, IDC_WELCOME_TITLE, IDD_CUSTOM_HOST, IDD_DIR, IDD_FINISH,
    IDD_INST, IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, IDD_SELCOM,
    IDD_UNINST, IDD_VERIFY, IDD_WELCOME, IDI_ICON2, INSTDIR_ERROR_INVALID,
    INSTDIR_ERROR_NOT_ENOUGH_SPACE, LASIF_EXERES,
    LASIF_FITCTLH, LASIF_FITCTLW, LASIF_HWND, LASIF_LR_LOADFROMFILE, LASIF_STRID, LASIM_IMAGE,
    LASIM_LR, LASIS_FITCTLW, LF_FACESIZE, NSIS_MAX_INST_TYPES, OPAQUE, OUT_DEFAULT_PRECIS,
    PF_BACK_ENABLE, PF_BACK_SHOW, PF_CANCEL_ENABLE, PF_DIR_NO_BTN_DISABLE,
    PF_LICENSE_FORCE_SELECTION, PF_LICENSE_NO_FORCE_SELECTION, PF_LICENSE_SELECTED,
    PF_LICENSE_STREAM, PF_NEXT_ENABLE, PF_NO_NEXT_FOCUS, PF_PAGE_EX, REGROOTVIEW32, REGROOTVIEW64,
    SF_BOLD, SF_EXPAND, SF_NAMECHG, SF_PSELECTED, SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED,
    SF_TOGGLED, SHIFTJIS_CHARSET, TRANSPARENT,
};
