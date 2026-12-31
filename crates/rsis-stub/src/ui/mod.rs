#![allow(dead_code, unused_imports)]
//! Complete Win32 wizard UI for `rsis-stub` (Classic + MUI2 visual parity + native declarative pages).
//!
//! Decomposed into `mod` (wizard shell, theme, colors, branding), `page_license` (license & uninstall
//! confirm), `page_custom` (welcome, finish, declarative custom & host UI ops), and `page_classic`
//! (disk space, directory, components, instfiles).
//!
//! Lock hygiene: NO `StubState` lock guard is ever held across a Win32 UI/messaging call or
//! VM callback execution.

mod page_classic;
mod page_custom;
mod page_license;

pub use page_classic::run_sections_install;
pub(crate) use page_classic::{copy_text_to_clipboard, sum_selected_size_kb};
pub use page_custom::{
    native_custom_get_control, native_custom_set_control, ui_canvas_op, ui_control_state_op,
    ui_run_async_op, ui_send_message_op, ui_set_theme_op, ui_wizard_button_op,
};
#[cfg(test)]
pub(crate) use page_custom::resolve_target_control_hwnd;
pub(crate) use page_custom::val_to_f32;
pub(crate) use page_license::{free_child_dialog_ctl_colors, is_allowed_link_url};
use page_classic::*;
use page_custom::*;
use page_license::*;

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::Arc;

use rsis_core::common::{
    colorref_from_nsis_rgb, solve_layout, CallbackKind, CtlColorsSpec, CustomControlKind,
    LayoutKind, LayoutMetrics, LayoutNode, LayoutRect, PageKind, CC_BK, CC_BKB, CC_BK_SYS,
    CC_FLAGSSHIFTFORZERO, CC_TEXT, CC_TEXT_SYS, CH_FLAGS_AUTO_CLOSE, CH_FLAGS_COMP_ONLY_ON_CUSTOM,
    CH_FLAGS_DETAILS_NEVERSHOW, CH_FLAGS_DETAILS_SHOWDETAILS, CH_FLAGS_MUI2, CH_FLAGS_NO_CUSTOM,
    CH_FLAGS_PROGRESS_COLORED, INSTDIR_ERROR_INVALID, INSTDIR_ERROR_NOT_ENOUGH_SPACE,
    NSIS_MAX_INST_TYPES, PF_BACK_ENABLE, PF_BACK_SHOW, PF_CANCEL_ENABLE, PF_DIR_NO_BTN_DISABLE,
    PF_LICENSE_FORCE_SELECTION, PF_LICENSE_SELECTED, PF_NEXT_ENABLE, SF_BOLD, SF_EXPAND,
    SF_NAMECHG, SF_PSELECTED, SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED, SF_TOGGLED,
};
use rsis_core::vm::{
    ControlStyleMeta, ImageFit, LicenseBody, ManifestInstallColors, ManifestPage, UiBackdrop,
    UiCanvasAction, UiColorScheme, UiControlAction, UiCornerPreference, UiStringId,
    UiWizardButtonAction, UiWizardButtonId,
};
use windows_sys::Win32::Foundation::{
    GlobalFree, HGLOBAL, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
use windows_sys::Win32::Graphics::Gdi::{
    CreateBrushIndirect, CreateFontIndirectW, CreateFontW, CreateSolidBrush, DeleteObject,
    DrawFocusRect, DrawTextW, FillRect, GetDC, GetDeviceCaps, GetObjectW, GetSysColor,
    InvalidateRect, RedrawWindow, ReleaseDC, ScreenToClient, SelectObject, SetBkColor, SetBkMode,
    SetTextColor, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, HBITMAP, HDC,
    HFONT, LOGBRUSH, LOGFONTW, LOGPIXELSX, LOGPIXELSY, RDW_ALLCHILDREN, RDW_ERASE, RDW_FRAME,
    RDW_INVALIDATE, RDW_UPDATENOW, TRANSPARENT,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GHND};
use windows_sys::Win32::System::Ole::{OleInitialize, OleUninitialize};
use windows_sys::Win32::System::Threading::{CreateThread, GetCurrentThreadId};
use windows_sys::Win32::UI::Controls::{
    CheckDlgButton, ImageList_AddMasked, ImageList_Create, ImageList_Destroy, InitCommonControlsEx,
    BST_CHECKED, HIMAGELIST, HTREEITEM, ICC_LISTVIEW_CLASSES, ICC_PROGRESS_CLASS,
    ICC_STANDARD_CLASSES, ICC_TREEVIEW_CLASSES, ILC_COLOR32, ILC_MASK, INITCOMMONCONTROLSEX,
    LVCF_WIDTH, LVCOLUMNW, LVIF_TEXT, LVITEMW, LVM_ENSUREVISIBLE, LVM_GETITEMCOUNT,
    LVM_GETITEMTEXTW, LVM_INSERTITEMW, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMW,
    LVS_EX_LABELTIP, NMHDR, NMTREEVIEWW, NM_CLICK, PBM_SETBARCOLOR, PBM_SETBKCOLOR, PBM_SETPOS,
    PBM_SETRANGE, TVE_COLLAPSE, TVE_EXPAND, TVHITTESTINFO, TVHT_ONITEM, TVHT_ONITEMLABEL,
    TVHT_ONITEMRIGHT, TVHT_ONITEMSTATEICON, TVIF_CHILDREN, TVIF_PARAM, TVIF_STATE, TVIF_TEXT,
    TVINSERTSTRUCTW, TVIS_EXPANDED, TVIS_STATEIMAGEMASK, TVITEMW, TVI_LAST, TVM_EXPAND,
    TVM_GETITEMHEIGHT, TVM_GETITEMW, TVM_GETNEXTITEM, TVM_HITTEST, TVM_INSERTITEMW,
    TVM_SETIMAGELIST, TVM_SETITEMHEIGHT, TVM_SETITEMW, TVGN_CARET, TVN_ITEMEXPANDEDW,
    TVN_SELCHANGEDW, TVSIL_STATE, TVS_LINESATROOT,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, IsWindowEnabled, VK_ESCAPE, VK_RETURN, VK_SPACE,
};
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetPathFromIDListW, BFFM_ENABLEOK, BFFM_INITIALIZED, BFFM_SELCHANGED,
    BFFM_SETSELECTIONW, BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW,
    SEE_MASK_FLAG_DDEWAIT, SEE_MASK_FLAG_NO_UI,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CallWindowProcW, CreateDialogParamW, CreatePopupMenu, CreateWindowExW,
    DestroyMenu, DestroyWindow, DialogBoxParamW, EnableMenuItem, EndDialog, EnumChildWindows,
    GetClassInfoW, GetClassNameW, GetClientRect, GetDlgItem, GetDlgItemTextW, GetMessagePos,
    GetParent, GetSystemMenu, GetSystemMetrics, GetWindowRect, GetWindowTextLengthW,
    GetWindowTextW, IsChild, IsWindow, IsWindowVisible, LoadCursorW, LoadImageW, MapDialogRect,
    PostMessageW, RegisterClassW, SendMessageTimeoutW, SendMessageW, SetCursor, SetDlgItemTextW,
    SetWindowPos, SetWindowTextW, ShowWindow, TrackPopupMenu, BM_GETCHECK, BM_SETCHECK,
    BM_SETSTATE, BM_SETSTYLE, BN_CLICKED, BS_AUTOCHECKBOX, BS_AUTORADIOBUTTON, BS_DEFPUSHBUTTON,
    BS_GROUPBOX, BS_PUSHBUTTON, CBN_SELCHANGE, CBS_DROPDOWNLIST, CB_ADDSTRING, CB_ERR,
    CB_FINDSTRINGEXACT, CB_GETCOUNT, CB_GETCURSEL, CB_GETITEMDATA, CB_GETLBTEXT, CB_GETLBTEXTLEN,
    CB_SETCURSEL, CB_SETITEMDATA, DM_SETDEFID, DWLP_MSGRESULT, EN_CHANGE, ES_AUTOHSCROLL,
    ES_PASSWORD, GCLP_HICON, GCLP_HICONSM, GWL_EXSTYLE, GWL_STYLE, GWLP_WNDPROC, HWND_BOTTOM,
    ICON_BIG, ICON_SMALL, IDCANCEL, IDC_ARROW, IDC_WAIT, IDOK, IMAGE_BITMAP, IMAGE_ICON,
    LBN_SELCHANGE, LB_ADDSTRING, LB_ERR, LB_FINDSTRINGEXACT, LB_GETCURSEL, LB_GETTEXT,
    LB_GETTEXTLEN, LB_SETCURSEL, LBS_NOTIFY,
    LR_DEFAULTCOLOR, LR_DEFAULTSIZE, LR_LOADFROMFILE, LR_SHARED, MF_BYCOMMAND, MF_ENABLED,
    MF_GRAYED, MF_STRING, SC_CLOSE, SIZE_MAXIMIZED, SIZE_MINIMIZED, SMTO_ABORTIFHUNG, SM_CXSMICON,
    SM_CXVSCROLL, SM_CYSMICON, STN_CLICKED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    SW_HIDE, SW_SHOW, SW_SHOWDEFAULT, SW_SHOWNA, SW_SHOWNOACTIVATE, SW_SHOWNORMAL, TPM_NONOTIFY,
    TPM_RETURNCMD, WM_CHAR, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_CTLCOLOREDIT,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_GETFONT, WM_GETMINMAXINFO, WM_HSCROLL, WM_INITDIALOG,
    WM_KEYDOWN, WM_LBUTTONDOWN, WM_MOUSEMOVE, WM_NEXTDLGCTL, WM_NOTIFY, WM_NULL,
    WM_QUERYENDSESSION, WM_SETFONT, WM_SETICON, WM_SIZE, WM_USER, WM_WINDOWPOSCHANGED, WNDCLASSW, WS_BORDER,
    WS_CHILD, WS_CLIPSIBLINGS, WS_EX_CLIENTEDGE, WS_MAXIMIZE, WS_MAXIMIZEBOX, WS_MINIMIZE,
    WS_POPUP, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

const SS_ICON: u32 = 0x0000_0003;
const SS_BITMAP: u32 = 0x0000_000E;
const SS_ETCHEDHORZ: u32 = 0x0000_0010;
const SS_ETCHEDVERT: u32 = 0x0000_0011;
const SS_NOPREFIX: u32 = 0x0000_0080;
const SS_NOTIFY: u32 = 0x0000_0100;
const NM_CUSTOMDRAW: u32 = (-12i32) as u32;
const CDDS_PREPAINT: u32 = 0x0000_0001;
const CDDS_POSTPAINT: u32 = 0x0000_0002;
const CDRF_DODEFAULT: isize = 0x0000_0000;
const CDRF_NOTIFYPOSTPAINT: isize = 0x0000_0010;
const STM_SETIMAGE: u32 = 0x0172;
const ICC_BAR_CLASSES: u32 = 0x0000_0004;
const EM_SETCUEBANNER: u32 = 0x1501;
const PBM_SETRANGE32: u32 = WM_USER + 6;
const PBM_SETMARQUEE: u32 = WM_USER + 10;
const PBS_MARQUEE: u32 = 0x0008;
const TBM_GETPOS: u32 = WM_USER;
const TBM_SETPOS: u32 = WM_USER + 5;
const TBM_SETRANGEMIN: u32 = WM_USER + 7;
const TBM_SETRANGEMAX: u32 = WM_USER + 8;
const TBS_AUTOTICKS: u32 = 0x0001;
const TTM_ADDTOOLW: u32 = WM_USER + 50;
const TTM_UPDATETIPTEXTW: u32 = WM_USER + 57;
const TTF_IDISHWND: u32 = 0x0001;
const TTF_SUBCLASS: u32 = 0x0010;
const TTS_ALWAYSTIP: u32 = 0x01;
const TTS_NOPREFIX: u32 = 0x02;
const TVM_SETBKCOLOR: u32 = 0x111D;
const CDIS_FOCUS: u32 = 0x0010;
const BS_RIGHTBUTTON: u32 = 0x0020;
const BS_MULTILINE: u32 = 0x2000;
const CB_SETMINVISIBLE: u32 = 0x1701;
const EM_SETCHARFORMAT: u32 = WM_USER + 68;
const SCF_DEFAULT: usize = 0x0000;
const SCF_ALL: usize = 0x0004;
const CFM_COLOR: u32 = 0x4000_0000;
const CFE_AUTOCOLOR: u32 = 0x4000_0000;
const MAX_PENDING_STATUS_UPDATES: usize = 4096;

#[repr(C, packed(4))]
struct CharFormatW {
    cb_size: u32,
    dw_mask: u32,
    dw_effects: u32,
    y_height: i32,
    y_offset: i32,
    cr_text_color: u32,
    b_char_set: u8,
    b_pitch_and_family: u8,
    sz_face_name: [u16; 32],
}

unsafe fn apply_richedit_text_color(hwnd: HWND, fg_cr_opt: Option<u32>) {
    if hwnd.is_null() {
        return;
    }
    let mut cf: CharFormatW = zeroed();
    cf.cb_size = size_of::<CharFormatW>() as u32;
    cf.dw_mask = CFM_COLOR;
    match fg_cr_opt {
        Some(fg_cr) => {
            cf.dw_effects = 0;
            cf.cr_text_color = fg_cr;
        }
        None => {
            cf.dw_effects = CFE_AUTOCOLOR;
            cf.cr_text_color = 0;
        }
    }
    SendMessageW(
        hwnd,
        EM_SETCHARFORMAT,
        SCF_DEFAULT | SCF_ALL,
        &cf as *const CharFormatW as LPARAM,
    );
}

const TVM_SETTEXTCOLOR: u32 = 0x111E;

#[repr(C)]
struct MinMaxInfo {
    pt_reserved: POINT,
    pt_max_size: POINT,
    pt_max_position: POINT,
    pt_min_track_size: POINT,
    pt_max_track_size: POINT,
}

#[repr(C)]
struct ToolInfoW {
    cb_size: u32,
    u_flags: u32,
    hwnd: HWND,
    u_id: usize,
    rect: RECT,
    hinst: windows_sys::Win32::Foundation::HMODULE,
    lpsz_text: *mut u16,
    l_param: LPARAM,
    lp_reserved: *mut c_void,
}

#[repr(C)]
struct NmCustomDraw {
    hdr: NMHDR,
    dw_draw_stage: u32,
    hdc: HDC,
    rc: RECT,
    dw_item_spec: usize,
    u_item_state: u32,
    l_item_lparam: LPARAM,
}

#[link(name = "user32")]
extern "system" {
    fn OpenClipboard(h_wnd_new_owner: HWND) -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(u_format: u32, h_mem: HGLOBAL) -> HGLOBAL;
    fn CloseClipboard() -> i32;
}

use crate::bgbg::create_bg_window;
use crate::components::{
    get_inst_type, refresh_section_groups, section_flags_changed, set_inst_type,
};
use crate::d2d::{self, D2dCmd, D2dWidgetMode, UiThemePalette, RSIS_D2D_CLASS_NAME};
use crate::resource_ids::{
    EM_AUTOURLDETECT, EM_EXLIMITTEXT, EM_GETTEXTRANGE, EM_SETBKGNDCOLOR, EM_SETEVENTMASK,
    EM_STREAMIN, ENM_KEYEVENTS, ENM_LINK, EN_LINK, EN_MSGFILTER, IDC_BACK, IDC_BROWSE,
    IDC_CHILDRECT, IDC_COMBO1, IDC_DIR, IDC_EDIT1, IDC_FINISH_LINK, IDC_FINISH_README,
    IDC_FINISH_RUN, IDC_FINISH_TITLE, IDC_INTROTEXT, IDC_LICENSEAGREE, IDC_LICENSEDISAGREE,
    IDC_LIST1, IDC_MUI_BRANDING_BG, IDC_MUI_DESC_FRAME, IDC_MUI_DESC_TEXT, IDC_MUI_FULLRECT,
    IDC_MUI_HEADER_BG, IDC_MUI_HEADER_BMP, IDC_MUI_HEADER_ICON, IDC_MUI_HEADER_SUBTEXT,
    IDC_MUI_HEADER_TEXT, IDC_MUI_LICENSE_TOP, IDC_MUI_LINE_FULL, IDC_MUI_LINE_HDR,
    IDC_MUI_LINE_STD, IDC_PROGRESS, IDC_SELDIRTEXT, IDC_SHOWDETAILS, IDC_SPACEAVAILABLE,
    IDC_SPACEREQUIRED, IDC_TEXT1, IDC_TEXT2, IDC_TREE1, IDC_UNINSTFROM, IDC_VERSTR,
    IDC_WELCOME_IMAGE, IDC_WELCOME_TITLE, IDB_BITMAP1, IDD_CUSTOM_HOST, IDD_FINISH, IDD_INST,
    IDD_WELCOME, IDI_ICON2, NOTIFY_BYE_BYE, SF_RTF, SF_TEXT, SF_UNICODE, WM_IN_UPDATEMSG,
    WM_NOTIFY_CUSTOM_READY, WM_NOTIFY_INIGO_MONTOYA, WM_NOTIFY_INSTPROC_DONE,
    WM_NOTIFY_INSTTYPE_CHANGED, WM_NOTIFY_OUTER_NEXT, WM_NOTIFY_SELCHANGE, WM_NOTIFY_START,
    WM_RSIS_ASYNC_DONE, WM_RSIS_STATUS_UPDATE, WM_TREEVIEW_KEYHACK,
};
use crate::state::{
    clone_active_state_arc, with_active_state, NativeCustomControl, RuntimeCtlColors, StubState,
    UpgradeAuthFailureInfo, INST_CLICK, INST_INSTDIR,
};
use crate::tchar::{
    add_trailing_slash, from_wide, myatoi, myitoa, push_u32_dec, str_eq_ignore_case,
    str_to_acp_bytes, to_wide, trim_slash_to_end, validate_filename_str, validpathspec,
    WIN32_PATH_BUF_LEN,
};
use crate::vm::{
    execute_callback_function, execute_function_status, execute_page_callback_status, Value,
};
use crate::win32_util::{
    enable_sh_autocomplete, get_reg_root_key_from_enum, is_valid_instpath, load_system_library,
    my_reg_get_str, my_shell_execute_ex,
};

const LVM_SETBKCOLOR: u32 = 0x1001;
const LVM_SETTEXTCOLOR: u32 = 0x1024;
const LVM_SETTEXTBKCOLOR: u32 = 0x1026;
const CF_UNICODETEXT: u32 = 13;

// Portable 32-bit / 64-bit Win32 pointer-sized window/class long wrappers.
#[cfg(target_pointer_width = "64")]
pub unsafe fn get_window_long_ptr(hwnd: HWND, index: i32) -> isize {
    windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(hwnd, index)
}

#[cfg(target_pointer_width = "32")]
pub unsafe fn get_window_long_ptr(hwnd: HWND, index: i32) -> isize {
    windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongW(hwnd, index) as isize
}

#[cfg(target_pointer_width = "64")]
pub unsafe fn set_window_long_ptr(hwnd: HWND, index: i32, new_val: isize) -> isize {
    windows_sys::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW(hwnd, index, new_val)
}

#[cfg(target_pointer_width = "32")]
pub unsafe fn set_window_long_ptr(hwnd: HWND, index: i32, new_val: isize) -> isize {
    windows_sys::Win32::UI::WindowsAndMessaging::SetWindowLongW(hwnd, index, new_val as i32)
        as isize
}

#[cfg(target_pointer_width = "64")]
unsafe fn set_class_long_ptr(hwnd: HWND, index: i32, new_val: isize) -> usize {
    windows_sys::Win32::UI::WindowsAndMessaging::SetClassLongPtrW(hwnd, index, new_val)
}

#[cfg(target_pointer_width = "32")]
unsafe fn set_class_long_ptr(hwnd: HWND, index: i32, new_val: isize) -> usize {
    windows_sys::Win32::UI::WindowsAndMessaging::SetClassLongW(hwnd, index, new_val as i32) as usize
}

// RichEdit ABI structs (`#pragma pack(4)` in `Richedit.h`).
#[repr(C, packed(4))]
struct CharRange {
    cp_min: i32,
    cp_max: i32,
}

#[repr(C, packed(4))]
struct TextRangeW {
    chrg: CharRange,
    lpstr_text: *mut u16,
}

type EditStreamCallback = unsafe extern "system" fn(usize, *mut u8, i32, *mut i32) -> u32;

#[repr(C, packed(4))]
struct EditStream {
    dw_cookie: usize,
    dw_error: u32,
    pfn_callback: EditStreamCallback,
}

#[repr(C, packed(4))]
struct MsgFilter {
    nmhdr: NMHDR,
    msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
}

#[repr(C, packed(4))]
struct EnLink {
    nmhdr: NMHDR,
    msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
    chrg: CharRange,
}

#[inline]
fn loword(x: usize) -> u16 {
    (x & 0xFFFF) as u16
}
#[inline]
fn hiword(x: usize) -> u16 {
    ((x >> 16) & 0xFFFF) as u16
}
#[inline]
fn get_x_lparam(lp: isize) -> i32 {
    (lp as i16) as i32
}
#[inline]
fn get_y_lparam(lp: isize) -> i32 {
    ((lp >> 16) as i16) as i32
}
#[inline]
fn make_lparam(lo: u16, hi: u16) -> isize {
    ((lo as usize) | ((hi as usize) << 16)) as isize
}
#[inline]
fn index_to_state_image_mask(i: u32) -> u32 {
    i << 12
}

/// Validates a `RuntimeCtlColors` pointer against `IsNSISCtlColor`.
fn is_valid_ctl_color(c: &RuntimeCtlColors) -> bool {
    c.lb_style <= 1 && (c.bkmode as u32) <= 2 && (c.flags >> CC_FLAGSSHIFTFORZERO) == 0
}

/// Returns `true` iff `hwnd` belongs to the current process and its Win32 window class is a
/// standard dialog or control eligible for `RuntimeCtlColors` styling (explicitly excluding
/// custom internal classes such as `RsisUpgradeErrorView`, `RsisD2DCanvas`, and `_Nb`).
pub(crate) unsafe fn is_safe_ctl_color_hwnd(hwnd: HWND) -> bool {
    if hwnd.is_null() || !crate::vm::is_same_process_hwnd(hwnd) {
        return false;
    }
    let cls = crate::vm::get_hwnd_class_name(hwnd);
    for allowed in [
        "Static",
        "Button",
        "Edit",
        "ListBox",
        "ComboBox",
        "#32770",
        "msctls_trackbar32",
    ] {
        if cls.eq_ignore_ascii_case(allowed) {
            return true;
        }
    }
    false
}

/// Handles `WM_CTLCOLOR*` messages for custom control foreground/background brushes using the
/// lock-protected HWND-keyed map on `StubState` (never reading `GWLP_USERDATA` and never exposing
/// unlocked raw pointers).
pub unsafe fn handle_static_bk_color(u_msg: u32, w_param: WPARAM, l_param: LPARAM) -> isize {
    if (WM_CTLCOLOREDIT..=WM_CTLCOLORSTATIC).contains(&u_msg) {
        let hwnd_ctl = l_param as HWND;
        let hdc = w_param as HDC;
        if let Some(Some(brush_res)) = with_active_state(|s| {
            s.with_hwnd_ctl_color(hwnd_ctl, |c| {
                if !is_valid_ctl_color(c) {
                    return 0isize;
                }
                let mut text = c.text;
                if (c.flags & CC_TEXT_SYS) != 0 {
                    text = GetSysColor(text as i32);
                }
                if (c.flags & CC_TEXT) != 0 {
                    SetTextColor(hdc, text);
                }

                SetBkMode(hdc, c.bkmode);

                let mut lb_color = c.bkc;
                if (c.flags & CC_BK_SYS) != 0 {
                    lb_color = GetSysColor(lb_color as i32);
                }
                if (c.flags & CC_BK) != 0 {
                    SetBkColor(hdc, lb_color);
                }

                if (c.flags & CC_BKB) != 0
                    && (c.bkb.is_null()
                        || ((c.flags & CC_BK_SYS) != 0 && c.last_bk_color != Some(lb_color)))
                {
                    let lb = LOGBRUSH {
                        lbStyle: c.lb_style,
                        lbColor: lb_color,
                        lbHatch: 0,
                    };
                    if !c.bkb.is_null() {
                        DeleteObject(c.bkb as _);
                    }
                    c.bkb = CreateBrushIndirect(&lb);
                    c.last_bk_color = Some(lb_color);
                }

                c.bkb as isize
            })
        }) {
            return brush_res;
        }
    }
    0
}

/// Handles `WM_NOTIFY` `NM_CUSTOMDRAW` for dark-mode checkboxes and radio buttons.
///
/// Windows 11 `DarkMode_Explorer` renders the Fluent blue check box itself, but leaves
/// checkbox/radio label text black (since `aero.msstyles` defines no dark part for button text).
/// Requesting `CDRF_NOTIFYPOSTPAINT` keeps the native Fluent box while repainting the label in
/// crisp light text over the control's themed background color.
pub(crate) unsafe fn handle_dark_button_customdraw(
    hwnd_dlg: HWND,
    u_msg: u32,
    l_param: LPARAM,
) -> Option<isize> {
    if u_msg != WM_NOTIFY || l_param == 0 {
        return None;
    }
    let nmhdr = &*(l_param as *const NMHDR);
    if nmhdr.code != NM_CUSTOMDRAW || nmhdr.hwndFrom.is_null() {
        return None;
    }
    let dark_and_pal = with_active_state(|state| {
        if state.lock_ui().dark_mode {
            Some(active_theme_palette(state))
        } else {
            None
        }
    })
    .flatten()?;

    let hwnd_ctl = nmhdr.hwndFrom;
    let mut cls_buf = [0u16; 32];
    let n = GetClassNameW(hwnd_ctl, cls_buf.as_mut_ptr(), cls_buf.len() as i32).max(0) as usize;
    let cls = String::from_utf16_lossy(&cls_buf[..n]);
    if !cls.eq_ignore_ascii_case("Button") {
        return None;
    }
    let style = get_window_long_ptr(hwnd_ctl, GWL_STYLE) as u32;
    let btn_type = style & 0x0F;
    let is_check_or_radio = btn_type == BS_AUTOCHECKBOX as u32
        || btn_type == BS_AUTORADIOBUTTON as u32
        || btn_type == 2 // BS_CHECKBOX
        || btn_type == 4 // BS_RADIOBUTTON
        || btn_type == 5 // BS_3STATE
        || btn_type == 6; // BS_AUTO3STATE
    if !is_check_or_radio {
        return None;
    }

    let cd = &*(l_param as *const NmCustomDraw);
    if cd.dw_draw_stage == CDDS_PREPAINT {
        set_window_long_ptr(hwnd_dlg, DWLP_MSGRESULT as i32, CDRF_NOTIFYPOSTPAINT);
        return Some(1);
    }
    if cd.dw_draw_stage == CDDS_POSTPAINT {
        let mut bg_cr = d2d::rgb_to_colorref(dark_and_pal.bg_rgb);
        let mut fg_cr = d2d::rgb_to_colorref(dark_and_pal.text_rgb);
        let _ = with_active_state(|s| {
            s.with_hwnd_ctl_color(hwnd_ctl, |c| {
                if is_valid_ctl_color(c) {
                    if (c.flags & CC_BK) != 0 && (c.flags & CC_BK_SYS) == 0 {
                        bg_cr = c.bkc;
                    }
                    if (c.flags & CC_TEXT) != 0 && (c.flags & CC_TEXT_SYS) == 0 {
                        fg_cr = c.text;
                    }
                }
            });
        });
        if IsWindowEnabled(hwnd_ctl) == 0 {
            fg_cr = d2d::rgb_to_colorref(dark_and_pal.muted_text_rgb);
        }

        let dpi = GetDeviceCaps(cd.hdc, LOGPIXELSX as i32).max(96);
        let box_pad = (15 * dpi + 48) / 96;
        let text_gap = (2 * dpi + 48) / 96;
        let _ex_style = get_window_long_ptr(hwnd_ctl, GWL_EXSTYLE) as u32;
        let right_box = (style & BS_RIGHTBUTTON) != 0;
        let mut text_rc = cd.rc;
        if right_box {
            text_rc.right = (text_rc.right - box_pad).max(text_rc.left);
        } else {
            text_rc.left = (text_rc.left + box_pad).min(text_rc.right);
        }

        let hbr = CreateSolidBrush(bg_cr);
        if !hbr.is_null() {
            FillRect(cd.hdc, &text_rc, hbr);
            DeleteObject(hbr as _);
        }
        if right_box {
            text_rc.right = (text_rc.right - text_gap).max(text_rc.left);
        } else {
            text_rc.left = (text_rc.left + text_gap).min(text_rc.right);
        }

        let label = get_window_text_unbounded(hwnd_ctl);
        if !label.is_empty() {
            let label_w = to_wide(&label);
            let hfont = SendMessageW(hwnd_ctl, WM_GETFONT, 0, 0) as HFONT;
            let old_font = if !hfont.is_null() {
                SelectObject(cd.hdc, hfont as _)
            } else {
                null_mut()
            };
            SetBkMode(cd.hdc, TRANSPARENT as i32);
            SetTextColor(cd.hdc, fg_cr);
            let multiline = (style & BS_MULTILINE) != 0 || label.contains('\n');
            let dt_flags = if multiline {
                DT_LEFT | DT_WORDBREAK | DT_NOPREFIX
            } else {
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX
            };
            DrawTextW(
                cd.hdc,
                label_w.as_ptr(),
                (label_w.len().saturating_sub(1)) as i32,
                &mut text_rc,
                dt_flags,
            );
            if !old_font.is_null() {
                SelectObject(cd.hdc, old_font);
            }
        }

        if (cd.u_item_state & CDIS_FOCUS) != 0 || GetFocus() == hwnd_ctl {
            DrawFocusRect(cd.hdc, &text_rc);
        }

        set_window_long_ptr(hwnd_dlg, DWLP_MSGRESULT as i32, CDRF_DODEFAULT);
        return Some(1);
    }
    None
}

fn set_dlg_item_text_w(dlg: HWND, id: i32, text: &str) {
    let w = to_wide(text);
    unsafe {
        SetDlgItemTextW(dlg, id, w.as_ptr());
    }
}

fn get_dlg_item_text_w(dlg: HWND, id: i32) -> String {
    let mut buf = [0u16; WIN32_PATH_BUF_LEN];
    unsafe {
        GetDlgItemTextW(dlg, id, buf.as_mut_ptr(), buf.len() as i32);
    }
    from_wide(&buf)
}

pub(crate) fn get_window_text_unbounded(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return String::new();
    }
    let len = unsafe { GetWindowTextLengthW(hwnd) }.max(0) as usize;
    let mut buf = vec![0u16; len + 1];
    unsafe {
        GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    }
    from_wide(&buf)
}

#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn create_child_ctrl(
    ex_style: u32,
    cls: &str,
    text: Option<&str>,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: HWND,
    id: i32,
    hinst: windows_sys::Win32::Foundation::HMODULE,
    hfont: isize,
) -> HWND {
    let cls_w = to_wide(cls);
    let txt_w = text.map(to_wide);
    let hwnd = CreateWindowExW(
        ex_style,
        cls_w.as_ptr(),
        txt_w.as_ref().map_or(null(), |v| v.as_ptr()),
        style,
        x,
        y,
        w,
        h,
        parent,
        id as usize as _,
        hinst,
        null(),
    );
    if hfont != 0 && !hwnd.is_null() {
        SendMessageW(hwnd, WM_SETFONT, hfont as usize, 0);
    }
    hwnd
}

pub(crate) unsafe fn read_list_item_text(
    hwnd: HWND,
    msg_len: u32,
    msg_get: u32,
    idx: usize,
) -> String {
    let len = SendMessageW(hwnd, msg_len, idx, 0).max(0) as usize;
    let mut buf = vec![0u16; len + 1];
    SendMessageW(hwnd, msg_get, idx, buf.as_mut_ptr() as LPARAM);
    from_wide(&buf)
}

fn encode_utf16le_bytes(text: &str) -> (Vec<u8>, usize) {
    let mut bytes = Vec::with_capacity(text.len() * 2);
    let mut units = 0usize;
    for cu in text.encode_utf16() {
        bytes.extend_from_slice(&cu.to_le_bytes());
        units += 1;
    }
    (bytes, units)
}

#[inline]
pub(crate) fn is_mui2(state: &StubState) -> bool {
    (state.manifest.ui_flags & CH_FLAGS_MUI2) != 0
}

fn active_theme_palette(state: &StubState) -> UiThemePalette {
    let (dark, accent) = {
        let core = state.lock_ui();
        (core.dark_mode, core.accent_color)
    };
    UiThemePalette::for_mode(dark, accent)
}

fn mui2_colors(state: &StubState) -> (u32, u32, bool) {
    let dark = state.lock_ui().dark_mode;
    let (raw_bg, raw_fg, transparent) = match state.manifest.mui2_meta.as_ref() {
        Some(m) => (m.bg_color, m.text_color, m.header_transparent),
        None => (0x00FF_FFFF, 0x0000_0000, false),
    };
    if dark {
        let pal = active_theme_palette(state);
        let bg = if raw_bg == 0x00FF_FFFF {
            d2d::rgb_to_colorref(pal.header_bg_rgb)
        } else {
            raw_bg
        };
        let fg = if raw_fg == 0x0000_0000 {
            d2d::rgb_to_colorref(pal.text_rgb)
        } else {
            raw_fg
        };
        (bg, fg, transparent)
    } else {
        (raw_bg, raw_fg, transparent)
    }
}

pub(crate) fn mui2_page_surface_colors(state: &StubState) -> (u32, u32) {
    if state.lock_ui().dark_mode {
        let pal = active_theme_palette(state);
        (
            d2d::rgb_to_colorref(pal.bg_rgb),
            d2d::rgb_to_colorref(pal.text_rgb),
        )
    } else {
        let (bg, fg, _) = mui2_colors(state);
        (bg, fg)
    }
}

pub(crate) unsafe fn apply_ctl_color(
    state: &StubState,
    hwnd: HWND,
    fg_opt: Option<u32>,
    bg_opt: Option<u32>,
) {
    if hwnd.is_null() || !state.is_gui_thread() || !is_safe_ctl_color_hwnd(hwnd) {
        return;
    }
    let mut flags = CC_BKB;
    let (bk_mode, brush_style, background) = match bg_opt {
        Some(bg) => {
            flags |= CC_BK;
            (2, 0, bg) // OPAQUE + BS_SOLID
        }
        None => (1, 1, 0), // TRANSPARENT + BS_NULL
    };
    let text = match fg_opt {
        Some(fg) => {
            flags |= CC_TEXT;
            fg
        }
        None => 0,
    };
    let spec = CtlColorsSpec {
        text,
        background,
        brush_style,
        bk_mode,
        flags,
    };
    let _ = state.set_hwnd_ctl_color(hwnd, spec);
    InvalidateRect(hwnd, null(), 1);
}

unsafe fn set_control_dpi_font(
    state: &StubState,
    hwnd_target: HWND,
    face: &str,
    pt_size: i32,
    weight: i32,
) -> HFONT {
    let hdc = GetDC(hwnd_target);
    let logpixelsy = if !hdc.is_null() {
        let dpi = GetDeviceCaps(hdc, LOGPIXELSY as i32);
        ReleaseDC(hwnd_target, hdc);
        if dpi > 0 { dpi } else { 96 }
    } else {
        96
    };
    let height = -((pt_size * logpixelsy + 36) / 72);
    let face_w = to_wide(face);
    let hfont = CreateFontW(
        height,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        face_w.as_ptr(),
    );
    if !hfont.is_null() {
        state.lock_vm().resources.set_hwnd_font(hwnd_target, hfont);
        SendMessageW(hwnd_target, WM_SETFONT, hfont as usize, 1);
    }
    hfont
}

pub(crate) unsafe fn create_dpi_font(
    state: &StubState,
    hwnd_ref: HWND,
    face: &str,
    pt_size: i32,
    weight: i32,
) -> HFONT {
    let hdc = GetDC(hwnd_ref);
    let logpixelsy = if !hdc.is_null() {
        let dpi = GetDeviceCaps(hdc, LOGPIXELSY as i32);
        ReleaseDC(hwnd_ref, hdc);
        if dpi > 0 { dpi } else { 96 }
    } else {
        96
    };
    let height = -((pt_size * logpixelsy + 36) / 72);
    let face_w = to_wide(face);
    let hfont = CreateFontW(
        height,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        face_w.as_ptr(),
    );
    if !hfont.is_null() {
        state.lock_vm().resources.created_fonts.push(hfont);
    }
    hfont
}

unsafe fn create_bold_sibling_font(state: &StubState, hwnd_ref: HWND) -> HFONT {
    let base = SendMessageW(hwnd_ref, WM_GETFONT, 0, 0) as HFONT;
    if !base.is_null() {
        let mut lf: LOGFONTW = zeroed();
        if GetObjectW(
            base as _,
            size_of::<LOGFONTW>() as i32,
            &mut lf as *mut LOGFONTW as _,
        ) > 0
        {
            lf.lfWeight = 700;
            let hfont = CreateFontIndirectW(&lf);
            if !hfont.is_null() {
                state.lock_vm().resources.created_fonts.push(hfont);
                return hfont;
            }
        }
    }
    create_dpi_font(state, hwnd_ref, "MS Shell Dlg", 8, 700)
}

unsafe fn apply_bold_title_font(state: &StubState, hwnd_dlg: HWND, ctrl_id: i32) {
    let h_title = GetDlgItem(hwnd_dlg, ctrl_id);
    if h_title.is_null() {
        return;
    }
    let parent = state.hwnd_parent();
    let ref_hwnd = if !parent.is_null() { parent } else { hwnd_dlg };
    let base = SendMessageW(ref_hwnd, WM_GETFONT, 0, 0) as HFONT;
    let face = if !base.is_null() {
        let mut lf: LOGFONTW = zeroed();
        if GetObjectW(
            base as _,
            size_of::<LOGFONTW>() as i32,
            &mut lf as *mut LOGFONTW as _,
        ) > 0
        {
            let name = from_wide(&lf.lfFaceName);
            if !name.is_empty() {
                name
            } else {
                String::from("MS Shell Dlg")
            }
        } else {
            String::from("MS Shell Dlg")
        }
    } else {
        String::from("MS Shell Dlg")
    };
    let _ = set_control_dpi_font(state, h_title, &face, 12, 700);
}

pub(crate) unsafe fn load_and_set_bitmap_fitted(
    state: &StubState,
    hwnd_ctrl: HWND,
    name_or_path: &str,
) -> bool {
    if hwnd_ctrl.is_null() || name_or_path.is_empty() {
        return false;
    }
    let mut r: RECT = zeroed();
    GetClientRect(hwnd_ctrl, &mut r);
    let cx = (r.right - r.left).max(0);
    let cy = (r.bottom - r.top).max(0);
    let wide = to_wide(name_or_path);
    let mut hbm = LoadImageW(
        state.hinstance,
        wide.as_ptr(),
        IMAGE_BITMAP,
        cx,
        cy,
        LR_DEFAULTCOLOR,
    );
    if hbm.is_null() {
        hbm = LoadImageW(
            null_mut(),
            wide.as_ptr(),
            IMAGE_BITMAP,
            cx,
            cy,
            LR_LOADFROMFILE | LR_DEFAULTCOLOR,
        );
    }
    if hbm.is_null() {
        // WIC fallback for PNG/JPEG/GIF/TIFF images on disk.
        if let Some(decoded) = d2d::decode_image_file_to_pbgra(name_or_path) {
            let pal = active_theme_palette(state);
            hbm = d2d::pbgra_to_hbitmap(&decoded, cx, cy, pal.bg_rgb) as _;
        }
    }
    if hbm.is_null() {
        return false;
    }
    let prev = SendMessageW(hwnd_ctrl, STM_SETIMAGE, IMAGE_BITMAP as usize, hbm as LPARAM) as HBITMAP;
    state
        .lock_vm()
        .resources
        .replace_bitmap(prev, hbm as HBITMAP);
    true
}

unsafe fn load_and_set_asset_image_fitted(
    state: &StubState,
    hwnd_ctrl: HWND,
    asset_id: u32,
    bg_rgb: u32,
) -> bool {
    if hwnd_ctrl.is_null() {
        return false;
    }
    let Some(bytes) = state.extract_asset_bytes(asset_id, 16 * 1024 * 1024) else {
        return false;
    };
    let Some(decoded) = d2d::decode_image_bytes_to_pbgra(&bytes) else {
        return false;
    };
    let mut r: RECT = zeroed();
    GetClientRect(hwnd_ctrl, &mut r);
    let cx = (r.right - r.left).max(0);
    let cy = (r.bottom - r.top).max(0);
    let hbm = d2d::pbgra_to_hbitmap(&decoded, cx, cy, bg_rgb);
    if hbm.is_null() {
        return false;
    }
    let prev = SendMessageW(hwnd_ctrl, STM_SETIMAGE, IMAGE_BITMAP as usize, hbm as LPARAM) as HBITMAP;
    state.lock_vm().resources.replace_bitmap(prev, hbm);
    true
}

unsafe extern "system" fn dark_mode_enum_child_proc(hwnd: HWND, l_param: LPARAM) -> i32 {
    let dark = l_param != 0;
    let mut cls_buf = [0u16; 64];
    let n = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32).max(0) as usize;
    let cls = String::from_utf16_lossy(&cls_buf[..n]);
    if cls.eq_ignore_ascii_case(RSIS_D2D_CLASS_NAME) {
        return 1;
    }
    let _ = with_active_state(|state| {
        let pal = active_theme_palette(state);
        let is_groupbox = cls.eq_ignore_ascii_case("Button")
            && (get_window_long_ptr(hwnd, GWL_STYLE) as u32 & 0x0F) == BS_GROUPBOX as u32;
        if cls.eq_ignore_ascii_case("ComboBox") {
            d2d::apply_combobox_theme(hwnd, dark);
        } else if is_groupbox && dark {
            d2d::strip_control_theme(hwnd);
        } else {
            d2d::apply_control_theme(hwnd, dark);
        }
        if dark {
            let bg_cr = d2d::rgb_to_colorref(pal.bg_rgb);
            let input_cr = d2d::rgb_to_colorref(pal.input_bg_rgb);
            let fg_cr = d2d::rgb_to_colorref(pal.text_rgb);
            if cls.eq_ignore_ascii_case("Static")
                || cls.eq_ignore_ascii_case("msctls_trackbar32")
            {
                apply_ctl_color(state, hwnd, Some(fg_cr), Some(bg_cr));
            } else if cls.eq_ignore_ascii_case("Edit") || cls.eq_ignore_ascii_case("ListBox") {
                apply_ctl_color(state, hwnd, Some(fg_cr), Some(input_cr));
            } else if cls.eq_ignore_ascii_case("Button") {
                let st = get_window_long_ptr(hwnd, GWL_STYLE) as u32 & 0x0F;
                if st == BS_AUTOCHECKBOX as u32
                    || st == BS_AUTORADIOBUTTON as u32
                    || st == BS_GROUPBOX as u32
                    || st == 2
                    || st == 3
                    || st == 4
                    || st == 9
                {
                    apply_ctl_color(state, hwnd, Some(fg_cr), Some(bg_cr));
                }
            } else if cls.eq_ignore_ascii_case("SysTreeView32") {
                SendMessageW(hwnd, TVM_SETBKCOLOR, 0, input_cr as LPARAM);
                SendMessageW(hwnd, TVM_SETTEXTCOLOR, 0, fg_cr as LPARAM);
            } else if cls.eq_ignore_ascii_case("SysListView32") {
                SendMessageW(hwnd, LVM_SETBKCOLOR, 0, input_cr as LPARAM);
                SendMessageW(hwnd, LVM_SETTEXTBKCOLOR, 0, input_cr as LPARAM);
                SendMessageW(hwnd, LVM_SETTEXTCOLOR, 0, fg_cr as LPARAM);
            } else if cls.eq_ignore_ascii_case("RichEdit20W") {
                SendMessageW(hwnd, EM_SETBKGNDCOLOR, 0, input_cr as LPARAM);
                apply_richedit_text_color(hwnd, Some(fg_cr));
            }
        } else {
            // Clear custom dark-mode ctl color so Win32 returns to native light theme.
            if cls.eq_ignore_ascii_case("Static")
                || cls.eq_ignore_ascii_case("Edit")
                || cls.eq_ignore_ascii_case("ListBox")
                || cls.eq_ignore_ascii_case("Button")
                || cls.eq_ignore_ascii_case("msctls_trackbar32")
            {
                state.free_hwnd_ctl_color(hwnd);
            } else if cls.eq_ignore_ascii_case("SysTreeView32") {
                SendMessageW(hwnd, TVM_SETBKCOLOR, 0, (-1isize) as LPARAM);
                SendMessageW(hwnd, TVM_SETTEXTCOLOR, 0, (-1isize) as LPARAM);
            } else if cls.eq_ignore_ascii_case("SysListView32") {
                SendMessageW(hwnd, LVM_SETBKCOLOR, 0, 0x00FF_FFFF);
                SendMessageW(hwnd, LVM_SETTEXTBKCOLOR, 0, 0x00FF_FFFF);
                SendMessageW(hwnd, LVM_SETTEXTCOLOR, 0, 0x0000_0000);
            } else if cls.eq_ignore_ascii_case("RichEdit20W") {
                SendMessageW(hwnd, EM_SETBKGNDCOLOR, 1, 0);
                apply_richedit_text_color(hwnd, None);
            }
        }
    });
    1
}

pub(crate) unsafe fn apply_child_dialog_theme(state: &StubState, hwnd_dlg: HWND) {
    if hwnd_dlg.is_null() {
        return;
    }
    let dark = state.lock_ui().dark_mode;
    if !dark {
        return;
    }
    let pal = active_theme_palette(state);
    d2d::allow_dark_mode_for_window(hwnd_dlg, true);
    apply_ctl_color(
        state,
        hwnd_dlg,
        Some(d2d::rgb_to_colorref(pal.text_rgb)),
        Some(d2d::rgb_to_colorref(pal.bg_rgb)),
    );
    EnumChildWindows(hwnd_dlg, Some(dark_mode_enum_child_proc), 1);
}

unsafe fn apply_outer_theme_colors(state: &StubState, hwnd_dlg: HWND, force_light_reset: bool) {
    let (dark, backdrop, corner) = {
        let core = state.lock_ui();
        (core.dark_mode, core.backdrop, core.corner_preference)
    };
    let has_modern_chrome = dark
        || backdrop != UiBackdrop::None
        || corner != UiCornerPreference::Default
        || force_light_reset;
    if has_modern_chrome {
        d2d::set_app_dark_mode(dark);
        d2d::allow_dark_mode_for_window(hwnd_dlg, dark);
        d2d::apply_dwm_chrome(hwnd_dlg, dark, backdrop, corner);
    }

    let (bg, fg, transparent) = mui2_colors(state);
    let pal = active_theme_palette(state);

    if dark {
        let outer_bg = d2d::rgb_to_colorref(pal.bg_rgb);
        let outer_fg = d2d::rgb_to_colorref(pal.text_rgb);
        let muted_fg = d2d::rgb_to_colorref(pal.muted_text_rgb);
        apply_ctl_color(state, hwnd_dlg, Some(outer_fg), Some(outer_bg));
        for btn_id in [IDOK, IDC_BACK, IDCANCEL] {
            let h = GetDlgItem(hwnd_dlg, btn_id);
            if !h.is_null() {
                d2d::apply_control_theme(h, true);
            }
        }
        let h_hdr_bg = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_BG);
        apply_ctl_color(state, h_hdr_bg, None, Some(bg));
        let h_hdr_txt = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_TEXT);
        apply_ctl_color(
            state,
            h_hdr_txt,
            Some(fg),
            if transparent { None } else { Some(bg) },
        );
        let h_hdr_sub = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_SUBTEXT);
        apply_ctl_color(
            state,
            h_hdr_sub,
            Some(muted_fg),
            if transparent { None } else { Some(bg) },
        );
        let h_hdr_icon = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_ICON);
        apply_ctl_color(state, h_hdr_icon, None, Some(bg));

        // Mask ONLY the branding glyph cells out of the horizontal divider using BS_NULL + OPAQUE
        // (same technique as NSIS light mode, but using `outer_bg` and enabled muted text in dark mode).
        let dark_mask_spec = CtlColorsSpec {
            text: outer_bg,
            background: outer_bg,
            brush_style: 1, // BS_NULL
            bk_mode: 2,     // OPAQUE
            flags: CC_TEXT | CC_BK | CC_BKB,
        };
        let dark_ver_spec = CtlColorsSpec {
            text: muted_fg,
            background: outer_bg,
            brush_style: 1, // BS_NULL
            bk_mode: 2,     // OPAQUE
            flags: CC_TEXT | CC_BK | CC_BKB,
        };
        let h_brand_bg = GetDlgItem(hwnd_dlg, IDC_MUI_BRANDING_BG);
        if !h_brand_bg.is_null() {
            let _ = state.set_hwnd_ctl_color(h_brand_bg, dark_mask_spec);
        }
        let h_verstr = GetDlgItem(hwnd_dlg, IDC_VERSTR);
        if !h_verstr.is_null() {
            EnableWindow(h_verstr, 1);
            let _ = state.set_hwnd_ctl_color(h_verstr, dark_ver_spec);
        }
    } else if force_light_reset {
        state.free_hwnd_ctl_color(hwnd_dlg);
        for btn_id in [IDOK, IDC_BACK, IDCANCEL] {
            let h = GetDlgItem(hwnd_dlg, btn_id);
            if !h.is_null() {
                d2d::apply_control_theme(h, false);
            }
        }
        let h_hdr_bg = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_BG);
        apply_ctl_color(state, h_hdr_bg, None, Some(bg));
        let h_hdr_txt = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_TEXT);
        apply_ctl_color(
            state,
            h_hdr_txt,
            Some(fg),
            if transparent { None } else { Some(bg) },
        );
        let h_hdr_sub = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_SUBTEXT);
        apply_ctl_color(
            state,
            h_hdr_sub,
            Some(fg),
            if transparent { None } else { Some(bg) },
        );
        let h_hdr_icon = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_ICON);
        apply_ctl_color(state, h_hdr_icon, None, Some(bg));

        let branding_spec = CtlColorsSpec {
            text: 15,
            background: 15,
            brush_style: 1,
            bk_mode: 2,
            flags: CC_TEXT | CC_TEXT_SYS | CC_BK | CC_BK_SYS | CC_BKB,
        };
        let h_brand_bg = GetDlgItem(hwnd_dlg, IDC_MUI_BRANDING_BG);
        if !h_brand_bg.is_null() {
            let _ = state.set_hwnd_ctl_color(h_brand_bg, branding_spec);
        }
        let h_verstr = GetDlgItem(hwnd_dlg, IDC_VERSTR);
        if !h_verstr.is_null() {
            EnableWindow(h_verstr, 0);
            let _ = state.set_hwnd_ctl_color(h_verstr, branding_spec);
        }
    }
}

unsafe fn reflow_outer_dialog(state: &StubState, hwnd_dlg: HWND) {
    let resizable = state
        .manifest
        .mui2_meta
        .as_ref()
        .is_some_and(|m| m.resizable);
    if !resizable || !is_mui2(state) {
        return;
    }
    let mut rc: RECT = zeroed();
    GetClientRect(hwnd_dlg, &mut rc);
    let cw = (rc.right - rc.left).max(1);
    let ch = (rc.bottom - rc.top).max(1);

    let mut unit = RECT {
        left: 0,
        top: 0,
        right: 100,
        bottom: 100,
    };
    MapDialogRect(hwnd_dlg, &mut unit);
    let sx = unit.right.max(1);
    let sy = unit.bottom.max(1);
    let dx = |dlu: i32| (dlu * sx + 50) / 100;
    let dy = |dlu: i32| (dlu * sy + 50) / 100;

    let hdr_h = dy(36);
    let bottom_y = ch - dy(32);
    let btn_y = ch - dy(24);
    let btn_w = dx(50);
    let btn_h = dy(14);
    let flags = SWP_NOACTIVATE | SWP_NOZORDER;

    let mv = |id: i32, x: i32, y: i32, w: i32, h: i32| {
        let ctrl = GetDlgItem(hwnd_dlg, id);
        if !ctrl.is_null() {
            SetWindowPos(ctrl, null_mut(), x, y, w.max(1), h.max(1), flags);
        }
    };

    mv(IDC_MUI_HEADER_BG, 0, 0, cw, hdr_h);
    mv(IDC_MUI_LINE_HDR, 0, hdr_h, cw, 2);

    // Keep header icon/bitmap anchored right when present, stretching title/subtitle cleanly.
    let mut hdr_text_w = cw - dx(20);
    let h_icon = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_ICON);
    if !h_icon.is_null() {
        let mut ir: RECT = zeroed();
        GetWindowRect(h_icon, &mut ir);
        let iw = (ir.right - ir.left).max(1);
        let ih = (ir.bottom - ir.top).max(1);
        let ix = cw - iw - dx(7);
        SetWindowPos(h_icon, null_mut(), ix, dy(6), iw, ih, flags);
        hdr_text_w = (ix - dx(18)).max(dx(120));
    }
    let h_bmp = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_BMP);
    if !h_bmp.is_null() {
        let mut br: RECT = zeroed();
        GetWindowRect(h_bmp, &mut br);
        let bw = (br.right - br.left).max(1);
        let bh = (br.bottom - br.top).max(1);
        let right_anchored = {
            let cached = state.lock_ui().header_bmp_right_anchored;
            if let Some(ra) = cached {
                ra
            } else {
                let mut bpt = POINT {
                    x: br.left,
                    y: br.top,
                };
                ScreenToClient(hwnd_dlg, &mut bpt);
                let ra = bpt.x > dx(100);
                state.lock_ui().header_bmp_right_anchored = Some(ra);
                ra
            }
        };
        if right_anchored {
            let bx = cw - bw;
            SetWindowPos(h_bmp, null_mut(), bx, 0, bw, hdr_h, flags);
            hdr_text_w = (bx - dx(18)).max(dx(120));
        } else {
            SetWindowPos(h_bmp, null_mut(), 0, 0, bw, bh, flags);
        }
    }
    mv(IDC_MUI_HEADER_TEXT, dx(10), dy(6), hdr_text_w, dy(10));
    mv(IDC_MUI_HEADER_SUBTEXT, dx(15), dy(17), hdr_text_w - dx(5), dy(16));

    mv(IDC_MUI_LINE_STD, 0, bottom_y, cw, 2);
    mv(IDC_MUI_LINE_FULL, 0, bottom_y, cw, 2);
    let brand_w = (cw - dx(181)).max(dx(80));
    mv(IDC_VERSTR, dx(7), bottom_y - dy(3), brand_w, dy(9));
    mv(IDC_MUI_BRANDING_BG, dx(7), bottom_y - dy(3), brand_w, dy(9));

    mv(IDCANCEL, cw - dx(57), btn_y, btn_w, btn_h);
    mv(IDOK, cw - dx(114), btn_y, btn_w, btn_h);
    mv(IDC_BACK, cw - dx(167), btn_y, btn_w, btn_h);

    let child_x = dx(15);
    let child_y = dy(43);
    let child_w = (cw - dx(30)).max(1);
    let child_h = (bottom_y - child_y - dy(6)).max(1);
    mv(IDC_CHILDRECT, child_x, child_y, child_w, child_h);
    mv(IDC_MUI_FULLRECT, 0, 0, cw, bottom_y);

    let cur = state.hwnd_cur();
    if !cur.is_null() {
        let is_full = state.lock_ui().mui2_full_window;
        if is_full {
            SetWindowPos(cur, null_mut(), 0, 0, cw, bottom_y.max(1), flags);
        } else {
            SetWindowPos(cur, null_mut(), child_x, child_y, child_w, child_h, flags);
        }
    }
}

unsafe fn init_mui2_outer_dialog(state: &StubState, hwnd_dlg: HWND) {
    if let Some(ref meta) = state.manifest.mui2_meta {
        let dark = d2d::resolve_dark_mode(meta.color_scheme);
        let mut core = state.lock_ui();
        core.dark_mode = dark;
        core.backdrop = meta.backdrop;
        core.corner_preference = meta.corner_preference;
        core.accent_color = meta.accent_color;
    }

    let (bg, fg, transparent) = mui2_colors(state);
    let dark = state.lock_ui().dark_mode;

    let h_hdr_bg = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_BG);
    apply_ctl_color(state, h_hdr_bg, None, Some(bg));

    let h_hdr_txt = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_TEXT);
    if !h_hdr_txt.is_null() {
        let bold = create_bold_sibling_font(state, hwnd_dlg);
        if !bold.is_null() {
            SendMessageW(h_hdr_txt, WM_SETFONT, bold as usize, 1);
        }
        apply_ctl_color(
            state,
            h_hdr_txt,
            Some(fg),
            if transparent { None } else { Some(bg) },
        );
    }

    let h_hdr_sub = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_SUBTEXT);
    apply_ctl_color(
        state,
        h_hdr_sub,
        Some(fg),
        if transparent { None } else { Some(bg) },
    );

    let h_hdr_icon = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_ICON);
    if !h_hdr_icon.is_null() {
        apply_ctl_color(state, h_hdr_icon, None, Some(bg));
    }

    let h_hdr_bmp = GetDlgItem(hwnd_dlg, IDC_MUI_HEADER_BMP);
    if !h_hdr_bmp.is_null() {
        let mut unit = RECT {
            left: 0,
            top: 0,
            right: 100,
            bottom: 100,
        };
        MapDialogRect(hwnd_dlg, &mut unit);
        let mut br: RECT = zeroed();
        GetWindowRect(h_hdr_bmp, &mut br);
        let mut bpt = POINT {
            x: br.left,
            y: br.top,
        };
        ScreenToClient(hwnd_dlg, &mut bpt);
        state.lock_ui().header_bmp_right_anchored = Some(bpt.x > unit.right.max(1));

        let pal = active_theme_palette(state);
        let loaded_asset = state
            .manifest
            .mui2_meta
            .as_ref()
            .and_then(|m| m.header_image_asset)
            .is_some_and(|aid| load_and_set_asset_image_fitted(state, h_hdr_bmp, aid, pal.header_bg_rgb));
        if !loaded_asset {
            let _ = load_and_set_bitmap_fitted(state, h_hdr_bmp, "MUI_HEADER");
        }
    }

    let branding = state.resolve_ui_string(UiStringId::Branding);
    let mut strip = String::with_capacity(branding.len() + 1);
    strip.push_str(&branding);
    strip.push(' ');
    if !dark {
        // Exact NSIS `SetCtlColors /BRANDING` trick: opaque COLOR_BTNFACE text cells with BS_NULL
        // (hollow brush) on `1256` masks ONLY the branding text width out of horizontal etched line `1035`,
        // leaving the rest of the divider line crisp while `1028` (WS_DISABLED) paints gray text over it.
        let branding_spec = CtlColorsSpec {
            text: 15,       // COLOR_BTNFACE
            background: 15, // COLOR_BTNFACE
            brush_style: 1, // BS_NULL (hollow brush — preserves etched divider `1035`)
            bk_mode: 2,     // OPAQUE (masks only the glyph cells behind branding text)
            flags: CC_TEXT | CC_TEXT_SYS | CC_BK | CC_BK_SYS | CC_BKB,
        };
        let h_brand_bg = GetDlgItem(hwnd_dlg, IDC_MUI_BRANDING_BG);
        if !h_brand_bg.is_null() {
            let _ = state.set_hwnd_ctl_color(h_brand_bg, branding_spec);
            set_window_text_w(h_brand_bg, &strip);
            InvalidateRect(h_brand_bg, null(), 1);
        }
        let h_verstr = GetDlgItem(hwnd_dlg, IDC_VERSTR);
        if !h_verstr.is_null() {
            let _ = state.set_hwnd_ctl_color(h_verstr, branding_spec);
            InvalidateRect(h_verstr, null(), 1);
        }
    } else {
        let h_brand_bg = GetDlgItem(hwnd_dlg, IDC_MUI_BRANDING_BG);
        if !h_brand_bg.is_null() {
            set_window_text_w(h_brand_bg, &strip);
        }
    }

    apply_outer_theme_colors(state, hwnd_dlg, false);
}

pub(crate) unsafe fn mui2_set_full_window(state: &StubState, hwnd_parent: HWND, full: bool) {
    if !is_mui2(state) || hwnd_parent.is_null() {
        return;
    }
    state.lock_ui().mui2_full_window = full;
    let std_cmd = if full { SW_HIDE } else { SW_SHOWNA };
    let full_cmd = if full { SW_SHOWNA } else { SW_HIDE };
    for id in [
        IDC_MUI_BRANDING_BG,
        IDC_VERSTR,
        IDC_MUI_HEADER_BG,
        IDC_MUI_LINE_HDR,
        IDC_MUI_HEADER_TEXT,
        IDC_MUI_HEADER_SUBTEXT,
        IDC_MUI_HEADER_ICON,
        IDC_MUI_HEADER_BMP,
        IDC_MUI_LINE_STD,
    ] {
        let h = GetDlgItem(hwnd_parent, id);
        if !h.is_null() {
            ShowWindow(h, std_cmd);
        }
    }
    let h_full_line = GetDlgItem(hwnd_parent, IDC_MUI_LINE_FULL);
    if !h_full_line.is_null() {
        ShowWindow(h_full_line, full_cmd);
    }
}

pub(crate) fn mui2_set_header_text(state: &StubState, title: &str, subtitle: &str) {
    let parent = state.hwnd_parent();
    if parent.is_null() {
        return;
    }
    set_dlg_item_text_w(parent, IDC_MUI_HEADER_TEXT, title);
    set_dlg_item_text_w(parent, IDC_MUI_HEADER_SUBTEXT, subtitle);
}

fn mui2_page_is_full_window(state: &StubState, page_idx: usize, kind: PageKind) -> bool {
    if !is_mui2(state) {
        return false;
    }
    if matches!(kind, PageKind::Welcome | PageKind::Finish) {
        return true;
    }
    state
        .manifest
        .mui2_meta
        .as_ref()
        .and_then(|m| m.pages.get(page_idx))
        .is_some_and(|p| p.full_window)
}

fn mui2_default_page_header(state: &StubState, kind: PageKind) -> (String, String) {
    let app = state.resolve_ui_string(UiStringId::Name);
    let un = state.is_uninstaller;
    let aborted = state.exec_flags_snapshot().abort != 0;
    match kind {
        PageKind::License => (
            String::from("License Agreement"),
            if un {
                let mut s = String::from("Please review the license terms before uninstalling ");
                s.push_str(&app);
                s.push('.');
                s
            } else {
                let mut s = String::from("Please review the license terms before installing ");
                s.push_str(&app);
                s.push('.');
                s
            },
        ),
        PageKind::Components => (
            String::from("Choose Components"),
            if un {
                let mut s = String::from("Choose which features of ");
                s.push_str(&app);
                s.push_str(" you want to uninstall.");
                s
            } else {
                let mut s = String::from("Choose which features of ");
                s.push_str(&app);
                s.push_str(" you want to install.");
                s
            },
        ),
        PageKind::Directory => (
            String::from(if un {
                "Choose Uninstall Location"
            } else {
                "Choose Install Location"
            }),
            if un {
                let mut s = String::from("Choose the folder from which to uninstall ");
                s.push_str(&app);
                s.push('.');
                s
            } else {
                let mut s = String::from("Choose the folder in which to install ");
                s.push_str(&app);
                s.push('.');
                s
            },
        ),
        PageKind::InstFiles => (
            String::from(if un { "Uninstalling" } else { "Installing" }),
            if un {
                let mut s = String::from("Please wait while ");
                s.push_str(&app);
                s.push_str(" is being uninstalled.");
                s
            } else {
                let mut s = String::from("Please wait while ");
                s.push_str(&app);
                s.push_str(" is being installed.");
                s
            },
        ),
        PageKind::Completed => {
            if aborted {
                (
                    String::from(if un {
                        "Uninstallation Aborted"
                    } else {
                        "Installation Aborted"
                    }),
                    String::from(if un {
                        "Uninstall was not completed successfully."
                    } else {
                        "Setup was not completed successfully."
                    }),
                )
            } else {
                (
                    String::from(if un {
                        "Uninstallation Complete"
                    } else {
                        "Installation Complete"
                    }),
                    String::from(if un {
                        "Uninstall was completed successfully."
                    } else {
                        "Setup was completed successfully."
                    }),
                )
            }
        }
        PageKind::UninstConfirm => {
            let mut title = String::from("Uninstall ");
            title.push_str(&app);
            let mut sub = String::from("Remove ");
            sub.push_str(&app);
            sub.push_str(" from your computer.");
            (title, sub)
        }
        _ => (app, String::new()),
    }
}

fn mui2_apply_page_header(state: &StubState, page_idx: usize, kind: PageKind) {
    if !is_mui2(state) {
        return;
    }
    let (def_title, def_sub) = mui2_default_page_header(state, kind);
    let meta = state
        .manifest
        .mui2_meta
        .as_ref()
        .and_then(|m| m.pages.get(page_idx));
    let title = meta
        .and_then(|m| m.header_title.as_ref())
        .map(|t| state.eval_string_template(t))
        .filter(|s| !s.is_empty())
        .unwrap_or(def_title);
    let sub = meta
        .and_then(|m| m.header_subtitle.as_ref())
        .map(|t| state.eval_string_template(t))
        .filter(|s| !s.is_empty())
        .unwrap_or(def_sub);
    mui2_set_header_text(state, &title, &sub);
}

unsafe fn combo_add_with_data(hwnd_combo: HWND, label: &str, data: usize) {
    let lw = to_wide(label);
    let j = SendMessageW(hwnd_combo, CB_ADDSTRING, 0, lw.as_ptr() as LPARAM);
    if j != CB_ERR as isize {
        SendMessageW(hwnd_combo, CB_SETITEMDATA, j as usize, data as LPARAM);
    }
}

fn set_window_text_w(hwnd: HWND, text: &str) {
    if hwnd.is_null() {
        return;
    }
    let w = to_wide(text);
    unsafe {
        SetWindowTextW(hwnd, w.as_ptr());
    }
}

fn set_next_def(state: &StubState) {
    let btn = if state.exec_flags_snapshot().abort != 0 {
        state.hwnd_cancel()
    } else {
        state.hwnd_ok()
    };
    if !btn.is_null() {
        unsafe {
            SendMessageW(btn, BM_SETSTYLE, BS_DEFPUSHBUTTON as usize, 1);
        }
    }
}

fn enable_next(state: &StubState, enable: bool) {
    let ok = state.hwnd_ok();
    if !ok.is_null() {
        unsafe {
            EnableWindow(ok, i32::from(enable));
        }
    }
}

fn set_active_ctl(state: &StubState, h_ctl: HWND) {
    let parent = state.hwnd_parent();
    if !parent.is_null() && !h_ctl.is_null() {
        unsafe {
            SendMessageW(parent, WM_NEXTDLGCTL, h_ctl as usize, 1);
        }
    }
}

fn notify_cur_wnd(state: &StubState, msg: u32) {
    let cur = state.hwnd_cur();
    if !cur.is_null() {
        unsafe {
            SendMessageW(cur, msg, 0, 0);
        }
    }
}

fn outer_notify(state: &StubState, delta: isize) {
    if delta == NOTIFY_BYE_BYE {
        state.inc_quit_flag();
    }
    let parent = state.hwnd_parent();
    if !parent.is_null() {
        unsafe {
            SendMessageW(parent, WM_NOTIFY_OUTER_NEXT, delta as usize, 0);
        }
    }
}

/// Updates the main window and background window captions from the active language table.
pub fn update_caption(state: &StubState) -> String {
    let cap_id = if state.is_uninstaller {
        UiStringId::UninstallCaption
    } else {
        UiStringId::Caption
    };
    let cap = state.resolve_ui_string(cap_id);
    state.lock_ui().caption = cap.clone();
    set_window_text_w(state.hwnd_bg(), &cap);
    cap
}

/// Selects the active language table matching `$LANGUAGE` (exact -> primary -> index 0), updates
/// RTL & dialog offset, and re-evaluates section and install-type display names.
pub fn set_language(state: &StubState) {
    let langs = &state.manifest.languages;
    if langs.is_empty() {
        update_caption(state);
        return;
    }

    let target_lang = myatoi(&state.language()) as u16;
    let mut lang_mask: u16 = 0xFFFF;
    let selected_idx = loop {
        let mut found = None;
        for (idx, lang) in langs.iter().enumerate() {
            if ((target_lang ^ lang.lang_id) & lang_mask) == 0 {
                found = Some(idx);
                break;
            }
        }
        if let Some(idx) = found {
            break idx;
        }
        if lang_mask == 0xFFFF {
            lang_mask = 0x03FF;
        } else {
            lang_mask = 0;
        }
    };

    let lt = &langs[selected_idx];
    {
        let mut core = state.lock_ui();
        core.cur_lang_idx = selected_idx;
        core.dlg_offset = lt.dlg_offset;
    }
    state.with_exec_flags(|ef| ef.rtl = i32::from(lt.rtl));
    state.set_language_var(&myitoa(lt.lang_id as i32));
    update_caption(state);

    // Re-evaluate section display names and install-type labels outside `core` lock.
    let sec_names: Vec<String> = state
        .manifest
        .sections
        .iter()
        .map(|s| state.eval_string_template(&s.name))
        .collect();
    let it_names: Vec<String> = state
        .manifest
        .inst_types
        .iter()
        .map(|t| state.eval_string_template(t))
        .collect();

    let mut core = state.lock_ui();
    for (i, name) in sec_names.into_iter().enumerate() {
        if let Some(sec) = core.sections.get_mut(i) {
            sec.name = name;
        }
    }
    core.inst_types = it_names;
}

/// Updates the `InstFiles` status text label and details ListView using a [`UiStringId`] prefix.
pub fn update_status_ui_str(state: &StubState, id: UiStringId, suffix: Option<&str>) {
    let base = state.resolve_ui_string(id);
    if let Some(s) = suffix {
        let mut full = String::with_capacity(base.len() + s.len());
        full.push_str(&base);
        full.push_str(s);
        update_status_text_raw(state, &full);
    } else {
        update_status_text_raw(state, &base);
    }
}

unsafe fn apply_status_update_on_gui(state: &StubState, updateflag: i32, text: &str) {
    let linsthwnd = state.hwnd_inst_list();
    if linsthwnd.is_null() || IsWindow(linsthwnd) == 0 {
        return;
    }

    let display_w = {
        let mut core = state.lock_ui();
        if (updateflag & 1) == 0 {
            core.status_tmp.clear();
            core.status_tmp.push_str(text);
        }
        to_wide(if (updateflag & 1) != 0 {
            text
        } else {
            &core.status_tmp
        })
    };

    if (updateflag & 4) == 0 {
        let inst_text = state.hwnd_inst_text();
        if !inst_text.is_null() && IsWindow(inst_text) != 0 {
            SetWindowTextW(inst_text, display_w.as_ptr());
        }
    }
    if (updateflag & 2) == 0 {
        let count = SendMessageW(linsthwnd, LVM_GETITEMCOUNT, 0, 0) as i32;
        let overwrite = updateflag & 1;
        let mut item: LVITEMW = zeroed();
        item.mask = LVIF_TEXT;
        item.pszText = display_w.as_ptr() as *mut u16;
        item.iItem = (count - overwrite).max(0);
        item.iSubItem = 0;
        let msg = if overwrite != 0 {
            LVM_SETITEMW
        } else {
            LVM_INSERTITEMW
        };
        SendMessageW(linsthwnd, msg, 0, &item as *const LVITEMW as LPARAM);
        SendMessageW(linsthwnd, LVM_ENSUREVISIBLE, item.iItem as usize, 0);
    }
}

unsafe fn drain_pending_status_updates(state: &StubState) {
    let pending = {
        let mut core = state.lock_ui();
        if core.pending_status_updates.is_empty() {
            return;
        }
        std::mem::take(&mut core.pending_status_updates)
    };
    for (flag, line) in pending {
        apply_status_update_on_gui(state, flag, &line);
    }
}

/// Updates the `InstFiles` status text label and details ListView with an arbitrary UTF-8 line.
/// Marshals off-thread updates via `PostMessageW` to avoid cross-thread `SendMessageW` deadlocks.
pub fn update_status_text_raw(state: &StubState, text: &str) {
    let linsthwnd = state.hwnd_inst_list();
    if linsthwnd.is_null() {
        return;
    }
    let updateflag = state.exec_flags_snapshot().status_update;
    if !state.is_gui_thread() {
        if state.is_shutting_down() {
            return;
        }
        let should_post = {
            let mut core = state.lock_ui();
            if core.pending_status_updates.len() >= MAX_PENDING_STATUS_UPDATES {
                return;
            }
            let was_empty = core.pending_status_updates.is_empty();
            core.pending_status_updates
                .push((updateflag, text.to_string()));
            was_empty
        };
        if should_post {
            let target = state.hwnd_cur();
            if !target.is_null() {
                unsafe {
                    PostMessageW(target, WM_RSIS_STATUS_UPDATE, 0, 0);
                }
            }
        }
        return;
    }
    unsafe {
        apply_status_update_on_gui(state, updateflag, text);
    }
}

/// Runs the installer/uninstaller lifecycle (`InstallDirRegKey`, `.onInit`, GUI or silent execution).
pub fn ui_doinstall(state: &StubState) -> i32 {
    state.set_gui_thread_id(unsafe { GetCurrentThreadId() });
    // 1. Detect default UI language
    let ui_lang = unsafe { GetUserDefaultUILanguage() };
    state.set_language_var(&myitoa(ui_lang as i32));
    set_language(state);

    // 2. Initialize autoclose from manifest UI flags
    let ui_flags = state.manifest.ui_flags;
    state.with_exec_flags(|ef| {
        ef.autoclose = (ui_flags & CH_FLAGS_AUTO_CLOSE) as i32;
    });

    // 3. Read InstallDirRegKey if current $INSTDIR is not yet valid
    if !is_valid_instpath(ui_flags, &state.instdir()) {
        if let Some(ref reg) = state.manifest.install_dir_reg {
            let ef = state.exec_flags_snapshot();
            let root = get_reg_root_key_from_enum(reg.root, ef.all_user_var);
            let reg_val = my_reg_get_str(
                &state.os_info,
                ef.reg_view_sam_bits(),
                root,
                &reg.subkey,
                &reg.value_name,
                false,
            );
            if !reg_val.is_empty() {
                let mut p = reg_val.as_str();
                if let Some(rest) = p.strip_prefix('"') {
                    p = match rest.as_bytes().iter().position(|&b| b == b'"') {
                        Some(idx) => &rest[..idx],
                        None => rest,
                    };
                }
                let mut candidate = String::from(p);
                let bytes = candidate.as_bytes();
                if bytes.len() > 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
                    let w = to_wide(&candidate);
                    let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
                    if attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                        let dir_len = trim_slash_to_end(&candidate).0.len();
                        candidate.truncate(dir_len);
                    }
                }
                let clean = validate_filename_str(&candidate);
                state.set_instdir(&clean);
            }
        }
    }

    if !is_valid_instpath(ui_flags, &state.instdir()) {
        if let Some(ref def_tmpl) = state.manifest.install_dir_default {
            let default_dir = state.eval_string_template(def_tmpl);
            state.set_instdir(&default_dir);
        }
    }

    // 4. Load main icon and create optional BGGradient window
    let hicon = unsafe {
        LoadImageW(
            state.hinstance,
            IDI_ICON2 as usize as *const u16,
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        )
    };
    state.set_hicon(hicon);
    if !create_bg_window(state) {
        return 0;
    }

    // 5. Execute .onInit / un.onInit callback and re-apply language
    if execute_callback_function(state, CallbackKind::OnInit) != 0 {
        return 2;
    }
    set_language(state);

    // 6. GUI vs Silent execution
    if state.exec_flags_snapshot().silent == 0 {
        unsafe {
            let icc = INITCOMMONCONTROLSEX {
                dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_TREEVIEW_CLASSES
                    | ICC_LISTVIEW_CLASSES
                    | ICC_PROGRESS_CLASS
                    | ICC_BAR_CLASSES
                    | ICC_STANDARD_CLASSES,
            };
            InitCommonControlsEx(&icc);
        }

        let hwnd_bg = state.hwnd_bg();
        if !hwnd_bg.is_null() {
            unsafe {
                ShowWindow(hwnd_bg, SW_SHOW);
            }
        }

        load_richedit_library();

        let dlg_id = (IDD_INST as i32 + state.lock_ui().dlg_offset) as u16;
        let ret = unsafe {
            DialogBoxParamW(
                state.hinstance,
                dlg_id as usize as *const u16,
                null_mut(),
                Some(dialog_proc),
                0,
            ) as i32
        };

        let _ = execute_callback_function(state, CallbackKind::OnGuiEnd);
        ret
    } else {
        let failed = run_sections_install(state, null_mut());
        if failed != 0 {
            if state.quit_flag() == 0 {
                let _ = execute_callback_function(state, CallbackKind::OnInstFailed);
            }
            2
        } else {
            let _ = execute_callback_function(state, CallbackKind::OnInstSuccess);
            0
        }
    }
}

/// Loads `RICHED20.DLL` (fallback `RICHED32.DLL`) from System32 and ensures `RichEdit20W` is registered.
fn load_richedit_library() {
    let h = load_system_library("RichEd20");
    if h.is_null() {
        let _ = load_system_library("RichEd32");
    }
    let class_20w = to_wide("RichEdit20W");
    let class_10 = to_wide("RichEdit");
    unsafe {
        let mut wc: WNDCLASSW = zeroed();
        if GetClassInfoW(null_mut(), class_20w.as_ptr(), &mut wc) == 0
            && GetClassInfoW(null_mut(), class_10.as_ptr(), &mut wc) != 0
        {
            wc.lpszClassName = class_20w.as_ptr();
            RegisterClassW(&wc);
        }
    }
}

fn resolve_page_dlg_id(page: &ManifestPage) -> i32 {
    if page.dlg_id != 0 {
        return page.dlg_id;
    }
    match page.kind {
        PageKind::Welcome => IDD_WELCOME as i32,
        PageKind::Finish => IDD_FINISH as i32,
        PageKind::NativeCustom => IDD_CUSTOM_HOST as i32,
        other => other.default_dlg_id(),
    }
}

fn page_dlg_proc(
    kind: PageKind,
) -> Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> isize> {
    match kind {
        PageKind::License => Some(license_proc),
        PageKind::Components => Some(sel_proc),
        PageKind::Directory => Some(dir_proc),
        PageKind::InstFiles => Some(inst_proc),
        PageKind::UninstConfirm => Some(uninst_proc),
        PageKind::Welcome => Some(welcome_proc),
        PageKind::Finish => Some(finish_proc),
        PageKind::NativeCustom => Some(native_custom_proc),
        PageKind::Completed | PageKind::Custom => None,
    }
}

/// Outer wizard `IDD_INST` dialog procedure.
unsafe extern "system" fn dialog_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG || u_msg == WM_NOTIFY_OUTER_NEXT {
        return with_active_state(|state| {
            state.lock_ui().delta = w_param as i32;

            if u_msg == WM_INITDIALOG {
                state.set_gui_thread_id(GetCurrentThreadId());
                state.set_hwnd_parent(hwnd_dlg);
                state.set_hwnd_ok(GetDlgItem(hwnd_dlg, IDOK));
                state.set_hwnd_cancel(GetDlgItem(hwnd_dlg, IDCANCEL));
                let branding = state.resolve_ui_string(UiStringId::Branding);
                set_dlg_item_text_w(hwnd_dlg, IDC_VERSTR, &branding);
                set_class_long_ptr(hwnd_dlg, GCLP_HICON, state.hicon() as isize);
                SendMessageW(
                    hwnd_dlg,
                    WM_SETICON,
                    ICON_BIG as usize,
                    state.hicon() as LPARAM,
                );
                let hicon_sm = LoadImageW(
                    state.hinstance,
                    IDI_ICON2 as usize as *const u16,
                    IMAGE_ICON,
                    GetSystemMetrics(SM_CXSMICON),
                    GetSystemMetrics(SM_CYSMICON),
                    LR_SHARED,
                );
                let sm_icon = if !hicon_sm.is_null() {
                    hicon_sm
                } else {
                    state.hicon()
                };
                set_class_long_ptr(hwnd_dlg, GCLP_HICONSM, sm_icon as isize);
                SendMessageW(
                    hwnd_dlg,
                    WM_SETICON,
                    ICON_SMALL as usize,
                    sm_icon as LPARAM,
                );
                {
                    let mut wr: RECT = zeroed();
                    GetWindowRect(hwnd_dlg, &mut wr);
                    state.lock_ui().min_window_size =
                        ((wr.right - wr.left).max(320), (wr.bottom - wr.top).max(240));
                }
                if is_mui2(state) {
                    init_mui2_outer_dialog(state, hwnd_dlg);
                }
                let qf = execute_callback_function(state, CallbackKind::OnGuiInit);
                state.set_quit_flag(qf);
                state.lock_ui().delta = 1;
            }

            let prev_info = {
                let core = state.lock_ui();
                if core.cur_page >= 0 {
                    state
                        .manifest
                        .pages
                        .get(core.cur_page as usize)
                        .map(|p| (p.kind, p.leave_func, core.delta))
                } else {
                    None
                }
            };
            if let Some((prev_kind, leave_func, delta)) = prev_info {
                if delta == 1 {
                    if let Some(lf) = leave_func {
                        if execute_page_callback_status(state, lf, null_mut()) != 0
                            && state.quit_flag() == 0
                        {
                            let cur = state.hwnd_cur();
                            if !cur.is_null() {
                                SendMessageW(cur, WM_IN_UPDATEMSG, 0, 1);
                            }
                            return 1;
                        }
                    }
                }
                if prev_kind == PageKind::Custom && state.quit_flag() == 0 {
                    return 0;
                }
            }

            notify_cur_wnd(state, WM_NOTIFY_INIGO_MONTOYA);

            loop {
                let cur_page = {
                    let mut core = state.lock_ui();
                    core.cur_page += core.delta;
                    core.cur_page
                };
                let pages_len = state.manifest.pages.len();

                if cur_page == pages_len as i32 {
                    let _ = execute_callback_function(state, CallbackKind::OnInstSuccess);
                }

                if state.quit_flag() != 0 || cur_page < 0 || (cur_page as usize) >= pages_len {
                    let old_cur = state.swap_hwnd_cur(null_mut());
                    if !old_cur.is_null() {
                        DestroyWindow(old_cur);
                    }
                    state.set_hwnd_parent(null_mut());
                    let retcode = state.lock_ui().retcode;
                    EndDialog(hwnd_dlg, retcode as isize);
                    break;
                }

                let this_page = &state.manifest.pages[cur_page as usize];
                let mut pflags = state
                    .lock_ui()
                    .page_flags
                    .get(cur_page as usize)
                    .copied()
                    .unwrap_or(this_page.flags);

                let click_next = state
                    .resolve_opt_template_or_ui(this_page.click_next_text.as_ref(), UiStringId::ClickNext);
                state.set_var_str(INST_CLICK as usize, &click_next);

                let next_lbl = state
                    .resolve_opt_template_or_ui(this_page.next_text.as_ref(), UiStringId::BtnNext);
                let back_lbl = state
                    .resolve_opt_template_or_ui(this_page.back_text.as_ref(), UiStringId::BtnBack);
                let cancel_lbl = state
                    .resolve_opt_template_or_ui(this_page.cancel_text.as_ref(), UiStringId::BtnCancel);
                set_dlg_item_text_w(hwnd_dlg, IDOK, &next_lbl);
                set_dlg_item_text_w(hwnd_dlg, IDC_BACK, &back_lbl);
                set_dlg_item_text_w(hwnd_dlg, IDCANCEL, &cancel_lbl);

                let hwnd_back = GetDlgItem(hwnd_dlg, IDC_BACK);
                let aborted = state.exec_flags_snapshot().abort != 0;
                let upgrade_err = if aborted && this_page.kind == PageKind::Completed {
                    state.upgrade_auth_failure()
                } else {
                    None
                };
                if aborted {
                    pflags &= !(PF_BACK_ENABLE | PF_NEXT_ENABLE);
                    pflags |= PF_CANCEL_ENABLE;
                }
                if upgrade_err.is_some() {
                    let close_lbl = state.resolve_ui_string(UiStringId::BtnClose);
                    set_dlg_item_text_w(hwnd_dlg, IDCANCEL, &close_lbl);
                    ShowWindow(hwnd_back, SW_HIDE);
                    ShowWindow(state.hwnd_ok(), SW_HIDE);
                } else {
                    ShowWindow(hwnd_back, (pflags & PF_BACK_SHOW) as i32);
                }
                EnableWindow(hwnd_back, i32::from((pflags & PF_BACK_ENABLE) != 0));
                enable_next(state, (pflags & PF_NEXT_ENABLE) != 0);
                EnableWindow(state.hwnd_cancel(), i32::from((pflags & PF_CANCEL_ENABLE) != 0));

                let sys_menu = GetSystemMenu(hwnd_dlg, 0);
                let close_flag = if (pflags & PF_CANCEL_ENABLE) != 0 {
                    MF_BYCOMMAND | MF_ENABLED
                } else {
                    MF_BYCOMMAND | MF_GRAYED
                };
                EnableMenuItem(sys_menu, SC_CLOSE, close_flag);

                SendMessageW(hwnd_back, BM_SETSTYLE, BS_PUSHBUTTON as usize, 1);

                if aborted {
                    SendMessageW(hwnd_dlg, DM_SETDEFID, IDCANCEL as usize, 0);
                    set_active_ctl(state, state.hwnd_cancel());
                } else {
                    set_active_ctl(state, state.hwnd_ok());
                }

                let mut full_cap = update_caption(state);
                let page_cap = state.resolve_opt_template(this_page.caption.as_ref());
                full_cap.push_str(&page_cap);
                set_window_text_w(hwnd_dlg, &full_cap);

                if let Some(ref err_info) = upgrade_err {
                    show_upgrade_error_screen(state, hwnd_dlg, err_info);
                    return 0;
                }

                let is_full_win = mui2_page_is_full_window(state, cur_page as usize, this_page.kind);
                if is_mui2(state) {
                    if this_page.kind != PageKind::Completed {
                        mui2_set_full_window(state, hwnd_dlg, is_full_win);
                    }
                    if !is_full_win {
                        mui2_apply_page_header(state, cur_page as usize, this_page.kind);
                    }
                }

                // Call pre_func (or custom page show function); Abort or custom page advances
                if let Some(pf) = this_page.pre_func {
                    if execute_page_callback_status(state, pf, null_mut()) != 0 {
                        continue;
                    }
                }
                if this_page.kind == PageKind::Custom {
                    continue;
                }

                if this_page.kind != PageKind::Completed {
                    let old_cur = state.swap_hwnd_cur(null_mut());
                    if !old_cur.is_null() {
                        DestroyWindow(old_cur);
                    }
                } else {
                    let ef = state.exec_flags_snapshot();
                    if ef.abort == 0 && ef.autoclose != 0 {
                        continue;
                    }
                    return 0;
                }

                let dlg_res_id = resolve_page_dlg_id(this_page);
                if dlg_res_id > 0 {
                    let proc = page_dlg_proc(this_page.kind);
                    let dlg_offset = state.lock_ui().dlg_offset;
                    let child_id = (dlg_res_id + dlg_offset) as u16;
                    let cur = CreateDialogParamW(
                        state.hinstance,
                        child_id as usize as *const u16,
                        hwnd_dlg,
                        proc,
                        cur_page as LPARAM,
                    );
                    state.set_hwnd_cur(cur);
                    if !cur.is_null() {
                        if !matches!(
                            this_page.kind,
                            PageKind::Welcome | PageKind::Finish | PageKind::NativeCustom
                        ) {
                            let intro = {
                                let explicit = state.resolve_opt_template(this_page.parms[0].as_ref());
                                if !explicit.is_empty() {
                                    explicit
                                } else {
                                    let un = state.is_uninstaller;
                                    match this_page.kind {
                                        PageKind::Components => state.resolve_ui_string(if un {
                                            UiStringId::UnCompText
                                        } else {
                                            UiStringId::CompText
                                        }),
                                        PageKind::Directory => state.resolve_ui_string(if un {
                                            UiStringId::UnDirText
                                        } else {
                                            UiStringId::DirText
                                        }),
                                        PageKind::UninstConfirm => {
                                            state.resolve_ui_string(UiStringId::UninstText)
                                        }
                                        PageKind::License => state.resolve_ui_string(if un {
                                            UiStringId::UnLicenseText
                                        } else {
                                            UiStringId::LicenseText
                                        }),
                                        _ => String::new(),
                                    }
                                }
                            };
                            if !intro.is_empty() {
                                set_dlg_item_text_w(cur, IDC_INTROTEXT, &intro);
                            }
                        }

                        let host_rect_id = if is_full_win
                            && !GetDlgItem(hwnd_dlg, IDC_MUI_FULLRECT).is_null()
                        {
                            IDC_MUI_FULLRECT
                        } else {
                            IDC_CHILDRECT
                        };
                        let mut r: RECT = zeroed();
                        GetWindowRect(GetDlgItem(hwnd_dlg, host_rect_id), &mut r);
                        let mut pt = POINT {
                            x: r.left,
                            y: r.top,
                        };
                        ScreenToClient(hwnd_dlg, &mut pt);
                        if this_page.kind == PageKind::NativeCustom {
                            SetWindowPos(
                                cur,
                                null_mut(),
                                pt.x,
                                pt.y,
                                (r.right - r.left).max(1),
                                (r.bottom - r.top).max(1),
                                SWP_NOACTIVATE | SWP_NOZORDER,
                            );
                        } else {
                            SetWindowPos(
                                cur,
                                null_mut(),
                                pt.x,
                                pt.y,
                                0,
                                0,
                                SWP_NOACTIVATE | SWP_NOSIZE | SWP_NOZORDER,
                            );
                            if state.lock_ui().dark_mode
                                && !matches!(this_page.kind, PageKind::Welcome | PageKind::Finish)
                            {
                                apply_child_dialog_theme(state, cur);
                            }
                        }

                        if let Some(sf) = this_page.show_func {
                            let _ = execute_function_status(state, sf, null_mut());
                        }
                        if state.quit_flag() != 0 {
                            let old_cur = state.swap_hwnd_cur(null_mut());
                            if !old_cur.is_null() {
                                DestroyWindow(old_cur);
                            }
                            state.set_hwnd_parent(null_mut());
                            let retcode = state.lock_ui().retcode;
                            EndDialog(hwnd_dlg, retcode as isize);
                            return 0;
                        }
                        ShowWindow(cur, SW_SHOWNA);
                        notify_cur_wnd(state, WM_NOTIFY_START);
                    }
                }
                break;
            }

            if !state.ui_dlg_visible() && !state.hwnd_cur().is_null() {
                ShowWindow(hwnd_dlg, SW_SHOWDEFAULT);
                state.set_ui_dlg_visible(true);
            }
            0
        })
        .unwrap_or(0);
    }

    if u_msg == WM_WINDOWPOSCHANGED {
        let bg = with_active_state(|s| s.hwnd_bg()).unwrap_or(null_mut());
        if !bg.is_null() {
            SetWindowPos(
                bg,
                hwnd_dlg,
                0,
                0,
                0,
                0,
                SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE,
            );
        }
    }

    if u_msg == WM_GETMINMAXINFO && l_param != 0 {
        let _ = with_active_state(|state| {
            let resizable = state
                .manifest
                .mui2_meta
                .as_ref()
                .is_some_and(|m| m.resizable);
            if resizable {
                let (min_w, min_h) = state.lock_ui().min_window_size;
                if min_w > 0 && min_h > 0 {
                    let mmi = &mut *(l_param as *mut MinMaxInfo);
                    mmi.pt_min_track_size.x = min_w;
                    mmi.pt_min_track_size.y = min_h;
                }
            }
        });
        return 0;
    }

    if u_msg == WM_RSIS_ASYNC_DONE {
        let _ = with_active_state(|state| {
            if state.is_shutting_down() {
                return;
            }
            let pending = {
                let mut core = state.lock_ui();
                std::mem::take(&mut core.async_done_callbacks)
            };
            for fid in pending {
                let _ = execute_function_status(state, fid, null_mut());
            }
        });
        return 0;
    }

    if u_msg == WM_RSIS_STATUS_UPDATE {
        let _ = with_active_state(|state| {
            drain_pending_status_updates(state);
        });
        return 0;
    }

    if u_msg == WM_SIZE {
        let bg = with_active_state(|s| s.hwnd_bg()).unwrap_or(null_mut());
        if !bg.is_null() {
            ShowWindow(
                bg,
                if w_param == SIZE_MINIMIZED as usize {
                    SW_HIDE
                } else {
                    SW_SHOW
                },
            );
        }
        if w_param == SIZE_MAXIMIZED as usize {
            let style = get_window_long_ptr(hwnd_dlg, GWL_STYLE) as u32;
            let mask = WS_MAXIMIZEBOX | WS_MAXIMIZE | WS_MINIMIZE;
            if (style & mask) == WS_MAXIMIZE {
                ShowWindow(hwnd_dlg, SW_SHOWNOACTIVATE);
            }
        }
        if w_param != SIZE_MINIMIZED as usize {
            let _ = with_active_state(|state| {
                reflow_outer_dialog(state, hwnd_dlg);
            });
        }
    }

    if u_msg == WM_NOTIFY_CUSTOM_READY {
        let _ = with_active_state(|state| {
            let new_cur = w_param as HWND;
            let old_cur = state.swap_hwnd_cur(new_cur);
            if !old_cur.is_null() {
                DestroyWindow(old_cur);
            }
            if !state.ui_dlg_visible() && !new_cur.is_null() {
                ShowWindow(hwnd_dlg, SW_SHOWDEFAULT);
                state.set_ui_dlg_visible(true);
            }
        });
        return 0;
    }

    if u_msg == WM_QUERYENDSESSION {
        set_window_long_ptr(hwnd_dlg, DWLP_MSGRESULT as i32, 0);
        return 1;
    }

    if u_msg == WM_COMMAND {
        return with_active_state(|state| {
            let id = loword(w_param) as i32;
            let h_ctl = GetDlgItem(hwnd_dlg, id);
            if !h_ctl.is_null() {
                SendMessageW(h_ctl, BM_SETSTATE, 0, 0);
                if IsWindowEnabled(h_ctl) == 0 {
                    return 0;
                }
            }

            if id == IDOK {
                outer_notify(state, 1);
            } else if id == IDC_BACK && state.lock_ui().cur_page > 0 {
                outer_notify(state, -1);
            } else if id == IDCANCEL {
                if state.exec_flags_snapshot().abort != 0 {
                    let _ = execute_callback_function(state, CallbackKind::OnInstFailed);
                    state.lock_ui().retcode = 2;
                    outer_notify(state, NOTIFY_BYE_BYE);
                } else {
                    let aborted = execute_callback_function(state, CallbackKind::OnUserAbort);
                    if aborted == 0 || state.quit_flag() != 0 {
                        state.lock_ui().retcode = 1;
                        outer_notify(state, NOTIFY_BYE_BYE);
                    }
                }
            } else {
                let cur = state.hwnd_cur();
                if !cur.is_null() {
                    SendMessageW(cur, WM_COMMAND, w_param, l_param);
                }
            }
            handle_static_bk_color(u_msg, w_param, l_param)
        })
        .unwrap_or(0);
    }

    handle_static_bk_color(u_msg, w_param, l_param)
}

