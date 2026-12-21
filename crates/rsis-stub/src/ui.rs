//! Complete Win32 wizard UI for `stub` (Classic + MUI2 visual parity + native declarative pages).
//!
//! Includes:
//! - Outer `IDD_INST` wizard dialog (`dialog_proc`)
//! - Classic/MUI2 pages: `license_proc` (`RichEdit20W` Unicode-only), `sel_proc`, `dir_proc`,
//!   `inst_proc`, `uninst_proc`, `PageKind::Completed`, and `PageKind::Custom` (`nsDialogs`/`StartMenu`)
//! - Native pages: `welcome_proc` (`IDD_WELCOME`), `finish_proc` (`IDD_FINISH`),
//!   and `native_custom_proc` (`IDD_CUSTOM_HOST`)
//! - `WM_CTLCOLOR*` handling, `BGGradient`, `BrandingText`, RTL, language selection,
//!   `InstallDirRegKey`, disk space checks, clipboard copy, and `EN_LINK` URL scheme allowlist.
//!
//! Lock hygiene: NO `StubState` lock guard is ever held across a Win32 UI/messaging call or
//! VM callback execution.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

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
    UiColorScheme, UiCornerPreference, UiStringId,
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
    CB_GETCOUNT, CB_GETCURSEL, CB_GETITEMDATA, CB_GETLBTEXT, CB_GETLBTEXTLEN, CB_SETCURSEL,
    CB_SETITEMDATA, DM_SETDEFID, DWLP_MSGRESULT, EN_CHANGE, ES_AUTOHSCROLL, ES_PASSWORD,
    GCLP_HICON, GCLP_HICONSM, GWL_EXSTYLE, GWL_STYLE, GWLP_USERDATA, GWLP_WNDPROC, HWND_BOTTOM,
    ICON_BIG, ICON_SMALL, IDCANCEL, IDC_ARROW, IDC_WAIT, IDOK, IMAGE_BITMAP, IMAGE_ICON,
    LBN_SELCHANGE, LB_ADDSTRING, LB_GETCURSEL, LB_GETTEXT, LB_GETTEXTLEN, LBS_NOTIFY,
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
    with_active_state, NativeCustomControl, RuntimeCtlColors, StubState, INST_CLICK,
    INST_INSTDIR,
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

/// Handles `WM_CTLCOLOR*` messages for custom control foreground/background brushes.
pub unsafe fn handle_static_bk_color(u_msg: u32, w_param: WPARAM, l_param: LPARAM) -> isize {
    if (WM_CTLCOLOREDIT..=WM_CTLCOLORSTATIC).contains(&u_msg) {
        let ptr = get_window_long_ptr(l_param as HWND, GWLP_USERDATA) as *mut RuntimeCtlColors;
        if !ptr.is_null() {
            let valid_owner = with_active_state(|s| s.is_valid_ctl_color_ptr(ptr)).unwrap_or(false);
            if !valid_owner {
                return 0;
            }
            let c = &mut *ptr;
            if is_valid_ctl_color(c) {
                let hdc = w_param as HDC;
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

                if (c.flags & CC_BKB) != 0 && (c.bkb.is_null() || (c.flags & CC_BK_SYS) != 0) {
                    let lb = LOGBRUSH {
                        lbStyle: c.lb_style,
                        lbColor: lb_color,
                        lbHatch: 0,
                    };
                    if !c.bkb.is_null() {
                        DeleteObject(c.bkb as _);
                    }
                    c.bkb = CreateBrushIndirect(&lb);
                }

                return c.bkb as isize;
            }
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
unsafe fn handle_dark_button_customdraw(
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
        if state.lock_core().dark_mode {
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
        let ptr = get_window_long_ptr(hwnd_ctl, GWLP_USERDATA) as *const RuntimeCtlColors;
        if !ptr.is_null()
            && with_active_state(|s| s.is_valid_ctl_color_ptr(ptr)).unwrap_or(false)
        {
            let c = &*ptr;
            if is_valid_ctl_color(c) {
                if (c.flags & CC_BK) != 0 && (c.flags & CC_BK_SYS) == 0 {
                    bg_cr = c.bkc;
                }
                if (c.flags & CC_TEXT) != 0 && (c.flags & CC_TEXT_SYS) == 0 {
                    fg_cr = c.text;
                }
            }
        }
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
        let core = state.lock_core();
        (core.dark_mode, core.accent_color)
    };
    UiThemePalette::for_mode(dark, accent)
}

fn mui2_colors(state: &StubState) -> (u32, u32, bool) {
    let dark = state.lock_core().dark_mode;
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
    if state.lock_core().dark_mode {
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
    if hwnd.is_null() {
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
    let ptr = state.set_hwnd_ctl_color(hwnd, spec);
    set_window_long_ptr(hwnd, GWLP_USERDATA, ptr as isize);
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
        state.lock_core().resources.set_hwnd_font(hwnd_target, hfont);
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
        state.lock_core().resources.created_fonts.push(hfont);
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
                state.lock_core().resources.created_fonts.push(hfont);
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
        .lock_core()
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
    state.lock_core().resources.replace_bitmap(prev, hbm);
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
            // Clear custom dark-mode userdata brush so Win32 returns to native light theme.
            if cls.eq_ignore_ascii_case("Static")
                || cls.eq_ignore_ascii_case("Edit")
                || cls.eq_ignore_ascii_case("ListBox")
                || cls.eq_ignore_ascii_case("Button")
                || cls.eq_ignore_ascii_case("msctls_trackbar32")
            {
                set_window_long_ptr(hwnd, GWLP_USERDATA, 0);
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
    let dark = state.lock_core().dark_mode;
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
        let core = state.lock_core();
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
            let ptr = state.set_hwnd_ctl_color(h_brand_bg, dark_mask_spec);
            set_window_long_ptr(h_brand_bg, GWLP_USERDATA, ptr as isize);
        }
        let h_verstr = GetDlgItem(hwnd_dlg, IDC_VERSTR);
        if !h_verstr.is_null() {
            EnableWindow(h_verstr, 1);
            let ptr = state.set_hwnd_ctl_color(h_verstr, dark_ver_spec);
            set_window_long_ptr(h_verstr, GWLP_USERDATA, ptr as isize);
        }
    } else if force_light_reset {
        set_window_long_ptr(hwnd_dlg, GWLP_USERDATA, 0);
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
            let ptr = state.set_hwnd_ctl_color(h_brand_bg, branding_spec);
            set_window_long_ptr(h_brand_bg, GWLP_USERDATA, ptr as isize);
        }
        let h_verstr = GetDlgItem(hwnd_dlg, IDC_VERSTR);
        if !h_verstr.is_null() {
            EnableWindow(h_verstr, 0);
            let ptr = state.set_hwnd_ctl_color(h_verstr, branding_spec);
            set_window_long_ptr(h_verstr, GWLP_USERDATA, ptr as isize);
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
            let cached = state.lock_core().header_bmp_right_anchored;
            if let Some(ra) = cached {
                ra
            } else {
                let mut bpt = POINT {
                    x: br.left,
                    y: br.top,
                };
                ScreenToClient(hwnd_dlg, &mut bpt);
                let ra = bpt.x > dx(100);
                state.lock_core().header_bmp_right_anchored = Some(ra);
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
        let is_full = state.lock_core().mui2_full_window;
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
        let mut core = state.lock_core();
        core.dark_mode = dark;
        core.backdrop = meta.backdrop;
        core.corner_preference = meta.corner_preference;
        core.accent_color = meta.accent_color;
    }

    let (bg, fg, transparent) = mui2_colors(state);
    let dark = state.lock_core().dark_mode;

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
        state.lock_core().header_bmp_right_anchored = Some(bpt.x > unit.right.max(1));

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
            let ptr = state.set_hwnd_ctl_color(h_brand_bg, branding_spec);
            set_window_long_ptr(h_brand_bg, GWLP_USERDATA, ptr as isize);
            set_window_text_w(h_brand_bg, &strip);
            InvalidateRect(h_brand_bg, null(), 1);
        }
        let h_verstr = GetDlgItem(hwnd_dlg, IDC_VERSTR);
        if !h_verstr.is_null() {
            let ptr = state.set_hwnd_ctl_color(h_verstr, branding_spec);
            set_window_long_ptr(h_verstr, GWLP_USERDATA, ptr as isize);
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
    state.lock_core().mui2_full_window = full;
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
    state.lock_core().caption = cap.clone();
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
        let mut core = state.lock_core();
        core.cur_lang_idx = selected_idx;
        core.dlg_offset = lt.dlg_offset;
        core.exec_flags.rtl = i32::from(lt.rtl);
    }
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

    let mut core = state.lock_core();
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
        let mut core = state.lock_core();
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
        let mut core = state.lock_core();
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
            let mut core = state.lock_core();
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
        d2d::ensure_d2d_class_registered(state.hinstance);

        let hwnd_bg = state.hwnd_bg();
        if !hwnd_bg.is_null() {
            unsafe {
                ShowWindow(hwnd_bg, SW_SHOW);
            }
        }

        load_richedit_library();

        let dlg_id = (IDD_INST as i32 + state.lock_core().dlg_offset) as u16;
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
            state.lock_core().delta = w_param as i32;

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
                    state.lock_core().min_window_size =
                        ((wr.right - wr.left).max(320), (wr.bottom - wr.top).max(240));
                }
                if is_mui2(state) {
                    init_mui2_outer_dialog(state, hwnd_dlg);
                }
                let qf = execute_callback_function(state, CallbackKind::OnGuiInit);
                state.set_quit_flag(qf);
                state.lock_core().delta = 1;
            }

            let prev_info = {
                let core = state.lock_core();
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
                    let mut core = state.lock_core();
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
                    let retcode = state.lock_core().retcode;
                    EndDialog(hwnd_dlg, retcode as isize);
                    break;
                }

                let this_page = &state.manifest.pages[cur_page as usize];
                let mut pflags = state
                    .lock_core()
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

                let is_full_win = mui2_page_is_full_window(state, cur_page as usize, this_page.kind);
                if is_mui2(state) {
                    if let Some(err_info) = upgrade_err {
                    let copy = crate::upgrade_error_ui::build_error_copy(&err_info);
                    let mut err_cap = update_caption(state);
                    err_cap.push_str(": ");
                    err_cap.push_str(&copy.title);
                    set_window_text_w(hwnd_dlg, &err_cap);

                    let mui2 = is_mui2(state);
                    if mui2 {
                        mui2_set_full_window(state, hwnd_dlg, false);
                        mui2_set_header_text(state, &copy.title, &copy.subtitle);
                    }
                    let mut r: RECT = zeroed();
                    GetWindowRect(GetDlgItem(hwnd_dlg, IDC_CHILDRECT), &mut r);
                    let mut pt = POINT {
                        x: r.left,
                        y: r.top,
                    };
                    ScreenToClient(hwnd_dlg, &mut pt);

                    let old_cur = state.swap_hwnd_cur(null_mut());
                    if !old_cur.is_null() {
                        DestroyWindow(old_cur);
                    }
                    let err_hwnd = crate::upgrade_error_ui::create_upgrade_error_window(
                        state,
                        hwnd_dlg,
                        &copy,
                        !mui2,
                        pt.x,
                        pt.y,
                        (r.right - r.left).max(1),
                        (r.bottom - r.top).max(1),
                    );
                    state.set_hwnd_cur(err_hwnd);
                    if !err_hwnd.is_null() {
                        ShowWindow(err_hwnd, SW_SHOWNA);
                    }
                    if !state.ui_dlg_visible() && !err_hwnd.is_null() {
                        ShowWindow(hwnd_dlg, SW_SHOWDEFAULT);
                        state.set_ui_dlg_visible(true);
                    }
                    return 0;
                }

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

                if let Some(err_info) = upgrade_err {
                    let copy = crate::upgrade_error_ui::build_error_copy(&err_info);
                    let mut err_cap = update_caption(state);
                    err_cap.push_str(": ");
                    err_cap.push_str(&copy.title);
                    set_window_text_w(hwnd_dlg, &err_cap);

                    let mui2 = is_mui2(state);
                    if mui2 {
                        mui2_set_full_window(state, hwnd_dlg, false);
                        mui2_set_header_text(state, &copy.title, &copy.subtitle);
                    }
                    let mut r: RECT = zeroed();
                    GetWindowRect(GetDlgItem(hwnd_dlg, IDC_CHILDRECT), &mut r);
                    let mut pt = POINT {
                        x: r.left,
                        y: r.top,
                    };
                    ScreenToClient(hwnd_dlg, &mut pt);

                    let old_cur = state.swap_hwnd_cur(null_mut());
                    if !old_cur.is_null() {
                        DestroyWindow(old_cur);
                    }
                    let err_hwnd = crate::upgrade_error_ui::create_upgrade_error_window(
                        state,
                        hwnd_dlg,
                        &copy,
                        !mui2,
                        pt.x,
                        pt.y,
                        (r.right - r.left).max(1),
                        (r.bottom - r.top).max(1),
                    );
                    state.set_hwnd_cur(err_hwnd);
                    if !err_hwnd.is_null() {
                        ShowWindow(err_hwnd, SW_SHOWNA);
                    }
                    if !state.ui_dlg_visible() && !err_hwnd.is_null() {
                        ShowWindow(hwnd_dlg, SW_SHOWDEFAULT);
                        state.set_ui_dlg_visible(true);
                    }
                    return 0;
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
                    let dlg_offset = state.lock_core().dlg_offset;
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
                            if state.lock_core().dark_mode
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
                            let retcode = state.lock_core().retcode;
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
                let (min_w, min_h) = state.lock_core().min_window_size;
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
                let mut core = state.lock_core();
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
            } else if id == IDC_BACK && state.lock_core().cur_page > 0 {
                outer_notify(state, -1);
            } else if id == IDCANCEL {
                if state.exec_flags_snapshot().abort != 0 {
                    let _ = execute_callback_function(state, CallbackKind::OnInstFailed);
                    state.lock_core().retcode = 2;
                    outer_notify(state, NOTIFY_BYE_BYE);
                } else {
                    let aborted = execute_callback_function(state, CallbackKind::OnUserAbort);
                    if aborted == 0 || state.quit_flag() != 0 {
                        state.lock_core().retcode = 1;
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

// ============================================================================
// License Page (`license_proc`) — Unicode `RichEdit20W` + URL Scheme Allowlist
// ============================================================================

unsafe extern "system" fn stream_license_cb(
    _dw_cookie: usize,
    pb_buff: *mut u8,
    cb: i32,
    pcb: *mut i32,
) -> u32 {
    with_active_state(|state| {
        let mut core = state.lock_core();
        let rem = core.lic_stream_bytes.len().saturating_sub(core.lic_stream_pos);
        let to_copy = rem.min(cb.max(0) as usize);
        if to_copy > 0 && !pb_buff.is_null() {
            std::ptr::copy_nonoverlapping(
                core.lic_stream_bytes.as_ptr().add(core.lic_stream_pos),
                pb_buff,
                to_copy,
            );
            core.lic_stream_pos += to_copy;
        }
        if !pcb.is_null() {
            *pcb = to_copy as i32;
        }
    });
    0
}

/// Validates that a RichEdit `EN_LINK` URL uses an explicitly safe scheme
/// (`http://`, `https://`, or `mailto:`) and contains no ASCII control chars, whitespace,
/// quotes, or angle brackets.
pub(crate) fn is_allowed_link_url(url: &str) -> bool {
    if url.is_empty()
        || url
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'"' | b'\'' | b'<' | b'>'))
    {
        return false;
    }
    let bytes = url.as_bytes();
    if bytes.len() > 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
        return true;
    }
    if bytes.len() > 8 && bytes[..8].eq_ignore_ascii_case(b"https://") {
        return true;
    }
    if bytes.len() > 7 && bytes[..7].eq_ignore_ascii_case(b"mailto:") {
        return true;
    }
    false
}

unsafe extern "system" fn license_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            let page_idx = l_param as usize;
            let Some(page) = state.manifest.pages.get(page_idx) else {
                return;
            };
            let page_flags = state
                .lock_core()
                .page_flags
                .get(page_idx)
                .copied()
                .unwrap_or(page.flags);
            let lbg = state.manifest.license_bg;

            let (stream_fmt, stream_bytes, text_units) = match &page.license_body {
                Some(LicenseBody::Rtf(rtf)) => (SF_RTF, rtf.clone(), rtf.len()),
                Some(LicenseBody::Text(text)) => {
                    let (bytes, units) = encode_utf16le_bytes(text);
                    (SF_TEXT | SF_UNICODE, bytes, units)
                }
                None => {
                    let text = state.resolve_opt_template(page.parms[1].as_ref());
                    if text.starts_with(r"{\rtf") {
                        let acp = str_to_acp_bytes(&text);
                        let len = acp.len();
                        (SF_RTF, acp, len)
                    } else {
                        let (bytes, units) = encode_utf16le_bytes(&text);
                        (SF_TEXT | SF_UNICODE, bytes, units)
                    }
                }
            };

            {
                let mut core = state.lock_core();
                core.lic_stream_bytes = stream_bytes;
                core.lic_stream_pos = 0;
            }

            let selected = (page_flags & PF_LICENSE_SELECTED) != 0
                || (page_flags & PF_LICENSE_FORCE_SELECTION) == 0;

            let agree_txt = state
                .resolve_opt_template_or_ui(page.parms[2].as_ref(), UiStringId::BtnLicenseAgree);
            let disagree_txt = state
                .resolve_opt_template_or_ui(page.parms[3].as_ref(), UiStringId::BtnLicenseDisagree);
            set_dlg_item_text_w(hwnd_dlg, IDC_LICENSEAGREE, &agree_txt);
            set_dlg_item_text_w(hwnd_dlg, IDC_LICENSEDISAGREE, &disagree_txt);

            let btn_id = if selected {
                IDC_LICENSEAGREE
            } else {
                IDC_LICENSEDISAGREE
            };
            CheckDlgButton(hwnd_dlg, btn_id, BST_CHECKED);
            enable_next(state, selected);

            let hw_lic = GetDlgItem(hwnd_dlg, IDC_EDIT1);
            set_active_ctl(state, hw_lic);
            SendMessageW(hw_lic, EM_AUTOURLDETECT, 1, 0);
            let dark = state.lock_core().dark_mode;
            if dark {
                let pal = active_theme_palette(state);
                SendMessageW(
                    hw_lic,
                    EM_SETBKGNDCOLOR,
                    0,
                    d2d::rgb_to_colorref(pal.input_bg_rgb) as LPARAM,
                );
                apply_richedit_text_color(hw_lic, Some(d2d::rgb_to_colorref(pal.text_rgb)));
            } else {
                let bg_color = if lbg >= 0 {
                    lbg as u32
                } else {
                    match lbg.checked_neg() {
                        Some(idx) => GetSysColor(idx),
                        None => GetSysColor(5), // COLOR_WINDOW fallback on i32::MIN
                    }
                };
                SendMessageW(hw_lic, EM_SETBKGNDCOLOR, 0, bg_color as LPARAM);
            }
            SendMessageW(hw_lic, EM_SETEVENTMASK, 0, ENM_LINK | ENM_KEYEVENTS);
            SendMessageW(hw_lic, EM_EXLIMITTEXT, 0, text_units as LPARAM);

            let es = EditStream {
                dw_cookie: 0,
                dw_error: 0,
                pfn_callback: stream_license_cb,
            };
            SendMessageW(
                hw_lic,
                EM_STREAMIN,
                stream_fmt,
                &es as *const EditStream as LPARAM,
            );
            if dark {
                let pal = active_theme_palette(state);
                apply_richedit_text_color(hw_lic, Some(d2d::rgb_to_colorref(pal.text_rgb)));
            }

            let h_top = GetDlgItem(hwnd_dlg, IDC_MUI_LICENSE_TOP);
            if !h_top.is_null() {
                let top_txt = state.resolve_opt_template(page.parms[4].as_ref());
                if top_txt.is_empty() {
                    set_window_text_w(
                        h_top,
                        "Press Page Down to see the rest of the agreement.",
                    );
                } else {
                    set_window_text_w(h_top, &top_txt);
                }
            }
            if is_mui2(state) && state.resolve_opt_template(page.parms[0].as_ref()).is_empty() {
                let un = state.is_uninstaller;
                let uid = if (page_flags & PF_LICENSE_FORCE_SELECTION) != 0 {
                    if un {
                        UiStringId::UnLicenseTextFsRb
                    } else {
                        UiStringId::LicenseTextFsRb
                    }
                } else if un {
                    UiStringId::UnLicenseText
                } else {
                    UiStringId::LicenseText
                };
                let bottom = state.resolve_ui_string(uid);
                set_dlg_item_text_w(hwnd_dlg, IDC_INTROTEXT, &bottom);
            }

            state.lock_core().lic_ignore_wm_command = false;
        });
        return 0;
    }

    if u_msg == WM_COMMAND && hiword(w_param) as u32 == BN_CLICKED {
        let _ = with_active_state(|state| {
            let force_sel_page = {
                let core = state.lock_core();
                if core.lic_ignore_wm_command {
                    None
                } else {
                    let idx = core.cur_page as usize;
                    core.page_flags
                        .get(idx)
                        .and_then(|&flags| ((flags & PF_LICENSE_FORCE_SELECTION) != 0).then_some(idx))
                }
            };
            if let Some(page_idx) = force_sel_page {
                let checked = (SendMessageW(
                    GetDlgItem(hwnd_dlg, IDC_LICENSEAGREE),
                    BM_GETCHECK,
                    0,
                    0,
                ) as u32
                    & BST_CHECKED)
                    != 0;
                {
                    let mut core = state.lock_core();
                    if let Some(flags) = core.page_flags.get_mut(page_idx) {
                        *flags &= !PF_LICENSE_SELECTED;
                        if checked {
                            *flags |= PF_LICENSE_SELECTED;
                        }
                    }
                }
                enable_next(state, checked);
                set_next_def(state);
            }
        });
    }

    if u_msg == WM_NOTIFY && l_param != 0 {
        let nmhdr = &*(l_param as *const NMHDR);
        if nmhdr.code == EN_LINK {
            let enlink = &*(l_param as *const EnLink);
            if enlink.msg == WM_LBUTTONDOWN {
                let cp_min = enlink.chrg.cp_min;
                let cp_max = enlink.chrg.cp_max;
                if cp_min >= 0 && cp_max > cp_min && ((cp_max as i64 - cp_min as i64) < 4096) {
                    let hw_lic = GetDlgItem(hwnd_dlg, IDC_EDIT1);
                    let len = (cp_max - cp_min) as usize + 1;
                    let mut buf = vec![0u16; len];
                    let tr = TextRangeW {
                        chrg: CharRange { cp_min, cp_max },
                        lpstr_text: buf.as_mut_ptr(),
                    };
                    SendMessageW(
                        hw_lic,
                        EM_GETTEXTRANGE,
                        0,
                        &tr as *const TextRangeW as LPARAM,
                    );
                    let url = from_wide(&buf);
                    if is_allowed_link_url(&url) {
                        SetCursor(LoadCursorW(null_mut(), IDC_WAIT));
                        let _ = my_shell_execute_ex(
                            hwnd_dlg,
                            SEE_MASK_FLAG_NO_UI | SEE_MASK_FLAG_DDEWAIT,
                            Some("open"),
                            &url,
                            None,
                            None,
                            SW_SHOWNORMAL,
                        );
                        SetCursor(LoadCursorW(null_mut(), IDC_ARROW));
                    }
                }
            }
        } else if nmhdr.code == EN_MSGFILTER {
            let mf = &*(l_param as *const MsgFilter);
            if mf.msg == WM_KEYDOWN {
                let vk = mf.w_param as u16;
                if vk == VK_RETURN || vk == VK_ESCAPE {
                    let parent = with_active_state(|s| s.hwnd_parent()).unwrap_or(null_mut());
                    if !parent.is_null() {
                        if vk == VK_RETURN {
                            SendMessageW(parent, WM_COMMAND, IDOK as usize, 0);
                        } else {
                            SendMessageW(parent, WM_CLOSE, 0, 0);
                        }
                    }
                    set_window_long_ptr(hwnd_dlg, DWLP_MSGRESULT as i32, 1);
                    return 1;
                }
            }
            return 0;
        }
    }

    if u_msg == WM_NOTIFY_INIGO_MONTOYA {
        let _ = with_active_state(|state| {
            state.lock_core().lic_ignore_wm_command = true;
            free_child_dialog_ctl_colors(state, hwnd_dlg);
        });
    }

    if let Some(res) = handle_dark_button_customdraw(hwnd_dlg, u_msg, l_param) {
        return res;
    }

    handle_static_bk_color(u_msg, w_param, l_param)
}

unsafe extern "system" fn free_ctl_color_enum_cb(hwnd: HWND, _lp: LPARAM) -> i32 {
    let _ = with_active_state(|state| {
        state.free_hwnd_ctl_color(hwnd);
        state.lock_core().resources.free_hwnd_font(hwnd);
    });
    1
}

unsafe fn free_child_dialog_ctl_colors(state: &StubState, hwnd_dlg: HWND) {
    if hwnd_dlg.is_null() {
        return;
    }
    EnumChildWindows(hwnd_dlg, Some(free_ctl_color_enum_cb), 0);
    state.free_hwnd_ctl_color(hwnd_dlg);
    state.lock_core().resources.free_hwnd_font(hwnd_dlg);
}

// ============================================================================
// Uninstall Confirm Page (`uninst_proc`)
// ============================================================================

unsafe extern "system" fn uninst_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            if let Some(page) = state.manifest.pages.get(l_param as usize) {
                let sub = state
                    .resolve_opt_template_or_ui(page.parms[1].as_ref(), UiStringId::UninstSubText);
                set_dlg_item_text_w(hwnd_dlg, IDC_UNINSTFROM, &sub);
                let dir = state.get_var_str(page.dir_var_global as usize);
                set_dlg_item_text_w(hwnd_dlg, IDC_EDIT1, &dir);
            }
        });
    }
    handle_static_bk_color(u_msg, w_param, l_param)
}

// ============================================================================
// Native Welcome, Finish, and Declarative Custom Pages (`IDD_WELCOME`..`IDD_CUSTOM_HOST`)
// ============================================================================

unsafe extern "system" fn welcome_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            state.lock_core().custom_controls.clear();
            if let Some(page) = state.manifest.pages.get(l_param as usize) {
                let title = state.resolve_opt_template(page.parms[0].as_ref());
                let body = state.resolve_opt_template(page.parms[1].as_ref());
                set_dlg_item_text_w(hwnd_dlg, IDC_WELCOME_TITLE, &title);
                set_dlg_item_text_w(hwnd_dlg, IDC_INTROTEXT, &body);
                apply_bold_title_font(state, hwnd_dlg, IDC_WELCOME_TITLE);

                if is_mui2(state) {
                    let (bg, fg) = mui2_page_surface_colors(state);
                    let pal = active_theme_palette(state);
                    apply_ctl_color(state, hwnd_dlg, Some(fg), Some(bg));
                    apply_ctl_color(
                        state,
                        GetDlgItem(hwnd_dlg, IDC_WELCOME_TITLE),
                        Some(fg),
                        Some(bg),
                    );
                    apply_ctl_color(
                        state,
                        GetDlgItem(hwnd_dlg, IDC_INTROTEXT),
                        Some(fg),
                        Some(bg),
                    );
                    let h_img = GetDlgItem(hwnd_dlg, IDC_WELCOME_IMAGE);
                    if !h_img.is_null() {
                        let loaded_asset = state
                            .manifest
                            .mui2_meta
                            .as_ref()
                            .and_then(|m| m.welcome_image_asset)
                            .is_some_and(|aid| {
                                load_and_set_asset_image_fitted(state, h_img, aid, pal.bg_rgb)
                            });
                        let loaded = loaded_asset
                            || (state.is_uninstaller
                                && load_and_set_bitmap_fitted(state, h_img, "MUI_UNWELCOME"))
                            || load_and_set_bitmap_fitted(state, h_img, "MUI_WELCOME");
                        if loaded {
                            ShowWindow(h_img, SW_SHOW);
                        }
                    }
                }
            }
        });
        return 0;
    }
    handle_static_bk_color(u_msg, w_param, l_param)
}

unsafe extern "system" fn finish_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            let page_idx = l_param as usize;
            let mut registered = Vec::new();
            if let Some(page) = state.manifest.pages.get(page_idx) {
                let title = state.resolve_opt_template(page.parms[0].as_ref());
                let body = state.resolve_opt_template(page.parms[1].as_ref());
                let run_lbl = state.resolve_opt_template(page.parms[2].as_ref());
                let readme_lbl = state.resolve_opt_template(page.parms[3].as_ref());
                let link_lbl = state.resolve_opt_template(page.parms[4].as_ref());
                let page_meta = state
                    .manifest
                    .mui2_meta
                    .as_ref()
                    .and_then(|m| m.pages.get(page_idx));
                let run_checked = page_meta.is_none_or(|m| m.finish_run_checked);
                let readme_checked = page_meta.is_some_and(|m| m.finish_readme_checked);
                let link_url = page_meta
                    .and_then(|m| m.finish_link_url.as_ref())
                    .map(|t| state.eval_string_template(t))
                    .filter(|s| !s.is_empty());

                set_dlg_item_text_w(hwnd_dlg, IDC_FINISH_TITLE, &title);
                set_dlg_item_text_w(hwnd_dlg, IDC_INTROTEXT, &body);
                apply_bold_title_font(state, hwnd_dlg, IDC_FINISH_TITLE);

                if is_mui2(state) {
                    let (bg, fg) = mui2_page_surface_colors(state);
                    let pal = active_theme_palette(state);
                    let dark = state.lock_core().dark_mode;
                    apply_ctl_color(state, hwnd_dlg, Some(fg), Some(bg));
                    apply_ctl_color(
                        state,
                        GetDlgItem(hwnd_dlg, IDC_FINISH_TITLE),
                        Some(fg),
                        Some(bg),
                    );
                    apply_ctl_color(
                        state,
                        GetDlgItem(hwnd_dlg, IDC_INTROTEXT),
                        Some(fg),
                        Some(bg),
                    );
                    let h_run = GetDlgItem(hwnd_dlg, IDC_FINISH_RUN);
                    apply_ctl_color(state, h_run, Some(fg), Some(bg));
                    let h_readme = GetDlgItem(hwnd_dlg, IDC_FINISH_README);
                    apply_ctl_color(state, h_readme, Some(fg), Some(bg));
                    if dark {
                        d2d::apply_control_theme(h_run, true);
                        d2d::apply_control_theme(h_readme, true);
                    }
                    let link_cr = if dark {
                        d2d::rgb_to_colorref(d2d::adjust_rgb(pal.accent_rgb, 60))
                    } else {
                        colorref_from_nsis_rgb(0x000080)
                    };
                    apply_ctl_color(
                        state,
                        GetDlgItem(hwnd_dlg, IDC_FINISH_LINK),
                        Some(link_cr),
                        Some(bg),
                    );
                    let h_img = GetDlgItem(hwnd_dlg, IDC_WELCOME_IMAGE);
                    if !h_img.is_null() {
                        let loaded_asset = state
                            .manifest
                            .mui2_meta
                            .as_ref()
                            .and_then(|m| m.welcome_image_asset)
                            .is_some_and(|aid| {
                                load_and_set_asset_image_fitted(state, h_img, aid, pal.bg_rgb)
                            });
                        let loaded = loaded_asset
                            || (state.is_uninstaller
                                && load_and_set_bitmap_fitted(state, h_img, "MUI_UNWELCOME"))
                            || load_and_set_bitmap_fitted(state, h_img, "MUI_WELCOME");
                        if loaded {
                            ShowWindow(h_img, SW_SHOW);
                        }
                    }
                }

                if !run_lbl.is_empty() {
                    let h = GetDlgItem(hwnd_dlg, IDC_FINISH_RUN);
                    set_window_text_w(h, &run_lbl);
                    ShowWindow(h, SW_SHOW);
                    SendMessageW(h, BM_SETCHECK, usize::from(run_checked), 0);
                    registered.push(NativeCustomControl {
                        id: String::from("finish_run"),
                        ctl_id: IDC_FINISH_RUN,
                        kind: CustomControlKind::Checkbox,
                        hwnd: h,
                        bind_global: None,
                        on_change_func: None,
                        on_click_func: None,
                        link_url: None,
                    });
                }
                if !readme_lbl.is_empty() {
                    let h = GetDlgItem(hwnd_dlg, IDC_FINISH_README);
                    // Match `Finish.nsh`: when Run checkbox is absent, Readme occupies the first checkbox slot (y=90u).
                    if run_lbl.is_empty() {
                        let h_run = GetDlgItem(hwnd_dlg, IDC_FINISH_RUN);
                        if !h_run.is_null() {
                            let mut r: RECT = zeroed();
                            GetWindowRect(h_run, &mut r);
                            let mut pt = POINT { x: r.left, y: r.top };
                            ScreenToClient(hwnd_dlg, &mut pt);
                            SetWindowPos(
                                h,
                                null_mut(),
                                pt.x,
                                pt.y,
                                0,
                                0,
                                SWP_NOACTIVATE | SWP_NOSIZE | SWP_NOZORDER,
                            );
                        }
                    }
                    set_window_text_w(h, &readme_lbl);
                    ShowWindow(h, SW_SHOW);
                    SendMessageW(h, BM_SETCHECK, usize::from(readme_checked), 0);
                    registered.push(NativeCustomControl {
                        id: String::from("finish_readme"),
                        ctl_id: IDC_FINISH_README,
                        kind: CustomControlKind::Checkbox,
                        hwnd: h,
                        bind_global: None,
                        on_change_func: None,
                        on_click_func: None,
                        link_url: None,
                    });
                }
                if !link_lbl.is_empty() {
                    let h = GetDlgItem(hwnd_dlg, IDC_FINISH_LINK);
                    set_window_text_w(h, &link_lbl);
                    ShowWindow(h, SW_SHOW);
                    registered.push(NativeCustomControl {
                        id: String::from("finish_link"),
                        ctl_id: IDC_FINISH_LINK,
                        kind: CustomControlKind::Link,
                        hwnd: h,
                        bind_global: None,
                        on_change_func: None,
                        on_click_func: None,
                        link_url: link_url.or(Some(link_lbl)),
                    });
                }
            }
            state.lock_core().custom_controls = registered;
        });
        return 0;
    }

    if u_msg == WM_COMMAND
        && loword(w_param) as i32 == IDC_FINISH_LINK
        && hiword(w_param) as u32 == STN_CLICKED
    {
        let _ = with_active_state(|state| {
            let url = state
                .lock_core()
                .custom_controls
                .iter()
                .find(|c| c.ctl_id == IDC_FINISH_LINK)
                .and_then(|c| c.link_url.clone())
                .unwrap_or_else(|| get_dlg_item_text_w(hwnd_dlg, IDC_FINISH_LINK));
            if is_allowed_link_url(&url) {
                let _ = my_shell_execute_ex(
                    hwnd_dlg,
                    SEE_MASK_FLAG_NO_UI | SEE_MASK_FLAG_DDEWAIT,
                    Some("open"),
                    &url,
                    None,
                    None,
                    SW_SHOWNORMAL,
                );
            }
        });
    }

    if u_msg == WM_NOTIFY_INIGO_MONTOYA {
        let _ = with_active_state(|state| {
            state.lock_core().custom_controls.clear();
            free_child_dialog_ctl_colors(state, hwnd_dlg);
        });
    }

    if let Some(res) = handle_dark_button_customdraw(hwnd_dlg, u_msg, l_param) {
        return res;
    }

    handle_static_bk_color(u_msg, w_param, l_param)
}

const NATIVE_CUSTOM_FIRST_ID: i32 = 2000;

unsafe fn layout_metrics_for_dialog(hwnd_ref: HWND) -> LayoutMetrics {
    let mut unit = RECT {
        left: 0,
        top: 0,
        right: 100,
        bottom: 100,
    };
    if !hwnd_ref.is_null() {
        MapDialogRect(hwnd_ref, &mut unit);
    }
    LayoutMetrics {
        px_per_100_dlu_x: unit.right.max(100),
        px_per_100_dlu_y: unit.bottom.max(100),
    }
}

fn collect_card_parent_bgs(
    node: &LayoutNode,
    styles: &[ControlStyleMeta],
    palette: &UiThemePalette,
    inherited_bg: Option<u32>,
    out: &mut [Option<u32>],
) {
    let mut next_bg = inherited_bg;
    if let Some(idx) = node.control_index {
        let i = idx as usize;
        if i < out.len() {
            out[i] = inherited_bg;
        }
        if node.kind == LayoutKind::Card {
            let card_bg = styles
                .get(i)
                .and_then(|s| s.bg_color)
                .unwrap_or(palette.surface_rgb);
            next_bg = Some(card_bg);
        }
    }
    for ch in &node.children {
        collect_card_parent_bgs(ch, styles, palette, next_bg, out);
    }
}

unsafe fn set_edit_placeholder(hwnd: HWND, text: &str) {
    if hwnd.is_null() {
        return;
    }
    let wide = to_wide(text);
    SendMessageW(hwnd, EM_SETCUEBANNER, 1, wide.as_ptr() as LPARAM);
}

unsafe fn ensure_tooltip_window(state: &StubState, hwnd_dlg: HWND) -> HWND {
    let existing = state.hwnd_tooltip();
    let owner = state.hwnd_tooltip_owner();
    if !existing.is_null() {
        if IsWindow(existing) != 0 && owner == hwnd_dlg {
            return existing;
        }
        state.set_hwnd_tooltip(null_mut());
        state.set_hwnd_tooltip_owner(null_mut());
        if IsWindow(existing) != 0 {
            DestroyWindow(existing);
        }
    }
    let cls = to_wide("tooltips_class32");
    let h = CreateWindowExW(
        0,
        cls.as_ptr(),
        null(),
        WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        0,
        0,
        0,
        0,
        hwnd_dlg,
        null_mut(),
        state.hinstance,
        null(),
    );
    if !h.is_null() {
        state.set_hwnd_tooltip(h);
        state.set_hwnd_tooltip_owner(hwnd_dlg);
    }
    h
}

unsafe fn attach_control_tooltip(state: &StubState, hwnd_dlg: HWND, target: HWND, text: &str) {
    if target.is_null() || text.is_empty() {
        return;
    }
    let tt = ensure_tooltip_window(state, hwnd_dlg);
    if tt.is_null() {
        return;
    }
    let mut wide = to_wide(text);
    let mut ti: ToolInfoW = zeroed();
    ti.cb_size = (size_of::<ToolInfoW>() - size_of::<*mut c_void>()) as u32;
    ti.u_flags = TTF_IDISHWND | TTF_SUBCLASS;
    ti.hwnd = hwnd_dlg;
    ti.u_id = target as usize;
    ti.lpsz_text = wide.as_mut_ptr();
    if SendMessageW(tt, TTM_ADDTOOLW, 0, &ti as *const ToolInfoW as LPARAM) == 0 {
        SendMessageW(tt, TTM_UPDATETIPTEXTW, 0, &ti as *const ToolInfoW as LPARAM);
    }
}

unsafe fn apply_native_custom_layout(state: &StubState, hwnd_dlg: HWND, page_idx: usize) {
    let layout_opt = state
        .manifest
        .mui2_meta
        .as_ref()
        .and_then(|m| m.pages.get(page_idx))
        .and_then(|pm| pm.layout.as_ref());
    let Some(tree) = layout_opt else {
        return;
    };
    let mut cr: RECT = zeroed();
    GetClientRect(hwnd_dlg, &mut cr);
    let cw = (cr.right - cr.left).max(1);
    let ch = (cr.bottom - cr.top).max(1);
    let hwnd_parent = state.hwnd_parent();
    let metrics = layout_metrics_for_dialog(if !hwnd_parent.is_null() {
        hwnd_parent
    } else {
        hwnd_dlg
    });
    let placed = solve_layout(tree, cw, ch, metrics);
    let ctrls = state.lock_core().custom_controls.clone();
    for p in &placed {
        if let Some(c) = ctrls.get(p.control_index as usize) {
            let is_picker = matches!(
                c.kind,
                CustomControlKind::DirPicker | CustomControlKind::FilePicker
            );
            let main_w = if is_picker {
                (p.rect.w - 64).max(40)
            } else {
                p.rect.w.max(1)
            };
            SetWindowPos(
                c.hwnd,
                null_mut(),
                p.rect.x,
                p.rect.y,
                main_w,
                p.rect.h.max(1),
                SWP_NOACTIVATE | SWP_NOZORDER,
            );
            InvalidateRect(c.hwnd, null(), 1);
            if is_picker {
                let h_btn = GetDlgItem(hwnd_dlg, c.ctl_id + 1);
                if !h_btn.is_null() {
                    SetWindowPos(
                        h_btn,
                        null_mut(),
                        p.rect.x + main_w + 4,
                        p.rect.y,
                        60,
                        p.rect.h.max(1),
                        SWP_NOACTIVATE | SWP_NOZORDER,
                    );
                    InvalidateRect(h_btn, null(), 1);
                }
            }
        }
    }
    // Keep Card surfaces behind their child controls in Z-order (outermost cards lowest).
    for c in ctrls.iter().rev() {
        if c.kind == CustomControlKind::Card && !c.hwnd.is_null() {
            SetWindowPos(
                c.hwnd,
                HWND_BOTTOM,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }
}

unsafe extern "system" fn native_custom_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            let page_idx = l_param as usize;
            let Some(page) = state.manifest.pages.get(page_idx) else {
                return;
            };
            d2d::ensure_d2d_class_registered(state.hinstance);
            state.lock_core().custom_page_idx = Some(page_idx);
            let dark = state.lock_core().dark_mode;
            let pal = active_theme_palette(state);
            let is_full = mui2_page_is_full_window(state, page_idx, PageKind::NativeCustom);
            let (page_bg_cr, page_fg_cr) = mui2_page_surface_colors(state);
            let page_bg_rgb = if dark {
                pal.bg_rgb
            } else if is_full {
                let (bg_cr, _, _) = mui2_colors(state);
                ((bg_cr & 0xFF) << 16) | (bg_cr & 0xFF00) | ((bg_cr >> 16) & 0xFF)
            } else {
                pal.bg_rgb
            };

            if dark {
                d2d::allow_dark_mode_for_window(hwnd_dlg, true);
            }
            if is_full || dark {
                apply_ctl_color(state, hwnd_dlg, Some(page_fg_cr), Some(page_bg_cr));
            }
            let hwnd_parent = state.hwnd_parent();
            let hfont = SendMessageW(hwnd_parent, WM_GETFONT, 0, 0);

            let page_meta = state
                .manifest
                .mui2_meta
                .as_ref()
                .and_then(|m| m.pages.get(page_idx));
            let styles: &[ControlStyleMeta] = page_meta
                .map(|pm| pm.control_styles.as_slice())
                .unwrap_or(&[]);

            let mut inherited_card_bg: Vec<Option<u32>> = vec![None; page.controls.len()];
            let mut solved_rects: Vec<Option<LayoutRect>> = vec![None; page.controls.len()];
            if let Some(tree) = page_meta.and_then(|pm| pm.layout.as_ref()) {
                collect_card_parent_bgs(tree, styles, &pal, None, &mut inherited_card_bg);
                let mut cr: RECT = zeroed();
                GetClientRect(hwnd_dlg, &mut cr);
                // If dialog not yet resized to host rect, fall back to host rect dimensions.
                let (cw, ch) = if (cr.right - cr.left) > 8 && (cr.bottom - cr.top) > 8 {
                    (cr.right - cr.left, cr.bottom - cr.top)
                } else if !hwnd_parent.is_null() {
                    let host_id = if is_full && !GetDlgItem(hwnd_parent, IDC_MUI_FULLRECT).is_null()
                    {
                        IDC_MUI_FULLRECT
                    } else {
                        IDC_CHILDRECT
                    };
                    let mut hr: RECT = zeroed();
                    GetWindowRect(GetDlgItem(hwnd_parent, host_id), &mut hr);
                    ((hr.right - hr.left).max(1), (hr.bottom - hr.top).max(1))
                } else {
                    (400, 260)
                };
                let metrics = layout_metrics_for_dialog(if !hwnd_parent.is_null() {
                    hwnd_parent
                } else {
                    hwnd_dlg
                });
                for p in solve_layout(tree, cw, ch, metrics) {
                    if let Some(slot) = solved_rects.get_mut(p.control_index as usize) {
                        *slot = Some(p.rect);
                    }
                }
            }

            let mut created = Vec::with_capacity(page.controls.len());

            for (idx, ctrl) in page.controls.iter().enumerate() {
                let ctl_id = NATIVE_CUSTOM_FIRST_ID + (idx as i32) * 2;
                let style_meta = styles.get(idx);
                let (x, y, w, h) = if let Some(sr) = solved_rects.get(idx).and_then(|r| *r) {
                    (sr.x, sr.y, sr.w.max(1), sr.h.max(1))
                } else {
                    let mut r = RECT {
                        left: ctrl.x as i32,
                        top: ctrl.y as i32,
                        right: (ctrl.x as i32) + (ctrl.width as i32),
                        bottom: (ctrl.y as i32) + (ctrl.height as i32),
                    };
                    if !hwnd_parent.is_null() {
                        MapDialogRect(hwnd_parent, &mut r);
                    }
                    (r.left, r.top, (r.right - r.left).max(1), (r.bottom - r.top).max(1))
                };

                // For checkboxes and radio buttons, `ctrl.text` is ALWAYS the display label while
                // `bind_global` stores checked state ("1"/"0") — never overwrite the label with "1".
                let is_toggle = matches!(
                    ctrl.kind,
                    CustomControlKind::Checkbox | CustomControlKind::RadioButton
                );
                let init_text = if !is_toggle {
                    if let Some(slot) = ctrl.bind_global {
                        let existing = state.get_var_str(slot as usize);
                        if existing.is_empty() {
                            state.eval_string_template(&ctrl.text)
                        } else {
                            existing
                        }
                    } else {
                        state.eval_string_template(&ctrl.text)
                    }
                } else {
                    state.eval_string_template(&ctrl.text)
                };

                let (cls, style, ex_style): (&str, u32, u32) = match ctrl.kind {
                    CustomControlKind::Label => (
                        "STATIC",
                        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_NOPREFIX,
                        0,
                    ),
                    CustomControlKind::Link => (
                        "STATIC",
                        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_NOTIFY,
                        0,
                    ),
                    CustomControlKind::HLine => (
                        "STATIC",
                        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_ETCHEDHORZ,
                        0,
                    ),
                    CustomControlKind::VLine => (
                        "STATIC",
                        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_ETCHEDVERT,
                        0,
                    ),
                    CustomControlKind::Bitmap => (
                        "STATIC",
                        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_BITMAP,
                        0,
                    ),
                    CustomControlKind::Icon => (
                        "STATIC",
                        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_ICON,
                        0,
                    ),
                    CustomControlKind::TextInput
                    | CustomControlKind::DirPicker
                    | CustomControlKind::FilePicker => (
                        "EDIT",
                        WS_CHILD
                            | WS_VISIBLE
                            | WS_TABSTOP
                            | WS_CLIPSIBLINGS
                            | ES_AUTOHSCROLL as u32,
                        WS_EX_CLIENTEDGE,
                    ),
                    CustomControlKind::PasswordInput => (
                        "EDIT",
                        WS_CHILD
                            | WS_VISIBLE
                            | WS_TABSTOP
                            | WS_CLIPSIBLINGS
                            | ES_AUTOHSCROLL as u32
                            | ES_PASSWORD as u32,
                        WS_EX_CLIENTEDGE,
                    ),
                    CustomControlKind::Checkbox => (
                        "BUTTON",
                        WS_CHILD
                            | WS_VISIBLE
                            | WS_TABSTOP
                            | WS_CLIPSIBLINGS
                            | BS_AUTOCHECKBOX as u32,
                        0,
                    ),
                    CustomControlKind::RadioButton => (
                        "BUTTON",
                        WS_CHILD
                            | WS_VISIBLE
                            | WS_TABSTOP
                            | WS_CLIPSIBLINGS
                            | BS_AUTORADIOBUTTON as u32,
                        0,
                    ),
                    CustomControlKind::GroupBox => (
                        "BUTTON",
                        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | BS_GROUPBOX as u32,
                        0,
                    ),
                    CustomControlKind::Button => (
                        "BUTTON",
                        WS_CHILD
                            | WS_VISIBLE
                            | WS_TABSTOP
                            | WS_CLIPSIBLINGS
                            | BS_PUSHBUTTON as u32,
                        0,
                    ),
                    CustomControlKind::ComboBox => (
                        "COMBOBOX",
                        WS_CHILD
                            | WS_VISIBLE
                            | WS_TABSTOP
                            | WS_VSCROLL
                            | WS_CLIPSIBLINGS
                            | CBS_DROPDOWNLIST as u32,
                        0,
                    ),
                    CustomControlKind::ListBox => (
                        "LISTBOX",
                        WS_CHILD
                            | WS_VISIBLE
                            | WS_TABSTOP
                            | WS_BORDER
                            | WS_VSCROLL
                            | WS_CLIPSIBLINGS
                            | LBS_NOTIFY as u32,
                        WS_EX_CLIENTEDGE,
                    ),
                    CustomControlKind::ProgressBar => {
                        let marquee_flag = if style_meta.is_some_and(|s| s.marquee) {
                            PBS_MARQUEE
                        } else {
                            0
                        };
                        (
                            "msctls_progress32",
                            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | marquee_flag,
                            0,
                        )
                    }
                    CustomControlKind::RichText => (
                        "RichEdit20W",
                        WS_CHILD
                            | WS_VISIBLE
                            | WS_TABSTOP
                            | WS_VSCROLL
                            | WS_CLIPSIBLINGS
                            | 0x0004
                            | 0x0800,
                        WS_EX_CLIENTEDGE,
                    ),
                    CustomControlKind::Card
                    | CustomControlKind::ModernProgress
                    | CustomControlKind::Image
                    | CustomControlKind::Canvas => (
                        RSIS_D2D_CLASS_NAME,
                        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                        0,
                    ),
                    CustomControlKind::AccentButton => (
                        RSIS_D2D_CLASS_NAME,
                        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_CLIPSIBLINGS,
                        0,
                    ),
                    CustomControlKind::Slider => (
                        "msctls_trackbar32",
                        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_CLIPSIBLINGS | TBS_AUTOTICKS,
                        0,
                    ),
                };

                let is_picker = matches!(
                    ctrl.kind,
                    CustomControlKind::DirPicker | CustomControlKind::FilePicker
                );
                let main_w = if is_picker { (w - 64).max(40) } else { w };
                // Avoid passing `1` (our initial-checked bit) into raw Win32 window style for checkboxes/radios.
                let extra_win_style = if matches!(
                    ctrl.kind,
                    CustomControlKind::Checkbox | CustomControlKind::RadioButton
                ) {
                    ctrl.flags & !1
                } else {
                    ctrl.flags
                };
                let display_text = if matches!(
                    ctrl.kind,
                    CustomControlKind::Bitmap
                        | CustomControlKind::Icon
                        | CustomControlKind::Card
                        | CustomControlKind::ModernProgress
                        | CustomControlKind::Image
                        | CustomControlKind::Canvas
                        | CustomControlKind::Slider
                ) {
                    None
                } else {
                    Some(init_text.as_str())
                };
                let hwnd = create_child_ctrl(
                    ex_style,
                    cls,
                    display_text,
                    style | extra_win_style,
                    x,
                    y,
                    main_w,
                    h,
                    hwnd_dlg,
                    ctl_id,
                    state.hinstance,
                    hfont,
                );

                let inside_card = inherited_card_bg.get(idx).copied().flatten().is_some();
                let parent_surface_rgb = inherited_card_bg
                    .get(idx)
                    .copied()
                    .flatten()
                    .unwrap_or(page_bg_rgb);

                // Configure Direct2D widget or standard Win32 control state.
                let mut link_url = None;
                match ctrl.kind {
                    CustomControlKind::Card => {
                        let bg_rgb = style_meta
                            .and_then(|s| s.bg_color)
                            .unwrap_or(pal.surface_rgb);
                        let border_rgb = style_meta
                            .and_then(|s| s.border_color)
                            .or(Some(pal.border_rgb));
                        let radius = style_meta
                            .map(|s| {
                                if s.border_radius > 0 {
                                    s.border_radius as f32
                                } else {
                                    8.0
                                }
                            })
                            .unwrap_or(8.0);
                        d2d::register_d2d_widget(
                            hwnd,
                            D2dWidgetMode::Card {
                                bg_rgb,
                                custom_bg: style_meta.and_then(|s| s.bg_color).is_some(),
                                gradient_to: style_meta.and_then(|s| s.gradient_to),
                                gradient_angle: style_meta.map_or(90, |s| s.gradient_angle),
                                border_rgb,
                                border_radius: radius,
                                parent_bg_rgb: parent_surface_rgb,
                                inside_card,
                            },
                        );
                    }
                    CustomControlKind::AccentButton => {
                        let bg_rgb = style_meta
                            .and_then(|s| s.bg_color)
                            .unwrap_or(pal.accent_rgb);
                        let text_rgb = style_meta.and_then(|s| s.color).unwrap_or(0xFF_FF_FF);
                        let radius = style_meta
                            .map(|s| {
                                if s.border_radius > 0 {
                                    s.border_radius as f32
                                } else {
                                    6.0
                                }
                            })
                            .unwrap_or(6.0);
                        let font_name = style_meta
                            .and_then(|s| s.font_name.clone())
                            .unwrap_or_else(|| String::from("Segoe UI"));
                        let font_size = style_meta
                            .map(|s| if s.font_size > 0 { s.font_size as f32 * 1.333 } else { 13.0 })
                            .unwrap_or(13.0);
                        let bold = style_meta.is_none_or(|s| s.bold || s.font_size == 0);
                        d2d::register_d2d_widget(
                            hwnd,
                            D2dWidgetMode::AccentButton {
                                label: init_text.clone(),
                                bg_rgb,
                                custom_bg: style_meta.and_then(|s| s.bg_color).is_some(),
                                gradient_to: style_meta.and_then(|s| s.gradient_to),
                                gradient_angle: style_meta.map_or(0, |s| s.gradient_angle),
                                text_rgb,
                                border_rgb: style_meta.and_then(|s| s.border_color),
                                border_radius: radius,
                                font_name,
                                font_size,
                                bold,
                                hovered: false,
                                pressed: false,
                                focused: false,
                                enabled: !style_meta.is_some_and(|s| s.initially_disabled),
                                parent_bg_rgb: parent_surface_rgb,
                                inside_card,
                            },
                        );
                    }
                    CustomControlKind::ModernProgress => {
                        let fill_rgb = style_meta
                            .and_then(|s| s.color)
                            .unwrap_or(pal.accent_rgb);
                        let track_rgb = style_meta.and_then(|s| s.bg_color).unwrap_or(if dark {
                            0x38_38_42
                        } else {
                            0xDD_DD_E4
                        });
                        let min_val = style_meta.map_or(0, |s| s.min_val);
                        let max_val = style_meta
                            .map(|s| if s.max_val > s.min_val { s.max_val } else { 100 })
                            .unwrap_or(100);
                        let value = style_meta.map_or(0, |s| s.value);
                        let marquee = style_meta.is_some_and(|s| s.marquee);
                        let radius = style_meta
                            .map(|s| if s.border_radius > 0 { s.border_radius as f32 } else { 4.0 })
                            .unwrap_or(4.0);
                        d2d::register_d2d_widget(
                            hwnd,
                            D2dWidgetMode::ModernProgress {
                                value,
                                min_val,
                                max_val,
                                marquee,
                                marquee_phase: 0.0,
                                fill_rgb,
                                custom_fill: style_meta.and_then(|s| s.color).is_some(),
                                track_rgb,
                                custom_track: style_meta.and_then(|s| s.bg_color).is_some(),
                                border_radius: radius,
                                parent_bg_rgb: parent_surface_rgb,
                                inside_card,
                            },
                        );
                    }
                    CustomControlKind::Image => {
                        let decoded = style_meta
                            .and_then(|s| s.image_asset)
                            .and_then(|aid| state.extract_asset_bytes(aid, 16 * 1024 * 1024))
                            .and_then(|bytes| d2d::decode_image_bytes_to_pbgra(&bytes))
                            .or_else(|| {
                                (!init_text.is_empty())
                                    .then(|| d2d::decode_image_file_to_pbgra(&init_text))
                                    .flatten()
                            });
                        d2d::register_d2d_widget(
                            hwnd,
                            D2dWidgetMode::Image {
                                decoded,
                                fit: style_meta.map_or(ImageFit::Contain, |s| s.image_fit),
                                border_radius: style_meta.map_or(0.0, |s| s.border_radius as f32),
                                parent_bg_rgb: parent_surface_rgb,
                                inside_card,
                            },
                        );
                    }
                    CustomControlKind::Canvas => {
                        let bg_rgb = style_meta
                            .and_then(|s| s.bg_color)
                            .unwrap_or(parent_surface_rgb);
                        d2d::register_d2d_widget(
                            hwnd,
                            D2dWidgetMode::Canvas {
                                bg_rgb,
                                custom_bg: style_meta.and_then(|s| s.bg_color).is_some(),
                                commands: Vec::new(),
                                image_bytes: 0,
                            },
                        );
                    }
                    CustomControlKind::Slider => {
                        let min_val = style_meta.map_or(0, |s| s.min_val);
                        let max_val = style_meta
                            .map(|s| if s.max_val > s.min_val { s.max_val } else { 100 })
                            .unwrap_or(100);
                        let init_val = if let Some(slot) = ctrl.bind_global {
                            let g = state.get_global(slot as usize);
                            match g {
                                crate::state::GlobalValue::Int(n) => n as i32,
                                _ => style_meta.map_or(min_val, |s| s.value),
                            }
                        } else {
                            style_meta.map_or(min_val, |s| s.value)
                        };
                        SendMessageW(hwnd, TBM_SETRANGEMIN, 0, min_val as LPARAM);
                        SendMessageW(hwnd, TBM_SETRANGEMAX, 1, max_val as LPARAM);
                        SendMessageW(hwnd, TBM_SETPOS, 1, init_val.clamp(min_val, max_val) as LPARAM);
                        if dark {
                            d2d::apply_control_theme(hwnd, true);
                            apply_ctl_color(
                                state,
                                hwnd,
                                Some(d2d::rgb_to_colorref(pal.text_rgb)),
                                Some(d2d::rgb_to_colorref(parent_surface_rgb)),
                            );
                        } else if inherited_card_bg.get(idx).copied().flatten().is_some() {
                            apply_ctl_color(
                                state,
                                hwnd,
                                None,
                                Some(d2d::rgb_to_colorref(parent_surface_rgb)),
                            );
                        }
                    }
                    CustomControlKind::ComboBox => {
                        SendMessageW(hwnd, CB_SETMINVISIBLE, 10, 0);
                        for (oi, opt) in ctrl.options.iter().enumerate() {
                            let s = state.eval_string_template(opt);
                            let ow = to_wide(&s);
                            SendMessageW(hwnd, CB_ADDSTRING, 0, ow.as_ptr() as LPARAM);
                            if str_eq_ignore_case(&s, &init_text) {
                                SendMessageW(hwnd, CB_SETCURSEL, oi, 0);
                            }
                        }
                        if dark {
                            d2d::apply_combobox_theme(hwnd, true);
                        }
                    }
                    CustomControlKind::ListBox => {
                        for opt in &ctrl.options {
                            let s = state.eval_string_template(opt);
                            let ow = to_wide(&s);
                            SendMessageW(hwnd, LB_ADDSTRING, 0, ow.as_ptr() as LPARAM);
                        }
                        if dark {
                            d2d::apply_control_theme(hwnd, true);
                            apply_ctl_color(
                                state,
                                hwnd,
                                Some(d2d::rgb_to_colorref(pal.text_rgb)),
                                Some(d2d::rgb_to_colorref(pal.input_bg_rgb)),
                            );
                        }
                    }
                    CustomControlKind::Checkbox | CustomControlKind::RadioButton => {
                        let initial_checked = if let Some(slot) = ctrl.bind_global {
                            match state.get_global(slot as usize) {
                                crate::state::GlobalValue::Null => (ctrl.flags & 1) != 0,
                                g => g.is_truthy(),
                            }
                        } else {
                            (ctrl.flags & 1) != 0
                        };
                        if initial_checked {
                            SendMessageW(hwnd, BM_SETCHECK, 1, 0);
                        }
                        if dark {
                            d2d::apply_control_theme(hwnd, true);
                        }
                        if is_full || dark || inherited_card_bg.get(idx).copied().flatten().is_some()
                        {
                            apply_ctl_color(
                                state,
                                hwnd,
                                Some(d2d::rgb_to_colorref(pal.text_rgb)),
                                Some(d2d::rgb_to_colorref(parent_surface_rgb)),
                            );
                        }
                    }
                    CustomControlKind::Link => {
                        link_url = ctrl
                            .options
                            .first()
                            .map(|o| state.eval_string_template(o))
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                is_allowed_link_url(&init_text).then(|| init_text.clone())
                            });
                        let link_cr = if dark {
                            d2d::rgb_to_colorref(d2d::adjust_rgb(pal.accent_rgb, 60))
                        } else {
                            colorref_from_nsis_rgb(0x000080)
                        };
                        apply_ctl_color(
                            state,
                            hwnd,
                            Some(link_cr),
                            if is_full || dark || inherited_card_bg.get(idx).copied().flatten().is_some()
                            {
                                Some(d2d::rgb_to_colorref(parent_surface_rgb))
                            } else {
                                None
                            },
                        );
                    }
                    CustomControlKind::Label | CustomControlKind::GroupBox => {
                        if dark {
                            if ctrl.kind == CustomControlKind::GroupBox {
                                d2d::strip_control_theme(hwnd);
                            } else {
                                d2d::apply_control_theme(hwnd, true);
                            }
                        }
                        if is_full || dark || inside_card {
                            apply_ctl_color(
                                state,
                                hwnd,
                                Some(d2d::rgb_to_colorref(pal.text_rgb)),
                                Some(d2d::rgb_to_colorref(parent_surface_rgb)),
                            );
                        }
                    }
                    CustomControlKind::TextInput
                    | CustomControlKind::PasswordInput
                    | CustomControlKind::DirPicker
                    | CustomControlKind::FilePicker => {
                        if dark {
                            d2d::apply_control_theme(hwnd, true);
                            apply_ctl_color(
                                state,
                                hwnd,
                                Some(d2d::rgb_to_colorref(pal.text_rgb)),
                                Some(d2d::rgb_to_colorref(pal.input_bg_rgb)),
                            );
                        }
                    }
                    CustomControlKind::Button => {
                        if dark {
                            d2d::apply_control_theme(hwnd, true);
                        }
                    }
                    CustomControlKind::ProgressBar => {
                        if let Some(sm) = style_meta {
                            let max_v = if sm.max_val > sm.min_val {
                                sm.max_val
                            } else {
                                100
                            };
                            SendMessageW(hwnd, PBM_SETRANGE32, sm.min_val as usize, max_v as LPARAM);
                            if sm.marquee {
                                SendMessageW(hwnd, PBM_SETMARQUEE, 1, 30);
                            } else if sm.value > 0 {
                                SendMessageW(hwnd, PBM_SETPOS, sm.value as usize, 0);
                            }
                        }
                    }
                    CustomControlKind::Bitmap => {
                        let loaded_asset = style_meta
                            .and_then(|s| s.image_asset)
                            .is_some_and(|aid| {
                                load_and_set_asset_image_fitted(state, hwnd, aid, parent_surface_rgb)
                            });
                        if !loaded_asset && !init_text.is_empty() {
                            let _ = load_and_set_bitmap_fitted(state, hwnd, &init_text);
                        }
                    }
                    CustomControlKind::Icon => {
                        let hicon = state.hicon();
                        if !hicon.is_null() {
                            SendMessageW(hwnd, STM_SETIMAGE, IMAGE_ICON as usize, hicon as LPARAM);
                        }
                    }
                    CustomControlKind::RichText if dark => {
                        SendMessageW(
                            hwnd,
                            EM_SETBKGNDCOLOR,
                            0,
                            d2d::rgb_to_colorref(pal.input_bg_rgb) as LPARAM,
                        );
                        apply_richedit_text_color(hwnd, Some(d2d::rgb_to_colorref(pal.text_rgb)));
                    }
                    _ => {}
                }

                // Apply declarative per-control styling (font, colors, placeholder, tooltip, visibility).
                if let Some(sm) = style_meta {
                    let is_d2d = matches!(
                        ctrl.kind,
                        CustomControlKind::Card
                            | CustomControlKind::AccentButton
                            | CustomControlKind::ModernProgress
                            | CustomControlKind::Image
                            | CustomControlKind::Canvas
                    );
                    if !is_d2d && (sm.font_name.is_some() || sm.font_size > 0 || sm.bold) {
                        let face = sm
                            .font_name
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Segoe UI");
                        let pt = if sm.font_size > 0 {
                            sm.font_size as i32
                        } else {
                            9
                        };
                        let weight = if sm.bold { 700 } else { 400 };
                        let _ = set_control_dpi_font(state, hwnd, face, pt, weight);
                    }
                    if !is_d2d && (sm.color.is_some() || sm.bg_color.is_some() || sm.bg_transparent)
                    {
                        let fg_opt = sm
                            .color
                            .map(d2d::rgb_to_colorref)
                            .or_else(|| dark.then(|| d2d::rgb_to_colorref(pal.text_rgb)));
                        let bg_opt = if sm.bg_transparent {
                            None
                        } else {
                            sm.bg_color.map(d2d::rgb_to_colorref).or_else(|| {
                                Some(d2d::rgb_to_colorref(if matches!(
                                    ctrl.kind,
                                    CustomControlKind::TextInput
                                        | CustomControlKind::PasswordInput
                                        | CustomControlKind::DirPicker
                                        | CustomControlKind::FilePicker
                                ) && dark
                                {
                                    pal.input_bg_rgb
                                } else {
                                    parent_surface_rgb
                                }))
                            })
                        };
                        apply_ctl_color(state, hwnd, fg_opt, bg_opt);
                    }
                    if let Some(ref ph) = sm.placeholder {
                        let ph_str = state.eval_string_template(ph);
                        if !ph_str.is_empty() {
                            set_edit_placeholder(hwnd, &ph_str);
                        }
                    }
                    if let Some(ref tip) = sm.tooltip {
                        let tip_str = state.eval_string_template(tip);
                        if !tip_str.is_empty() {
                            attach_control_tooltip(state, hwnd_dlg, hwnd, &tip_str);
                        }
                    }
                    if sm.initially_disabled {
                        EnableWindow(hwnd, 0);
                    }
                    if sm.initially_hidden {
                        ShowWindow(hwnd, SW_HIDE);
                    }
                }

                if is_picker {
                    let h_btn = create_child_ctrl(
                        0,
                        "BUTTON",
                        Some("..."),
                        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_CLIPSIBLINGS | BS_PUSHBUTTON as u32,
                        x + main_w + 4,
                        y,
                        60,
                        h,
                        hwnd_dlg,
                        ctl_id + 1,
                        state.hinstance,
                        hfont,
                    );
                    if dark && !h_btn.is_null() {
                        d2d::apply_control_theme(h_btn, true);
                    }
                }

                created.push(NativeCustomControl {
                    id: ctrl.id.clone(),
                    ctl_id,
                    kind: ctrl.kind,
                    hwnd,
                    bind_global: ctrl.bind_global,
                    on_change_func: ctrl.on_change_func,
                    on_click_func: ctrl.on_click_func,
                    link_url,
                });
            }

            // Place Card controls at the bottom of Z-order so nested controls paint and click on top.
            for c in created.iter().rev() {
                if c.kind == CustomControlKind::Card && !c.hwnd.is_null() {
                    SetWindowPos(
                        c.hwnd,
                        HWND_BOTTOM,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                    );
                }
            }

            state.lock_core().custom_controls = created;
        });
        return 0;
    }

    if u_msg == WM_SIZE {
        let _ = with_active_state(|state| {
            let page_idx = state.lock_core().custom_page_idx;
            if let Some(page_idx) = page_idx {
                apply_native_custom_layout(state, hwnd_dlg, page_idx);
            }
        });
        return 0;
    }

    if u_msg == WM_HSCROLL && l_param != 0 {
        let slider_hwnd = l_param as HWND;
        let _ = with_active_state(|state| {
            let match_ctrl = state
                .lock_core()
                .custom_controls
                .iter()
                .find(|c| c.hwnd == slider_hwnd && c.kind == CustomControlKind::Slider)
                .cloned();
            if let Some(ctrl) = match_ctrl {
                sync_custom_control_to_global(state, &ctrl);
                if let Some(fid) = ctrl.on_change_func {
                    let _ = execute_function_status(state, fid, null_mut());
                }
            }
        });
        return 0;
    }

    if u_msg == WM_COMMAND {
        let ctl_id = loword(w_param) as i32;
        let code = hiword(w_param) as u32;
        let _ = with_active_state(|state| {
            let match_ctrl = {
                let core = state.lock_core();
                core.custom_controls
                    .iter()
                    .find(|c| {
                        c.ctl_id == ctl_id
                            || (matches!(
                                c.kind,
                                CustomControlKind::DirPicker | CustomControlKind::FilePicker
                            ) && c.ctl_id + 1 == ctl_id)
                    })
                    .cloned()
            };
            let Some(ctrl) = match_ctrl else {
                return;
            };
            // Browse button on DirPicker/FilePicker
            if ctl_id == ctrl.ctl_id + 1 && code == BN_CLICKED {
                let current = get_window_text_unbounded(ctrl.hwnd);
                let picked = match ctrl.kind {
                    CustomControlKind::DirPicker => {
                        crate::nsdialogs::select_folder_dialog(hwnd_dlg, "", &current)
                    }
                    CustomControlKind::FilePicker => crate::nsdialogs::select_file_dialog(
                        hwnd_dlg,
                        "open",
                        &current,
                        "All Files (*.*)|*.*",
                    ),
                    _ => String::new(),
                };
                if !picked.is_empty() {
                    set_window_text_w(ctrl.hwnd, &picked);
                    sync_custom_control_to_global(state, &ctrl);
                    if let Some(fid) = ctrl.on_change_func {
                        let _ = execute_function_status(state, fid, null_mut());
                    }
                }
                return;
            }

            sync_custom_control_to_global(state, &ctrl);

            let is_click = code == BN_CLICKED || code == STN_CLICKED;
            let is_change = code == EN_CHANGE || code == CBN_SELCHANGE || code == LBN_SELCHANGE;
            if is_click {
                if ctrl.kind == CustomControlKind::Link {
                    if let Some(ref url) = ctrl.link_url {
                        if is_allowed_link_url(url) {
                            let _ = my_shell_execute_ex(
                                hwnd_dlg,
                                SEE_MASK_FLAG_NO_UI | SEE_MASK_FLAG_DDEWAIT,
                                Some("open"),
                                url,
                                None,
                                None,
                                SW_SHOWNORMAL,
                            );
                        }
                    }
                }
                if let Some(fid) = ctrl.on_click_func {
                    let _ = execute_function_status(state, fid, null_mut());
                }
            }
            if is_change || (is_click && matches!(ctrl.kind, CustomControlKind::Checkbox | CustomControlKind::RadioButton)) {
                if let Some(fid) = ctrl.on_change_func {
                    let _ = execute_function_status(state, fid, null_mut());
                }
            }
        });
    }

    if u_msg == WM_NOTIFY_INIGO_MONTOYA {
        let _ = with_active_state(|state| {
            let ctrls = state.lock_core().custom_controls.clone();
            for ctrl in &ctrls {
                sync_custom_control_to_global(state, ctrl);
            }
            {
                let mut core = state.lock_core();
                core.custom_controls.clear();
                core.custom_page_idx = None;
            }
            let tt = state.hwnd_tooltip();
            if !tt.is_null() {
                state.set_hwnd_tooltip(null_mut());
                state.set_hwnd_tooltip_owner(null_mut());
                if IsWindow(tt) != 0 {
                    DestroyWindow(tt);
                }
            }
            free_child_dialog_ctl_colors(state, hwnd_dlg);
        });
    }

    if let Some(res) = handle_dark_button_customdraw(hwnd_dlg, u_msg, l_param) {
        return res;
    }

    handle_static_bk_color(u_msg, w_param, l_param)
}

fn read_custom_control_value(ctrl: &NativeCustomControl) -> Value {
    if ctrl.hwnd.is_null() {
        return Value::Null;
    }
    unsafe {
        match ctrl.kind {
            CustomControlKind::Checkbox | CustomControlKind::RadioButton => {
                Value::Bool(SendMessageW(ctrl.hwnd, BM_GETCHECK, 0, 0) != 0)
            }
            CustomControlKind::Slider => {
                Value::Int(SendMessageW(ctrl.hwnd, TBM_GETPOS, 0, 0) as i64)
            }
            CustomControlKind::ComboBox => {
                let sel = SendMessageW(ctrl.hwnd, CB_GETCURSEL, 0, 0);
                Value::Str(if sel == CB_ERR as isize {
                    String::new()
                } else {
                    read_list_item_text(ctrl.hwnd, CB_GETLBTEXTLEN, CB_GETLBTEXT, sel as usize)
                })
            }
            CustomControlKind::ListBox => {
                let sel = SendMessageW(ctrl.hwnd, LB_GETCURSEL, 0, 0);
                Value::Str(if sel < 0 {
                    String::new()
                } else {
                    read_list_item_text(ctrl.hwnd, LB_GETTEXTLEN, LB_GETTEXT, sel as usize)
                })
            }
            _ => Value::Str(get_window_text_unbounded(ctrl.hwnd)),
        }
    }
}

fn sync_custom_control_to_global(state: &StubState, ctrl: &NativeCustomControl) {
    if let Some(slot) = ctrl.bind_global {
        let v = read_custom_control_value(ctrl);
        state.set_global(slot as usize, v.to_global());
    }
}

/// Reads the live value of a declarative `NativeCustom` page control by ID (`HostOp::UiGetControl`).
pub fn native_custom_get_control(state: &StubState, id: &str) -> Value {
    let ctrl = state
        .lock_core()
        .custom_controls
        .iter()
        .find(|c| c.id == id)
        .cloned();
    match ctrl {
        Some(c) => read_custom_control_value(&c),
        None => Value::Null,
    }
}

/// Sets the live value of a declarative `NativeCustom` page control by ID (`HostOp::UiSetControl`).
pub fn native_custom_set_control(state: &StubState, id: &str, val: Option<&Value>) {
    let Some(val) = val else {
        return;
    };
    let ctrl = state
        .lock_core()
        .custom_controls
        .iter()
        .find(|c| c.id == id)
        .cloned();
    let Some(c) = ctrl else {
        return;
    };
    if c.hwnd.is_null() {
        return;
    }
    unsafe {
        match c.kind {
            CustomControlKind::Checkbox | CustomControlKind::RadioButton => {
                SendMessageW(c.hwnd, BM_SETCHECK, usize::from(val.is_truthy()), 0);
            }
            CustomControlKind::ProgressBar => {
                SendMessageW(c.hwnd, PBM_SETPOS, val.to_i64().max(0) as usize, 0);
            }
            CustomControlKind::ModernProgress => {
                d2d::set_modern_progress(c.hwnd, val.to_i64() as i32, None);
            }
            CustomControlKind::Slider => {
                SendMessageW(c.hwnd, TBM_SETPOS, 1, val.to_i64() as LPARAM);
            }
            _ => {
                set_window_text_w(c.hwnd, &val.to_string_val());
            }
        }
    }
    if let Some(slot) = c.bind_global {
        state.set_global(slot as usize, val.to_global());
    }
}

pub(crate) fn resolve_target_control_hwnd(state: &StubState, target: &Value) -> HWND {
    let candidate = match target {
        Value::Int(h) => *h as isize as HWND,
        other => {
            let id_str = other.to_string_val();
            if let Some(c) = state
                .lock_core()
                .custom_controls
                .iter()
                .find(|c| c.id == id_str)
                .cloned()
            {
                c.hwnd
            } else {
                crate::tchar::strtoiptr(&id_str) as HWND
            }
        }
    };
    if candidate.is_null() {
        return null_mut();
    }
    let known_custom = state
        .lock_core()
        .custom_controls
        .iter()
        .any(|c| c.hwnd == candidate);
    let known_nsd = {
        let nsd = state.nsdialogs.lock();
        nsd.hwnd_dlg == candidate || nsd.controls.get(candidate as usize).is_some()
    };
    let parent = state.hwnd_parent();
    let is_child_of_parent =
        !parent.is_null() && unsafe { IsChild(parent, candidate) != 0 };
    if (known_custom || known_nsd || is_child_of_parent) && unsafe { IsWindow(candidate) != 0 } {
        candidate
    } else {
        null_mut()
    }
}

/// Dispatches `HostOp::UiControlState(target, action, arg1, arg2, arg3)` for BOTH declarative
/// `NativeCustom` control IDs and imperative `nsDialogs` HWNDs.
pub fn ui_control_state_op(state: &StubState, args: &[Value]) -> Value {
    if !state.is_gui_thread() {
        return Value::Null;
    }
    let Some(target) = args.first() else {
        return Value::Null;
    };
    let hwnd = resolve_target_control_hwnd(state, target);
    if hwnd.is_null() {
        return Value::Null;
    }
    let action = args.get(1).map_or(0, Value::to_i64);
    unsafe {
        match action {
            // 0 = setEnabled(bool)
            0 => {
                let en = args.get(2).is_some_and(Value::is_truthy);
                EnableWindow(hwnd, i32::from(en));
                Value::Null
            }
            // 1 = setVisible(bool)
            1 => {
                let vis = args.get(2).is_some_and(Value::is_truthy);
                ShowWindow(hwnd, if vis { SW_SHOW } else { SW_HIDE });
                Value::Null
            }
            // 2 = getState() -> bool (BM_GETCHECK)
            2 => Value::Bool(SendMessageW(hwnd, BM_GETCHECK, 0, 0) != 0),
            // 3 = setState(bool) (BM_SETCHECK)
            3 => {
                let checked = args.get(2).is_some_and(Value::is_truthy);
                SendMessageW(hwnd, BM_SETCHECK, usize::from(checked), 0);
                Value::Null
            }
            // 4 = setColors(fg_rgb_or_neg1, bg_rgb_or_neg1_transparent)
            4 => {
                let fg_raw = args.get(2).map_or(-1, Value::to_i64);
                let bg_raw = args.get(3).map_or(-1, Value::to_i64);
                let fg_opt = (fg_raw >= 0).then(|| colorref_from_nsis_rgb(fg_raw as u32));
                let bg_opt = (bg_raw >= 0).then(|| colorref_from_nsis_rgb(bg_raw as u32));
                apply_ctl_color(state, hwnd, fg_opt, bg_opt);
                Value::Null
            }
            // 5 = setFont(face, size_pt, weight)
            5 => {
                let face = args
                    .get(2)
                    .map(Value::to_string_val)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| String::from("MS Shell Dlg"));
                let pt = args.get(3).map_or(8, Value::to_i64).clamp(4, 72) as i32;
                let weight = args.get(4).map_or(400, Value::to_i64).clamp(100, 900) as i32;
                let _ = set_control_dpi_font(state, hwnd, &face, pt, weight);
                Value::Null
            }
            // 6 = addItem(text) (ComboBox or ListBox)
            6 => {
                let txt = args.get(2).map(Value::to_string_val).unwrap_or_default();
                let w = to_wide(&txt);
                let mut cls_buf = [0u16; 64];
                let n = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32).max(0) as usize;
                let cls = String::from_utf16_lossy(&cls_buf[..n]);
                if cls.eq_ignore_ascii_case("ComboBox") {
                    SendMessageW(hwnd, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                } else if cls.eq_ignore_ascii_case("ListBox") {
                    SendMessageW(hwnd, LB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                }
                Value::Null
            }
            // 7 = getSelection() -> string (ComboBox or ListBox)
            7 => {
                let mut cls_buf = [0u16; 64];
                let n = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32).max(0) as usize;
                let cls = String::from_utf16_lossy(&cls_buf[..n]);
                if cls.eq_ignore_ascii_case("ComboBox") {
                    let sel = SendMessageW(hwnd, CB_GETCURSEL, 0, 0);
                    if sel == CB_ERR as isize {
                        Value::Str(String::new())
                    } else {
                        Value::Str(read_list_item_text(
                            hwnd,
                            CB_GETLBTEXTLEN,
                            CB_GETLBTEXT,
                            sel as usize,
                        ))
                    }
                } else if cls.eq_ignore_ascii_case("ListBox") {
                    let sel = SendMessageW(hwnd, LB_GETCURSEL, 0, 0);
                    if sel < 0 {
                        Value::Str(String::new())
                    } else {
                        Value::Str(read_list_item_text(
                            hwnd,
                            LB_GETTEXTLEN,
                            LB_GETTEXT,
                            sel as usize,
                        ))
                    }
                } else {
                    Value::Str(String::new())
                }
            }
            // 8 = setImage(resource_or_path)
            8 => {
                let src = args.get(2).map(Value::to_string_val).unwrap_or_default();
                let mut cls_buf = [0u16; 64];
                let n = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32).max(0) as usize;
                let cls = String::from_utf16_lossy(&cls_buf[..n]);
                if cls.eq_ignore_ascii_case(RSIS_D2D_CLASS_NAME) {
                    if let Some(img) = d2d::decode_image_file_to_pbgra(&src) {
                        return Value::Bool(d2d::set_widget_image(hwnd, img));
                    }
                    return Value::Bool(false);
                }
                Value::Bool(load_and_set_bitmap_fitted(state, hwnd, &src))
            }
            // 9 = getText() -> string
            9 => Value::Str(get_window_text_unbounded(hwnd)),
            // 10 = setText(text)
            10 => {
                let txt = args.get(2).map(Value::to_string_val).unwrap_or_default();
                set_window_text_w(hwnd, &txt);
                Value::Null
            }
            // 11 = setBounds(x, y, w, h, raw_px_opt)
            11 => {
                let raw_x = args.get(2).map_or(0, Value::to_i64) as i32;
                let raw_y = args.get(3).map_or(0, Value::to_i64) as i32;
                let raw_w = args.get(4).map_or(0, Value::to_i64) as i32;
                let raw_h = args.get(5).map_or(0, Value::to_i64) as i32;
                let raw_px = args.get(6).is_some_and(Value::is_truthy);
                let (x, y, w, h) = if raw_px {
                    (raw_x, raw_y, raw_w.max(1), raw_h.max(1))
                } else {
                    let mut r = RECT {
                        left: raw_x,
                        top: raw_y,
                        right: raw_x.saturating_add(raw_w),
                        bottom: raw_y.saturating_add(raw_h),
                    };
                    let parent = state.hwnd_parent();
                    if !parent.is_null() {
                        MapDialogRect(parent, &mut r);
                    }
                    (
                        r.left,
                        r.top,
                        r.right.saturating_sub(r.left).max(1),
                        r.bottom.saturating_sub(r.top).max(1),
                    )
                };
                SetWindowPos(
                    hwnd,
                    null_mut(),
                    x,
                    y,
                    w,
                    h,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                Value::Null
            }
            // 12 = setPlaceholder(text)
            12 => {
                let txt = args.get(2).map(Value::to_string_val).unwrap_or_default();
                set_edit_placeholder(hwnd, &txt);
                Value::Null
            }
            // 13 = setProgress(value, max_opt)
            13 => {
                let val = args.get(2).map_or(0, Value::to_i64) as i32;
                let max_opt = args.get(3).map(Value::to_i64).filter(|&v| v > 0).map(|v| v as i32);
                if !d2d::set_modern_progress(hwnd, val, max_opt) {
                    let mut cls_buf = [0u16; 64];
                    let n =
                        GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32).max(0) as usize;
                    let cls = String::from_utf16_lossy(&cls_buf[..n]);
                    if cls.eq_ignore_ascii_case("msctls_trackbar32") {
                        if let Some(m) = max_opt {
                            SendMessageW(hwnd, TBM_SETRANGEMAX, 1, m as LPARAM);
                        }
                        SendMessageW(hwnd, TBM_SETPOS, 1, val as LPARAM);
                    } else if cls.eq_ignore_ascii_case("msctls_progress32") {
                        if let Some(m) = max_opt {
                            SendMessageW(hwnd, PBM_SETRANGE32, 0, m as LPARAM);
                        }
                        SendMessageW(hwnd, PBM_SETPOS, val.max(0) as usize, 0);
                    }
                }
                Value::Null
            }
            // 14 = setMarquee(on, speed_ms_opt)
            14 => {
                let on = args.get(2).is_some_and(Value::is_truthy);
                let speed = args.get(3).map_or(30, Value::to_i64).clamp(16, 200) as u32;
                if !d2d::set_modern_progress_marquee(hwnd, on, speed) {
                    let mut cls_buf = [0u16; 64];
                    let n =
                        GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32).max(0) as usize;
                    let cls = String::from_utf16_lossy(&cls_buf[..n]);
                    if cls.eq_ignore_ascii_case("msctls_progress32") {
                        let st = get_window_long_ptr(hwnd, GWL_STYLE) as u32;
                        let new_st = if on { st | PBS_MARQUEE } else { st & !PBS_MARQUEE };
                        set_window_long_ptr(hwnd, GWL_STYLE, new_st as isize);
                        SendMessageW(hwnd, PBM_SETMARQUEE, usize::from(on), speed as LPARAM);
                    }
                }
                Value::Null
            }
            // 15 = setTooltip(text)
            15 => {
                let txt = args.get(2).map(Value::to_string_val).unwrap_or_default();
                let dlg = GetParent(hwnd);
                if !dlg.is_null() {
                    attach_control_tooltip(state, dlg, hwnd, &txt);
                }
                Value::Null
            }
            _ => Value::Null,
        }
    }
}

pub(crate) fn val_to_f32(v: Option<&Value>, default: f32) -> f32 {
    let f = match v {
        Some(Value::Int(i)) => *i as f32,
        Some(Value::Str(s)) => s.trim().parse::<f32>().unwrap_or(default),
        Some(Value::Bool(b)) => if *b { 1.0 } else { 0.0 },
        _ => default,
    };
    if f.is_finite() { f } else { default }
}

/// Dispatches `HostOp::UiCanvas(target, op, ...)` for retained Direct2D/DirectWrite drawing.
pub fn ui_canvas_op(state: &StubState, args: &[Value]) -> Value {
    if !state.is_gui_thread() {
        return Value::Bool(false);
    }
    let Some(target) = args.first() else {
        return Value::Bool(false);
    };
    let hwnd = resolve_target_control_hwnd(state, target);
    if hwnd.is_null() {
        return Value::Bool(false);
    }
    let subop = args.get(1).map_or(0, Value::to_i64);
    match subop {
        // 0 = clear(color, alpha_opt)
        0 => {
            let color = args.get(2).map_or(0x0000_0000, Value::to_i64) as u32;
            let alpha = val_to_f32(args.get(3), 1.0).clamp(0.0, 1.0);
            Value::Bool(d2d::push_canvas_cmd(hwnd, D2dCmd::Clear { color, alpha }, true))
        }
        // 1 = fillRect(x, y, w, h, color, radius_opt, alpha_opt)
        1 => {
            let x = val_to_f32(args.get(2), 0.0);
            let y = val_to_f32(args.get(3), 0.0);
            let w = val_to_f32(args.get(4), 0.0);
            let h = val_to_f32(args.get(5), 0.0);
            let color = args.get(6).map_or(0x00FF_FFFF, Value::to_i64) as u32;
            let radius = val_to_f32(args.get(7), 0.0);
            let alpha = val_to_f32(args.get(8), 1.0).clamp(0.0, 1.0);
            Value::Bool(d2d::push_canvas_cmd(
                hwnd,
                D2dCmd::FillRect {
                    x,
                    y,
                    w,
                    h,
                    radius,
                    color,
                    alpha,
                },
                false,
            ))
        }
        // 2 = strokeRect(x, y, w, h, color, stroke_w_opt, radius_opt, alpha_opt)
        2 => {
            let x = val_to_f32(args.get(2), 0.0);
            let y = val_to_f32(args.get(3), 0.0);
            let w = val_to_f32(args.get(4), 0.0);
            let h = val_to_f32(args.get(5), 0.0);
            let color = args.get(6).map_or(0x00FF_FFFF, Value::to_i64) as u32;
            let stroke_width = val_to_f32(args.get(7), 1.0).max(0.5);
            let radius = val_to_f32(args.get(8), 0.0);
            let alpha = val_to_f32(args.get(9), 1.0).clamp(0.0, 1.0);
            Value::Bool(d2d::push_canvas_cmd(
                hwnd,
                D2dCmd::StrokeRect {
                    x,
                    y,
                    w,
                    h,
                    radius,
                    color,
                    stroke_width,
                    alpha,
                },
                false,
            ))
        }
        // 3 = fillGradient(x, y, w, h, from_color, to_color, angle_opt, radius_opt)
        3 => {
            let x = val_to_f32(args.get(2), 0.0);
            let y = val_to_f32(args.get(3), 0.0);
            let w = val_to_f32(args.get(4), 0.0);
            let h = val_to_f32(args.get(5), 0.0);
            let from_color = args.get(6).map_or(0x0000_78D4, Value::to_i64) as u32;
            let to_color = args.get(7).map_or(0x0063_66F1, Value::to_i64) as u32;
            let angle_deg = val_to_f32(args.get(8), 0.0);
            let radius = val_to_f32(args.get(9), 0.0);
            Value::Bool(d2d::push_canvas_cmd(
                hwnd,
                D2dCmd::FillGradient {
                    x,
                    y,
                    w,
                    h,
                    radius,
                    from_color,
                    to_color,
                    angle_deg,
                },
                false,
            ))
        }
        // 4 = fillCircle(cx, cy, r, color, alpha_opt)
        4 => {
            let cx = val_to_f32(args.get(2), 0.0);
            let cy = val_to_f32(args.get(3), 0.0);
            let r = val_to_f32(args.get(4), 0.0);
            let color = args.get(5).map_or(0x00FF_FFFF, Value::to_i64) as u32;
            let alpha = val_to_f32(args.get(6), 1.0).clamp(0.0, 1.0);
            Value::Bool(d2d::push_canvas_cmd(
                hwnd,
                D2dCmd::FillCircle {
                    cx,
                    cy,
                    r,
                    color,
                    alpha,
                },
                false,
            ))
        }
        // 5 = strokeCircle(cx, cy, r, color, stroke_w_opt, alpha_opt)
        5 => {
            let cx = val_to_f32(args.get(2), 0.0);
            let cy = val_to_f32(args.get(3), 0.0);
            let r = val_to_f32(args.get(4), 0.0);
            let color = args.get(5).map_or(0x00FF_FFFF, Value::to_i64) as u32;
            let stroke_width = val_to_f32(args.get(6), 1.0).max(0.5);
            let alpha = val_to_f32(args.get(7), 1.0).clamp(0.0, 1.0);
            Value::Bool(d2d::push_canvas_cmd(
                hwnd,
                D2dCmd::StrokeCircle {
                    cx,
                    cy,
                    r,
                    color,
                    stroke_width,
                    alpha,
                },
                false,
            ))
        }
        // 6 = drawLine(x1, y1, x2, y2, color, stroke_w_opt, alpha_opt)
        6 => {
            let x1 = val_to_f32(args.get(2), 0.0);
            let y1 = val_to_f32(args.get(3), 0.0);
            let x2 = val_to_f32(args.get(4), 0.0);
            let y2 = val_to_f32(args.get(5), 0.0);
            let color = args.get(6).map_or(0x00FF_FFFF, Value::to_i64) as u32;
            let stroke_width = val_to_f32(args.get(7), 1.0).max(0.5);
            let alpha = val_to_f32(args.get(8), 1.0).clamp(0.0, 1.0);
            Value::Bool(d2d::push_canvas_cmd(
                hwnd,
                D2dCmd::DrawLine {
                    x1,
                    y1,
                    x2,
                    y2,
                    color,
                    stroke_width,
                    alpha,
                },
                false,
            ))
        }
        // 7 = drawText(text, x, y, w, h, color, font_size_opt, bold_opt, font_name_opt, align_opt)
        7 => {
            let text = args.get(2).map(Value::to_string_val).unwrap_or_default();
            let x = val_to_f32(args.get(3), 0.0);
            let y = val_to_f32(args.get(4), 0.0);
            let w = val_to_f32(args.get(5), 400.0).max(1.0);
            let h = val_to_f32(args.get(6), 40.0).max(1.0);
            let color = args.get(7).map_or(0x00FF_FFFF, Value::to_i64) as u32;
            let font_size = val_to_f32(args.get(8), 14.0).max(8.0);
            let bold = args.get(9).is_some_and(Value::is_truthy);
            let font_name = args
                .get(10)
                .map(Value::to_string_val)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| String::from("Segoe UI"));
            let align = match args
                .get(11)
                .map(Value::to_string_val)
                .unwrap_or_default()
                .as_str()
            {
                "center" | "1" => 1,
                "right" | "end" | "2" => 2,
                _ => 0,
            };
            Value::Bool(d2d::push_canvas_cmd(
                hwnd,
                D2dCmd::DrawText {
                    text,
                    x,
                    y,
                    w,
                    h,
                    color,
                    font_name,
                    font_size,
                    bold,
                    align,
                },
                false,
            ))
        }
        // 8 = drawImage(path_or_asset_id, x, y, w, h, opacity_opt)
        8 => {
            let img_opt = match args.get(2) {
                Some(Value::Int(aid)) => u32::try_from(*aid)
                    .ok()
                    .and_then(|id| state.extract_asset_bytes(id, 16 * 1024 * 1024))
                    .and_then(|b| d2d::decode_image_bytes_to_pbgra(&b)),
                Some(v) => {
                    let s = v.to_string_val();
                    d2d::decode_image_file_to_pbgra(&s)
                }
                None => None,
            };
            let Some(image) = img_opt else {
                return Value::Bool(false);
            };
            let x = val_to_f32(args.get(3), 0.0);
            let y = val_to_f32(args.get(4), 0.0);
            let w = val_to_f32(args.get(5), image.width as f32).max(1.0);
            let h = val_to_f32(args.get(6), image.height as f32).max(1.0);
            let opacity = val_to_f32(args.get(7), 1.0).clamp(0.0, 1.0);
            Value::Bool(d2d::push_canvas_cmd(
                hwnd,
                D2dCmd::DrawImage {
                    image,
                    x,
                    y,
                    w,
                    h,
                    opacity,
                },
                false,
            ))
        }
        // 9 = flush()
        9 => {
            d2d::flush_canvas(hwnd);
            Value::Bool(true)
        }
        _ => Value::Bool(false),
    }
}

/// Re-applies theme colors and UxTheme styles across all controls on an active `NativeCustom`
/// page after a live `ctx.ui.setTheme(...)` switch, preserving card surface inheritance and
/// explicit per-control style overrides.
unsafe fn reapply_native_custom_theme(state: &StubState, hwnd_dlg: HWND, page_idx: usize) {
    let Some(page) = state.manifest.pages.get(page_idx) else {
        return;
    };
    let dark = state.lock_core().dark_mode;
    let pal = active_theme_palette(state);
    let is_full = mui2_page_is_full_window(state, page_idx, PageKind::NativeCustom);
    let (page_bg_cr, page_fg_cr) = mui2_page_surface_colors(state);
    let page_bg_rgb = if dark {
        pal.bg_rgb
    } else if is_full {
        let (bg_cr, _, _) = mui2_colors(state);
        ((bg_cr & 0xFF) << 16) | (bg_cr & 0xFF00) | ((bg_cr >> 16) & 0xFF)
    } else {
        pal.bg_rgb
    };

    d2d::allow_dark_mode_for_window(hwnd_dlg, dark);
    if is_full || dark {
        apply_ctl_color(state, hwnd_dlg, Some(page_fg_cr), Some(page_bg_cr));
    } else {
        set_window_long_ptr(hwnd_dlg, GWLP_USERDATA, 0);
        state.free_hwnd_ctl_color(hwnd_dlg);
    }

    let page_meta = state
        .manifest
        .mui2_meta
        .as_ref()
        .and_then(|m| m.pages.get(page_idx));
    let styles: &[ControlStyleMeta] = page_meta
        .map(|pm| pm.control_styles.as_slice())
        .unwrap_or(&[]);

    let mut inherited_card_bg: Vec<Option<u32>> = vec![None; page.controls.len()];
    if let Some(tree) = page_meta.and_then(|pm| pm.layout.as_ref()) {
        collect_card_parent_bgs(tree, styles, &pal, None, &mut inherited_card_bg);
    }

    let ctrls = state.lock_core().custom_controls.clone();
    for (idx, c) in ctrls.iter().enumerate() {
        if c.hwnd.is_null() {
            continue;
        }
        if matches!(
            c.kind,
            CustomControlKind::Card
                | CustomControlKind::AccentButton
                | CustomControlKind::ModernProgress
                | CustomControlKind::Image
                | CustomControlKind::Canvas
        ) {
            continue;
        }
        let inside_card = inherited_card_bg.get(idx).copied().flatten().is_some();
        let parent_surface_rgb = inherited_card_bg
            .get(idx)
            .copied()
            .flatten()
            .unwrap_or(page_bg_rgb);
        let style_meta = styles.get(idx);

        match c.kind {
            CustomControlKind::ComboBox => d2d::apply_combobox_theme(c.hwnd, dark),
            CustomControlKind::GroupBox => {
                if dark {
                    d2d::strip_control_theme(c.hwnd);
                } else {
                    d2d::apply_control_theme(c.hwnd, false);
                }
            }
            _ => d2d::apply_control_theme(c.hwnd, dark),
        }

        if matches!(
            c.kind,
            CustomControlKind::DirPicker | CustomControlKind::FilePicker
        ) {
            let h_btn = GetDlgItem(hwnd_dlg, c.ctl_id + 1);
            if !h_btn.is_null() {
                d2d::apply_control_theme(h_btn, dark);
            }
        }

        match c.kind {
            CustomControlKind::RichText => {
                if dark {
                    SendMessageW(
                        c.hwnd,
                        EM_SETBKGNDCOLOR,
                        0,
                        d2d::rgb_to_colorref(pal.input_bg_rgb) as LPARAM,
                    );
                    apply_richedit_text_color(c.hwnd, Some(d2d::rgb_to_colorref(pal.text_rgb)));
                } else {
                    SendMessageW(c.hwnd, EM_SETBKGNDCOLOR, 1, 0);
                    apply_richedit_text_color(c.hwnd, None);
                }
            }
            CustomControlKind::Button => {
                set_window_long_ptr(c.hwnd, GWLP_USERDATA, 0);
                state.free_hwnd_ctl_color(c.hwnd);
            }
            CustomControlKind::Link => {
                let default_link_cr = if dark {
                    d2d::rgb_to_colorref(d2d::adjust_rgb(pal.accent_rgb, 60))
                } else {
                    colorref_from_nsis_rgb(0x000080)
                };
                let fg_cr = style_meta
                    .and_then(|s| s.color)
                    .map(d2d::rgb_to_colorref)
                    .unwrap_or(default_link_cr);
                let bg_opt = if style_meta.is_some_and(|s| s.bg_transparent) {
                    None
                } else {
                    Some(d2d::rgb_to_colorref(
                        style_meta
                            .and_then(|s| s.bg_color)
                            .unwrap_or(parent_surface_rgb),
                    ))
                };
                apply_ctl_color(state, c.hwnd, Some(fg_cr), bg_opt);
            }
            CustomControlKind::TextInput
            | CustomControlKind::PasswordInput
            | CustomControlKind::DirPicker
            | CustomControlKind::FilePicker
            | CustomControlKind::ListBox => {
                if dark || style_meta.is_some_and(|s| s.color.is_some() || s.bg_color.is_some()) {
                    let fg_cr = style_meta
                        .and_then(|s| s.color)
                        .map(d2d::rgb_to_colorref)
                        .unwrap_or_else(|| d2d::rgb_to_colorref(pal.text_rgb));
                    let bg_cr = style_meta
                        .and_then(|s| s.bg_color)
                        .map(d2d::rgb_to_colorref)
                        .unwrap_or_else(|| d2d::rgb_to_colorref(pal.input_bg_rgb));
                    apply_ctl_color(state, c.hwnd, Some(fg_cr), Some(bg_cr));
                } else {
                    set_window_long_ptr(c.hwnd, GWLP_USERDATA, 0);
                    state.free_hwnd_ctl_color(c.hwnd);
                }
            }
            CustomControlKind::Label
            | CustomControlKind::GroupBox
            | CustomControlKind::Checkbox
            | CustomControlKind::RadioButton
            | CustomControlKind::Slider => {
                if is_full
                    || dark
                    || inside_card
                    || style_meta
                        .is_some_and(|s| s.color.is_some() || s.bg_color.is_some() || s.bg_transparent)
                {
                    let fg_cr = style_meta
                        .and_then(|s| s.color)
                        .map(d2d::rgb_to_colorref)
                        .unwrap_or_else(|| d2d::rgb_to_colorref(pal.text_rgb));
                    let bg_opt = if style_meta.is_some_and(|s| s.bg_transparent) {
                        None
                    } else {
                        Some(d2d::rgb_to_colorref(
                            style_meta
                                .and_then(|s| s.bg_color)
                                .unwrap_or(parent_surface_rgb),
                        ))
                    };
                    apply_ctl_color(state, c.hwnd, Some(fg_cr), bg_opt);
                } else {
                    set_window_long_ptr(c.hwnd, GWLP_USERDATA, 0);
                    state.free_hwnd_ctl_color(c.hwnd);
                }
            }
            _ => {}
        }
        InvalidateRect(c.hwnd, null(), 1);
    }
}

/// Dispatches `HostOp::UiSetTheme(color_scheme, backdrop, corner, accent_rgb)` for live theme toggling.
pub fn ui_set_theme_op(state: &StubState, args: &[Value]) -> Value {
    if !state.is_gui_thread() {
        return Value::Bool(false);
    }
    let scheme_str = args.first().map(Value::to_string_val).unwrap_or_default();
    let backdrop_str = args.get(1).map(Value::to_string_val).unwrap_or_default();
    let corner_str = args.get(2).map(Value::to_string_val).unwrap_or_default();
    let accent_raw = args.get(3).map_or(-2, Value::to_i64);

    {
        let mut core = state.lock_core();
        match scheme_str.as_str() {
            "light" => core.dark_mode = false,
            "dark" => core.dark_mode = true,
            "system" => core.dark_mode = d2d::resolve_dark_mode(UiColorScheme::System),
            _ => {}
        }
        match backdrop_str.as_str() {
            "none" => core.backdrop = UiBackdrop::None,
            "mica" => core.backdrop = UiBackdrop::Mica,
            "micaAlt" => core.backdrop = UiBackdrop::MicaAlt,
            "acrylic" => core.backdrop = UiBackdrop::Acrylic,
            _ => {}
        }
        match corner_str.as_str() {
            "default" => core.corner_preference = UiCornerPreference::Default,
            "round" => core.corner_preference = UiCornerPreference::Round,
            "roundSmall" => core.corner_preference = UiCornerPreference::RoundSmall,
            "square" => core.corner_preference = UiCornerPreference::Square,
            _ => {}
        }
        if accent_raw == -1 {
            core.accent_color = None;
        } else if accent_raw >= 0 {
            core.accent_color = Some((accent_raw as u32) & 0x00FF_FFFF);
        }
    }

    let (dark, custom_page_idx) = {
        let core = state.lock_core();
        (core.dark_mode, core.custom_page_idx)
    };
    let pal = active_theme_palette(state);
    d2d::update_d2d_widgets_theme(&pal);

    let parent = state.hwnd_parent();
    if !parent.is_null() {
        unsafe {
            apply_outer_theme_colors(state, parent, true);
            let cur = state.hwnd_cur();
            if !cur.is_null() {
                if let Some(page_idx) = custom_page_idx {
                    reapply_native_custom_theme(state, cur, page_idx);
                } else if crate::upgrade_error_ui::reapply_theme_if_upgrade_error(cur, state) {
                    // Handled by dedicated Upgrade Blocked error screen.
                } else if dark {
                    apply_child_dialog_theme(state, cur);
                } else {
                    d2d::allow_dark_mode_for_window(cur, false);
                    set_window_long_ptr(cur, GWLP_USERDATA, 0);
                    state.free_hwnd_ctl_color(cur);
                    EnumChildWindows(cur, Some(dark_mode_enum_child_proc), 0);
                }
                // Preserve accent link color on Finish page across live theme switches.
                if custom_page_idx.is_none() {
                    let h_link = GetDlgItem(cur, IDC_FINISH_LINK);
                    if !h_link.is_null() {
                        let (bg, _) = mui2_page_surface_colors(state);
                        let link_cr = if dark {
                            d2d::rgb_to_colorref(d2d::adjust_rgb(pal.accent_rgb, 60))
                        } else {
                            colorref_from_nsis_rgb(0x000080)
                        };
                        apply_ctl_color(state, h_link, Some(link_cr), Some(bg));
                    }
                }
            }
            RedrawWindow(
                parent,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW | RDW_FRAME,
            );
        }
    }
    Value::Bool(dark)
}

/// Dispatches `HostOp::UiSendMessage(target, msg, wParam, lParam)` safely to a validated
/// installer child control with `SendMessageTimeoutW` (`SMTO_ABORTIFHUNG`).
pub fn ui_send_message_op(state: &StubState, args: &[Value]) -> Value {
    if !state.is_gui_thread() {
        return Value::Int(0);
    }
    let Some(target) = args.first() else {
        return Value::Int(0);
    };
    let hwnd = resolve_target_control_hwnd(state, target);
    if hwnd.is_null() {
        return Value::Int(0);
    }
    let msg = args.get(1).map_or(0, Value::to_i64) as u32;
    let wp_raw = args.get(2).map_or(0, Value::to_i64) as isize as usize;
    let (lp_is_str, lp_raw, wide_buf) = match args.get(3) {
        Some(Value::Str(s)) => (true, 0usize, Some(to_wide(s))),
        Some(v) => (false, v.to_i64() as isize as usize, None),
        None => (false, 0usize, None),
    };
    if !crate::vm::is_safe_send_message(msg, false, wp_raw, lp_is_str, lp_raw, true) {
        return Value::Int(0);
    }
    let lp = wide_buf
        .as_ref()
        .map_or(lp_raw as LPARAM, |w| w.as_ptr() as LPARAM);
    let mut out: usize = 0;
    let ok = unsafe {
        SendMessageTimeoutW(
            hwnd,
            msg,
            wp_raw as WPARAM,
            lp,
            SMTO_ABORTIFHUNG,
            5000,
            &mut out,
        )
    };
    if ok == 0 {
        return Value::Int(0);
    }
    Value::Int(out as isize as i64)
}

struct AsyncTaskPayload {
    task_func_id: u32,
    on_done_func_id: Option<u32>,
}

unsafe extern "system" fn async_worker_thread_proc(param: *mut c_void) -> u32 {
    if param.is_null() {
        return 0;
    }
    let payload = Box::from_raw(param as *mut AsyncTaskPayload);
    let _ = with_active_state(|state| {
        if state.is_shutting_down() {
            return;
        }
        let ole_hr = OleInitialize(null());
        let _ = execute_function_status(state, payload.task_func_id, null_mut());
        if !state.is_shutting_down() {
            if let Some(done_fid) = payload.on_done_func_id {
                state.lock_core().async_done_callbacks.push(done_fid);
                let parent = state.hwnd_parent();
                if !parent.is_null() {
                    PostMessageW(parent, WM_RSIS_ASYNC_DONE, 0, 0);
                }
            }
        }
        if ole_hr >= 0 {
            OleUninitialize();
        }
    });
    0
}

/// Dispatches `HostOp::UiRunAsync(task_func_id, on_done_func_id_opt)` on a tracked background worker.
pub fn ui_run_async_op(state: &StubState, args: &[Value]) -> Value {
    if state.is_shutting_down() {
        return Value::Bool(false);
    }
    let Some(task_fid) = args.first().map(Value::to_i64).filter(|&id| id >= 0) else {
        return Value::Bool(false);
    };
    let on_done_fid = args
        .get(1)
        .map(Value::to_i64)
        .filter(|&id| id >= 0)
        .map(|id| id as u32);
    let boxed = Box::new(AsyncTaskPayload {
        task_func_id: task_fid as u32,
        on_done_func_id: on_done_fid,
    });
    let raw = Box::into_raw(boxed) as *mut c_void;
    let mut tid = 0u32;
    let h = unsafe { CreateThread(null(), 0, Some(async_worker_thread_proc), raw, 0, &mut tid) };
    if h.is_null() {
        unsafe {
            drop(Box::from_raw(raw as *mut AsyncTaskPayload));
        }
        return Value::Bool(false);
    }
    state.track_worker_thread(h);
    Value::Bool(true)
}

/// Dispatches `HostOp::UiWizardButton(which, action, value)` for outer Next/Back/Cancel buttons.
pub fn ui_wizard_button_op(state: &StubState, args: &[Value]) -> Value {
    if !state.is_gui_thread() {
        return Value::Null;
    }
    let parent = state.hwnd_parent();
    if parent.is_null() {
        return Value::Null;
    }
    let which = args.first().map_or(0, Value::to_i64);
    let action = args.get(1).map_or(0, Value::to_i64);
    let dlg_id = match which {
        0 => IDOK,
        1 => IDC_BACK,
        2 => IDCANCEL,
        _ => return Value::Null,
    };
    unsafe {
        let hwnd = GetDlgItem(parent, dlg_id);
        if hwnd.is_null() {
            return Value::Null;
        }
        match action {
            0 => {
                let en = args.get(2).is_some_and(Value::is_truthy);
                EnableWindow(hwnd, i32::from(en));
            }
            1 => {
                let vis = args.get(2).is_some_and(Value::is_truthy);
                ShowWindow(hwnd, if vis { SW_SHOW } else { SW_HIDE });
            }
            2 => {
                let txt = args.get(2).map(Value::to_string_val).unwrap_or_default();
                set_window_text_w(hwnd, &txt);
            }
            _ => {}
        }
    }
    Value::Null
}

// ============================================================================
// Disk Space Formatting & Section Sums
// ============================================================================

fn set_size_text_kb(state: &StubState, dlg_item: i32, prefix_id: UiStringId, kb: u64) {
    let (intgr, fract, scale_id) = if (kb >> 32) != 0 {
        ((kb >> 20) as u32, 0u32, UiStringId::Giga)
    } else {
        let mut kb32 = kb as u32;
        let (sh, scale) = if kb32 < 1024 {
            (0u32, UiStringId::Kilo)
        } else if kb32 < 1024 * 1024 {
            (10u32, UiStringId::Mega)
        } else {
            (20u32, UiStringId::Giga)
        };
        if kb32 < u32::MAX - ((1u32 << 20) / 20) {
            kb32 += (1u32 << sh) / 20;
        }
        let intgr = kb32 >> sh;
        let fract = (((kb32 & 0x00FF_FFFF) * 10) >> sh) % 10;
        (intgr, fract, scale)
    };

    let prefix = state.resolve_ui_string(prefix_id);
    let scale_str = state.resolve_ui_string(scale_id);
    let byte_str = state.resolve_ui_string(UiStringId::Byte);
    let mut formatted = String::with_capacity(prefix.len() + scale_str.len() + byte_str.len() + 16);
    formatted.push_str(&prefix);
    push_u32_dec(&mut formatted, intgr);
    formatted.push('.');
    push_u32_dec(&mut formatted, fract);
    formatted.push_str(&scale_str);
    formatted.push_str(&byte_str);
    set_dlg_item_text_w(state.hwnd_cur(), dlg_item, &formatted);
}

pub(crate) fn sum_selected_size_kb(state: &StubState) -> u64 {
    state
        .lock_core()
        .sections
        .iter()
        .filter(|s| {
            (s.meta.flags & SF_SELECTED) != 0 && (s.meta.flags & (SF_SECGRP | SF_SECGRPEND)) == 0
        })
        .map(|s| s.meta.size_kb.max(0) as u64)
        .fold(0u64, u64::saturating_add)
}

fn sum_selected_code_size(state: &StubState) -> i32 {
    let funcs = &state.manifest.vm.functions;
    state
        .lock_core()
        .sections
        .iter()
        .filter(|s| (s.meta.flags & SF_SELECTED) != 0)
        .filter_map(|s| s.meta.func_id)
        .filter_map(|fid| funcs.get(fid as usize))
        .map(|f| f.code.len() as i32)
        .fold(0i32, i32::saturating_add)
}

// ============================================================================
// Directory Selection Page (`dir_proc` & `browse_callback_proc`)
// ============================================================================

unsafe extern "system" fn browse_callback_proc(
    hwnd: HWND,
    u_msg: u32,
    l_param: LPARAM,
    lp_data: LPARAM,
) -> i32 {
    let var_idx = lp_data as usize;
    if u_msg == BFFM_INITIALIZED {
        let _ = with_active_state(|state| {
            let cur = get_dlg_item_text_w(state.hwnd_cur(), IDC_DIR);
            state.set_var_str(var_idx, &cur);
            let w = to_wide(&cur);
            SendMessageW(hwnd, BFFM_SETSELECTIONW, 1, w.as_ptr() as LPARAM);
        });
    } else if u_msg == BFFM_SELCHANGED {
        let _ = with_active_state(|state| {
            let mut buf = [0u16; WIN32_PATH_BUF_LEN];
            let got = SHGetPathFromIDListW(l_param as *const _, buf.as_mut_ptr()) != 0;
            let ok = if got {
                let p = from_wide(&buf);
                state.set_var_str(var_idx, &p);
                is_valid_instpath(state.ui_flags(), &p)
                    && execute_callback_function(state, CallbackKind::OnVerifyInstDir) == 0
            } else {
                false
            };
            SendMessageW(hwnd, BFFM_ENABLEOK, 0, isize::from(ok));
        });
    }
    0
}

unsafe extern "system" fn dir_proc(
    hwnd_dlg: HWND,
    mut u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_NOTIFY_INIGO_MONTOYA {
        let _ = with_active_state(|state| {
            let cur = state.lock_core().cur_page as usize;
            if let Some(page) = state.manifest.pages.get(cur) {
                let dir = validate_filename_str(&get_dlg_item_text_w(hwnd_dlg, IDC_DIR));
                state.set_var_str(page.dir_var_global as usize, &dir);
            }
        });
    }

    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            if let Some(page) = state.manifest.pages.get(l_param as usize) {
                let var_idx = page.dir_var_global as usize;
                let mut dir = state.get_var_str(var_idx);
                if validpathspec(&dir) && crate::tchar::skip_root(&dir).is_none() {
                    add_trailing_slash(&mut dir);
                    state.set_var_str(var_idx, &dir);
                }

                state.set_hwnd_cur(hwnd_dlg);

                let h_dir = GetDlgItem(hwnd_dlg, IDC_DIR);
                set_window_text_w(h_dir, &dir);
                let browse_lbl = state
                    .resolve_opt_template_or_ui(page.parms[2].as_ref(), UiStringId::BtnBrowse);
                let sel_lbl = state
                    .resolve_opt_template_or_ui(page.parms[1].as_ref(), UiStringId::DirSubText);
                set_dlg_item_text_w(hwnd_dlg, IDC_BROWSE, &browse_lbl);
                set_dlg_item_text_w(hwnd_dlg, IDC_SELDIRTEXT, &sel_lbl);
                set_active_ctl(state, h_dir);
                enable_sh_autocomplete(h_dir);
            }
        });
    }

    if u_msg == WM_COMMAND {
        let id = loword(w_param) as i32;
        if id == IDC_DIR && hiword(w_param) as u32 == EN_CHANGE {
            u_msg = WM_IN_UPDATEMSG;
        } else if id == IDC_BROWSE {
            let trigger_update = with_active_state(|state| {
                let cur = state.lock_core().cur_page as usize;
                let Some(page) = state.manifest.pages.get(cur) else {
                    return false;
                };
                let var_idx = page.dir_var_global as usize;
                let title_str = state
                    .resolve_opt_template_or_ui(page.parms[3].as_ref(), UiStringId::DirBrowseText);
                let title_w = to_wide(&title_str);
                let mut display_buf = [0u16; WIN32_PATH_BUF_LEN];

                let mut bi: BROWSEINFOW = zeroed();
                bi.hwndOwner = hwnd_dlg;
                bi.pszDisplayName = display_buf.as_mut_ptr();
                bi.lpszTitle = title_w.as_ptr();
                bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
                bi.lpfn = Some(browse_callback_proc);
                bi.lParam = var_idx as LPARAM;

                let idlist = SHBrowseForFolderW(&bi);
                if !idlist.is_null() {
                    CoTaskMemFree(idlist as *const c_void);
                    let mut dir = state.get_var_str(var_idx);
                    add_trailing_slash(&mut dir);

                    if var_idx == INST_INSTDIR as usize {
                        if let Some(ref post_str) = state.manifest.install_dir_auto_append {
                            let disp = from_wide(&display_buf);
                            if !str_eq_ignore_case(post_str, &disp) {
                                dir.push_str(post_str);
                            }
                        }
                    }

                    state.set_var_str(var_idx, &dir);
                    state.lock_core().dir_dont_set_def_style = true;
                    set_dlg_item_text_w(hwnd_dlg, IDC_DIR, &dir);
                    false
                } else {
                    true
                }
            })
            .unwrap_or(false);
            if trigger_update {
                u_msg = WM_IN_UPDATEMSG;
            }
        }
    }

    if u_msg == WM_IN_UPDATEMSG || u_msg == WM_NOTIFY_START {
        let _ = with_active_state(|state| {
            let (cur, page_flags_opt) = {
                let core = state.lock_core();
                let idx = core.cur_page as usize;
                (idx, core.page_flags.get(idx).copied())
            };
            let Some(page) = state.manifest.pages.get(cur) else {
                return;
            };
            let page_flags = page_flags_opt.unwrap_or(page.flags);
            let ui_flags = state.manifest.ui_flags;
            let var_idx = page.dir_var_global as usize;
            let dir = get_dlg_item_text_w(hwnd_dlg, IDC_DIR);
            state.set_var_str(var_idx, &dir);

            let mut error: i32 = if is_valid_instpath(ui_flags, &dir) {
                0
            } else {
                INSTDIR_ERROR_INVALID
            };

            let mut available_kb: Option<u64> = None;
            let mut probe = dir;
            loop {
                let probe_w = to_wide(&probe);
                let (mut free_caller, mut total_bytes, mut total_free) = (0u64, 0u64, 0u64);
                if GetDiskFreeSpaceExW(
                    probe_w.as_ptr(),
                    &mut free_caller,
                    &mut total_bytes,
                    &mut total_free,
                ) != 0
                {
                    available_kb = Some(free_caller >> 10);
                    break;
                }
                if probe.ends_with('\\') {
                    probe.pop();
                }
                let Some(pos) = probe.as_bytes().iter().rposition(|&b| b == b'\\') else {
                    break;
                };
                probe.truncate(pos + 1);
                if probe.len() <= 1 {
                    break;
                }
            }

            let total_kb = sum_selected_size_kb(state);
            if let Some(avail) = available_kb {
                if avail < total_kb {
                    error = INSTDIR_ERROR_NOT_ENOUGH_SPACE;
                }
            }

            if state.has_ui_string(UiStringId::SpaceReq) {
                set_size_text_kb(state, IDC_SPACEREQUIRED, UiStringId::SpaceReq, total_kb);
                if let Some(avail) = available_kb {
                    set_size_text_kb(state, IDC_SPACEAVAILABLE, UiStringId::SpaceAvail, avail);
                } else {
                    set_dlg_item_text_w(hwnd_dlg, IDC_SPACEAVAILABLE, "");
                }
            }

            state.with_exec_flags(|ef| ef.instdir_error = error);

            if error == 0 {
                error = execute_callback_function(state, CallbackKind::OnVerifyInstDir);
            }
            if (page_flags & PF_DIR_NO_BTN_DISABLE) != 0 {
                error = 0;
            }

            enable_next(state, error == 0);
            let dont_set_def = {
                let mut core = state.lock_core();
                let prev = core.dir_dont_set_def_style;
                core.dir_dont_set_def_style = false;
                prev
            };
            if error == 0 && !dont_set_def {
                set_next_def(state);
            }
        });
    }

    handle_static_bk_color(u_msg, w_param, l_param)
}

// ============================================================================
// Component Selection Page (`sel_proc`, `new_tree_wnd_proc`, `refresh_components`)
// ============================================================================

fn execute_callback_with_r0_int(state: &StubState, cb: CallbackKind, r0_val: i32) {
    let saved = state.get_var_str(0);
    state.set_var_str(0, &myitoa(r0_val));
    let _ = execute_callback_function(state, cb);
    state.set_var_str(0, &saved);
}

unsafe fn tree_get_selected_section(tree: HWND, mouse: bool) -> i32 {
    let mut h_item = SendMessageW(tree, TVM_GETNEXTITEM, TVGN_CARET as usize, 0) as HTREEITEM;
    if mouse {
        let dwpos = GetMessagePos();
        let mut ht: TVHITTESTINFO = zeroed();
        ht.pt.x = get_x_lparam(dwpos as isize);
        ht.pt.y = get_y_lparam(dwpos as isize);
        ScreenToClient(tree, &mut ht.pt);
        SendMessageW(tree, TVM_HITTEST, 0, &mut ht as *mut TVHITTESTINFO as LPARAM);
        const HIT_MASK: u32 =
            TVHT_ONITEMSTATEICON | TVHT_ONITEMLABEL | TVHT_ONITEMRIGHT | TVHT_ONITEM;
        if (ht.flags & HIT_MASK) == 0 {
            return -1;
        }
        h_item = ht.hItem;
    }
    if h_item == 0 {
        return -1;
    }
    let mut item: TVITEMW = zeroed();
    item.mask = TVIF_PARAM;
    item.hItem = h_item;
    SendMessageW(tree, TVM_GETITEMW, 0, &mut item as *mut TVITEMW as LPARAM);
    item.lParam as i32
}

unsafe extern "system" fn new_tree_wnd_proc(
    hwnd: HWND,
    mut u_msg: u32,
    w_param: WPARAM,
    mut l_param: LPARAM,
) -> LRESULT {
    if u_msg == WM_CHAR && w_param == VK_SPACE as usize {
        let _ = with_active_state(|state| {
            notify_cur_wnd(state, WM_TREEVIEW_KEYHACK);
        });
        return 0;
    }

    if u_msg == WM_MOUSEMOVE && IsWindowVisible(hwnd) != 0 {
        l_param = tree_get_selected_section(hwnd, true) as LPARAM;
        u_msg = WM_NOTIFY_SELCHANGE;
    }

    if u_msg == WM_NOTIFY_SELCHANGE {
        let _ = with_active_state(|state| {
            let changed = {
                let mut core = state.lock_core();
                if core.selcom.last_selected_tree_item != l_param {
                    core.selcom.last_selected_tree_item = l_param;
                    true
                } else {
                    false
                }
            };
            if changed {
                let parent_dlg = GetParent(hwnd);
                if !parent_dlg.is_null() {
                    let h_desc = GetDlgItem(parent_dlg, IDC_MUI_DESC_TEXT);
                    if !h_desc.is_null() {
                        let desc = if l_param >= 0 {
                            state
                                .manifest
                                .mui2_meta
                                .as_ref()
                                .and_then(|m| m.section_descriptions.get(l_param as usize))
                                .and_then(|opt| opt.as_ref())
                                .map(|t| state.eval_string_template(t))
                                .filter(|s| !s.is_empty())
                        } else {
                            None
                        };
                        match desc {
                            Some(ref text) => {
                                EnableWindow(h_desc, 1);
                                set_window_text_w(h_desc, text);
                            }
                            None => {
                                set_window_text_w(
                                    h_desc,
                                    "Position your mouse over a component to see its description.",
                                );
                                EnableWindow(h_desc, 0);
                            }
                        }
                    }
                }
                execute_callback_with_r0_int(
                    state,
                    CallbackKind::OnMouseOverSection,
                    l_param as i32,
                );
            }
        });
    }

    let old_proc = with_active_state(|s| s.lock_core().selcom.old_tree_wndproc).flatten();
    if let Some(proc) = old_proc {
        CallWindowProcW(Some(proc), hwnd, u_msg, w_param, l_param)
    } else {
        0
    }
}

unsafe fn refresh_components(state: &StubState, hw_tree: HWND) {
    const TVIS_BOLD_MASK: u32 = 0x0010;
    let updates: Vec<(HTREEITEM, u32, Option<String>)> = {
        let mut core = state.lock_core();
        let tree_items = core.selcom.tree_items.clone();
        let mut list = Vec::new();
        for (i, sec) in core.sections.iter_mut().enumerate() {
            let h_item = tree_items.get(i).copied().unwrap_or(0);
            if h_item == 0 {
                continue;
            }
            let flags = sec.meta.flags;
            let new_name = if (flags & SF_NAMECHG) != 0 {
                sec.meta.flags &= !SF_NAMECHG;
                Some(sec.name.clone())
            } else {
                None
            };
            list.push((h_item, flags, new_name));
        }
        list
    };

    for (h_item, flags, new_name) in updates {
        let mut item: TVITEMW = zeroed();
        item.hItem = h_item;
        item.mask = TVIF_STATE;
        item.stateMask = TVIS_STATEIMAGEMASK | TVIS_EXPANDED | TVIS_BOLD_MASK;

        let mut text_w = new_name.map(|n| to_wide(&n));
        if let Some(ref mut w) = text_w {
            item.mask |= TVIF_TEXT;
            item.pszText = w.as_mut_ptr();
        }

        let img_state: u32 = if (flags & SF_PSELECTED) != 0 {
            3
        } else {
            let mut st = 1 + (flags & SF_SELECTED);
            if (flags & SF_RO) != 0 {
                st += 3;
            }
            st
        };

        item.state = ((flags & SF_BOLD) << 1)
            | (flags & SF_EXPAND)
            | index_to_state_image_mask(img_state);

        let expand_cmd = if (flags & SF_EXPAND) != 0 {
            TVE_EXPAND
        } else {
            TVE_COLLAPSE
        };
        SendMessageW(hw_tree, TVM_EXPAND, expand_cmd as usize, h_item as LPARAM);
        SendMessageW(hw_tree, TVM_SETITEMW, 0, &item as *const TVITEMW as LPARAM);
    }
}

unsafe extern "system" fn sel_proc(
    hwnd_dlg: HWND,
    mut u_msg: u32,
    mut w_param: WPARAM,
    mut l_param: LPARAM,
) -> isize {
    const WPARAM_INSTTYPE_CHANGED: usize = (-1isize) as usize;
    let hwnd_combo = GetDlgItem(hwnd_dlg, IDC_COMBO1);
    let hwnd_tree = GetDlgItem(hwnd_dlg, IDC_TREE1);

    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            let page_idx = l_param as usize;
            let Some(page) = state.manifest.pages.get(page_idx) else {
                return;
            };
            let (inst_types, sec_snapshot) = {
                let mut core = state.lock_core();
                core.selcom.tree_items = vec![0; core.sections.len()];
                core.selcom.last_selected_tree_item = -1;
                let secs: Vec<(u32, String)> = core
                    .sections
                    .iter()
                    .map(|s| (s.meta.flags, s.name.clone()))
                    .collect();
                (core.inst_types.clone(), secs)
            };

            let old = set_window_long_ptr(
                hwnd_tree,
                GWLP_WNDPROC,
                new_tree_wnd_proc as *const () as isize,
            );
            let old_proc = if old != 0 {
                Some(std::mem::transmute::<
                    isize,
                    unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
                >(old))
            } else {
                None
            };

            let hbm = LoadImageW(
                state.hinstance,
                IDB_BITMAP1 as usize as *const u16,
                IMAGE_BITMAP,
                0,
                0,
                LR_DEFAULTCOLOR,
            );
            let h_il: HIMAGELIST = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 6, 0);
            if h_il != 0 && !hbm.is_null() {
                ImageList_AddMasked(h_il, hbm as _, 0x00FF_00FF);
            }
            {
                let mut core = state.lock_core();
                core.selcom.old_tree_wndproc = old_proc;
                core.selcom.image_list = h_il;
            }

            if h_il != 0 {
                SendMessageW(
                    hwnd_tree,
                    TVM_SETIMAGELIST,
                    TVSIL_STATE as usize,
                    h_il as LPARAM,
                );
            }
            if SendMessageW(hwnd_tree, TVM_GETITEMHEIGHT, 0, 0) < 16 {
                SendMessageW(hwnd_tree, TVM_SETITEMHEIGHT, 16, 0);
            }
            if !hbm.is_null() {
                DeleteObject(hbm);
            }

            let mut no_combo: usize = 2;
            for (i, label) in inst_types.iter().enumerate().take(NSIS_MAX_INST_TYPES) {
                if !label.is_empty() {
                    no_combo = 0;
                    combo_add_with_data(hwnd_combo, label, i);
                }
            }
            if no_combo == 0 && (state.manifest.ui_flags & CH_FLAGS_NO_CUSTOM) == 0 {
                let custom_lbl = state.resolve_opt_template_or_ui(
                    state.manifest.custom_inst_type_text.as_ref(),
                    UiStringId::CompCustom,
                );
                if !custom_lbl.is_empty() {
                    combo_add_with_data(hwnd_combo, &custom_lbl, NSIS_MAX_INST_TYPES);
                }
            }

            let un = state.is_uninstaller;
            let t1_raw = state.resolve_opt_template(page.parms[1 + no_combo].as_ref());
            let t1 = if !t1_raw.is_empty() {
                t1_raw
            } else if no_combo == 0 {
                state.resolve_ui_string(if un {
                    UiStringId::UnCompSubText1
                } else {
                    UiStringId::CompSubText1
                })
            } else {
                String::new()
            };
            let t2_raw = state.resolve_opt_template(page.parms[2 + no_combo].as_ref());
            let t2 = if !t2_raw.is_empty() {
                t2_raw
            } else if no_combo == 0 {
                state.resolve_ui_string(if un {
                    UiStringId::UnCompSubText2
                } else {
                    UiStringId::CompSubText2
                })
            } else {
                state.resolve_ui_string(if un {
                    UiStringId::UnCompSubText1NoInstTypes
                } else {
                    UiStringId::CompSubText1NoInstTypes
                })
            };
            set_dlg_item_text_w(hwnd_dlg, IDC_TEXT1, &t1);
            set_dlg_item_text_w(hwnd_dlg, IDC_TEXT2, &t2);

            let mut do_lines = false;
            let mut par: HTREEITEM = 0;
            let mut group_stack: Vec<Option<HTREEITEM>> = Vec::new();
            let mut new_tree_items = vec![0 as HTREEITEM; sec_snapshot.len()];

            for (x, (flags, name)) in sec_snapshot.into_iter().enumerate() {
                if (flags & SF_SECGRPEND) != 0 {
                    if let Some(Some(prev_par)) = group_stack.pop() {
                        par = prev_par;
                    }
                    continue;
                }
                if (flags & SF_SECGRP) != 0 {
                    if !name.is_empty() {
                        let mut name_w = to_wide(&name);
                        let mut tv: TVINSERTSTRUCTW = zeroed();
                        tv.hParent = par;
                        tv.hInsertAfter = TVI_LAST;
                        tv.Anonymous.item.mask = TVIF_PARAM | TVIF_TEXT | TVIF_STATE | TVIF_CHILDREN;
                        tv.Anonymous.item.stateMask = TVIS_EXPANDED;
                        tv.Anonymous.item.lParam = x as LPARAM;
                        tv.Anonymous.item.pszText = name_w.as_mut_ptr();
                        tv.Anonymous.item.state = flags & SF_EXPAND;
                        tv.Anonymous.item.cChildren = 1;
                        let item = SendMessageW(
                            hwnd_tree,
                            TVM_INSERTITEMW,
                            0,
                            &tv as *const TVINSERTSTRUCTW as LPARAM,
                        ) as HTREEITEM;
                        group_stack.push(Some(par));
                        par = item;
                        new_tree_items[x] = item;
                        do_lines = true;
                    } else {
                        // Hidden group: keep `par` unchanged and record a sentinel so its
                        // matching SF_SECGRPEND does not pop the enclosing visible group.
                        group_stack.push(None);
                    }
                    continue;
                }
                if !name.is_empty() {
                    let mut name_w = to_wide(&name);
                    let mut tv: TVINSERTSTRUCTW = zeroed();
                    tv.hParent = par;
                    tv.hInsertAfter = TVI_LAST;
                    tv.Anonymous.item.mask = TVIF_PARAM | TVIF_TEXT | TVIF_STATE;
                    tv.Anonymous.item.stateMask = TVIS_EXPANDED;
                    tv.Anonymous.item.lParam = x as LPARAM;
                    tv.Anonymous.item.pszText = name_w.as_mut_ptr();
                    tv.Anonymous.item.state = flags & SF_EXPAND;
                    let item = SendMessageW(
                        hwnd_tree,
                        TVM_INSERTITEMW,
                        0,
                        &tv as *const TVINSERTSTRUCTW as LPARAM,
                    ) as HTREEITEM;
                    new_tree_items[x] = item;
                }
            }

            state.lock_core().selcom.tree_items = new_tree_items;

            if !do_lines {
                let style = get_window_long_ptr(hwnd_tree, GWL_STYLE) as u32;
                set_window_long_ptr(hwnd_tree, GWL_STYLE, (style & !TVS_LINESATROOT) as isize);
            }

            let h_desc_frame = GetDlgItem(hwnd_dlg, IDC_MUI_DESC_FRAME);
            if !h_desc_frame.is_null() {
                set_window_text_w(h_desc_frame, "Description");
            }
            let h_desc_text = GetDlgItem(hwnd_dlg, IDC_MUI_DESC_TEXT);
            if !h_desc_text.is_null() {
                set_window_text_w(
                    h_desc_text,
                    "Position your mouse over a component to see its description.",
                );
                // Match NSIS MUI2: placeholder text starts disabled (gray) until a component is hovered/selected.
                EnableWindow(h_desc_text, 0);
            }

            if no_combo == 0 {
                ShowWindow(hwnd_combo, SW_SHOW);
                set_active_ctl(state, hwnd_combo);
            } else {
                set_active_ctl(state, hwnd_tree);
            }
        });
    }

    if u_msg == WM_NOTIFY_START {
        w_param = 0;
        l_param = 1;
        u_msg = WM_IN_UPDATEMSG;
    }

    if u_msg == WM_NOTIFY || u_msg == WM_TREEVIEW_KEYHACK {
        let lpnmh = if l_param != 0 {
            Some(&*(l_param as *const NMHDR))
        } else {
            None
        };
        let is_tree = u_msg == WM_TREEVIEW_KEYHACK
            || lpnmh.is_some_and(|h| h.idFrom == IDC_TREE1 as usize);

        if is_tree {
            let is_click_or_key =
                u_msg == WM_TREEVIEW_KEYHACK || lpnmh.is_some_and(|h| h.code == NM_CLICK);
            if is_click_or_key {
                let secid = tree_get_selected_section(hwnd_tree, u_msg != WM_TREEVIEW_KEYHACK);
                let toggled = with_active_state(|state| {
                    if (state.manifest.ui_flags & CH_FLAGS_NO_CUSTOM) != 0 {
                        return None;
                    }
                    let mut core = state.lock_core();
                    if secid < 0 || (secid as usize) >= core.sections.len() {
                        return None;
                    }
                    let idx = secid as usize;
                    let mut flags = core.sections[idx].meta.flags;
                    if (flags & SF_RO) != 0 {
                        return None;
                    }
                    if (flags & SF_PSELECTED) != 0 {
                        flags ^= SF_TOGGLED;
                        if (flags & SF_TOGGLED) != 0 {
                            flags |= SF_SELECTED;
                        } else {
                            flags &= !SF_SELECTED;
                        }
                    } else {
                        flags ^= SF_SELECTED;
                    }
                    core.sections[idx].meta.flags = flags;
                    section_flags_changed(&mut core.sections, idx);
                    let recalc = (state.manifest.ui_flags & CH_FLAGS_COMP_ONLY_ON_CUSTOM) == 0;
                    Some(((idx + 1) as WPARAM, isize::from(recalc)))
                })
                .flatten();

                if let Some((wp, lp)) = toggled {
                    w_param = wp;
                    l_param = lp;
                    u_msg = WM_IN_UPDATEMSG;
                }
            }

            if let Some(hdr) = lpnmh {
                if hdr.code == TVN_SELCHANGEDW {
                    let pnmtv = &*(l_param as *const NMTREEVIEWW);
                    SendMessageW(hwnd_tree, WM_NOTIFY_SELCHANGE, 0, pnmtv.itemNew.lParam);
                } else if hdr.code == TVN_ITEMEXPANDEDW {
                    let pnmtv = &*(l_param as *const NMTREEVIEWW);
                    let idx = pnmtv.itemNew.lParam as usize;
                    let _ = with_active_state(|state| {
                        let mut core = state.lock_core();
                        if let Some(sec) = core.sections.get_mut(idx) {
                            if pnmtv.action == TVE_EXPAND {
                                sec.meta.flags |= SF_EXPAND;
                            } else {
                                sec.meta.flags &= !SF_EXPAND;
                            }
                        }
                    });
                }
            }
        }
    }

    if u_msg == WM_COMMAND
        && loword(w_param) as i32 == IDC_COMBO1
        && hiword(w_param) as u32 == CBN_SELCHANGE
    {
        let t = SendMessageW(hwnd_combo, CB_GETCURSEL, 0, 0);
        if t != CB_ERR as isize {
            let mut whichcfg = SendMessageW(hwnd_combo, CB_GETITEMDATA, t as usize, 0) as i32;
            let _ = with_active_state(|state| {
                let mut core = state.lock_core();
                if whichcfg < 0
                    || (whichcfg as usize) >= core.inst_types.len()
                    || core.inst_types[whichcfg as usize].is_empty()
                {
                    whichcfg = NSIS_MAX_INST_TYPES as i32;
                }
                set_inst_type(&mut core.sections, whichcfg as usize);
            });
            SendMessageW(hwnd_dlg, WM_NOTIFY_INSTTYPE_CHANGED, 0, whichcfg as LPARAM);
            w_param = WPARAM_INSTTYPE_CHANGED;
            l_param = 0;
            u_msg = WM_IN_UPDATEMSG;
        }
    }

    if u_msg == WM_MOUSEMOVE {
        SendMessageW(hwnd_tree, WM_MOUSEMOVE, 0, 0);
    }

    if u_msg == WM_NOTIFY_INIGO_MONTOYA {
        let il_to_destroy = with_active_state(|state| {
            let mut core = state.lock_core();
            core.selcom.tree_items.clear();
            let il = core.selcom.image_list;
            core.selcom.image_list = 0;
            il
        })
        .unwrap_or(0);
        if il_to_destroy != 0 {
            ImageList_Destroy(il_to_destroy);
        }
        let _ = with_active_state(|state| {
            free_child_dialog_ctl_colors(state, hwnd_dlg);
        });
    }

    if u_msg == WM_IN_UPDATEMSG {
        let _ = with_active_state(|state| {
            {
                let mut core = state.lock_core();
                refresh_section_groups(&mut core.sections);
            }

            if w_param != 0 {
                let mut secid = w_param as i32;
                if w_param != WPARAM_INSTTYPE_CHANGED {
                    secid -= 1;
                }
                execute_callback_with_r0_int(state, CallbackKind::OnSelChange, secid);
            }

            if l_param != 0 {
                let (cbi, inst_type) = {
                    let mut core = state.lock_core();
                    let inst_type = get_inst_type(
                        &core.inst_types,
                        &core.sections,
                        Some(&core.selcom.tree_items),
                    );
                    set_inst_type(&mut core.sections, inst_type);
                    let mut cbi = 0usize;
                    for it in core.inst_types.iter().take(inst_type) {
                        if !it.is_empty() {
                            cbi += 1;
                        }
                    }
                    (cbi, inst_type)
                };
                let cb_count = SendMessageW(hwnd_combo, CB_GETCOUNT, 0, 0).max(0) as usize;
                let no_custom = (state.manifest.ui_flags & CH_FLAGS_NO_CUSTOM) != 0;
                let sel_idx = if (inst_type == NSIS_MAX_INST_TYPES && no_custom) || cbi >= cb_count
                {
                    (-1isize) as usize
                } else {
                    cbi
                };
                SendMessageW(hwnd_combo, CB_SETCURSEL, sel_idx, 0);
                l_param = inst_type as LPARAM;
                u_msg = WM_NOTIFY_INSTTYPE_CHANGED;
            }

            {
                let mut core = state.lock_core();
                refresh_section_groups(&mut core.sections);
            }
            refresh_components(state, hwnd_tree);

            if state.has_ui_string(UiStringId::SpaceReq) {
                let total_kb = sum_selected_size_kb(state);
                set_size_text_kb(state, IDC_SPACEREQUIRED, UiStringId::SpaceReq, total_kb);
            }
        });
    }

    if u_msg == WM_NOTIFY_INSTTYPE_CHANGED {
        let comp_only_custom =
            with_active_state(|s| (s.manifest.ui_flags & CH_FLAGS_COMP_ONLY_ON_CUSTOM) != 0)
                .unwrap_or(false);
        if comp_only_custom {
            let cmd = if l_param as usize == NSIS_MAX_INST_TYPES {
                SW_SHOWNA
            } else {
                SW_HIDE
            };
            ShowWindow(hwnd_tree, cmd);
            ShowWindow(GetDlgItem(hwnd_dlg, IDC_TEXT2), cmd);
        }
    }

    handle_static_bk_color(u_msg, w_param, l_param)
}

// ============================================================================
// Install Files Page (`inst_proc` & `install_thread_proc`)
// ============================================================================

/// Executes all selected sections sequentially on the current thread.
pub fn run_sections_install(state: &StubState, progress_hwnd: HWND) -> i32 {
    let num = state.lock_core().sections.len();
    for i in 0..num {
        if state.is_shutting_down() || state.quit_flag() != 0 {
            state.with_exec_flags(|ef| ef.abort = ef.abort.wrapping_add(1));
            break;
        }
        let (selected, func_id) = {
            let core = state.lock_core();
            let s = &core.sections[i].meta;
            ((s.flags & SF_SELECTED) != 0, s.func_id)
        };
        if selected {
            if let Some(fid) = func_id {
                if execute_function_status(state, fid, progress_hwnd) != 0 {
                    state.with_exec_flags(|ef| ef.abort = ef.abort.wrapping_add(1));
                    break;
                }
            }
        }
    }
    state.exec_flags_snapshot().abort
}

unsafe extern "system" fn install_thread_proc(param: *mut c_void) -> u32 {
    let progress_hwnd = param as HWND;
    with_active_state(|state| {
        let ole_hr = OleInitialize(null());
        let cur = state.hwnd_cur();
        if !cur.is_null() {
            PostMessageW(cur, WM_NULL, 0, 0);
        }

        let abort = run_sections_install(state, progress_hwnd);

        let cur_done = state.hwnd_cur();
        if !cur_done.is_null() {
            PostMessageW(cur_done, WM_NOTIFY_INSTPROC_DONE, 0, 0);
        }
        if ole_hr >= 0 {
            OleUninitialize();
        }

        abort as u32
    })
    .unwrap_or(0)
}

unsafe extern "system" fn inst_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            let page_idx = l_param as usize;
            {
                let mut core = state.lock_core();
                core.progress_bar_pos = 0;
                core.last_progress_scaled = usize::MAX;
            }
            let Some(page) = state.manifest.pages.get(page_idx) else {
                return;
            };
            let total_code_size = sum_selected_code_size(state);
            state.lock_core().progress_bar_len = total_code_size;

            let inst_button = GetDlgItem(hwnd_dlg, IDC_SHOWDETAILS);
            let inst_text = GetDlgItem(hwnd_dlg, IDC_INTROTEXT);
            let linsthwnd = GetDlgItem(hwnd_dlg, IDC_LIST1);
            state.set_hwnd_inst_button(inst_button);
            state.set_hwnd_inst_text(inst_text);
            state.set_hwnd_inst_list(linsthwnd);

            set_active_ctl(state, inst_button);

            let mut r: RECT = zeroed();
            GetClientRect(linsthwnd, &mut r);
            let mut lvc: LVCOLUMNW = zeroed();
            lvc.mask = LVCF_WIDTH;
            lvc.cx = r.right - GetSystemMetrics(SM_CXVSCROLL);
            const LVM_INSERTCOLUMNW: u32 = 0x1061;
            SendMessageW(
                linsthwnd,
                LVM_INSERTCOLUMNW,
                0,
                &lvc as *const LVCOLUMNW as LPARAM,
            );

            SendMessageW(
                linsthwnd,
                LVM_SETEXTENDEDLISTVIEWSTYLE,
                LVS_EX_LABELTIP as usize,
                LVS_EX_LABELTIP as LPARAM,
            );
            let (lb_fg, lb_bg) = match state.manifest.install_colors {
                Some(ManifestInstallColors::Custom {
                    foreground,
                    background,
                }) => (Some(foreground), Some(background)),
                _ => (None, None),
            };
            if let Some(bg) = lb_bg {
                SendMessageW(linsthwnd, LVM_SETBKCOLOR, 0, bg as LPARAM);
                SendMessageW(linsthwnd, LVM_SETTEXTBKCOLOR, 0, bg as LPARAM);
            }
            if let Some(fg) = lb_fg {
                SendMessageW(linsthwnd, LVM_SETTEXTCOLOR, 0, fg as LPARAM);
            }

            let btn_lbl =
                state.resolve_opt_template_or_ui(page.parms[1].as_ref(), UiStringId::BtnDetails);
            set_dlg_item_text_w(hwnd_dlg, IDC_SHOWDETAILS, &btn_lbl);

            let flags = state.manifest.ui_flags;
            if (flags & (CH_FLAGS_DETAILS_SHOWDETAILS | CH_FLAGS_DETAILS_NEVERSHOW)) != 0 {
                ShowWindow(inst_button, SW_HIDE);
                if (flags & CH_FLAGS_DETAILS_NEVERSHOW) == 0 {
                    ShowWindow(linsthwnd, SW_SHOWNA);
                } else {
                    state.set_hwnd_inst_button(null_mut());
                }
                set_active_ctl(state, inst_text);
            }

            let progress_hwnd = GetDlgItem(hwnd_dlg, IDC_PROGRESS);
            SendMessageW(progress_hwnd, PBM_SETRANGE, 0, make_lparam(0, 30000));
            if (flags & CH_FLAGS_PROGRESS_COLORED) != 0 {
                if let Some(fg) = lb_fg {
                    SendMessageW(progress_hwnd, PBM_SETBARCOLOR, 0, fg as LPARAM);
                }
                if let Some(bg) = lb_bg {
                    SendMessageW(progress_hwnd, PBM_SETBKCOLOR, 0, bg as LPARAM);
                }
            }
        });
        return 0;
    }

    if u_msg == WM_NOTIFY_START {
        let progress_hwnd = GetDlgItem(hwnd_dlg, IDC_PROGRESS);
        let mut tid = 0u32;
        let h_thread = CreateThread(
            null(),
            0,
            Some(install_thread_proc),
            progress_hwnd,
            0,
            &mut tid,
        );
        if !h_thread.is_null() {
            let _ = with_active_state(|state| {
                state.track_worker_thread(h_thread);
            });
        } else {
            let _ = with_active_state(|state| {
                state.with_exec_flags(|ef| ef.abort = ef.abort.wrapping_add(1));
            });
            PostMessageW(hwnd_dlg, WM_NOTIFY_INSTPROC_DONE, 0, 0);
        }
    }

    if u_msg == WM_RSIS_STATUS_UPDATE {
        let _ = with_active_state(|state| {
            drain_pending_status_updates(state);
        });
        return 0;
    }

    if u_msg == WM_COMMAND && loword(w_param) as i32 == IDC_SHOWDETAILS {
        let _ = with_active_state(|state| {
            ShowWindow(state.hwnd_inst_button(), SW_HIDE);
            let list = state.hwnd_inst_list();
            ShowWindow(list, SW_SHOWNA);
            set_active_ctl(state, list);
        });
    }

    if u_msg == WM_NOTIFY_INSTPROC_DONE {
        let _ = with_active_state(|state| {
            drain_pending_status_updates(state);
            if state.quit_flag() != 0 {
                state.lock_core().retcode = 2;
                outer_notify(state, NOTIFY_BYE_BYE);
            } else {
                ShowWindow(state.hwnd_parent(), SW_SHOWNA);
                if state.exec_flags_snapshot().abort == 0 {
                    let cur = state.lock_core().cur_page as usize;
                    let done_tmpl = state
                        .manifest
                        .pages
                        .get(cur)
                        .and_then(|p| p.parms[2].as_ref());
                    let done_txt = state.resolve_opt_template_or_ui(done_tmpl, UiStringId::Completed);
                    update_status_text_raw(state, &done_txt);
                }
                outer_notify(state, 1);
            }
        });
    }

    if u_msg == WM_NOTIFY_INIGO_MONTOYA || u_msg == WM_DESTROY {
        let _ = with_active_state(|state| {
            state.set_hwnd_inst_list(null_mut());
            state.set_hwnd_inst_text(null_mut());
            state.set_hwnd_inst_button(null_mut());
            state.lock_core().pending_status_updates.clear();
            free_child_dialog_ctl_colors(state, hwnd_dlg);
        });
    }

    if u_msg == WM_CONTEXTMENU {
        let handled = with_active_state(|state| {
            let linsthwnd = state.hwnd_inst_list();
            if w_param != linsthwnd as usize {
                return false;
            }
            let count = SendMessageW(linsthwnd, LVM_GETITEMCOUNT, 0, 0) as i32;
            if count > 0 {
                let menu = CreatePopupMenu();
                if !menu.is_null() {
                    let copy_label = to_wide(&state.resolve_ui_string(UiStringId::CopyDetails));
                    AppendMenuW(menu, MF_STRING, 1, copy_label.as_ptr());
                    let mut pt = POINT {
                        x: get_x_lparam(l_param),
                        y: get_y_lparam(l_param),
                    };
                    if l_param == -1 {
                        let mut r: RECT = zeroed();
                        GetWindowRect(linsthwnd, &mut r);
                        pt.x = r.left;
                        pt.y = r.top;
                    }
                    let cmd = TrackPopupMenu(
                        menu,
                        TPM_NONOTIFY | TPM_RETURNCMD,
                        pt.x,
                        pt.y,
                        0,
                        hwnd_dlg,
                        null(),
                    );
                    DestroyMenu(menu);
                    if cmd == 1 {
                        let mut all_text = String::new();
                        let mut row_buf = vec![0u16; 4096];
                        for i in 0..count {
                            let mut item: LVITEMW = zeroed();
                            item.iSubItem = 0;
                            item.pszText = row_buf.as_mut_ptr();
                            item.cchTextMax = row_buf.len() as i32;
                            let n = SendMessageW(
                                linsthwnd,
                                LVM_GETITEMTEXTW,
                                i as usize,
                                &mut item as *mut LVITEMW as LPARAM,
                            ) as usize;
                            all_text.push_str(&String::from_utf16_lossy(
                                &row_buf[..n.min(row_buf.len())],
                            ));
                            all_text.push_str("\r\n");
                        }
                        copy_text_to_clipboard(hwnd_dlg, &all_text);
                    }
                }
            }
            true
        })
        .unwrap_or(false);
        if handled {
            return 0;
        }
    }

    handle_static_bk_color(u_msg, w_param, l_param)
}

/// Copies a UTF-8 string to the Windows clipboard as `CF_UNICODETEXT`.
pub(crate) unsafe fn copy_text_to_clipboard(hwnd: HWND, text: &str) {
    let wide = to_wide(text);
    let cb = wide.len() * size_of::<u16>();
    if OpenClipboard(hwnd) != 0 {
        EmptyClipboard();
        let hmem: HGLOBAL = GlobalAlloc(GHND, cb);
        if !hmem.is_null() {
            let dst = GlobalLock(hmem) as *mut u16;
            if !dst.is_null() {
                std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
                GlobalUnlock(hmem);
                if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
                    GlobalFree(hmem);
                }
            } else {
                GlobalFree(hmem);
            }
        }
        CloseClipboard();
    }
}
