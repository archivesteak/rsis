//! Complete Win32 wizard UI for `stub`.
//!
//! Faithful Rust port of `ref/nsis/Source/exehead/Ui.c`:
//! - Outer `IDD_INST` wizard dialog (`dialog_proc`)
//! - Inner pages: `license_proc` (`IDD_LICENSE`, `IDD_LICENSE_FSRB`, `IDD_LICENSE_FSCB`),
//!   `sel_proc` (`IDD_SELCOM`), `dir_proc` (`IDD_DIR`), `inst_proc` (`IDD_INSTFILES`),
//!   `uninst_proc` (`IDD_UNINST`), `PWP_COMPLETED`, and custom plug-in pages (`PWP_CUSTOM`)
//! - `WM_CTLCOLOR*` handling (`SetCtlColors`), `BGGradient`, `BrandingText`, RTL,
//!   language selection, `InstallDirRegKey`, disk space checks, and clipboard copy
//!
//! Lock hygiene: NO `StubState` lock guard is ever held across a Win32 UI/messaging call or
//! NSIS script/plug-in callback.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use rsis::format::{
    CallbackKind, CC_BK, CC_BKB, CC_BK_SYS, CC_FLAGSSHIFTFORZERO, CC_TEXT, CC_TEXT_SYS,
    CH_FLAGS_AUTO_CLOSE, CH_FLAGS_COMP_ONLY_ON_CUSTOM, CH_FLAGS_DETAILS_NEVERSHOW,
    CH_FLAGS_DETAILS_SHOWDETAILS, CH_FLAGS_NO_CUSTOM, CH_FLAGS_PROGRESS_COLORED, INST_CLICK,
    INST_INSTDIR, LANG_BRANDING, LANG_BYTE, LANG_CAPTION, LANG_COPYDETAILS, LANG_GIGA, LANG_KILO,
    LANG_MEGA, LANG_SPACE_AVAIL, LANG_SPACE_REQ, NSISPIAPIVER_CURR, NSIS_INSTDIR_INVALID,
    NSIS_INSTDIR_NOT_ENOUGH_SPACE, NSIS_MAX_INST_TYPES, NSIS_MAX_STRLEN, PF_BACK_ENABLE,
    PF_BACK_SHOW, PF_CANCEL_ENABLE, PF_DIR_NO_BTN_DISABLE, PF_LICENSE_FORCE_SELECTION,
    PF_LICENSE_SELECTED, PF_NEXT_ENABLE, PWP_COMPLETED, PWP_DIR, PWP_INSTFILES, PWP_LICENSE,
    PWP_SELCOM, PWP_UNINST, SF_BOLD, SF_EXPAND, SF_NAMECHG, SF_PSELECTED, SF_RO, SF_SECGRP,
    SF_SECGRPEND, SF_SELECTED, SF_TOGGLED,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, HGLOBAL, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
use windows_sys::Win32::Graphics::Gdi::{
    CreateBrushIndirect, DeleteObject, GetSysColor, ScreenToClient, SetBkColor, SetBkMode,
    SetTextColor, HDC, LOGBRUSH,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GHND};
use windows_sys::Win32::System::Ole::{OleInitialize, OleUninitialize};
use windows_sys::Win32::System::Registry::HKEY;
use windows_sys::Win32::System::Threading::CreateThread;
use windows_sys::Win32::UI::Controls::{
    CheckDlgButton, ImageList_AddMasked, ImageList_Create, ImageList_Destroy, InitCommonControlsEx,
    BST_CHECKED, HIMAGELIST, HTREEITEM, ICC_LISTVIEW_CLASSES, ICC_PROGRESS_CLASS,
    ICC_STANDARD_CLASSES, ICC_TREEVIEW_CLASSES, ILC_COLOR32, ILC_MASK, INITCOMMONCONTROLSEX,
    LVCF_WIDTH, LVCOLUMNW, LVIF_TEXT, LVITEMW, LVM_ENSUREVISIBLE, LVM_GETITEMCOUNT,
    LVM_GETITEMTEXTW, LVM_INSERTITEMW, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMW,
    LVS_EX_LABELTIP, NMHDR, NMTREEVIEWW, NM_CLICK, PBM_SETBARCOLOR, PBM_SETBKCOLOR, PBM_SETRANGE,
    TVE_COLLAPSE, TVE_EXPAND, TVHITTESTINFO, TVHT_ONITEM, TVHT_ONITEMLABEL, TVHT_ONITEMRIGHT,
    TVHT_ONITEMSTATEICON, TVIF_CHILDREN, TVIF_PARAM, TVIF_STATE, TVIF_TEXT, TVINSERTSTRUCTW,
    TVIS_EXPANDED, TVIS_STATEIMAGEMASK, TVITEMW, TVI_LAST, TVM_EXPAND, TVM_GETITEMHEIGHT,
    TVM_GETITEMW, TVM_GETNEXTITEM, TVM_HITTEST, TVM_INSERTITEMW, TVM_SETIMAGELIST,
    TVM_SETITEMHEIGHT, TVM_SETITEMW, TVGN_CARET, TVGN_PARENT, TVN_ITEMEXPANDEDW, TVN_SELCHANGEDW,
    TVSIL_STATE, TVS_LINESATROOT,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, IsWindowEnabled, VK_ESCAPE, VK_RETURN, VK_SPACE,
};
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetPathFromIDListW, BFFM_ENABLEOK, BFFM_INITIALIZED, BFFM_SELCHANGED,
    BFFM_SETSELECTIONW, BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW,
    SEE_MASK_FLAG_DDEWAIT, SEE_MASK_FLAG_NO_UI,
};
#[cfg(all(feature = "ansi", not(feature = "unicode")))]
use windows_sys::Win32::UI::WindowsAndMessaging::SendMessageA;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CallWindowProcW, CreateDialogParamW, CreatePopupMenu, DestroyMenu, DestroyWindow,
    DialogBoxParamW, EnableMenuItem, EndDialog, GetClassInfoW, GetClientRect, GetDlgItem,
    GetDlgItemTextW, GetMessagePos, GetSystemMenu, GetSystemMetrics, GetWindowRect,
    IsWindowVisible, LoadCursorW, LoadImageW, RegisterClassW, SendMessageW, SetCursor,
    SetDlgItemTextW, SetWindowPos, SetWindowTextW, ShowWindow, TrackPopupMenu, BM_GETCHECK,
    BM_SETSTATE, BM_SETSTYLE, BN_CLICKED, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CBN_SELCHANGE,
    CB_ADDSTRING, CB_ERR, CB_GETCURSEL, CB_GETITEMDATA, CB_SETCURSEL, CB_SETITEMDATA, DM_SETDEFID,
    DWLP_MSGRESULT, EN_CHANGE, GCLP_HICON, GWL_STYLE, GWLP_USERDATA, GWLP_WNDPROC, IDCANCEL,
    IDC_ARROW, IDC_WAIT, IDOK, IMAGE_BITMAP, IMAGE_ICON, LR_DEFAULTCOLOR, LR_DEFAULTSIZE,
    LR_SHARED, MF_BYCOMMAND, MF_ENABLED, MF_GRAYED, MF_STRING, SC_CLOSE, SIZE_MAXIMIZED,
    SIZE_MINIMIZED, SM_CXVSCROLL, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SW_HIDE,
    SW_SHOW, SW_SHOWDEFAULT, SW_SHOWNA, SW_SHOWNOACTIVATE, SW_SHOWNORMAL, TPM_NONOTIFY,
    TPM_RETURNCMD, WM_CHAR, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_CTLCOLOREDIT,
    WM_CTLCOLORSTATIC, WM_INITDIALOG, WM_KEYDOWN, WM_LBUTTONDOWN, WM_MOUSEMOVE, WM_NEXTDLGCTL,
    WM_NOTIFY, WM_NULL, WM_QUERYENDSESSION, WM_SIZE, WM_WINDOWPOSCHANGED, WNDCLASSW, WS_MAXIMIZE,
    WS_MAXIMIZEBOX, WS_MINIMIZE,
};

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
use crate::exec::{execute_callback_function, execute_code_segment};
use crate::plugin::NSPIM_GUIUNLOAD;
use crate::resource_ids::{
    EM_AUTOURLDETECT, EM_EXLIMITTEXT, EM_GETTEXTRANGE, EM_SETBKGNDCOLOR, EM_SETEVENTMASK,
    EM_STREAMIN, ENM_KEYEVENTS, ENM_LINK, EN_LINK, EN_MSGFILTER, IDC_BACK, IDC_BROWSE,
    IDC_CHILDRECT, IDC_COMBO1, IDC_DIR, IDC_EDIT1, IDC_INTROTEXT, IDC_LICENSEAGREE,
    IDC_LICENSEDISAGREE, IDC_LIST1, IDC_PROGRESS, IDC_SELDIRTEXT, IDC_SHOWDETAILS,
    IDC_SPACEAVAILABLE, IDC_SPACEREQUIRED, IDC_TEXT1, IDC_TEXT2, IDC_TREE1, IDC_UNINSTFROM,
    IDC_VERSTR, IDB_BITMAP1, IDD_INST, IDI_ICON2, NOTIFY_BYE_BYE, SF_RTF, SF_TEXT,
    WM_IN_UPDATEMSG, WM_NOTIFY_CUSTOM_READY, WM_NOTIFY_INIGO_MONTOYA, WM_NOTIFY_INSTPROC_DONE,
    WM_NOTIFY_INSTTYPE_CHANGED, WM_NOTIFY_OUTER_NEXT, WM_NOTIFY_SELCHANGE, WM_NOTIFY_START,
    WM_TREEVIEW_KEYHACK,
};
#[cfg(any(feature = "unicode", not(feature = "ansi")))]
use crate::resource_ids::SF_UNICODE;
use crate::state::{with_active_state, RuntimeCtlColors, StubState};
use crate::string_eval::get_nsis_string;
#[cfg(all(feature = "ansi", not(feature = "unicode")))]
use crate::tchar::acp_bytes_to_str;
use crate::tchar::{
    add_trailing_slash, from_wide, myatoi, myitoa, push_u32_dec, str_to_acp_bytes, to_wide,
    trim_slash_to_end, tstr_eq_ignore_case, validate_filename_str, validpathspec, IS_UNICODE,
};
use crate::win32_util::{
    enable_sh_autocomplete, is_valid_instpath, load_system_library, my_reg_get_str,
    my_shell_execute_ex,
};

// ListView color messages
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

// RichEdit ABI structs (`#pragma pack(4)` in `Richedit.h`!).
#[repr(C, packed(4))]
struct CharRange {
    cp_min: i32,
    cp_max: i32,
}

#[cfg(any(feature = "unicode", not(feature = "ansi")))]
#[repr(C, packed(4))]
struct TextRangeW {
    chrg: CharRange,
    lpstr_text: *mut u16,
}

#[cfg(all(feature = "ansi", not(feature = "unicode")))]
#[repr(C, packed(4))]
struct TextRangeA {
    chrg: CharRange,
    lpstr_text: *mut u8,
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

/// Validates a `RuntimeCtlColors` pointer against NSIS's `IsNSISCtlColor` check.
fn is_nsis_ctl_color(c: &RuntimeCtlColors) -> bool {
    c.lb_style <= 1 && (c.bkmode as u32) <= 2 && (c.flags >> CC_FLAGSSHIFTFORZERO) == 0
}

/// Exact port of `_HandleStaticBkColor` in `Ui.c` lines 137-173.
pub unsafe fn handle_static_bk_color(u_msg: u32, w_param: WPARAM, l_param: LPARAM) -> isize {
    if (WM_CTLCOLOREDIT..=WM_CTLCOLORSTATIC).contains(&u_msg) {
        let ptr = get_window_long_ptr(l_param as HWND, GWLP_USERDATA) as *mut RuntimeCtlColors;
        if !ptr.is_null() {
            let c = &mut *ptr;
            if is_nsis_ctl_color(c) {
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

fn set_dlg_item_text_w(dlg: HWND, id: i32, text: &str) {
    let w = to_wide(text);
    unsafe {
        SetDlgItemTextW(dlg, id, w.as_ptr());
    }
}

fn set_dlg_item_text_from_lang(state: &StubState, dlg: HWND, id: i32, strtab: i32) {
    let text = get_nsis_string(state, strtab);
    set_dlg_item_text_w(dlg, id, &text);
}

fn get_dlg_item_text_w(dlg: HWND, id: i32) -> String {
    let mut buf = [0u16; NSIS_MAX_STRLEN];
    unsafe {
        GetDlgItemTextW(dlg, id, buf.as_mut_ptr(), buf.len() as i32);
    }
    from_wide(&buf)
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
            EnableWindow(ok, if enable { 1 } else { 0 });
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

/// Exact port of `Ui.c::update_caption`.
pub fn update_caption(state: &StubState) -> String {
    let cap = get_nsis_string(state, LANG_CAPTION);
    state.lock_core().caption = cap.clone();
    set_window_text_w(state.hwnd_bg(), &cap);
    cap
}

/// Exact port of `Ui.c::set_language`.
pub fn set_language(state: &StubState) {
    if state.lang_tables.is_empty() {
        return;
    }
    let target_lang = myatoi(&state.language()) as u16;
    let mut lang_mask: u16 = 0xFFFF;
    let selected_idx = loop {
        let mut found = None;
        for idx in (0..state.lang_tables.len()).rev() {
            if ((target_lang ^ state.lang_tables[idx].lang_id) & lang_mask) == 0 {
                found = Some(idx);
                break;
            }
        }
        if let Some(idx) = found {
            break idx;
        }
        if lang_mask == 0xFFFF {
            lang_mask = 0x03FF; // Primary language match
        } else {
            lang_mask = 0; // Fallback to first language
        }
    };

    let lt = &state.lang_tables[selected_idx];
    let dlg_offset = lt.dlg_offset;
    let rtl = lt.rtl;
    let lang_id = lt.lang_id;

    let sec_ptrs: Vec<i32> = {
        let mut core = state.lock_core();
        core.cur_lang_idx = selected_idx;
        core.dlg_offset = dlg_offset;
        core.sections.iter().map(|s| s.meta.name_ptr).collect()
    };
    state.with_exec_flags(|ef| ef.rtl = rtl);
    state.set_language_var(&myitoa(lang_id as i32));

    update_caption(state);

    // Reload section names for the selected language (evaluate outside core lock).
    for (i, ptr) in sec_ptrs.into_iter().enumerate() {
        if ptr != 0 {
            let name = get_nsis_string(state, ptr);
            let mut core = state.lock_core();
            if let Some(sec) = core.sections.get_mut(i) {
                sec.name = name;
            }
        }
    }
}

/// Exact port of `Ui.c::update_status_text`.
pub fn update_status_text(state: &StubState, strtab: i32, text2: Option<&str>) {
    let linsthwnd = state.hwnd_inst_list();
    if linsthwnd.is_null() {
        return;
    }
    let updateflag = state.exec_flags_snapshot().status_update;

    let fresh_base = if (updateflag & 1) == 0 {
        Some(get_nsis_string(state, strtab))
    } else {
        None
    };

    let display_w = {
        let mut core = state.lock_core();
        if let Some(base) = fresh_base {
            core.status_tmp = base;
        }
        let base_len = core.status_tmp.len();
        if let Some(t2) = text2 {
            if base_len + t2.len() >= NSIS_MAX_STRLEN * 2 {
                return;
            }
            core.status_tmp.push_str(t2);
        }
        let w = to_wide(&core.status_tmp);
        if (updateflag & 1) != 0 {
            core.status_tmp.truncate(base_len);
        }
        w
    };

    if (updateflag & 4) == 0 {
        let inst_text = state.hwnd_inst_text();
        if !inst_text.is_null() {
            unsafe {
                SetWindowTextW(inst_text, display_w.as_ptr());
            }
        }
    }
    if (updateflag & 2) == 0 {
        unsafe {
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
}

/// Exact port of `Ui.c::ui_doinstall`.
pub fn ui_doinstall(state: &StubState) -> i32 {
    // 1. Detect default UI language
    let ui_lang = unsafe { GetUserDefaultUILanguage() };
    state.set_language_var(&myitoa(ui_lang as i32));
    set_language(state);

    // 2. Initialize autoclose and plugin API version
    let (hdr_flags, reg_rootkey, reg_key_ptr, reg_val_ptr, inst_dir_ptr) = {
        let core = state.lock_core();
        (
            core.header.flags,
            core.header.install_reg_rootkey,
            core.header.install_reg_key_ptr,
            core.header.install_reg_value_ptr,
            core.header.install_directory_ptr,
        )
    };
    state.with_exec_flags(|ef| {
        ef.autoclose = (hdr_flags & CH_FLAGS_AUTO_CLOSE) as i32;
        ef.plugin_api_version = NSISPIAPIVER_CURR;
    });

    // 3. Read InstallDirRegKey if current $INSTDIR isn't valid
    if !is_valid_instpath(hdr_flags, &state.instdir()) && reg_key_ptr != 0 {
        // Sign-extend predefined 32-bit HKEY_* constants on 64-bit targets (M2).
        let root = (reg_rootkey as i32 as isize) as HKEY;
        let sub = state.get_nsis_string_np(reg_key_ptr.max(0) as usize);
        let val = state.get_nsis_string_np(reg_val_ptr.max(0) as usize);
        let reg_val = my_reg_get_str(
            &state.os_info(),
            state.exec_flags_snapshot().alter_reg_view,
            root,
            &sub,
            &val,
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
            add_trailing_slash(&mut candidate);
            state.set_instdir(&candidate);
        }
    }

    if !is_valid_instpath(hdr_flags, &state.instdir()) {
        let default_dir = get_nsis_string(state, inst_dir_ptr);
        state.set_instdir(&default_dir);
    }

    // 4. Load main icon and create BGGradient window (if enabled)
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

    // 5. Execute .onInit / un.onInit callback and re-apply language (in case .onInit changed $LANGUAGE)
    if execute_callback_function(state, CallbackKind::OnInit) != 0 {
        return 2;
    }
    set_language(state);

    // 6. GUI vs Silent execution
    if state.exec_flags_snapshot().silent == 0 {
        // Defer Common Controls initialization until GUI mode is actually entered.
        unsafe {
            let icc = INITCOMMONCONTROLSEX {
                dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_TREEVIEW_CLASSES
                    | ICC_LISTVIEW_CLASSES
                    | ICC_PROGRESS_CLASS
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
        state.send_plugin_msg(NSPIM_GUIUNLOAD);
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

/// Loads `RICHED20.DLL` (fallback `RICHED32.DLL`) and registers RichEdit class fallback (`Ui.c` lines 411-432).
fn load_richedit_library() {
    let h = load_system_library("RichEd20");
    if h.is_null() {
        let _ = load_system_library("RichEd32");
    }
    let class_20 = to_wide(if IS_UNICODE {
        "RichEdit20W"
    } else {
        "RichEdit20A"
    });
    let class_10 = to_wide("RichEdit");
    unsafe {
        let mut wc: WNDCLASSW = zeroed();
        if GetClassInfoW(null_mut(), class_20.as_ptr(), &mut wc) == 0
            && GetClassInfoW(null_mut(), class_10.as_ptr(), &mut wc) != 0
        {
            wc.lpszClassName = class_20.as_ptr();
            RegisterClassW(&wc);
        }
    }
}

/// Outer wizard `IDD_INST` DialogProc (`Ui.c::DialogProc`).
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
                state.set_hwnd_parent(hwnd_dlg);
                state.set_hwnd_ok(GetDlgItem(hwnd_dlg, IDOK));
                state.set_hwnd_cancel(GetDlgItem(hwnd_dlg, IDCANCEL));
                set_dlg_item_text_from_lang(state, hwnd_dlg, IDC_VERSTR, LANG_BRANDING);
                set_class_long_ptr(hwnd_dlg, GCLP_HICON, state.hicon() as isize);
                let qf = execute_callback_function(state, CallbackKind::OnGuiInit);
                state.set_quit_flag(qf);
                state.lock_core().delta = 1;
            }

            let prev_info = {
                let core = state.lock_core();
                if core.cur_page >= 0 {
                    core.pages
                        .get(core.cur_page as usize)
                        .copied()
                        .map(|p| (p, core.delta))
                } else {
                    None
                }
            };
            if let Some((prev_page, delta)) = prev_info {
                if delta == 1 && execute_code_segment(state, prev_page.leavefunc, null_mut()) != 0 {
                    let cur = state.hwnd_cur();
                    if !cur.is_null() {
                        SendMessageW(cur, WM_IN_UPDATEMSG, 0, 1);
                    }
                    return if state.quit_flag() == 0 { 1 } else { 0 };
                }
                // Custom page: plugins handle WM_NOTIFY_OUTER_NEXT themselves
                if prev_page.dlg_id == 0 {
                    return 0;
                }
            }

            notify_cur_wnd(state, WM_NOTIFY_INIGO_MONTOYA);

            loop {
                let (cur_page, pages_len) = {
                    let mut core = state.lock_core();
                    core.cur_page += core.delta;
                    (core.cur_page, core.pages.len())
                };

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

                let this_page = state.lock_core().pages[cur_page as usize];
                let mut pflags = this_page.flags;

                let click_next = get_nsis_string(state, this_page.clicknext);
                state.set_var(INST_CLICK as usize, &click_next);
                set_dlg_item_text_from_lang(state, hwnd_dlg, IDOK, this_page.next);
                set_dlg_item_text_from_lang(state, hwnd_dlg, IDC_BACK, this_page.back);
                set_dlg_item_text_from_lang(state, hwnd_dlg, IDCANCEL, this_page.cancel);

                let hwnd_back = GetDlgItem(hwnd_dlg, IDC_BACK);
                let aborted = state.exec_flags_snapshot().abort != 0;

                if aborted {
                    pflags &= !(PF_BACK_ENABLE | PF_NEXT_ENABLE);
                    pflags |= PF_CANCEL_ENABLE;
                }

                ShowWindow(hwnd_back, (pflags & PF_BACK_SHOW) as i32);
                EnableWindow(
                    hwnd_back,
                    if (pflags & PF_BACK_ENABLE) != 0 { 1 } else { 0 },
                );
                enable_next(state, (pflags & PF_NEXT_ENABLE) != 0);
                EnableWindow(
                    state.hwnd_cancel(),
                    if (pflags & PF_CANCEL_ENABLE) != 0 { 1 } else { 0 },
                );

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
                let page_cap = get_nsis_string(state, this_page.caption);
                full_cap.push_str(&page_cap);
                set_window_text_w(hwnd_dlg, &full_cap);

                // Call prefunc (or custom page show function); Abort or custom page advances
                if execute_code_segment(state, this_page.prefunc, null_mut()) != 0
                    || this_page.dlg_id == 0
                {
                    continue;
                }

                if this_page.wndproc_id != PWP_COMPLETED {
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

                if this_page.dlg_id > 0 {
                    let proc = page_dlg_proc(this_page.wndproc_id);
                    let dlg_offset = state.lock_core().dlg_offset;
                    let child_id = (this_page.dlg_id + dlg_offset) as u16;
                    let cur = CreateDialogParamW(
                        state.hinstance,
                        child_id as usize as *const u16,
                        hwnd_dlg,
                        proc,
                        cur_page as LPARAM,
                    );
                    state.set_hwnd_cur(cur);
                    if !cur.is_null() {
                        set_dlg_item_text_from_lang(state, cur, IDC_INTROTEXT, this_page.parms[0]);

                        let mut r: RECT = zeroed();
                        GetWindowRect(GetDlgItem(hwnd_dlg, IDC_CHILDRECT), &mut r);
                        let mut pt = POINT {
                            x: r.left,
                            y: r.top,
                        };
                        ScreenToClient(hwnd_dlg, &mut pt);
                        SetWindowPos(
                            cur,
                            null_mut(),
                            pt.x,
                            pt.y,
                            0,
                            0,
                            SWP_NOACTIVATE | SWP_NOSIZE | SWP_NOZORDER,
                        );

                        let _ = execute_code_segment(state, this_page.showfunc, null_mut());
                        if state.quit_flag() != 0 {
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
                } else if execute_callback_function(state, CallbackKind::OnUserAbort) == 0 {
                    state.lock_core().retcode = 1;
                    outer_notify(state, NOTIFY_BYE_BYE);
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

fn page_dlg_proc(
    wndproc_id: i32,
) -> Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> isize> {
    match wndproc_id {
        PWP_LICENSE => Some(license_proc),
        PWP_SELCOM => Some(sel_proc),
        PWP_DIR => Some(dir_proc),
        PWP_INSTFILES => Some(inst_proc),
        PWP_UNINST => Some(uninst_proc),
        _ => None,
    }
}

// ============================================================================
// License Page (`LicenseProc`)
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
/// (`http://`, `https://`, or `mailto:`) and contains no ASCII control characters.
pub(crate) fn is_allowed_link_url(url: &str) -> bool {
    if url.is_empty() || url.bytes().any(|b| b < 0x20 || b == 0x7F) {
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
            let Some((page, lbg)) = ({
                let core = state.lock_core();
                core.pages
                    .get(page_idx)
                    .copied()
                    .map(|p| (p, core.header.license_bg))
            }) else {
                return;
            };

            let raw_lic = state.get_nsis_string_np(state.resolve_strtab(page.parms[1]));
            let mut chars = raw_lic.chars();
            let lt = chars.next().map_or(SF_TEXT, |c| c as usize);
            let body: &str = chars.as_str();

            #[cfg(any(feature = "unicode", not(feature = "ansi")))]
            let (stream_fmt, stream_bytes, text_units) = {
                let units = body.encode_utf16().count();
                if lt == SF_RTF {
                    (SF_RTF, str_to_acp_bytes(body), units)
                } else {
                    let mut bytes = Vec::with_capacity(units * 2);
                    for cu in body.encode_utf16() {
                        bytes.extend_from_slice(&cu.to_le_bytes());
                    }
                    (SF_TEXT | SF_UNICODE, bytes, units)
                }
            };

            #[cfg(all(feature = "ansi", not(feature = "unicode")))]
            let (stream_fmt, stream_bytes, text_units) = {
                let bytes = str_to_acp_bytes(body);
                let units = bytes.len();
                let fmt = if lt == SF_RTF { SF_RTF } else { SF_TEXT };
                (fmt, bytes, units)
            };

            {
                let mut core = state.lock_core();
                core.lic_stream_bytes = stream_bytes;
                core.lic_stream_pos = 0;
            }

            let selected = (page.flags & PF_LICENSE_SELECTED) != 0
                || (page.flags & PF_LICENSE_FORCE_SELECTION) == 0;

            set_dlg_item_text_from_lang(state, hwnd_dlg, IDC_LICENSEAGREE, page.parms[2]);
            set_dlg_item_text_from_lang(state, hwnd_dlg, IDC_LICENSEDISAGREE, page.parms[3]);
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
            let bg_color = if lbg >= 0 {
                lbg as u32
            } else {
                GetSysColor(-lbg)
            };
            SendMessageW(hw_lic, EM_SETBKGNDCOLOR, 0, bg_color as LPARAM);
            SendMessageW(hw_lic, EM_SETEVENTMASK, 0, ENM_LINK | ENM_KEYEVENTS);
            SendMessageW(hw_lic, EM_EXLIMITTEXT, 0, text_units as LPARAM);

            let es = EditStream {
                dw_cookie: 0,
                dw_error: 0,
                pfn_callback: stream_license_cb,
            };
            #[cfg(any(feature = "unicode", not(feature = "ansi")))]
            SendMessageW(
                hw_lic,
                EM_STREAMIN,
                stream_fmt,
                &es as *const EditStream as LPARAM,
            );
            #[cfg(all(feature = "ansi", not(feature = "unicode")))]
            SendMessageA(
                hw_lic,
                EM_STREAMIN,
                stream_fmt,
                &es as *const EditStream as LPARAM,
            );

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
                    core.pages.get(idx).and_then(|p| {
                        if (p.flags & PF_LICENSE_FORCE_SELECTION) != 0 {
                            Some(idx)
                        } else {
                            None
                        }
                    })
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
                    if let Some(page) = core.pages.get_mut(page_idx) {
                        page.flags &= !PF_LICENSE_SELECTED;
                        if checked {
                            page.flags |= PF_LICENSE_SELECTED;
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
                if cp_max > cp_min && ((cp_max - cp_min) as usize) < NSIS_MAX_STRLEN * 2 {
                    let hw_lic = GetDlgItem(hwnd_dlg, IDC_EDIT1);
                    let len = (cp_max - cp_min) as usize + 1;
                    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
                    let url = {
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
                        from_wide(&buf)
                    };
                    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
                    let url = {
                        let mut buf = vec![0u8; len];
                        let tr = TextRangeA {
                            chrg: CharRange { cp_min, cp_max },
                            lpstr_text: buf.as_mut_ptr(),
                        };
                        SendMessageA(
                            hw_lic,
                            EM_GETTEXTRANGE,
                            0,
                            &tr as *const TextRangeA as LPARAM,
                        );
                        acp_bytes_to_str(&buf)
                    };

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
                let parent = with_active_state(|s| s.hwnd_parent()).unwrap_or(null_mut());
                if vk == VK_RETURN {
                    SendMessageW(parent, WM_COMMAND, IDOK as usize, 0);
                } else if vk == VK_ESCAPE {
                    SendMessageW(parent, WM_CLOSE, 0, 0);
                }
                return 1;
            }
        }
    }

    if u_msg == WM_NOTIFY_INIGO_MONTOYA {
        let _ = with_active_state(|state| {
            state.lock_core().lic_ignore_wm_command = true;
        });
    }

    handle_static_bk_color(u_msg, w_param, l_param)
}

// ============================================================================
// Uninstall Confirm Page (`UninstProc`)
// ============================================================================

unsafe extern "system" fn uninst_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            let page = state.lock_core().pages.get(l_param as usize).copied();
            if let Some(page) = page {
                set_dlg_item_text_from_lang(state, hwnd_dlg, IDC_UNINSTFROM, page.parms[1]);
                let dir = state.get_var(page.parms[4].max(0) as usize);
                set_dlg_item_text_w(hwnd_dlg, IDC_EDIT1, &dir);
            }
        });
    }
    handle_static_bk_color(u_msg, w_param, l_param)
}

// ============================================================================
// Disk Space Formatting & Section Sums (`SetSizeText64` / `sumsecsfield`)
// ============================================================================

fn set_size_text_kb(state: &StubState, dlg_item: i32, prefix_strtab: i32, kb: u64) {
    let (intgr, fract, scale_lang) = if (kb >> 32) != 0 {
        ((kb >> 20) as u32, 0u32, LANG_GIGA)
    } else {
        let mut kb32 = kb as u32;
        let (sh, scale) = if kb32 < 1024 {
            (0u32, LANG_KILO)
        } else if kb32 < 1024 * 1024 {
            (10u32, LANG_MEGA)
        } else {
            (20u32, LANG_GIGA)
        };
        if kb32 < u32::MAX - ((1u32 << 20) / 20) {
            kb32 += (1u32 << sh) / 20;
        }
        let intgr = kb32 >> sh;
        let fract = (((kb32 & 0x00FF_FFFF) * 10) >> sh) % 10;
        (intgr, fract, scale)
    };

    let prefix = get_nsis_string(state, prefix_strtab);
    let scale_str = get_nsis_string(state, scale_lang);
    let byte_str = get_nsis_string(state, LANG_BYTE);
    let mut formatted = String::with_capacity(prefix.len() + scale_str.len() + byte_str.len() + 16);
    formatted.push_str(&prefix);
    push_u32_dec(&mut formatted, intgr);
    formatted.push('.');
    push_u32_dec(&mut formatted, fract);
    formatted.push_str(&scale_str);
    formatted.push_str(&byte_str);
    set_dlg_item_text_w(state.hwnd_cur(), dlg_item, &formatted);
}

fn sum_selected_size_kb(state: &StubState) -> u32 {
    state
        .lock_core()
        .sections
        .iter()
        .filter(|s| (s.meta.flags & SF_SELECTED) != 0)
        .map(|s| s.meta.size_kb as u32)
        .fold(0u32, u32::wrapping_add)
}

fn sum_selected_code_size(state: &StubState) -> i32 {
    state
        .lock_core()
        .sections
        .iter()
        .filter(|s| (s.meta.flags & SF_SELECTED) != 0)
        .map(|s| s.meta.code_size)
        .fold(0i32, i32::wrapping_add)
}

// ============================================================================
// Directory Selection Page (`DirProc` & `BrowseCallbackProc`)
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
            state.set_var(var_idx, &cur);
            let w = to_wide(&cur);
            SendMessageW(hwnd, BFFM_SETSELECTIONW, 1, w.as_ptr() as LPARAM);
        });
    } else if u_msg == BFFM_SELCHANGED {
        let _ = with_active_state(|state| {
            let mut buf = [0u16; NSIS_MAX_STRLEN];
            let got = SHGetPathFromIDListW(l_param as *const _, buf.as_mut_ptr()) != 0;
            let ok = if got {
                let p = from_wide(&buf);
                state.set_var(var_idx, &p);
                execute_callback_function(state, CallbackKind::OnVerifyInstDir) == 0
            } else {
                false
            };
            SendMessageW(hwnd, BFFM_ENABLEOK, 0, if ok { 1 } else { 0 });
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
            let page = {
                let core = state.lock_core();
                core.pages.get(core.cur_page as usize).copied()
            };
            if let Some(page) = page {
                let var_idx = page.parms[4].max(0) as usize;
                let dir = validate_filename_str(&get_dlg_item_text_w(hwnd_dlg, IDC_DIR));
                state.set_var(var_idx, &dir);
            }
        });
    }

    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            let page = state.lock_core().pages.get(l_param as usize).copied();
            if let Some(page) = page {
                let var_idx = page.parms[4].max(0) as usize;
                let mut dir = state.get_var(var_idx);
                if validpathspec(&dir) && crate::tchar::skip_root(&dir).is_none() {
                    add_trailing_slash(&mut dir);
                    state.set_var(var_idx, &dir);
                }

                // Ensure m_curwnd is up to date before SetWindowText triggers EN_CHANGE (bug #1209843)
                state.set_hwnd_cur(hwnd_dlg);

                let h_dir = GetDlgItem(hwnd_dlg, IDC_DIR);
                set_window_text_w(h_dir, &dir);
                set_dlg_item_text_from_lang(state, hwnd_dlg, IDC_BROWSE, page.parms[2]);
                set_dlg_item_text_from_lang(state, hwnd_dlg, IDC_SELDIRTEXT, page.parms[1]);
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
                let page = {
                    let core = state.lock_core();
                    core.pages.get(core.cur_page as usize).copied()
                };
                let Some(page) = page else {
                    return false;
                };
                let var_idx = page.parms[4].max(0) as usize;
                let title_str = get_nsis_string(state, page.parms[3]);
                let title_w = to_wide(&title_str);
                let mut display_buf = [0u16; NSIS_MAX_STRLEN];

                let mut bi: BROWSEINFOW = zeroed();
                bi.hwndOwner = hwnd_dlg;
                bi.pszDisplayName = display_buf.as_mut_ptr();
                bi.lpszTitle = title_w.as_ptr();
                bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
                bi.lpfn = Some(browse_callback_proc);
                bi.lParam = var_idx as LPARAM;

                // Called with ZERO locks held so `browse_callback_proc` can re-enter cleanly.
                let idlist = SHBrowseForFolderW(&bi);
                if !idlist.is_null() {
                    CoTaskMemFree(idlist as *const c_void);
                    let mut dir = state.get_var(var_idx);
                    add_trailing_slash(&mut dir);

                    let auto_append = state.lock_core().header.install_directory_auto_append;
                    if auto_append != 0 && var_idx == INST_INSTDIR as usize {
                        let post_str = get_nsis_string(state, auto_append);
                        let disp = from_wide(&display_buf);
                        if !tstr_eq_ignore_case(&post_str, &disp) {
                            dir.push_str(&post_str);
                        }
                    }

                    state.set_var(var_idx, &dir);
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
            let (page, hdr_flags) = {
                let core = state.lock_core();
                let Some(page) = core.pages.get(core.cur_page as usize).copied() else {
                    return;
                };
                (page, core.header.flags)
            };
            let var_idx = page.parms[4].max(0) as usize;
            let dir = get_dlg_item_text_w(hwnd_dlg, IDC_DIR);
            state.set_var(var_idx, &dir);

            let mut error: i32 = if is_valid_instpath(hdr_flags, &dir) {
                0
            } else {
                NSIS_INSTDIR_INVALID
            };

            // Query free space on the deepest existing parent directory (NTFS mount points!)
            let mut available_kb: Option<u64> = None;
            let mut probe = dir;
            loop {
                let probe_w = to_wide(&probe);
                let mut free_caller = 0u64;
                let mut total_bytes = 0u64;
                let mut total_free = 0u64;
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
                if avail < total_kb as u64 {
                    error = NSIS_INSTDIR_NOT_ENOUGH_SPACE;
                }
            }

            if state.lang_str_tab(LANG_SPACE_REQ) != 0 {
                set_size_text_kb(state, IDC_SPACEREQUIRED, LANG_SPACE_REQ, total_kb as u64);
                if let Some(avail) = available_kb {
                    set_size_text_kb(state, IDC_SPACEAVAILABLE, LANG_SPACE_AVAIL, avail);
                } else {
                    set_dlg_item_text_w(hwnd_dlg, IDC_SPACEAVAILABLE, "");
                }
            }

            state.with_exec_flags(|ef| ef.instdir_error = error);

            if error == 0 {
                error = execute_callback_function(state, CallbackKind::OnVerifyInstDir);
            }
            if (page.flags & PF_DIR_NO_BTN_DISABLE) != 0 {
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
// Component Selection Page (`SelProc`, `newTreeWndProc`, `RefreshComponents`)
// ============================================================================

fn execute_callback_with_r0_int(state: &StubState, cb: CallbackKind, r0_val: i32) {
    let saved = state.get_var(0);
    state.set_var(0, &myitoa(r0_val));
    let _ = execute_callback_function(state, cb);
    state.set_var(0, &saved);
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
    // Snapshot tree updates under a short lock, then send TVM_* messages unlocked.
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
            let (page, install_types, sec_snapshot) = {
                let mut core = state.lock_core();
                let Some(page) = core.pages.get(page_idx).copied() else {
                    return;
                };
                core.selcom.tree_items = vec![0; core.sections.len()];
                core.selcom.last_selected_tree_item = -1;
                let secs: Vec<(u32, String)> = core
                    .sections
                    .iter()
                    .map(|s| (s.meta.flags, s.name.clone()))
                    .collect();
                (page, core.header.install_types, secs)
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
            ImageList_AddMasked(h_il, hbm as _, 0x00FF_00FF); // RGB(255, 0, 255)
            {
                let mut core = state.lock_core();
                core.selcom.old_tree_wndproc = old_proc;
                core.selcom.image_list = h_il;
            }

            SendMessageW(
                hwnd_tree,
                TVM_SETIMAGELIST,
                TVSIL_STATE as usize,
                h_il as LPARAM,
            );
            if SendMessageW(hwnd_tree, TVM_GETITEMHEIGHT, 0, 0) < 16 {
                SendMessageW(hwnd_tree, TVM_SETITEMHEIGHT, 16, 0);
            }
            if !hbm.is_null() {
                DeleteObject(hbm);
            }

            let mut no_combo: usize = 2;
            for (i, &it_strtab) in install_types
                .iter()
                .enumerate()
                .take(NSIS_MAX_INST_TYPES + 1)
            {
                if it_strtab != 0 {
                    if i != NSIS_MAX_INST_TYPES {
                        no_combo = 0;
                    }
                    let label = get_nsis_string(state, it_strtab);
                    let label_w = to_wide(&label);
                    let j = SendMessageW(hwnd_combo, CB_ADDSTRING, 0, label_w.as_ptr() as LPARAM);
                    if j != CB_ERR as isize {
                        SendMessageW(hwnd_combo, CB_SETITEMDATA, j as usize, i as LPARAM);
                    }
                }
            }

            set_dlg_item_text_from_lang(state, hwnd_dlg, IDC_TEXT1, page.parms[1 + no_combo]);
            set_dlg_item_text_from_lang(state, hwnd_dlg, IDC_TEXT2, page.parms[2 + no_combo]);

            let mut do_lines = false;
            let mut par: HTREEITEM = 0;
            let mut new_tree_items = vec![0 as HTREEITEM; sec_snapshot.len()];

            for (x, (flags, name)) in sec_snapshot.into_iter().enumerate() {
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

                    if (flags & SF_SECGRP) != 0 {
                        tv.Anonymous.item.mask |= TVIF_CHILDREN;
                        tv.Anonymous.item.cChildren = 1;
                        let item = SendMessageW(
                            hwnd_tree,
                            TVM_INSERTITEMW,
                            0,
                            &tv as *const TVINSERTSTRUCTW as LPARAM,
                        ) as HTREEITEM;
                        par = item;
                        new_tree_items[x] = item;
                        do_lines = true;
                    } else if (flags & SF_SECGRPEND) != 0 {
                        par = SendMessageW(
                            hwnd_tree,
                            TVM_GETNEXTITEM,
                            TVGN_PARENT as usize,
                            par as LPARAM,
                        ) as HTREEITEM;
                    } else {
                        let item = SendMessageW(
                            hwnd_tree,
                            TVM_INSERTITEMW,
                            0,
                            &tv as *const TVINSERTSTRUCTW as LPARAM,
                        ) as HTREEITEM;
                        new_tree_items[x] = item;
                    }
                }
            }

            state.lock_core().selcom.tree_items = new_tree_items;

            if !do_lines {
                let style = get_window_long_ptr(hwnd_tree, GWL_STYLE) as u32;
                set_window_long_ptr(hwnd_tree, GWL_STYLE, (style & !TVS_LINESATROOT) as isize);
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
                // Hit-test TreeView unlocked BEFORE taking core lock.
                let secid = tree_get_selected_section(hwnd_tree, u_msg != WM_TREEVIEW_KEYHACK);
                let toggled = with_active_state(|state| {
                    let mut core = state.lock_core();
                    if (core.header.flags & CH_FLAGS_NO_CUSTOM) != 0 {
                        return None;
                    }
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
                    let recalc_insttype = (core.header.flags & CH_FLAGS_COMP_ONLY_ON_CUSTOM) == 0;
                    Some(((idx + 1) as WPARAM, if recalc_insttype { 1isize } else { 0 }))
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
                if whichcfg == CB_ERR
                    || (whichcfg as usize) > NSIS_MAX_INST_TYPES
                    || core.header.install_types[whichcfg as usize] == 0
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
                        &core.header,
                        &core.sections,
                        Some(&core.selcom.tree_items),
                    );
                    set_inst_type(&mut core.sections, inst_type);
                    let mut cbi = 0usize;
                    for &it in core.header.install_types.iter().take(inst_type) {
                        if it != 0 {
                            cbi += 1;
                        }
                    }
                    (cbi, inst_type)
                };
                SendMessageW(hwnd_combo, CB_SETCURSEL, cbi, 0);
                l_param = inst_type as LPARAM;
                u_msg = WM_NOTIFY_INSTTYPE_CHANGED;
            }

            {
                let mut core = state.lock_core();
                refresh_section_groups(&mut core.sections);
            }
            refresh_components(state, hwnd_tree);

            if state.lang_str_tab(LANG_SPACE_REQ) != 0 {
                let total_kb = sum_selected_size_kb(state);
                set_size_text_kb(state, IDC_SPACEREQUIRED, LANG_SPACE_REQ, total_kb as u64);
            }
        });
    }

    if u_msg == WM_NOTIFY_INSTTYPE_CHANGED {
        let comp_only_custom =
            with_active_state(|s| (s.header_flags() & CH_FLAGS_COMP_ONLY_ON_CUSTOM) != 0)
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
// Install Files Page (`InstProc` & `install_thread`)
// ============================================================================

/// Executes all selected sections sequentially (`install_thread` core logic).
pub fn run_sections_install(state: &StubState, progress_hwnd: HWND) -> i32 {
    let num = state.lock_core().sections.len();
    for i in 0..num {
        let (selected, code) = {
            let core = state.lock_core();
            let s = &core.sections[i].meta;
            ((s.flags & SF_SELECTED) != 0, s.code)
        };
        if selected && execute_code_segment(state, code, progress_hwnd) != 0 {
            state.with_exec_flags(|ef| ef.abort = ef.abort.wrapping_add(1));
            break;
        }
    }
    state.exec_flags_snapshot().abort
}

unsafe extern "system" fn install_thread_proc(param: *mut c_void) -> u32 {
    let progress_hwnd = param as HWND;
    with_active_state(|state| {
        state.or_ole_hr(OleInitialize(null()));

        // Workaround for NSIS bug #1400995 (send WM_NULL before any MB_TOPMOST MessageBox)
        notify_cur_wnd(state, WM_NULL);

        let abort = run_sections_install(state, progress_hwnd);

        notify_cur_wnd(state, WM_NOTIFY_INSTPROC_DONE);
        OleUninitialize();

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
            let (page, lb_bg, lb_fg, flags) = {
                let mut core = state.lock_core();
                let Some(page) = core.pages.get(page_idx).copied() else {
                    return;
                };
                core.progress_bar_pos = 0;
                core.last_progress_scaled = usize::MAX;
                (
                    page,
                    core.header.lb_bg as i32,
                    core.header.lb_fg as i32,
                    core.header.flags,
                )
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
            if lb_bg >= 0 {
                SendMessageW(linsthwnd, LVM_SETBKCOLOR, 0, lb_bg as LPARAM);
                SendMessageW(linsthwnd, LVM_SETTEXTBKCOLOR, 0, lb_bg as LPARAM);
            }
            if lb_fg >= 0 {
                SendMessageW(linsthwnd, LVM_SETTEXTCOLOR, 0, lb_fg as LPARAM);
            }

            set_dlg_item_text_from_lang(state, hwnd_dlg, IDC_SHOWDETAILS, page.parms[1]);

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
                SendMessageW(progress_hwnd, PBM_SETBARCOLOR, 0, lb_fg as LPARAM);
                SendMessageW(progress_hwnd, PBM_SETBKCOLOR, 0, lb_bg as LPARAM);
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
            CloseHandle(h_thread);
        }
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
            if state.quit_flag() != 0 {
                state.lock_core().retcode = 2;
                outer_notify(state, NOTIFY_BYE_BYE);
            } else {
                ShowWindow(state.hwnd_parent(), SW_SHOWNA);
                if state.exec_flags_snapshot().abort == 0 {
                    let page = {
                        let core = state.lock_core();
                        core.pages.get(core.cur_page as usize).copied()
                    };
                    if let Some(page) = page {
                        update_status_text(state, page.parms[2], None);
                    }
                }
                outer_notify(state, 1);
            }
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
                    let copy_label = to_wide(&get_nsis_string(state, LANG_COPYDETAILS));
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
                        let mut row_buf = vec![0u16; NSIS_MAX_STRLEN * 4];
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
                        let wide = to_wide(&all_text);
                        let cb = wide.len() * size_of::<u16>();
                        if OpenClipboard(null_mut()) != 0 {
                            EmptyClipboard();
                            let hmem: HGLOBAL = GlobalAlloc(GHND, cb);
                            if !hmem.is_null() {
                                let dst = GlobalLock(hmem) as *mut u16;
                                if !dst.is_null() {
                                    std::ptr::copy_nonoverlapping(
                                        wide.as_ptr(),
                                        dst,
                                        wide.len(),
                                    );
                                    GlobalUnlock(hmem);
                                }
                                SetClipboardData(CF_UNICODETEXT, hmem);
                            }
                            CloseClipboard();
                        }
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
