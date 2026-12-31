//! Native pure-Rust Win32 `StartMenu` wizard page implementation (zero external DLLs).
//!
//! Matches upstream `StartMenu.dll` dialog/control parity:
//! - Control IDs: `IDC_SM_TEXT` (`1001`), `IDC_SM_LOCATION` (`1002`), `IDC_SM_IMAGE` (`1003`),
//!   `IDC_SM_DIRLIST` (`1004`), `IDC_SM_CHECK` (`1005`)
//! - Switches: `/noicon`, `/rtl`, `/autoadd`, `/text <str>`, `/lastused <str>`,
//!   `/checknoshortcuts <str>`
//! - Leading `>` prefix convention for disabled shortcut creation

use std::mem::zeroed;
use std::ptr::null_mut;

use rsis_core::vm::{KnownFolderId, StartMenuOp};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{GetDC, GetDeviceCaps, ReleaseDC, ScreenToClient, LOGPIXELSY};
use windows_sys::Win32::Storage::FileSystem::{
    FindClose, FindFirstFileW, FindNextFileW, FILE_ATTRIBUTE_DIRECTORY, WIN32_FIND_DATAW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, CreateDialogIndirectParamW, DestroyWindow, DispatchMessageW, GetClientRect,
    GetDlgItem, GetDlgItemTextW, GetMessageW, GetWindowRect, IsDialogMessageW, IsWindow,
    MapDialogRect, PostMessageW, PostQuitMessage, SendMessageW, SetDlgItemTextW, SetWindowPos,
    ShowWindow, TranslateMessage, BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX,
    DLGTEMPLATE, EN_CHANGE, ES_AUTOHSCROLL, GWLP_WNDPROC, IDOK, IMAGE_ICON, LBN_SELCHANGE,
    LB_ADDSTRING, LB_ERR, LB_GETCURSEL, LB_GETTEXT, LB_GETTEXTLEN, LBS_NOTIFY, LBS_SORT, MSG,
    STM_SETICON, SWP_NOACTIVATE, SWP_NOZORDER, SW_SHOW, WM_COMMAND, WM_CTLCOLORMSGBOX,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_GETFONT, WM_NULL, WNDPROC, WS_BORDER, WS_CHILD,
    WS_EX_CLIENTEDGE, WS_EX_LAYOUTRTL, WS_EX_RTLREADING, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

const SS_ICON: u32 = 0x0000_0003;

use crate::nsdialogs::build_empty_child_dlg_template;
use crate::resource_ids::{
    IDC_CHILDRECT, IDC_SM_CHECK, IDC_SM_DIRLIST, IDC_SM_IMAGE, IDC_SM_LOCATION, IDC_SM_TEXT,
    NOTIFY_BYE_BYE, WM_NOTIFY_CUSTOM_READY, WM_NOTIFY_OUTER_NEXT,
};
use crate::state::{with_active_state, StubState};
use crate::tchar::{add_trailing_slash, from_wide, iptrtostr, to_wide, validpathspec, WIN32_PATH_BUF_LEN};
use crate::ui::{
    apply_child_dialog_theme, create_child_ctrl, get_window_long_ptr, read_list_item_text,
    set_window_long_ptr,
};
use crate::vm::{execute_page_callback_status, Value};
use crate::win32_util::resolve_known_folder_id;

/// Parsed configuration from `StartMenu::Init` switches & folder argument.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StartMenuConfig {
    pub no_icon: bool,
    pub rtl: bool,
    pub auto_add: bool,
    pub header_text: String,
    pub default_folder: String,
    pub last_used: Option<String>,
    pub check_no_shortcuts_label: Option<String>,
    pub no_shortcuts_checked: bool,
}

/// Parses upstream `StartMenu::Init` arguments (`/noicon`, `/rtl`, `/autoadd`, `/text`,
/// `/lastused`, `/checknoshortcuts`, and the default folder name).
pub fn parse_startmenu_args(raw_args: &[String]) -> StartMenuConfig {
    let mut cfg = StartMenuConfig::default();
    let mut i = 0usize;
    while i < raw_args.len() {
        let tok = raw_args[i].as_str();
        if tok.eq_ignore_ascii_case("/noicon") {
            cfg.no_icon = true;
        } else if tok.eq_ignore_ascii_case("/rtl") {
            cfg.rtl = true;
        } else if tok.eq_ignore_ascii_case("/autoadd") {
            cfg.auto_add = true;
        } else if tok.eq_ignore_ascii_case("/text") {
            if i + 1 < raw_args.len() {
                i += 1;
                cfg.header_text = raw_args[i].clone();
            }
        } else if tok.eq_ignore_ascii_case("/lastused") {
            if i + 1 < raw_args.len() {
                i += 1;
                let lu = raw_args[i].clone();
                if let Some(stripped) = lu.strip_prefix('>') {
                    cfg.no_shortcuts_checked = true;
                    cfg.last_used = Some(stripped.to_string());
                } else {
                    cfg.last_used = Some(lu);
                }
            }
        } else if tok.eq_ignore_ascii_case("/checknoshortcuts") {
            if i + 1 < raw_args.len() {
                i += 1;
                cfg.check_no_shortcuts_label = Some(raw_args[i].clone());
            }
        } else if !tok.starts_with('/') {
            cfg.default_folder = tok.to_string();
        }
        i += 1;
    }

    if cfg.header_text.is_empty() {
        cfg.header_text = String::from(
            "Select the Start Menu folder in which you would like to create the program's shortcuts.",
        );
    }
    cfg
}

/// Formats the resulting Start Menu selection (`">folder"` if shortcuts disabled, else `"folder"`).
pub fn format_startmenu_selection(folder: &str, no_shortcuts: bool) -> String {
    let clean = folder.trim_start_matches('>');
    if no_shortcuts {
        let mut out = String::with_capacity(clean.len() + 1);
        out.push('>');
        out.push_str(clean);
        out
    } else {
        clean.to_string()
    }
}

/// Joins an existing Start Menu folder and `default_folder` without introducing double backslashes.
pub fn format_startmenu_autoadd(picked: &str, default_folder: &str) -> String {
    let left = picked.trim_end_matches('\\');
    let right = default_folder.trim_start_matches('\\');
    if right.is_empty() {
        return left.to_string();
    }
    if left.is_empty() {
        return right.to_string();
    }
    let mut out = String::with_capacity(left.len() + 1 + right.len());
    out.push_str(left);
    out.push('\\');
    out.push_str(right);
    out
}

fn is_reserved_dos_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates a Start Menu relative folder name, rejecting empty input, `..`/`.`, rooted paths,
/// invalid Windows filename characters, trailing dots/spaces, empty segments, and DOS device names.
pub fn validate_startmenu_folder(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(' ').trim_end_matches('\\');
    if trimmed.is_empty() {
        return None;
    }
    if validpathspec(trimmed) || trimmed.starts_with('\\') || trimmed.starts_with('/') {
        return None;
    }
    if trimmed
        .chars()
        .any(|ch| (ch as u32) <= 31 || matches!(ch, '*' | '?' | '"' | '<' | '>' | '|' | ':' | '/'))
    {
        return None;
    }
    for seg in trimmed.split('\\') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_reserved_dos_name(seg)
        {
            return None;
        }
    }
    Some(trimmed.to_string())
}

/// Active `StartMenu` page state stored on [`StubState`].
pub struct StartMenuState {
    pub config: StartMenuConfig,
    pub hwnd_dlg: HWND,
    pub old_parent_proc: WNDPROC,
    pub show_active: bool,
    pub result_action: Option<isize>,
    pub selected_folder: String,
    pub no_shortcuts: bool,
}

// SAFETY: Win32 handles are serialized by `Win32Mutex` and used only on the GUI thread.
unsafe impl Send for StartMenuState {}

impl Default for StartMenuState {
    fn default() -> Self {
        Self {
            config: StartMenuConfig::default(),
            hwnd_dlg: null_mut(),
            old_parent_proc: None,
            show_active: false,
            result_action: None,
            selected_folder: String::new(),
            no_shortcuts: false,
        }
    }
}

#[inline]
fn loword(x: usize) -> u16 {
    (x & 0xFFFF) as u16
}
#[inline]
fn hiword(x: usize) -> u16 {
    ((x >> 16) & 0xFFFF) as u16
}

unsafe fn update_ok_btn_for_startmenu(hwnd_dlg: HWND) {
    let Some(parent) = with_active_state(|s| s.hwnd_parent()) else {
        return;
    };
    if parent.is_null() {
        return;
    }
    let h_ok = GetDlgItem(parent, IDOK);
    if h_ok.is_null() {
        return;
    }
    let h_chk = GetDlgItem(hwnd_dlg, IDC_SM_CHECK);
    let no_sc = !h_chk.is_null() && SendMessageW(h_chk, BM_GETCHECK, 0, 0) != 0;
    if no_sc {
        EnableWindow(h_ok, 1);
        return;
    }
    let mut buf = [0u16; WIN32_PATH_BUF_LEN];
    GetDlgItemTextW(hwnd_dlg, IDC_SM_LOCATION, buf.as_mut_ptr(), buf.len() as i32);
    let text = from_wide(&buf);
    EnableWindow(h_ok, i32::from(validate_startmenu_folder(&text).is_some()));
}

unsafe extern "system" fn sm_dialog_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if let Some(res) = crate::ui::handle_dark_button_customdraw(hwnd_dlg, u_msg, l_param) {
        return res;
    }

    if (WM_CTLCOLORMSGBOX..=WM_CTLCOLORSTATIC).contains(&u_msg) {
        if let Some(parent) = with_active_state(|s| s.hwnd_parent()) {
            if !parent.is_null() {
                return SendMessageW(parent, u_msg, w_param, l_param);
            }
        }
        return 0;
    }

    if u_msg == WM_DESTROY {
        let _ = with_active_state(|state| {
            crate::ui::free_child_dialog_ctl_colors(state, hwnd_dlg);
        });
        return 0;
    }

    if u_msg == WM_COMMAND {
        let ctl_id = loword(w_param) as i32;
        let code = hiword(w_param) as u32;
        if ctl_id == IDC_SM_DIRLIST && code == LBN_SELCHANGE {
            let h_list = GetDlgItem(hwnd_dlg, IDC_SM_DIRLIST);
            let sel = SendMessageW(h_list, LB_GETCURSEL, 0, 0);
            if sel != LB_ERR as isize {
                let picked =
                    read_list_item_text(h_list, LB_GETTEXTLEN, LB_GETTEXT, sel as usize);
                let (auto_add, def_folder) = with_active_state(|s| {
                    let sm = s.startmenu.lock();
                    (sm.config.auto_add, sm.config.default_folder.clone())
                })
                .unwrap_or((false, String::new()));
                let out = if auto_add && !def_folder.is_empty() {
                    format_startmenu_autoadd(&picked, &def_folder)
                } else {
                    picked
                };
                let w = to_wide(&out);
                SetDlgItemTextW(hwnd_dlg, IDC_SM_LOCATION, w.as_ptr());
                update_ok_btn_for_startmenu(hwnd_dlg);
            }
        } else if ctl_id == IDC_SM_LOCATION && code == EN_CHANGE {
            update_ok_btn_for_startmenu(hwnd_dlg);
        } else if ctl_id == IDC_SM_CHECK && code == BN_CLICKED {
            let h_chk = GetDlgItem(hwnd_dlg, IDC_SM_CHECK);
            let checked = SendMessageW(h_chk, BM_GETCHECK, 0, 0) != 0;
            let en = i32::from(!checked);
            EnableWindow(GetDlgItem(hwnd_dlg, IDC_SM_LOCATION), en);
            EnableWindow(GetDlgItem(hwnd_dlg, IDC_SM_DIRLIST), en);
            update_ok_btn_for_startmenu(hwnd_dlg);
        }
    }
    0
}

unsafe extern "system" fn sm_parent_subclass_proc(
    hwnd: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    if u_msg == WM_NOTIFY_OUTER_NEXT {
        let delta = w_param as isize;
        let should_exit = with_active_state(|state| {
            let hwnd_dlg = state.startmenu.lock().hwnd_dlg;
            let mut buf = [0u16; WIN32_PATH_BUF_LEN];
            if !hwnd_dlg.is_null() {
                GetDlgItemTextW(hwnd_dlg, IDC_SM_LOCATION, buf.as_mut_ptr(), buf.len() as i32);
            }
            let raw_folder = from_wide(&buf);
            let h_chk = if !hwnd_dlg.is_null() {
                GetDlgItem(hwnd_dlg, IDC_SM_CHECK)
            } else {
                null_mut()
            };
            let no_sc = !h_chk.is_null() && SendMessageW(h_chk, BM_GETCHECK, 0, 0) != 0;

            let folder = if delta == 1 && !no_sc {
                let Some(valid) = validate_startmenu_folder(&raw_folder) else {
                    let h_ok = GetDlgItem(hwnd, IDOK);
                    if !h_ok.is_null() {
                        EnableWindow(h_ok, 0);
                    }
                    return false;
                };
                valid
            } else {
                raw_folder
            };

            {
                let mut sm = state.startmenu.lock();
                sm.selected_folder = folder;
                sm.no_shortcuts = no_sc;
            }

            if delta == 1 {
                let leave_func = {
                    let cur = state.lock_ui().cur_page;
                    (cur >= 0)
                        .then(|| {
                            state
                                .manifest
                                .pages
                                .get(cur as usize)
                                .and_then(|p| p.leave_func)
                        })
                        .flatten()
                };
                if let Some(lf) = leave_func {
                    let res = execute_page_callback_status(state, lf, null_mut());
                    if state.quit_flag() != 0 {
                        let mut sm = state.startmenu.lock();
                        sm.result_action = Some(NOTIFY_BYE_BYE);
                        sm.show_active = false;
                        return true;
                    }
                    if res != 0 {
                        return false;
                    }
                }
            }

            let mut sm = state.startmenu.lock();
            sm.result_action = Some(if state.quit_flag() != 0 {
                NOTIFY_BYE_BYE
            } else {
                delta
            });
            sm.show_active = false;
            true
        })
        .unwrap_or(true);
        if should_exit {
            PostMessageW(hwnd, WM_NULL, 0, 0);
        }
        return 0;
    }

    let old_proc = with_active_state(|s| s.startmenu.lock().old_parent_proc).flatten();
    if let Some(proc) = old_proc {
        CallWindowProcW(Some(proc), hwnd, u_msg, w_param, l_param)
    } else {
        0
    }
}

fn populate_startmenu_folders(state: &StubState, h_list: HWND) {
    let ef = state.exec_flags_snapshot();
    let mut sm_dir = resolve_known_folder_id(
        KnownFolderId::SmPrograms,
        state.hwnd_parent(),
        ef.all_user_var != 0,
        &state.os_info,
        ef.reg_view_sam_bits(),
    );
    if sm_dir.is_empty() {
        return;
    }
    add_trailing_slash(&mut sm_dir);
    sm_dir.push('*');
    let pat_w = to_wide(&sm_dir);
    let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
    let h = unsafe { FindFirstFileW(pat_w.as_ptr(), &mut fd) };
    if h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return;
    }
    loop {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            let name = from_wide(&fd.cFileName);
            if name != "." && name != ".." {
                let w = to_wide(&name);
                unsafe {
                    SendMessageW(h_list, LB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                }
            }
        }
        if unsafe { FindNextFileW(h, &mut fd) } == 0 {
            break;
        }
    }
    unsafe {
        FindClose(h);
    }
}

unsafe fn create_startmenu_dialog(
    state: &StubState,
    hwnd_parent: HWND,
    cfg: &StartMenuConfig,
    init_folder: &str,
) -> HWND {
    let rtl = cfg.rtl || state.exec_flags_snapshot().rtl != 0;
    let ex = if rtl {
        WS_EX_LAYOUTRTL | WS_EX_RTLREADING
    } else {
        0
    };
    let tpl = build_empty_child_dlg_template(ex);
    let hwnd_dlg = CreateDialogIndirectParamW(
        state.hinstance,
        tpl.as_ptr() as *const DLGTEMPLATE,
        hwnd_parent,
        Some(sm_dialog_proc),
        0,
    );
    if hwnd_dlg.is_null() {
        return null_mut();
    }

    let h_rect = GetDlgItem(hwnd_parent, IDC_CHILDRECT);
    let mut r: RECT = zeroed();
    if !h_rect.is_null() {
        GetWindowRect(h_rect, &mut r);
    } else {
        GetClientRect(hwnd_parent, &mut r);
    }
    let mut pt = POINT {
        x: r.left,
        y: r.top,
    };
    if !h_rect.is_null() {
        ScreenToClient(hwnd_parent, &mut pt);
    }

    // DPI-aware layout via `MapDialogRect(hwnd_parent)` + `LOGPIXELSY`.
    let hdc = GetDC(hwnd_parent);
    let dpi = if !hdc.is_null() {
        let d = GetDeviceCaps(hdc, LOGPIXELSY as i32);
        ReleaseDC(hwnd_parent, hdc);
        d.max(96)
    } else {
        96
    };
    let mut dlu_unit = RECT {
        left: 0,
        top: 0,
        right: 100,
        bottom: 100,
    };
    MapDialogRect(hwnd_parent, &mut dlu_unit);
    let sx = dlu_unit.right.max(100);
    let sy = dlu_unit.bottom.max(100);
    let dx = |dlu: i32| ((dlu as i64 * sx as i64 + 50) / 100) as i32;
    let dy = |dlu: i32| ((dlu as i64 * sy as i64 + 50) / 100) as i32;

    let width = (r.right - r.left).max(dx(180));
    let height = (r.bottom - r.top).max(dy(100));
    SetWindowPos(
        hwnd_dlg,
        null_mut(),
        pt.x,
        pt.y,
        width,
        height,
        SWP_NOZORDER | SWP_NOACTIVATE,
    );

    let hfont = SendMessageW(hwnd_parent, WM_GETFONT, 0, 0);
    let icon_sz = (32 * dpi + 48) / 96;
    let gap = dy(4).max(4);
    let text_h = dy(24).max(icon_sz);
    let edit_h = dy(14).max(20);
    let check_h = dy(11).max(16);

    // 1003: optional icon
    let text_x = if cfg.no_icon {
        0
    } else {
        let h_img = create_child_ctrl(
            0,
            "STATIC",
            None,
            WS_CHILD | WS_VISIBLE | SS_ICON,
            0,
            0,
            icon_sz,
            icon_sz,
            hwnd_dlg,
            IDC_SM_IMAGE,
            state.hinstance,
            0,
        );
        if !h_img.is_null() && !state.hicon().is_null() {
            SendMessageW(h_img, STM_SETICON, state.hicon() as usize, IMAGE_ICON as isize);
        }
        icon_sz + gap * 2
    };

    // 1001: header text
    let _ = create_child_ctrl(
        0,
        "STATIC",
        Some(&cfg.header_text),
        WS_CHILD | WS_VISIBLE,
        text_x,
        0,
        (width - text_x).max(1),
        text_h,
        hwnd_dlg,
        IDC_SM_TEXT,
        state.hinstance,
        hfont,
    );

    let edit_y = text_h + gap;
    // 1002: folder location edit box
    let h_loc = create_child_ctrl(
        WS_EX_CLIENTEDGE,
        "EDIT",
        Some(init_folder),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        0,
        edit_y,
        width,
        edit_h,
        hwnd_dlg,
        IDC_SM_LOCATION,
        state.hinstance,
        hfont,
    );

    let list_y = edit_y + edit_h + gap;
    let check_reserve = if cfg.check_no_shortcuts_label.is_some() {
        check_h + gap
    } else {
        0
    };

    // 1004: existing Start Menu directory listbox
    let h_list = create_child_ctrl(
        WS_EX_CLIENTEDGE,
        "LISTBOX",
        None,
        WS_CHILD
            | WS_VISIBLE
            | WS_TABSTOP
            | WS_BORDER
            | WS_VSCROLL
            | LBS_NOTIFY as u32
            | LBS_SORT as u32,
        0,
        list_y,
        width,
        (height - list_y - check_reserve).max(dy(24)),
        hwnd_dlg,
        IDC_SM_DIRLIST,
        state.hinstance,
        hfont,
    );
    if !h_list.is_null() {
        populate_startmenu_folders(state, h_list);
    }

    // 1005: optional "Do not create shortcuts" checkbox
    if let Some(ref lbl) = cfg.check_no_shortcuts_label {
        let h_chk = create_child_ctrl(
            0,
            "BUTTON",
            Some(lbl),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            0,
            (height - check_h).max(list_y),
            width,
            check_h,
            hwnd_dlg,
            IDC_SM_CHECK,
            state.hinstance,
            hfont,
        );
        if !h_chk.is_null() && cfg.no_shortcuts_checked {
            SendMessageW(h_chk, BM_SETCHECK, 1, 0);
            EnableWindow(h_loc, 0);
            EnableWindow(h_list, 0);
        }
    }

    if state.lock_ui().dark_mode {
        apply_child_dialog_theme(state, hwnd_dlg);
    }
    hwnd_dlg
}

/// Dispatches `StartMenu::Init` and `StartMenu::Show`.
pub fn dispatch_startmenu(state: &StubState, op: StartMenuOp, args: &[Value]) -> Value {
    if !state.is_gui_thread() {
        return Value::Str(String::from("error wrong thread"));
    }
    match op {
        StartMenuOp::Init => {
            let mut raw = Vec::new();
            if !args.is_empty() {
                for v in args {
                    raw.push(v.to_string_val());
                }
            } else {
                // Pop switches and trailing default folder from `nsis_stack` matching StartMenu.dll.
                while let Some(tok) = state.nsis_pop() {
                    let is_switch = tok.starts_with('/');
                    let takes_val = tok.eq_ignore_ascii_case("/text")
                        || tok.eq_ignore_ascii_case("/lastused")
                        || tok.eq_ignore_ascii_case("/checknoshortcuts");
                    raw.push(tok);
                    if takes_val {
                        if let Some(val) = state.nsis_pop() {
                            raw.push(val);
                        }
                    } else if !is_switch {
                        break;
                    }
                }
            }

            // Tear down any previous unshown StartMenu dialog.
            let prev_dlg = {
                let mut sm = state.startmenu.lock();
                let h = sm.hwnd_dlg;
                sm.hwnd_dlg = null_mut();
                h
            };
            if !prev_dlg.is_null() {
                unsafe {
                    if IsWindow(prev_dlg) != 0 {
                        DestroyWindow(prev_dlg);
                    }
                }
            }

            let cfg = parse_startmenu_args(&raw);
            if cfg.default_folder.is_empty() {
                let err = String::from("error reading parameters");
                state.nsis_push(err.clone());
                return Value::Str(err);
            }
            let initial_folder = cfg
                .last_used
                .clone()
                .unwrap_or_else(|| cfg.default_folder.clone());
            {
                let mut sm = state.startmenu.lock();
                sm.config = cfg.clone();
                sm.selected_folder = initial_folder.clone();
                sm.no_shortcuts = sm.config.no_shortcuts_checked;
            }

            let hwnd_parent = state.hwnd_parent();
            if hwnd_parent.is_null() || state.exec_flags_snapshot().silent != 0 {
                let ok = String::from("success");
                state.nsis_push(ok.clone());
                return Value::Str(ok);
            }
            if unsafe { GetDlgItem(hwnd_parent, IDC_CHILDRECT) }.is_null() {
                let err = String::from("error finding childwnd");
                state.nsis_push(err.clone());
                return Value::Str(err);
            }
            let hwnd_dlg = unsafe { create_startmenu_dialog(state, hwnd_parent, &cfg, &initial_folder) };
            if hwnd_dlg.is_null() {
                let err = String::from("error creating dialog");
                state.nsis_push(err.clone());
                return Value::Str(err);
            }
            state.startmenu.lock().hwnd_dlg = hwnd_dlg;
            let h_str = iptrtostr(hwnd_dlg as isize);
            state.nsis_push(h_str);
            Value::Int(hwnd_dlg as isize as i64)
        }
        StartMenuOp::Show => {
            let (cfg, init_folder, existing_dlg) = {
                let sm = state.startmenu.lock();
                (sm.config.clone(), sm.selected_folder.clone(), sm.hwnd_dlg)
            };

            let hwnd_parent = state.hwnd_parent();
            if hwnd_parent.is_null() || state.exec_flags_snapshot().silent != 0 {
                let formatted = format_startmenu_selection(&init_folder, cfg.no_shortcuts_checked);
                state.nsis_push(formatted.clone());
                state.nsis_push(String::from("success"));
                return Value::Str(formatted);
            }

            unsafe {
                let hwnd_dlg = if !existing_dlg.is_null() && IsWindow(existing_dlg) != 0 {
                    existing_dlg
                } else {
                    create_startmenu_dialog(state, hwnd_parent, &cfg, &init_folder)
                };
                if hwnd_dlg.is_null() {
                    state.nsis_push(String::from("error"));
                    return Value::Str(String::from("error"));
                }

                update_ok_btn_for_startmenu(hwnd_dlg);
                SendMessageW(hwnd_parent, WM_NOTIFY_CUSTOM_READY, hwnd_dlg as usize, 0);

                {
                    let mut sm = state.startmenu.lock();
                    sm.hwnd_dlg = hwnd_dlg;
                    sm.show_active = true;
                    sm.result_action = None;
                }

                let new_proc = sm_parent_subclass_proc as *const () as isize;
                let existing = get_window_long_ptr(hwnd_parent, GWLP_WNDPROC);
                if existing != new_proc && existing != 0 {
                    let prev_proc: WNDPROC = Some(std::mem::transmute::<
                        isize,
                        unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
                    >(existing));
                    state.startmenu.lock().old_parent_proc = prev_proc;
                    set_window_long_ptr(hwnd_parent, GWLP_WNDPROC, new_proc);
                }
                ShowWindow(hwnd_dlg, SW_SHOW);

                let mut msg: MSG = zeroed();
                while state.startmenu.lock().show_active && state.quit_flag() == 0 {
                    let gm = GetMessageW(&mut msg, null_mut(), 0, 0);
                    if gm == 0 {
                        PostQuitMessage(msg.wParam as i32);
                        break;
                    }
                    if gm < 0 {
                        break;
                    }
                    if IsDialogMessageW(hwnd_parent, &msg) == 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }

                let (old_proc, delta, folder, no_sc) = {
                    let mut sm = state.startmenu.lock();
                    sm.hwnd_dlg = null_mut();
                    (
                        sm.old_parent_proc.take(),
                        sm.result_action.take(),
                        sm.selected_folder.clone(),
                        sm.no_shortcuts,
                    )
                };
                if let Some(proc) = old_proc {
                    if IsWindow(hwnd_parent) != 0 {
                        set_window_long_ptr(hwnd_parent, GWLP_WNDPROC, proc as usize as isize);
                    }
                }
                for cid in [
                    IDC_SM_TEXT,
                    IDC_SM_LOCATION,
                    IDC_SM_IMAGE,
                    IDC_SM_DIRLIST,
                    IDC_SM_CHECK,
                ] {
                    let hc = GetDlgItem(hwnd_dlg, cid);
                    if !hc.is_null() {
                        state.free_hwnd_ctl_color(hc);
                    }
                }
                state.free_hwnd_ctl_color(hwnd_dlg);
                if IsWindow(hwnd_dlg) != 0 {
                    DestroyWindow(hwnd_dlg);
                }
                if state.hwnd_cur() == hwnd_dlg {
                    let _ = state.swap_hwnd_cur(null_mut());
                }

                if let Some(d) = delta {
                    state.lock_ui().delta = d as i32;
                }

                match delta {
                    Some(1) => {
                        let formatted = format_startmenu_selection(&folder, no_sc);
                        state.nsis_push(formatted.clone());
                        state.nsis_push(String::from("success"));
                        Value::Str(formatted)
                    }
                    Some(-1) => {
                        state.nsis_push(String::from("back"));
                        Value::Str(String::from("back"))
                    }
                    _ => {
                        state.nsis_push(String::from("cancel"));
                        Value::Str(String::from("cancel"))
                    }
                }
            }
        }
    }
}
