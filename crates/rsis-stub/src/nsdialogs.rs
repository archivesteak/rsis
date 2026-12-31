//! Native pure-Rust Win32 `nsDialogs` implementation (zero external DLLs).
//!
//! Matches upstream `nsDialogs` metrics, control IDs, and runtime behavior:
//! - Control IDs `1200 + id` (`NSD_FIRST_CONTROL_ID = 1200`)
//! - Coordinate parsing supporting pixels, `%` (percentage of parent rect), negative offsets,
//!   and `u` (dialog units mapped via `MapDialogRect(hwnd_parent)` using the outer dialog font!)
//! - Forwarding `WM_CTLCOLOR*` (`0x0132..=0x0138`) directly to `$HWNDPARENT`
//! - Callbacks (`OnClick`, `OnChange`, `OnNotify`, `OnBack`) dispatched via 1-based `code_targets`
//! - Timers (`CreateTimer` / `KillTimer`), `SetUserData` / `GetUserData`,
//!   `SelectFileDialog`, `SelectFolderDialog`, `SetRtl`, `Show`, and `${NSD_Return}` handling.

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use rsis_core::vm::NsDialogOp;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::ScreenToClient;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Controls::NMHDR;
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetPathFromIDListW, BFFM_INITIALIZED, BFFM_SETSELECTIONW,
    BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, CreateDialogIndirectParamW, CreateWindowExW, DestroyWindow, DispatchMessageW,
    GetClientRect, GetDlgItem, GetMessageW, GetWindowRect, IsDialogMessageW, IsWindow, KillTimer,
    MapDialogRect, PostMessageW, PostQuitMessage, SendMessageW, SetTimer, SetWindowPos, ShowWindow,
    TranslateMessage, BN_CLICKED, CBN_EDITCHANGE, CBN_SELCHANGE, DLGTEMPLATE, EN_CHANGE,
    GWL_EXSTYLE, GWLP_WNDPROC, LBN_SELCHANGE, MSG, STN_CLICKED, SWP_NOACTIVATE, SWP_NOZORDER,
    SW_SHOW, WM_COMMAND, WM_CTLCOLORMSGBOX, WM_CTLCOLORSTATIC, WM_GETFONT, WM_NOTIFY, WM_NULL,
    WM_SETFONT, WM_TIMER, WNDPROC, WS_CHILD, WS_CLIPSIBLINGS, WS_EX_LAYOUTRTL, WS_EX_RTLREADING,
};

const DS_CONTROL: u32 = 0x0400;

use crate::d2d;
use crate::resource_ids::{
    IDC_CHILDRECT, IDC_MUI_FULLRECT, NOTIFY_BYE_BYE, WM_NOTIFY_CUSTOM_READY, WM_NOTIFY_OUTER_NEXT,
};
use crate::state::{with_active_state, SmallMap, StubState};
use crate::tchar::{
    from_wide, i64tostr, iptrtostr, strtoi64, strtoiptr, to_wide, WIN32_PATH_BUF_LEN,
};
use crate::ui::{
    apply_child_dialog_theme, apply_ctl_color, get_window_long_ptr, is_mui2,
    mui2_page_surface_colors, mui2_set_full_window, set_window_long_ptr,
};
use crate::vm::{
    code_target_takes_params, execute_code_target, execute_code_target_with_args,
    execute_page_callback_status, Value,
};
use crate::win32_util::get_system_proc;

/// First Win32 control ID assigned to `nsDialogs::CreateControl` items (matches upstream `1200`).
pub const NSD_FIRST_CONTROL_ID: i32 = 1200;

/// Strict allowlist of safe standard Win32 control classes permitted in `nsDialogs::CreateControl`
/// (prevents instantiating arbitrary/internal window classes such as `RsisUpgradeErrorView` or
/// `RsisD2DCanvas` whose `GWLP_USERDATA` or WndProc expects trusted internal state).
pub(crate) fn is_allowed_nsd_control_class(class_name: &str) -> bool {
    let cls = class_name.trim();
    if cls.is_empty() || cls.contains('\0') {
        return false;
    }
    for allowed in [
        "STATIC",
        "BUTTON",
        "EDIT",
        "LISTBOX",
        "COMBOBOX",
        "SCROLLBAR",
        "SysLink",
        "SysListView32",
        "SysTreeView32",
        "SysTabControl32",
        "SysHeader32",
        "SysAnimate32",
        "SysDateTimePick32",
        "SysMonthCal32",
        "SysIPAddress32",
        "msctls_progress32",
        "msctls_trackbar32",
        "msctls_updown32",
        "msctls_hotkey32",
        "msctls_statusbar32",
        "ComboBoxEx32",
        "RichEdit20W",
        "RICHEDIT50W",
    ] {
        if cls.eq_ignore_ascii_case(allowed) {
            return true;
        }
    }
    false
}

/// Metadata for a single `nsDialogs` child control.
#[derive(Clone, Default)]
pub struct NsControlMeta {
    pub on_click: i64,
    pub on_change: i64,
    pub on_notify: i64,
    pub user_data: String,
}

/// Active `nsDialogs` dialog session state stored on [`StubState`].
pub struct NsDialogsState {
    pub hwnd_dlg: HWND,
    pub hwnd_parent: HWND,
    pub old_parent_proc: WNDPROC,
    pub next_ctl_index: i32,
    pub rtl: bool,
    pub on_back: i64,
    pub show_active: bool,
    pub entered_full_window: bool,
    pub pending_outer_delta: Option<isize>,
    pub controls: SmallMap<usize, NsControlMeta>,
    pub timers: SmallMap<usize, i64>,
    pub next_timer_id: usize,
}

// SAFETY: Win32 `HWND` / `WNDPROC` values are serialized under `Win32Mutex` and only manipulated on
// the GUI thread.
unsafe impl Send for NsDialogsState {}

impl Default for NsDialogsState {
    fn default() -> Self {
        Self {
            hwnd_dlg: null_mut(),
            hwnd_parent: null_mut(),
            old_parent_proc: None,
            next_ctl_index: 0,
            rtl: false,
            on_back: 0,
            show_active: false,
            entered_full_window: false,
            pending_outer_delta: None,
            controls: SmallMap::new(),
            timers: SmallMap::new(),
            next_timer_id: 1,
        }
    }
}

impl NsDialogsState {
    pub fn reset_for_new_dialog(&mut self, hwnd_parent: HWND) {
        self.hwnd_dlg = null_mut();
        self.hwnd_parent = hwnd_parent;
        self.old_parent_proc = None;
        self.next_ctl_index = 0;
        self.rtl = false;
        self.on_back = 0;
        self.show_active = false;
        self.entered_full_window = false;
        self.pending_outer_delta = None;
        self.controls.clear();
        self.timers.clear();
        self.next_timer_id = 1;
    }
}

// ============================================================================
// Upstream Coordinate & Dialog-Unit Conversion (`MapDialogRect(hwParent)`)
// ============================================================================

/// Parsed `nsDialogs` coordinate token (`px`, `%`, or `u` dialog units).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsdUnit {
    Pixels(i32),
    Percent(i32),
    DialogUnits(i32),
}

/// Parses a decimal integer (or `0x`-prefixed hex) without treating leading `0` as octal.
pub(crate) fn parse_dec_i32(raw: &str) -> i32 {
    let s = raw.trim();
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut sign: i64 = 1;
    if bytes.get(idx) == Some(&b'-') {
        sign = -1;
        idx += 1;
    } else if bytes.get(idx) == Some(&b'+') {
        idx += 1;
    }
    let rest = &bytes[idx..];
    if rest.len() >= 2 && rest[0] == b'0' && (rest[1] == b'x' || rest[1] == b'X') {
        let mut v: u64 = 0;
        for &b in &rest[2..] {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u64,
                b'a'..=b'f' => (b - b'a' + 10) as u64,
                b'A'..=b'F' => (b - b'A' + 10) as u64,
                _ => break,
            };
            v = v.wrapping_mul(16).wrapping_add(d);
        }
        return (v as i64).wrapping_mul(sign) as i32;
    }
    let mut v: u64 = 0;
    for &b in rest {
        if !(b'0'..=b'9').contains(&b) {
            break;
        }
        v = v.wrapping_mul(10).wrapping_add((b - b'0') as u64);
    }
    (v as i64).wrapping_mul(sign) as i32
}

/// Parses an upstream `nsDialogs` dimension/position token (`"100%"`, `"12u"`, `"-20"`, `"150px"`).
pub fn parse_nsd_unit(raw: &str) -> NsdUnit {
    let s = raw.trim();
    if let Some(pct) = s.strip_suffix('%') {
        NsdUnit::Percent(parse_dec_i32(pct))
    } else if let Some(dlu) = s.strip_suffix('u').or_else(|| s.strip_suffix('U')) {
        NsdUnit::DialogUnits(parse_dec_i32(dlu))
    } else if let Some(px) = s.strip_suffix("px").or_else(|| s.strip_suffix("PX")) {
        NsdUnit::Pixels(parse_dec_i32(px))
    } else {
        NsdUnit::Pixels(parse_dec_i32(s))
    }
}

/// Converts a single `nsDialogs` coordinate along an axis of length `max_px`, using a caller-supplied
/// dialog-unit mapper (`MapDialogRect(hwnd_parent)` at runtime or deterministic scale in tests).
///
/// Matches upstream `ConvertPosToPixels`: negative values measure inward from `max_px`.
pub fn resolve_nsd_coord(raw: &str, max_px: i32, map_dlu: impl FnOnce(i32) -> i32) -> i32 {
    let mut px = match parse_nsd_unit(raw) {
        NsdUnit::Pixels(v) => v,
        NsdUnit::Percent(pct) => {
            ((pct as i64 * max_px as i64) / 100).clamp(i32::MIN as i64, i32::MAX as i64) as i32
        }
        NsdUnit::DialogUnits(dlu) => map_dlu(dlu),
    };
    if px < 0 {
        px = max_px.saturating_add(px);
    }
    px
}

/// Resolves `(x, y, width, height)` in pixels using `MapDialogRect(hwnd_parent)` (the outer parent
/// dialog's font metrics, matching upstream `nsDialogs`).
pub fn resolve_nsd_rect_win32(
    hwnd_parent: HWND,
    dlg_rect: RECT,
    x_s: &str,
    y_s: &str,
    w_s: &str,
    h_s: &str,
) -> (i32, i32, i32, i32) {
    let max_w = dlg_rect.right.saturating_sub(dlg_rect.left).max(0);
    let max_h = dlg_rect.bottom.saturating_sub(dlg_rect.top).max(0);

    let map_x = |dlu: i32| -> i32 {
        let sign: i32 = if dlu < 0 { -1 } else { 1 };
        let mut r = RECT {
            left: 0,
            top: 0,
            right: dlu.saturating_abs(),
            bottom: 0,
        };
        if !hwnd_parent.is_null() {
            unsafe {
                MapDialogRect(hwnd_parent, &mut r);
            }
            r.right.saturating_mul(sign)
        } else {
            (((dlu as i64) * 3) / 2).clamp(i32::MIN as i64, i32::MAX as i64) as i32
        }
    };
    let map_y = |dlu: i32| -> i32 {
        let sign: i32 = if dlu < 0 { -1 } else { 1 };
        let mut r = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: dlu.saturating_abs(),
        };
        if !hwnd_parent.is_null() {
            unsafe {
                MapDialogRect(hwnd_parent, &mut r);
            }
            r.bottom.saturating_mul(sign)
        } else {
            (((dlu as i64) * 13) / 8).clamp(i32::MIN as i64, i32::MAX as i64) as i32
        }
    };

    let x = resolve_nsd_coord(x_s, max_w, map_x);
    let y = resolve_nsd_coord(y_s, max_h, map_y);
    let w = resolve_nsd_coord(w_s, max_w, map_x);
    let h = resolve_nsd_coord(h_s, max_h, map_y);
    (x, y, w, h)
}

/// Builds a DWORD-aligned minimal in-memory Win32 `DLGTEMPLATE`
/// (0 controls, `WS_CHILD | WS_CLIPSIBLINGS | DS_CONTROL`).
pub(crate) fn build_empty_child_dlg_template(ex_style: u32) -> Vec<u32> {
    let total_bytes = size_of::<DLGTEMPLATE>() + 6;
    let words = total_bytes.div_ceil(size_of::<u32>());
    let mut buf = vec![0u32; words];
    let tpl = DLGTEMPLATE {
        style: WS_CHILD | WS_CLIPSIBLINGS | DS_CONTROL,
        dwExtendedStyle: ex_style,
        cdit: 0,
        x: 0,
        y: 0,
        cx: 300,
        cy: 140,
    };
    unsafe {
        std::ptr::copy_nonoverlapping(
            &tpl as *const DLGTEMPLATE as *const u8,
            buf.as_mut_ptr() as *mut u8,
            size_of::<DLGTEMPLATE>(),
        );
    }
    // Menu (0x0000), Class (0x0000), Title (0x0000) remain zeroed.
    buf
}

// ============================================================================
// Dialog & Parent Subclass Window Procedures
// ============================================================================

#[inline]
fn hiword(x: usize) -> u16 {
    ((x >> 16) & 0xFFFF) as u16
}

/// Tears down any active `nsDialogs` window, parent subclass, timers, tooltip, and per-HWND
/// color records cleanly (used on both `Show` exit and re-entrant `Create`).
pub(crate) fn teardown_nsdialogs(state: &StubState) -> Option<isize> {
    let (hwnd_dlg, hwnd_parent, old_proc, timers, delta, was_full_win, ctl_hwnds) = {
        let mut nsd = state.nsdialogs.lock();
        let d = nsd.hwnd_dlg;
        let p = nsd.hwnd_parent;
        let proc = nsd.old_parent_proc.take();
        let ts: Vec<usize> = nsd.timers.take_entries().into_iter().map(|(id, _)| id).collect();
        let fw = nsd.entered_full_window;
        let delta = nsd.pending_outer_delta.take();
        let ctrls: Vec<usize> = nsd.controls.take_entries().into_iter().map(|(h, _)| h).collect();
        nsd.entered_full_window = false;
        nsd.hwnd_dlg = null_mut();
        nsd.show_active = false;
        (d, p, proc, ts, delta, fw, ctrls)
    };

    unsafe {
        if !hwnd_dlg.is_null() {
            for tid in timers {
                KillTimer(hwnd_dlg, tid);
            }
        }
        if let Some(proc) = old_proc {
            if !hwnd_parent.is_null() && IsWindow(hwnd_parent) != 0 {
                set_window_long_ptr(hwnd_parent, GWLP_WNDPROC, proc as usize as isize);
            }
        }
        let tt = state.hwnd_tooltip();
        if !tt.is_null() && (state.hwnd_tooltip_owner().is_null() || state.hwnd_tooltip_owner() == hwnd_dlg || IsWindow(tt) == 0) {
            state.set_hwnd_tooltip(null_mut());
            state.set_hwnd_tooltip_owner(null_mut());
            if IsWindow(tt) != 0 {
                DestroyWindow(tt);
            }
        }
        if !hwnd_dlg.is_null() && IsWindow(hwnd_dlg) != 0 {
            DestroyWindow(hwnd_dlg);
        }
        for ch in ctl_hwnds {
            state.free_hwnd_ctl_color(ch as HWND);
            state.lock_vm().resources.free_hwnd_font(ch as HWND);
        }
        if !hwnd_dlg.is_null() {
            state.free_hwnd_ctl_color(hwnd_dlg);
        }
        if !hwnd_dlg.is_null() && state.hwnd_cur() == hwnd_dlg {
            let _ = state.swap_hwnd_cur(null_mut());
        }
        if was_full_win && !hwnd_parent.is_null() && IsWindow(hwnd_parent) != 0 {
            mui2_set_full_window(state, hwnd_parent, false);
        }
    }
    delta
}

fn current_page_leave_func(state: &StubState) -> Option<u32> {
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
}

unsafe extern "system" fn nsd_dialog_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    // Forward ALL WM_CTLCOLOR* (0x0132..=0x0138) directly to $HWNDPARENT so SetCtlColors works!
    if (WM_CTLCOLORMSGBOX..=WM_CTLCOLORSTATIC).contains(&u_msg) {
        if let Some(parent) = with_active_state(|s| s.hwnd_parent()) {
            if !parent.is_null() {
                return SendMessageW(parent, u_msg, w_param, l_param);
            }
        }
        return 0;
    }

    if u_msg == WM_COMMAND {
        let code = hiword(w_param) as u32;
        let ctl_hwnd = l_param as HWND;
        if ctl_hwnd.is_null() {
            return 0;
        }
        let cb_opt = with_active_state(|state| {
            let nsd = state.nsdialogs.lock();
            let meta = nsd.controls.get(ctl_hwnd as usize)?;
            let is_click = code == BN_CLICKED || code == STN_CLICKED;
            let is_change = code == EN_CHANGE
                || code == CBN_EDITCHANGE
                || code == CBN_SELCHANGE
                || code == LBN_SELCHANGE;
            if is_click && meta.on_click != 0 {
                Some(meta.on_click)
            } else if is_change && meta.on_change != 0 {
                Some(meta.on_change)
            } else if (code == CBN_SELCHANGE || code == LBN_SELCHANGE) && meta.on_click != 0 {
                Some(meta.on_click)
            } else {
                None
            }
        })
        .flatten();

        if let Some(addr) = cb_opt {
            let _ = with_active_state(|state| {
                if code_target_takes_params(state, addr) {
                    let args = [Value::Int(ctl_hwnd as isize as i64)];
                    let _ = execute_code_target_with_args(state, addr, &args, null_mut());
                } else {
                    state.nsis_push(iptrtostr(ctl_hwnd as isize));
                    let _ = execute_code_target(state, addr, null_mut());
                }
                if state.quit_flag() != 0 {
                    let mut nsd = state.nsdialogs.lock();
                    nsd.pending_outer_delta = Some(NOTIFY_BYE_BYE);
                    nsd.show_active = false;
                    let parent = nsd.hwnd_parent;
                    drop(nsd);
                    if !parent.is_null() {
                        PostMessageW(parent, WM_NULL, 0, 0);
                    }
                }
            });
        }
        return 0;
    }

    if u_msg == WM_NOTIFY && l_param != 0 {
        let nmhdr = &*(l_param as *const NMHDR);
        let ctl_hwnd = nmhdr.hwndFrom;
        if ctl_hwnd.is_null() {
            return 0;
        }
        let code = nmhdr.code;
        let cb_opt = with_active_state(|state| {
            let nsd = state.nsdialogs.lock();
            nsd.controls
                .get(ctl_hwnd as usize)
                .and_then(|m| (m.on_notify != 0).then_some(m.on_notify))
        })
        .flatten();

        if let Some(addr) = cb_opt {
            let _ = with_active_state(|state| {
                if code_target_takes_params(state, addr) {
                    let args = [
                        Value::Int(ctl_hwnd as isize as i64),
                        Value::Int(code as i64),
                        Value::Int(l_param as i64),
                    ];
                    let _ = execute_code_target_with_args(state, addr, &args, null_mut());
                } else {
                    state.nsis_push(iptrtostr(l_param));
                    state.nsis_push(i64tostr(code as i64));
                    state.nsis_push(iptrtostr(ctl_hwnd as isize));
                    let _ = execute_code_target(state, addr, null_mut());
                }
                if state.quit_flag() != 0 {
                    let mut nsd = state.nsdialogs.lock();
                    nsd.pending_outer_delta = Some(NOTIFY_BYE_BYE);
                    nsd.show_active = false;
                    let parent = nsd.hwnd_parent;
                    drop(nsd);
                    if !parent.is_null() {
                        PostMessageW(parent, WM_NULL, 0, 0);
                    }
                }
            });
        }
        return 0;
    }

    if u_msg == WM_TIMER {
        let cb_opt = with_active_state(|state| {
            state.nsdialogs.lock().timers.get(w_param).copied()
        })
        .flatten();
        if let Some(addr) = cb_opt {
            let _ = with_active_state(|state| {
                let _ = execute_code_target(state, addr, null_mut());
                if state.quit_flag() != 0 {
                    let mut nsd = state.nsdialogs.lock();
                    nsd.pending_outer_delta = Some(NOTIFY_BYE_BYE);
                    nsd.show_active = false;
                    let parent = nsd.hwnd_parent;
                    drop(nsd);
                    if !parent.is_null() {
                        PostMessageW(parent, WM_NULL, 0, 0);
                    }
                }
            });
        }
        return 0;
    }

    let _ = hwnd_dlg;
    0
}

unsafe extern "system" fn nsd_parent_subclass_proc(
    hwnd: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    if u_msg == WM_NOTIFY_OUTER_NEXT {
        let delta = w_param as isize;
        let should_exit = with_active_state(|state| {
            // On Back (-1), invoke OnBack callback if registered; Abort cancels back navigation.
            if delta == -1 {
                let on_back = state.nsdialogs.lock().on_back;
                if on_back != 0 {
                    let saved_abort = state.exec_flags_snapshot().abort;
                    let res = execute_code_target(state, on_back, null_mut());
                    if state.quit_flag() == 0 {
                        state.with_exec_flags(|ef| ef.abort = saved_abort);
                    }
                    if state.quit_flag() != 0 {
                        let mut nsd = state.nsdialogs.lock();
                        nsd.pending_outer_delta = Some(NOTIFY_BYE_BYE);
                        nsd.show_active = false;
                        return true;
                    }
                    if res != 0 {
                        return false;
                    }
                }
            }
            // On Next (+1), invoke the page's leave_func while the nsDialogs controls are still live;
            // calling `Abort` inside `onLeave` keeps the custom screen open for validation!
            if delta == 1 {
                if let Some(lf) = current_page_leave_func(state) {
                    let res = execute_page_callback_status(state, lf, null_mut());
                    if state.quit_flag() != 0 {
                        let mut nsd = state.nsdialogs.lock();
                        nsd.pending_outer_delta = Some(NOTIFY_BYE_BYE);
                        nsd.show_active = false;
                        return true;
                    }
                    if res != 0 {
                        return false;
                    }
                }
            }
            let mut nsd = state.nsdialogs.lock();
            nsd.pending_outer_delta = Some(if state.quit_flag() != 0 {
                NOTIFY_BYE_BYE
            } else {
                delta
            });
            nsd.show_active = false;
            true
        })
        .unwrap_or(true);

        if should_exit {
            // Wake GetMessageW loop cleanly.
            PostMessageW(hwnd, WM_NULL, 0, 0);
        }
        return 0;
    }

    let old_proc = with_active_state(|s| s.nsdialogs.lock().old_parent_proc).flatten();
    if let Some(proc) = old_proc {
        CallWindowProcW(Some(proc), hwnd, u_msg, w_param, l_param)
    } else {
        0
    }
}

// ============================================================================
// File & Folder Common Dialogs (`SelectFileDialog` / `SelectFolderDialog`)
// ============================================================================

#[repr(C)]
struct OpenFileNameW {
    l_struct_size: u32,
    hwnd_owner: HWND,
    h_instance: *mut c_void,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: LPARAM,
    lpfn_hook: *const c_void,
    lp_template_name: *const u16,
    pv_reserved: *mut c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

pub(crate) fn select_file_dialog(hwnd_owner: HWND, mode: &str, initial: &str, filter: &str) -> String {
    let is_save = mode.eq_ignore_ascii_case("save");
    let fn_name = if is_save {
        "GetSaveFileNameW"
    } else {
        "GetOpenFileNameW"
    };
    let Some(fp) = get_system_proc("COMDLG32", fn_name) else {
        return String::new();
    };
    type OfnFn = unsafe extern "system" fn(*mut OpenFileNameW) -> i32;
    let func: OfnFn = unsafe { std::mem::transmute(fp) };

    let mut file_buf = vec![0u16; WIN32_PATH_BUF_LEN];
    for (i, cu) in initial.encode_utf16().take(file_buf.len() - 1).enumerate() {
        file_buf[i] = cu;
    }

    // NSIS filter uses `|` separators -> replace with NUL and double-NUL terminate.
    let mut filter_w: Vec<u16> = Vec::new();
    if !filter.is_empty() {
        for ch in filter.chars() {
            if ch == '|' {
                filter_w.push(0);
            } else {
                let mut tmp = [0u16; 2];
                filter_w.extend_from_slice(ch.encode_utf16(&mut tmp));
            }
        }
        filter_w.push(0);
        filter_w.push(0);
    }

    let mut ofn: OpenFileNameW = unsafe { zeroed() };
    ofn.l_struct_size = size_of::<OpenFileNameW>() as u32;
    ofn.hwnd_owner = hwnd_owner;
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    if !filter_w.is_empty() {
        ofn.lpstr_filter = filter_w.as_ptr();
    }
    // OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_HIDEREADONLY
    ofn.flags = 0x0008_0000 | 0x0000_0008 | 0x0000_0004;
    if !is_save {
        ofn.flags |= 0x0000_1000; // OFN_FILEMUSTEXIST
    }

    if unsafe { func(&mut ofn) } != 0 {
        from_wide(&file_buf)
    } else {
        String::new()
    }
}

unsafe extern "system" fn nsd_browse_cb(
    hwnd: HWND,
    u_msg: u32,
    _l_param: LPARAM,
    lp_data: LPARAM,
) -> i32 {
    if u_msg == BFFM_INITIALIZED && lp_data != 0 {
        SendMessageW(hwnd, BFFM_SETSELECTIONW, 1, lp_data);
    }
    0
}

pub(crate) fn select_folder_dialog(hwnd_owner: HWND, title: &str, initial_dir: &str) -> String {
    let title_w = to_wide(title);
    let init_w = if initial_dir.is_empty() {
        None
    } else {
        Some(to_wide(initial_dir))
    };
    let mut disp = [0u16; WIN32_PATH_BUF_LEN];
    let mut bi: BROWSEINFOW = unsafe { zeroed() };
    bi.hwndOwner = hwnd_owner;
    bi.pszDisplayName = disp.as_mut_ptr();
    bi.lpszTitle = title_w.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    if let Some(ref iw) = init_w {
        bi.lpfn = Some(nsd_browse_cb);
        bi.lParam = iw.as_ptr() as LPARAM;
    }
    let pidl = unsafe { SHBrowseForFolderW(&bi) };
    if pidl.is_null() {
        return String::new();
    }
    let mut path_buf = [0u16; WIN32_PATH_BUF_LEN];
    let ok = unsafe { SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) != 0 };
    unsafe {
        CoTaskMemFree(pidl as *const c_void);
    }
    if ok {
        from_wide(&path_buf)
    } else {
        String::new()
    }
}

// ============================================================================
// Dispatcher (`HostOp::NsDialogs`)
// ============================================================================

/// Dispatches a built-in native `nsDialogs::*` operation.
pub fn dispatch_nsdialogs(state: &StubState, op: NsDialogOp, args: &[Value]) -> Value {
    if !state.is_gui_thread() {
        return Value::Null;
    }
    let mut arg_idx = 0usize;
    let mut next_arg = || -> String {
        if let Some(v) = args.get(arg_idx) {
            arg_idx += 1;
            v.to_string_val()
        } else {
            state.nsis_pop().unwrap_or_default()
        }
    };

    match op {
        NsDialogOp::Create => {
            let rect_id_str = next_arg();
            let mut rect_id = if rect_id_str.is_empty() {
                IDC_CHILDRECT
            } else {
                parse_dec_i32(&rect_id_str)
            };
            // Tear down any previous active nsDialogs session cleanly to avoid leaking HWNDs/timers
            // or permanently stranding the parent subclass proc.
            let _ = teardown_nsdialogs(state);
            let hwnd_parent = state.hwnd_parent();
            let rtl = state.exec_flags_snapshot().rtl != 0;
            let page_full_win = is_mui2(state) && state.lock_ui().mui2_full_window;
            if rect_id == IDC_CHILDRECT && page_full_win {
                rect_id = IDC_MUI_FULLRECT;
            }
            {
                let mut nsd = state.nsdialogs.lock();
                nsd.reset_for_new_dialog(hwnd_parent);
                nsd.rtl = rtl;
            }
            if hwnd_parent.is_null() {
                state.nsis_push(String::from("error"));
                return Value::Int(0);
            }

            let ex = if rtl {
                WS_EX_LAYOUTRTL | WS_EX_RTLREADING
            } else {
                0
            };
            let tpl = build_empty_child_dlg_template(ex);
            let hwnd_dlg = unsafe {
                CreateDialogIndirectParamW(
                    state.hinstance,
                    tpl.as_ptr() as *const DLGTEMPLATE,
                    hwnd_parent,
                    Some(nsd_dialog_proc),
                    0,
                )
            };
            if hwnd_dlg.is_null() {
                state.nsis_push(String::from("error"));
                return Value::Int(0);
            }

            let dark = state.lock_ui().dark_mode;
            // Auto-switch MUI2 chrome into full-window themed surface when hosting in 1044.
            let full_win = rect_id == IDC_MUI_FULLRECT && is_mui2(state);
            if full_win {
                let (bg_cr, fg_cr) = mui2_page_surface_colors(state);
                unsafe {
                    mui2_set_full_window(state, hwnd_parent, true);
                    if dark {
                        d2d::allow_dark_mode_for_window(hwnd_dlg, true);
                    }
                    apply_ctl_color(state, hwnd_dlg, Some(fg_cr), Some(bg_cr));
                }
                state.nsdialogs.lock().entered_full_window = true;
            } else if dark {
                unsafe {
                    apply_child_dialog_theme(state, hwnd_dlg);
                }
            }

            // Position inner dialog over parent's `rect_id` (IDC_CHILDRECT = 1018 or IDC_MUI_FULLRECT = 1044).
            unsafe {
                let h_rect = GetDlgItem(hwnd_parent, rect_id);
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
                SetWindowPos(
                    hwnd_dlg,
                    null_mut(),
                    pt.x,
                    pt.y,
                    r.right - r.left,
                    r.bottom - r.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                let hfont = SendMessageW(hwnd_parent, WM_GETFONT, 0, 0);
                if hfont != 0 {
                    SendMessageW(hwnd_dlg, WM_SETFONT, hfont as usize, 0);
                }
                SendMessageW(hwnd_parent, WM_NOTIFY_CUSTOM_READY, hwnd_dlg as usize, 0);
            }

            state.nsdialogs.lock().hwnd_dlg = hwnd_dlg;
            let h_str = iptrtostr(hwnd_dlg as isize);
            state.nsis_push(h_str);
            Value::Int(hwnd_dlg as isize as i64)
        }
        NsDialogOp::CreateControl => {
            let class_name = next_arg();
            let style = strtoi64(&next_arg()) as u32;
            let ex_style = strtoi64(&next_arg()) as u32;
            let x_s = next_arg();
            let y_s = next_arg();
            let w_s = next_arg();
            let h_s = next_arg();
            let text = next_arg();

            let (hwnd_dlg, hwnd_parent, ctl_id) = {
                let mut nsd = state.nsdialogs.lock();
                let id = NSD_FIRST_CONTROL_ID + nsd.next_ctl_index;
                nsd.next_ctl_index += 1;
                (nsd.hwnd_dlg, nsd.hwnd_parent, id)
            };
            if hwnd_dlg.is_null() || !is_allowed_nsd_control_class(&class_name) {
                state.nsis_push(String::from("error"));
                return Value::Int(0);
            }

            let mut dlg_rect: RECT = unsafe { zeroed() };
            unsafe {
                GetClientRect(hwnd_dlg, &mut dlg_rect);
            }
            let (x, y, w, h) =
                resolve_nsd_rect_win32(hwnd_parent, dlg_rect, &x_s, &y_s, &w_s, &h_s);

            let class_w = to_wide(&class_name);
            let text_w = to_wide(&text);
            let ctl_hwnd = unsafe {
                CreateWindowExW(
                    ex_style,
                    class_w.as_ptr(),
                    text_w.as_ptr(),
                    style | WS_CHILD,
                    x,
                    y,
                    w,
                    h,
                    hwnd_dlg,
                    ctl_id as usize as _,
                    state.hinstance,
                    null(),
                )
            };

            if ctl_hwnd.is_null() {
                state.nsis_push(String::from("error"));
                return Value::Int(0);
            }

            // Inherit outer dialog font for exact Visual/DPI parity.
            let dark = state.lock_ui().dark_mode;
            let full_win = state.nsdialogs.lock().entered_full_window;
            unsafe {
                let hfont = SendMessageW(hwnd_parent, WM_GETFONT, 0, 0);
                if hfont != 0 {
                    SendMessageW(ctl_hwnd, WM_SETFONT, hfont as usize, 0);
                }
                if dark {
                    let pal = d2d::UiThemePalette::for_mode(true, state.lock_ui().accent_color);
                    let bg_cr = d2d::rgb_to_colorref(pal.bg_rgb);
                    let input_cr = d2d::rgb_to_colorref(pal.input_bg_rgb);
                    let fg_cr = d2d::rgb_to_colorref(pal.text_rgb);
                    if class_name.eq_ignore_ascii_case("COMBOBOX") {
                        d2d::apply_combobox_theme(ctl_hwnd, true);
                    } else if class_name.eq_ignore_ascii_case("BUTTON")
                        && (style & 0x0F) == 7 /* BS_GROUPBOX */
                    {
                        d2d::strip_control_theme(ctl_hwnd);
                    } else {
                        d2d::apply_control_theme(ctl_hwnd, true);
                    }
                    if class_name.eq_ignore_ascii_case("STATIC")
                        || class_name.eq_ignore_ascii_case("BUTTON")
                    {
                        apply_ctl_color(state, ctl_hwnd, Some(fg_cr), Some(bg_cr));
                    } else if class_name.eq_ignore_ascii_case("EDIT")
                        || class_name.eq_ignore_ascii_case("LISTBOX")
                    {
                        apply_ctl_color(state, ctl_hwnd, Some(fg_cr), Some(input_cr));
                    }
                } else if full_win
                    && (class_name.eq_ignore_ascii_case("STATIC")
                        || class_name.eq_ignore_ascii_case("BUTTON"))
                {
                    let (bg_cr, fg_cr) = mui2_page_surface_colors(state);
                    apply_ctl_color(state, ctl_hwnd, Some(fg_cr), Some(bg_cr));
                }
            }

            state.nsdialogs.lock().controls.insert(
                ctl_hwnd as usize,
                NsControlMeta::default(),
            );
            state.nsis_push(iptrtostr(ctl_hwnd as isize));
            Value::Int(ctl_hwnd as isize as i64)
        }
        NsDialogOp::SetRtl => {
            let rtl = strtoi64(&next_arg()) != 0;
            let hwnd_dlg = {
                let mut nsd = state.nsdialogs.lock();
                nsd.rtl = rtl;
                nsd.hwnd_dlg
            };
            if !hwnd_dlg.is_null() {
                unsafe {
                    let cur = get_window_long_ptr(hwnd_dlg, GWL_EXSTYLE) as u32;
                    let next = if rtl {
                        cur | WS_EX_LAYOUTRTL | WS_EX_RTLREADING
                    } else {
                        cur & !(WS_EX_LAYOUTRTL | WS_EX_RTLREADING)
                    };
                    set_window_long_ptr(hwnd_dlg, GWL_EXSTYLE, next as isize);
                }
            }
            Value::Null
        }
        NsDialogOp::OnClick => {
            let hwnd = strtoiptr(&next_arg()) as usize;
            let addr = strtoi64(&next_arg());
            if hwnd != 0 {
                let mut nsd = state.nsdialogs.lock();
                nsd.controls.entry_or_default(hwnd).on_click = addr;
            }
            Value::Null
        }
        NsDialogOp::OnChange => {
            let hwnd = strtoiptr(&next_arg()) as usize;
            let addr = strtoi64(&next_arg());
            if hwnd != 0 {
                let mut nsd = state.nsdialogs.lock();
                nsd.controls.entry_or_default(hwnd).on_change = addr;
            }
            Value::Null
        }
        NsDialogOp::OnNotify => {
            let hwnd = strtoiptr(&next_arg()) as usize;
            let addr = strtoi64(&next_arg());
            if hwnd != 0 {
                let mut nsd = state.nsdialogs.lock();
                nsd.controls.entry_or_default(hwnd).on_notify = addr;
            }
            Value::Null
        }
        NsDialogOp::OnBack => {
            let addr = strtoi64(&next_arg());
            state.nsdialogs.lock().on_back = addr;
            Value::Null
        }
        NsDialogOp::SetUserData => {
            let hwnd = strtoiptr(&next_arg()) as usize;
            let data = next_arg();
            if hwnd != 0 {
                let mut nsd = state.nsdialogs.lock();
                nsd.controls.entry_or_default(hwnd).user_data = data;
            }
            Value::Null
        }
        NsDialogOp::GetUserData => {
            let hwnd = strtoiptr(&next_arg()) as usize;
            let data = if hwnd == 0 {
                String::new()
            } else {
                state
                    .nsdialogs
                    .lock()
                    .controls
                    .get(hwnd)
                    .map(|m| m.user_data.clone())
                    .unwrap_or_default()
            };
            state.nsis_push(data.clone());
            Value::Str(data)
        }
        NsDialogOp::CreateTimer => {
            let addr = strtoi64(&next_arg());
            let interval = strtoi64(&next_arg()).clamp(1, u32::MAX as i64) as u32;
            let (hwnd_dlg, tid) = {
                let mut nsd = state.nsdialogs.lock();
                if let Some((existing_id, _)) = nsd.timers.iter().find(|&&(_, a)| a == addr).copied()
                {
                    (nsd.hwnd_dlg, existing_id)
                } else {
                    let id = nsd.next_timer_id;
                    nsd.next_timer_id = nsd.next_timer_id.wrapping_add(1).max(1);
                    nsd.timers.insert(id, addr);
                    (nsd.hwnd_dlg, id)
                }
            };
            if !hwnd_dlg.is_null() {
                unsafe {
                    SetTimer(hwnd_dlg, tid, interval, None);
                }
            }
            Value::Int(tid as i64)
        }
        NsDialogOp::KillTimer => {
            let addr = strtoi64(&next_arg());
            let (hwnd_dlg, tids): (HWND, Vec<usize>) = {
                let mut nsd = state.nsdialogs.lock();
                let matching: Vec<usize> = nsd
                    .timers
                    .iter()
                    .filter_map(|&(id, a)| (a == addr).then_some(id))
                    .collect();
                for &id in &matching {
                    nsd.timers.remove(id);
                }
                (nsd.hwnd_dlg, matching)
            };
            if !hwnd_dlg.is_null() {
                for id in tids {
                    unsafe {
                        KillTimer(hwnd_dlg, id);
                    }
                }
            }
            Value::Null
        }
        NsDialogOp::SelectFileDialog => {
            let mode = next_arg();
            let initial = next_arg();
            let filter = next_arg();
            let path = select_file_dialog(state.hwnd_parent(), &mode, &initial, &filter);
            state.nsis_push(path.clone());
            Value::Str(path)
        }
        NsDialogOp::SelectFolderDialog => {
            let title = next_arg();
            let initial = next_arg();
            let path = select_folder_dialog(state.hwnd_parent(), &title, &initial);
            state.nsis_push(path.clone());
            Value::Str(path)
        }
        NsDialogOp::Show => {
            let (hwnd_dlg, hwnd_parent) = {
                let mut nsd = state.nsdialogs.lock();
                nsd.show_active = true;
                nsd.pending_outer_delta = None;
                (nsd.hwnd_dlg, nsd.hwnd_parent)
            };
            if hwnd_dlg.is_null() || hwnd_parent.is_null() {
                return Value::Null;
            }

            // Subclass outer parent dialog to intercept WM_NOTIFY_OUTER_NEXT.
            unsafe {
                let new_proc = nsd_parent_subclass_proc as *const () as isize;
                let existing = get_window_long_ptr(hwnd_parent, GWLP_WNDPROC);
                if existing != new_proc && existing != 0 {
                    let prev_proc: WNDPROC = Some(std::mem::transmute::<
                        isize,
                        unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
                    >(existing));
                    state.nsdialogs.lock().old_parent_proc = prev_proc;
                    set_window_long_ptr(hwnd_parent, GWLP_WNDPROC, new_proc);
                }
                ShowWindow(hwnd_dlg, SW_SHOW);

                let mut msg: MSG = zeroed();
                let mut nsd_return_aborted = false;
                while state.nsdialogs.lock().show_active && state.quit_flag() == 0 {
                    // Support `${NSD_Return}` (`$_OUTDIR` + `SetSilent silent`) exiting cleanly,
                    // while still invoking the page's `leave_func`.
                    if !nsd_return_aborted
                        && state.exec_flags_snapshot().silent != 0
                        && !state.orig_outdir().is_empty()
                    {
                        if let Some(lf) = current_page_leave_func(state) {
                            let res = execute_page_callback_status(state, lf, null_mut());
                            if state.quit_flag() != 0 {
                                let mut nsd = state.nsdialogs.lock();
                                nsd.show_active = false;
                                nsd.pending_outer_delta = Some(NOTIFY_BYE_BYE);
                                break;
                            }
                            if res != 0 {
                                nsd_return_aborted = true;
                                continue;
                            }
                        }
                        let mut nsd = state.nsdialogs.lock();
                        nsd.show_active = false;
                        nsd.pending_outer_delta = Some(1);
                        break;
                    }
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

                // Restore parent WndProc and tear down active timers, tooltip, and child dialog.
                let delta = teardown_nsdialogs(state);
                if let Some(d) = delta {
                    state.lock_ui().delta = d as i32;
                }
            }
            Value::Null
        }
    }
}
