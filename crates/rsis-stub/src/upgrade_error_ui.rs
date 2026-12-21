//! Pure native Win32 Upgrade Blocked error screen for `HostOp::UpgradePrevious` auth failures.
//!
//! Built strictly with standard classic Win32 controls (zero Direct2D, zero custom painting):
//! - OS `IDI_ERROR` icon (`STATIC` with `SS_ICON`)
//! - Standard dialog-font explanation & next-step `STATIC` text
//! - Optional collapsible `Show details` / `Hide details` toggle revealing a recessed
//!   multiline read-only selectable `EDIT` box and a native `Copy details` `BUTTON`

use std::mem::zeroed;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use rsis_core::identity::{
    UPGRADE_ERR_AUTH_APP_ID_MISMATCH, UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED,
    UPGRADE_ERR_AUTH_LEGACY_BLOCKED, UPGRADE_ERR_AUTH_PUBLISHER_MISMATCH,
    UPGRADE_ERR_AUTH_SIGNATURE_INVALID, UPGRADE_ERR_AUTH_TARGET_MISSING,
    UPGRADE_ERR_AUTH_UNSIGNED_INCOMING,
};
use windows_sys::Win32::Foundation::{COLORREF, HMODULE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateSolidBrush, DeleteObject, FillRect, GetSysColor, GetSysColorBrush, SetBkColor,
    SetBkMode, SetTextColor, COLOR_BTNFACE, COLOR_BTNTEXT, HBRUSH, HDC, TRANSPARENT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, GetClassNameW, GetClientRect, GetSystemMetrics, KillTimer,
    LoadCursorW, LoadIconW, MapDialogRect, RegisterClassW, SendMessageW, SetTimer, SetWindowPos,
    SetWindowTextW, ShowWindow, BN_CLICKED, CS_HREDRAW, CS_VREDRAW, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_READONLY, GWLP_USERDATA, IDC_ARROW, IDI_ERROR, SM_CXICON, SM_CYICON, SWP_NOACTIVATE,
    SWP_NOZORDER, SW_HIDE, SW_SHOW, WM_COMMAND, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_ERASEBKGND,
    WM_GETFONT, WM_NCDESTROY, WM_SIZE, WM_TIMER, WNDCLASSW, WS_CHILD, WS_CLIPSIBLINGS,
    WS_EX_CLIENTEDGE, WS_EX_CONTROLPARENT, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use crate::d2d::{self, UiThemePalette};
use crate::state::{StubState, UpgradeAuthFailureInfo};
use crate::tchar::to_wide;
use crate::ui::{copy_text_to_clipboard, get_window_long_ptr, set_window_long_ptr};

const UPGRADE_ERROR_CLASS_NAME: &str = "RsisUpgradeErrorView";
const IDC_TOGGLE_DETAILS: i32 = 2001;
const IDC_COPY_DETAILS: i32 = 2002;
const TIMER_RESET_COPY_LABEL: usize = 1;
const TOGGLE_LABEL_SHOW: &str = "Show details";
const TOGGLE_LABEL_HIDE: &str = "Hide details";
const COPY_LABEL_DEFAULT: &str = "Copy details";
const COPY_LABEL_COPIED: &str = "Copied!";

const BS_PUSHBUTTON: u32 = 0x0000_0000;
const SS_LEFT: u32 = 0x0000_0000;
const SS_ICON: u32 = 0x0000_0003;
const SS_NOPREFIX: u32 = 0x0000_0080;
const STM_SETICON: u32 = 0x0170;
const EM_SETMARGINS: u32 = 0x00D3;
const EC_LEFTMARGIN: usize = 0x0001;
const EC_RIGHTMARGIN: usize = 0x0002;

static ERROR_CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpgradeErrorCopy {
    pub title: String,
    pub subtitle: String,
    pub summary: String,
    pub next_step: String,
    pub code_hex: String,
    pub details_text: String,
}

struct UpgradeErrorWinState {
    hwnd_parent_dlg: HWND,
    hwnd_icon: HWND,
    hwnd_body: HWND,
    hwnd_toggle_btn: HWND,
    hwnd_details_edit: HWND,
    hwnd_copy_btn: HWND,
    details_expanded: bool,
    dark_mode: bool,
    bg_brush: HBRUSH,
    edit_brush: HBRUSH,
    bg_color: COLORREF,
    edit_bg_color: COLORREF,
    text_color: COLORREF,
    details_text: String,
}

impl Drop for UpgradeErrorWinState {
    fn drop(&mut self) {
        unsafe {
            if !self.bg_brush.is_null() {
                DeleteObject(self.bg_brush as _);
                self.bg_brush = null_mut();
            }
            if !self.edit_brush.is_null() {
                DeleteObject(self.edit_brush as _);
                self.edit_brush = null_mut();
            }
        }
    }
}

pub(crate) fn format_hex_code(code: u32) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(10);
    out.push_str("0x");
    for shift in (0..8).rev() {
        let nibble = ((code >> (shift * 4)) & 0xF) as usize;
        out.push(HEX[nibble] as char);
    }
    out
}

pub(crate) fn build_error_copy(info: &UpgradeAuthFailureInfo) -> UpgradeErrorCopy {
    let app = if info.app_name.trim().is_empty() {
        "this application"
    } else {
        info.app_name.trim()
    };
    let ex_ver = info.existing_version.trim();
    let in_ver = info.incoming_version.trim();

    let (title, subtitle, summary, next_step) = match info.code {
        UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED => {
            let sum = if !ex_ver.is_empty() && !in_ver.is_empty() {
                format!(
                    "This setup is version {in_ver}, which is older than the installed version {ex_ver}. Downgrading is not allowed."
                )
            } else {
                format!(
                    "This setup is older than the existing installation of {app}. Downgrading is not allowed."
                )
            };
            let next = if !ex_ver.is_empty() {
                format!(
                    "Download {app} {ex_ver} or newer, or uninstall the existing version first."
                )
            } else {
                format!(
                    "Download the latest version of {app}, or uninstall the existing version first."
                )
            };
            (
                "Downgrade Blocked",
                format!("Setup cannot replace a newer version of {app}."),
                sum,
                next,
            )
        }
        UPGRADE_ERR_AUTH_PUBLISHER_MISMATCH => (
            "Publisher Not Authorized",
            "This installer was signed by a different publisher.".to_string(),
            format!(
                "The existing {app} installation requires a matching authorized publisher signature. This installer's signing key is not allowed to upgrade it."
            ),
            format!(
                "Download an official update from the original publisher, or uninstall {app} first."
            ),
        ),
        UPGRADE_ERR_AUTH_UNSIGNED_INCOMING => (
            "Unsigned Installer Blocked",
            "Cannot replace a signed installation with an unsigned setup.".to_string(),
            format!(
                "The existing installation of {app} is digitally signed, while this installer does not carry a valid Authenticode signature."
            ),
            format!("Download an officially signed installer for {app} and try again."),
        ),
        UPGRADE_ERR_AUTH_APP_ID_MISMATCH => (
            "Application Identity Mismatch",
            "This installer does not match the installed application.".to_string(),
            format!(
                "The application identifier in this installer differs from the existing {app} installation, so setup refused to overwrite it."
            ),
            format!(
                "Verify you downloaded the right installer for {app}, or choose a different folder."
            ),
        ),
        UPGRADE_ERR_AUTH_SIGNATURE_INVALID => (
            "Signature Verification Failed",
            "A digital signature could not be trusted.".to_string(),
            format!(
                "The Authenticode signature or package integrity of this installer or the existing {app} installation is invalid, tampered, or untrusted."
            ),
            format!(
                "Re-download {app} from a trusted source and check your system certificates."
            ),
        ),
        UPGRADE_ERR_AUTH_LEGACY_BLOCKED => (
            "Legacy Migration Blocked",
            "An unsigned or non-RSIS installation was detected.".to_string(),
            format!(
                "Setup found an existing {app} installation without a matching signed identity. Replacing it requires an explicit migration policy."
            ),
            format!(
                "Uninstall the existing version of {app} manually, then run this setup again."
            ),
        ),
        UPGRADE_ERR_AUTH_TARGET_MISSING => (
            "Verification Target Missing",
            "A required signed application file could not be found.".to_string(),
            format!(
                "The upgrade policy requires verifying a signed binary in the existing {app} folder, but that file is missing or invalid."
            ),
            format!(
                "Repair or uninstall the existing {app} installation, then run this setup again."
            ),
        ),
        _ => (
            "Upgrade Blocked",
            "Setup could not verify this upgrade.".to_string(),
            format!(
                "Cryptographic publisher, application identity, or version verification failed for {app}."
            ),
            "Download the latest official installer, or uninstall the existing version first."
                .to_string(),
        ),
    };

    let code_hex = format_hex_code(info.code);
    let mut details = String::new();
    details.push_str("Reason: ");
    details.push_str(title);
    details.push_str(" (");
    details.push_str(&code_hex);
    details.push(')');
    if !ex_ver.is_empty() {
        details.push_str("\r\nInstalled version: ");
        details.push_str(ex_ver);
    }
    if !in_ver.is_empty() {
        details.push_str("\r\nInstaller version: ");
        details.push_str(in_ver);
    }
    if !info.existing_app_id.trim().is_empty() {
        details.push_str("\r\nInstalled app ID: ");
        details.push_str(info.existing_app_id.trim());
    }
    if !info.incoming_app_id.trim().is_empty() {
        details.push_str("\r\nInstaller app ID: ");
        details.push_str(info.incoming_app_id.trim());
    }
    details.push_str("\r\nInstalled signature: ");
    details.push_str(info.existing_sig);
    if !info.existing_spki.is_empty() {
        details.push_str(" (SPKI ");
        details.push_str(&info.existing_spki);
        details.push(')');
    }
    details.push_str("\r\nInstaller signature: ");
    details.push_str(info.incoming_sig);
    if !info.incoming_spki.is_empty() {
        details.push_str(" (SPKI ");
        details.push_str(&info.incoming_spki);
        details.push(')');
    }
    if !info.existing_path.trim().is_empty() {
        details.push_str("\r\nInstalled path: ");
        details.push_str(info.existing_path.trim());
    }

    UpgradeErrorCopy {
        title: title.to_string(),
        subtitle,
        summary,
        next_step,
        code_hex,
        details_text: details,
    }
}

unsafe fn dlu_to_px(hwnd_dlg: HWND, dlu_x: i32, dlu_y: i32) -> (i32, i32) {
    let mut r = RECT {
        left: 0,
        top: 0,
        right: dlu_x.max(0),
        bottom: dlu_y.max(0),
    };
    MapDialogRect(hwnd_dlg, &mut r);
    (r.right, r.bottom)
}

unsafe fn apply_theme_brushes(st: &mut UpgradeErrorWinState, dark_mode: bool, accent: Option<u32>) {
    if !st.bg_brush.is_null() {
        DeleteObject(st.bg_brush as _);
        st.bg_brush = null_mut();
    }
    if !st.edit_brush.is_null() {
        DeleteObject(st.edit_brush as _);
        st.edit_brush = null_mut();
    }
    st.dark_mode = dark_mode;
    if dark_mode {
        let pal = UiThemePalette::for_mode(true, accent);
        st.bg_color = d2d::rgb_to_colorref(pal.bg_rgb);
        st.edit_bg_color = d2d::rgb_to_colorref(pal.input_bg_rgb);
        st.text_color = d2d::rgb_to_colorref(pal.text_rgb);
        st.bg_brush = CreateSolidBrush(st.bg_color);
        st.edit_brush = CreateSolidBrush(st.edit_bg_color);
        if !st.hwnd_toggle_btn.is_null() {
            d2d::apply_control_theme(st.hwnd_toggle_btn, true);
        }
        if !st.hwnd_details_edit.is_null() {
            d2d::apply_control_theme(st.hwnd_details_edit, true);
        }
        if !st.hwnd_copy_btn.is_null() {
            d2d::apply_control_theme(st.hwnd_copy_btn, true);
        }
    } else {
        st.bg_color = GetSysColor(COLOR_BTNFACE);
        st.edit_bg_color = GetSysColor(COLOR_BTNFACE);
        st.text_color = GetSysColor(COLOR_BTNTEXT);
        if !st.hwnd_toggle_btn.is_null() {
            d2d::apply_control_theme(st.hwnd_toggle_btn, false);
        }
        if !st.hwnd_details_edit.is_null() {
            d2d::apply_control_theme(st.hwnd_details_edit, false);
        }
        if !st.hwnd_copy_btn.is_null() {
            d2d::apply_control_theme(st.hwnd_copy_btn, false);
        }
    }
}

unsafe fn layout_controls(hwnd: HWND, st: &UpgradeErrorWinState) {
    let mut rc: RECT = zeroed();
    GetClientRect(hwnd, &mut rc);
    let cw = (rc.right - rc.left).max(1);
    let ch = (rc.bottom - rc.top).max(1);
    let dlg = st.hwnd_parent_dlg;

    let (pad_x, top_y) = dlu_to_px(dlg, 1, 6);
    let icon_w = GetSystemMetrics(SM_CXICON).max(32);
    let icon_h = GetSystemMetrics(SM_CYICON).max(32);
    let (icon_gap, _) = dlu_to_px(dlg, 9, 0);
    let (_, body_h) = dlu_to_px(dlg, 0, 56);
    let (_, btn_gap) = dlu_to_px(dlg, 0, 8);
    let (btn_w, btn_h) = dlu_to_px(dlg, 62, 14);
    let (_, edit_gap) = dlu_to_px(dlg, 0, 5);
    let (_, bottom_pad) = dlu_to_px(dlg, 0, 2);

    let flags = SWP_NOACTIVATE | SWP_NOZORDER;
    if !st.hwnd_icon.is_null() {
        SetWindowPos(st.hwnd_icon, null_mut(), pad_x, top_y, icon_w, icon_h, flags);
    }
    let body_x = pad_x + icon_w + icon_gap;
    let body_w = (cw - body_x - pad_x).max(60);
    if !st.hwnd_body.is_null() {
        SetWindowPos(st.hwnd_body, null_mut(), body_x, top_y, body_w, body_h, flags);
    }

    let btn_y = top_y + body_h + btn_gap;
    let edit_y = btn_y + btn_h + edit_gap;
    let edit_h = (ch - bottom_pad - edit_y).max(28);
    let full_w = (cw - pad_x * 2).max(60);

    if !st.hwnd_toggle_btn.is_null() {
        SetWindowPos(st.hwnd_toggle_btn, null_mut(), pad_x, btn_y, btn_w, btn_h, flags);
    }
    if !st.hwnd_copy_btn.is_null() {
        SetWindowPos(
            st.hwnd_copy_btn,
            null_mut(),
            cw - pad_x - btn_w,
            btn_y,
            btn_w,
            btn_h,
            flags,
        );
        ShowWindow(
            st.hwnd_copy_btn,
            if st.details_expanded { SW_SHOW } else { SW_HIDE },
        );
    }
    if !st.hwnd_details_edit.is_null() {
        SetWindowPos(st.hwnd_details_edit, null_mut(), pad_x, edit_y, full_w, edit_h, flags);
        ShowWindow(
            st.hwnd_details_edit,
            if st.details_expanded { SW_SHOW } else { SW_HIDE },
        );
    }
}

unsafe extern "system" fn upgrade_error_wndproc(
    hwnd: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    match u_msg {
        WM_ERASEBKGND => {
            let ptr = get_window_long_ptr(hwnd, GWLP_USERDATA) as *const UpgradeErrorWinState;
            let hdc = w_param as HDC;
            let mut rc: RECT = zeroed();
            GetClientRect(hwnd, &mut rc);
            let hbr = if !ptr.is_null() && (*ptr).dark_mode && !(*ptr).bg_brush.is_null() {
                (*ptr).bg_brush
            } else {
                GetSysColorBrush(COLOR_BTNFACE)
            };
            FillRect(hdc, &rc, hbr);
            1
        }
        WM_CTLCOLORSTATIC => {
            let ptr = get_window_long_ptr(hwnd, GWLP_USERDATA) as *const UpgradeErrorWinState;
            if !ptr.is_null() {
                let st = &*ptr;
                let hdc = w_param as HDC;
                let ctrl = l_param as HWND;
                if ctrl == st.hwnd_details_edit {
                    if st.dark_mode && !st.edit_brush.is_null() {
                        SetTextColor(hdc, st.text_color);
                        SetBkColor(hdc, st.edit_bg_color);
                        return st.edit_brush as LRESULT;
                    }
                    return DefWindowProcW(hwnd, u_msg, w_param, l_param);
                }
                if st.dark_mode && !st.bg_brush.is_null() {
                    SetBkMode(hdc, TRANSPARENT as i32);
                    SetTextColor(hdc, st.text_color);
                    SetBkColor(hdc, st.bg_color);
                    return st.bg_brush as LRESULT;
                }
                SetBkMode(hdc, TRANSPARENT as i32);
                SetTextColor(hdc, GetSysColor(COLOR_BTNTEXT));
                return GetSysColorBrush(COLOR_BTNFACE) as LRESULT;
            }
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        WM_CTLCOLOREDIT => {
            let ptr = get_window_long_ptr(hwnd, GWLP_USERDATA) as *const UpgradeErrorWinState;
            if !ptr.is_null() {
                let st = &*ptr;
                if st.dark_mode && !st.edit_brush.is_null() {
                    let hdc = w_param as HDC;
                    SetTextColor(hdc, st.text_color);
                    SetBkColor(hdc, st.edit_bg_color);
                    return st.edit_brush as LRESULT;
                }
            }
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        WM_SIZE => {
            let ptr = get_window_long_ptr(hwnd, GWLP_USERDATA) as *const UpgradeErrorWinState;
            if !ptr.is_null() {
                layout_controls(hwnd, &*ptr);
            }
            0
        }
        WM_COMMAND => {
            let id = (w_param & 0xFFFF) as i32;
            let code = ((w_param >> 16) & 0xFFFF) as u32;
            if id == IDC_TOGGLE_DETAILS && code == BN_CLICKED {
                let ptr = get_window_long_ptr(hwnd, GWLP_USERDATA) as *mut UpgradeErrorWinState;
                if !ptr.is_null() {
                    let st = &mut *ptr;
                    st.details_expanded = !st.details_expanded;
                    let lbl = if st.details_expanded {
                        TOGGLE_LABEL_HIDE
                    } else {
                        TOGGLE_LABEL_SHOW
                    };
                    if !st.hwnd_toggle_btn.is_null() {
                        let lbl_w = to_wide(lbl);
                        SetWindowTextW(st.hwnd_toggle_btn, lbl_w.as_ptr());
                    }
                    layout_controls(hwnd, st);
                }
                return 0;
            }
            if id == IDC_COPY_DETAILS && code == BN_CLICKED {
                let ptr = get_window_long_ptr(hwnd, GWLP_USERDATA) as *const UpgradeErrorWinState;
                if !ptr.is_null() {
                    let st = &*ptr;
                    copy_text_to_clipboard(hwnd, &st.details_text);
                    if !st.hwnd_copy_btn.is_null() {
                        let copied_w = to_wide(COPY_LABEL_COPIED);
                        SetWindowTextW(st.hwnd_copy_btn, copied_w.as_ptr());
                        SetTimer(hwnd, TIMER_RESET_COPY_LABEL, 2000, None);
                    }
                }
                return 0;
            }
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        WM_TIMER => {
            if w_param == TIMER_RESET_COPY_LABEL {
                KillTimer(hwnd, TIMER_RESET_COPY_LABEL);
                let ptr = get_window_long_ptr(hwnd, GWLP_USERDATA) as *const UpgradeErrorWinState;
                if !ptr.is_null() && !(*ptr).hwnd_copy_btn.is_null() {
                    let lbl_w = to_wide(COPY_LABEL_DEFAULT);
                    SetWindowTextW((*ptr).hwnd_copy_btn, lbl_w.as_ptr());
                }
                return 0;
            }
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        WM_NCDESTROY => {
            let ptr = get_window_long_ptr(hwnd, GWLP_USERDATA) as *mut UpgradeErrorWinState;
            if !ptr.is_null() {
                set_window_long_ptr(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(ptr));
            }
            DefWindowProcW(hwnd, u_msg, w_param, l_param)
        }
        _ => DefWindowProcW(hwnd, u_msg, w_param, l_param),
    }
}

fn ensure_error_class_registered(hinstance: HMODULE) {
    if ERROR_CLASS_REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    let class_w = to_wide(UPGRADE_ERROR_CLASS_NAME);
    unsafe {
        let mut wc: WNDCLASSW = zeroed();
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = Some(upgrade_error_wndproc);
        wc.hInstance = hinstance;
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        wc.lpszClassName = class_w.as_ptr();
        RegisterClassW(&wc);
    }
}

/// Creates the pure native Win32 Upgrade Blocked error view inside `IDC_CHILDRECT` of `hwnd_parent`.
pub(crate) unsafe fn create_upgrade_error_window(
    state: &StubState,
    hwnd_parent: HWND,
    copy: &UpgradeErrorCopy,
    include_title_in_body: bool,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) -> HWND {
    ensure_error_class_registered(state.hinstance);

    let (dark_mode, accent_color) = {
        let core = state.lock_core();
        (core.dark_mode, core.accent_color)
    };
    let hfont = SendMessageW(hwnd_parent, WM_GETFONT, 0, 0) as usize;
    let class_w = to_wide(UPGRADE_ERROR_CLASS_NAME);
    let hwnd = CreateWindowExW(
        WS_EX_CONTROLPARENT,
        class_w.as_ptr(),
        null(),
        WS_CHILD | WS_CLIPSIBLINGS,
        x,
        y,
        w.max(1),
        h.max(1),
        hwnd_parent,
        null_mut(),
        state.hinstance,
        null(),
    );
    if hwnd.is_null() {
        return null_mut();
    }

    let static_cls = to_wide("STATIC");
    let edit_cls = to_wide("EDIT");
    let btn_cls = to_wide("BUTTON");

    let hwnd_icon = CreateWindowExW(
        0,
        static_cls.as_ptr(),
        null(),
        WS_CHILD | WS_VISIBLE | SS_ICON,
        0,
        0,
        32,
        32,
        hwnd,
        null_mut(),
        state.hinstance,
        null(),
    );
    if !hwnd_icon.is_null() {
        let h_err_icon = LoadIconW(null_mut(), IDI_ERROR);
        if !h_err_icon.is_null() {
            SendMessageW(hwnd_icon, STM_SETICON, h_err_icon as usize, 0);
        }
    }

    let body_text = if include_title_in_body {
        format!(
            "{}\r\n\r\n{}\r\n\r\n{}\r\n\r\nNo changes were made to your existing installation.",
            copy.title, copy.summary, copy.next_step
        )
    } else {
        format!(
            "{}\r\n\r\n{}\r\n\r\nNo changes were made to your existing installation.",
            copy.summary, copy.next_step
        )
    };
    let body_w = to_wide(&body_text);
    let hwnd_body = CreateWindowExW(
        0,
        static_cls.as_ptr(),
        body_w.as_ptr(),
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
        0,
        0,
        100,
        60,
        hwnd,
        null_mut(),
        state.hinstance,
        null(),
    );

    let toggle_w = to_wide(TOGGLE_LABEL_SHOW);
    let hwnd_toggle_btn = CreateWindowExW(
        0,
        btn_cls.as_ptr(),
        toggle_w.as_ptr(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        0,
        0,
        80,
        23,
        hwnd,
        IDC_TOGGLE_DETAILS as usize as _,
        state.hinstance,
        null(),
    );

    let details_w = to_wide(&copy.details_text);
    let hwnd_details_edit = CreateWindowExW(
        WS_EX_CLIENTEDGE,
        edit_cls.as_ptr(),
        details_w.as_ptr(),
        WS_CHILD
            | WS_TABSTOP
            | WS_VSCROLL
            | ES_MULTILINE as u32
            | ES_READONLY as u32
            | ES_AUTOVSCROLL as u32,
        0,
        0,
        100,
        60,
        hwnd,
        null_mut(),
        state.hinstance,
        null(),
    );
    if !hwnd_details_edit.is_null() {
        SendMessageW(
            hwnd_details_edit,
            EM_SETMARGINS,
            EC_LEFTMARGIN | EC_RIGHTMARGIN,
            ((6u32 << 16) | 6u32) as LPARAM,
        );
    }

    let copy_w = to_wide(COPY_LABEL_DEFAULT);
    let hwnd_copy_btn = CreateWindowExW(
        0,
        btn_cls.as_ptr(),
        copy_w.as_ptr(),
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
        0,
        0,
        80,
        23,
        hwnd,
        IDC_COPY_DETAILS as usize as _,
        state.hinstance,
        null(),
    );

    if hfont != 0 {
        for ctl in [hwnd_body, hwnd_toggle_btn, hwnd_details_edit, hwnd_copy_btn] {
            if !ctl.is_null() {
                SendMessageW(ctl, 0x0030 /* WM_SETFONT */, hfont, 0);
            }
        }
    }

    let mut boxed = Box::new(UpgradeErrorWinState {
        hwnd_parent_dlg: hwnd_parent,
        hwnd_icon,
        hwnd_body,
        hwnd_toggle_btn,
        hwnd_details_edit,
        hwnd_copy_btn,
        details_expanded: false,
        dark_mode: false,
        bg_brush: null_mut(),
        edit_brush: null_mut(),
        bg_color: 0,
        edit_bg_color: 0,
        text_color: 0,
        details_text: copy.details_text.clone(),
    });
    apply_theme_brushes(&mut boxed, dark_mode, accent_color);
    layout_controls(hwnd, &boxed);
    set_window_long_ptr(hwnd, GWLP_USERDATA, Box::into_raw(boxed) as isize);
    hwnd
}

/// Re-applies live light/dark colors if `hwnd` is a native Upgrade Blocked error screen.
pub(crate) unsafe fn reapply_theme_if_upgrade_error(hwnd: HWND, state: &StubState) -> bool {
    if hwnd.is_null() {
        return false;
    }
    let mut cls_buf = [0u16; 48];
    let n = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32).max(0) as usize;
    let cls = String::from_utf16_lossy(&cls_buf[..n]);
    if cls != UPGRADE_ERROR_CLASS_NAME {
        return false;
    }
    let ptr = get_window_long_ptr(hwnd, GWLP_USERDATA) as *mut UpgradeErrorWinState;
    if ptr.is_null() {
        return true;
    }
    let (dark_mode, accent_color) = {
        let core = state.lock_core();
        (core.dark_mode, core.accent_color)
    };
    let st = &mut *ptr;
    apply_theme_brushes(st, dark_mode, accent_color);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_info(code: u32) -> UpgradeAuthFailureInfo {
        UpgradeAuthFailureInfo {
            code,
            app_name: String::from("RSIS Demo"),
            existing_version: String::from("2.0.0"),
            incoming_version: String::from("1.0.0"),
            existing_app_id: String::from("com.example.rsis-demo"),
            incoming_app_id: String::from("com.example.rsis-demo"),
            existing_path: String::from(r"C:\Users\Alice\AppData\Local\RSIS Demo\uninstall.exe"),
            existing_sig: "Unsigned",
            incoming_sig: "Unsigned",
            existing_spki: String::new(),
            incoming_spki: String::new(),
        }
    }

    #[test]
    fn hex_code_formatting_matches_upgrade_auth_constants() {
        assert_eq!(format_hex_code(UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED), "0x52530105");
        assert_eq!(format_hex_code(UPGRADE_ERR_AUTH_SIGNATURE_INVALID), "0x52530101");
        assert_eq!(format_hex_code(0), "0x00000000");
    }

    #[test]
    fn copy_handles_all_auth_error_codes_with_specific_messages() {
        let codes = [
            UPGRADE_ERR_AUTH_SIGNATURE_INVALID,
            UPGRADE_ERR_AUTH_UNSIGNED_INCOMING,
            UPGRADE_ERR_AUTH_PUBLISHER_MISMATCH,
            UPGRADE_ERR_AUTH_APP_ID_MISMATCH,
            UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED,
            UPGRADE_ERR_AUTH_LEGACY_BLOCKED,
            UPGRADE_ERR_AUTH_TARGET_MISSING,
        ];
        for code in codes {
            let info = sample_info(code);
            let copy = build_error_copy(&info);
            assert!(!copy.title.is_empty());
            assert!(!copy.subtitle.is_empty());
            assert!(!copy.summary.is_empty());
            assert!(!copy.next_step.is_empty());
            assert!(copy.code_hex.starts_with("0x525301"));
            assert!(copy.details_text.contains(&copy.code_hex));
        }
        let down = build_error_copy(&sample_info(UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED));
        assert_eq!(down.title, "Downgrade Blocked");
        assert!(down.summary.contains("1.0.0"));
        assert!(down.summary.contains("2.0.0"));
    }

    #[test]
    fn details_text_contains_full_untruncated_spki_and_path() {
        let mut info = sample_info(UPGRADE_ERR_AUTH_PUBLISHER_MISMATCH);
        info.existing_sig = "Signed (trusted)";
        info.existing_spki =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
        let copy = build_error_copy(&info);
        assert!(copy.details_text.contains("0x52530103"));
        assert!(copy.details_text.contains(&info.existing_spki));
        assert!(copy.details_text.contains(&info.existing_path));
    }
}
