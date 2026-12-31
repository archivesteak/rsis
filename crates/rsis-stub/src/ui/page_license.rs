#![allow(dead_code, unused_imports)]
use super::*;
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
        let mut core = state.lock_ui();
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

pub(super) unsafe extern "system" fn license_proc(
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
                .lock_ui()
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
                let mut core = state.lock_ui();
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
            let dark = state.lock_ui().dark_mode;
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

            state.lock_ui().lic_ignore_wm_command = false;
        });
        return 0;
    }

    if u_msg == WM_COMMAND && hiword(w_param) as u32 == BN_CLICKED {
        let _ = with_active_state(|state| {
            let force_sel_page = {
                let core = state.lock_ui();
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
                    let mut core = state.lock_ui();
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
            state.lock_ui().lic_ignore_wm_command = true;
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
        state.lock_vm().resources.free_hwnd_font(hwnd);
    });
    1
}

/// Displays the pure native Win32 Upgrade Blocked error screen for both Classic and MUI2.
pub(super) unsafe fn show_upgrade_error_screen(
    state: &StubState,
    hwnd_dlg: HWND,
    err_info: &UpgradeAuthFailureInfo,
) {
    let copy = crate::upgrade_error_ui::build_error_copy(err_info);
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
}

pub(crate) unsafe fn free_child_dialog_ctl_colors(state: &StubState, hwnd_dlg: HWND) {
    if hwnd_dlg.is_null() {
        return;
    }
    EnumChildWindows(hwnd_dlg, Some(free_ctl_color_enum_cb), 0);
    state.free_hwnd_ctl_color(hwnd_dlg);
    state.lock_vm().resources.free_hwnd_font(hwnd_dlg);
}

// ============================================================================
// Uninstall Confirm Page (`uninst_proc`)
// ============================================================================

pub(super) unsafe extern "system" fn uninst_proc(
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
    if u_msg == WM_DESTROY {
        let _ = with_active_state(|state| {
            free_child_dialog_ctl_colors(state, hwnd_dlg);
        });
    }
    handle_static_bk_color(u_msg, w_param, l_param)
}

