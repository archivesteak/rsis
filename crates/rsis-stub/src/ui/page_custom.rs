#![allow(dead_code, unused_imports)]
use super::*;
// ============================================================================
// Native Welcome, Finish, and Declarative Custom Pages (`IDD_WELCOME`..`IDD_CUSTOM_HOST`)
// ============================================================================

pub(super) unsafe extern "system" fn welcome_proc(
    hwnd_dlg: HWND,
    u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_INITDIALOG {
        let _ = with_active_state(|state| {
            state.lock_ui().custom_controls.clear();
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
    if u_msg == WM_DESTROY {
        let _ = with_active_state(|state| {
            free_child_dialog_ctl_colors(state, hwnd_dlg);
        });
    }
    handle_static_bk_color(u_msg, w_param, l_param)
}

pub(super) unsafe extern "system" fn finish_proc(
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
                    let dark = state.lock_ui().dark_mode;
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
            state.lock_ui().custom_controls = registered;
        });
        return 0;
    }

    if u_msg == WM_COMMAND
        && loword(w_param) as i32 == IDC_FINISH_LINK
        && hiword(w_param) as u32 == STN_CLICKED
    {
        let _ = with_active_state(|state| {
            let url = state
                .lock_ui()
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

    if u_msg == WM_NOTIFY_INIGO_MONTOYA || u_msg == WM_DESTROY {
        let _ = with_active_state(|state| {
            state.lock_ui().custom_controls.clear();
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
    let ctrls = state.lock_ui().custom_controls.clone();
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

pub(super) unsafe extern "system" fn native_custom_proc(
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
            state.lock_ui().custom_page_idx = Some(page_idx);
            let dark = state.lock_ui().dark_mode;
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
                if cls == RSIS_D2D_CLASS_NAME {
                    d2d::ensure_d2d_class_registered(state.hinstance);
                }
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

            state.lock_ui().custom_controls = created;
        });
        return 0;
    }

    if u_msg == WM_SIZE {
        let _ = with_active_state(|state| {
            let page_idx = state.lock_ui().custom_page_idx;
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
                .lock_ui()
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
                let core = state.lock_ui();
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
            let ctrls = state.lock_ui().custom_controls.clone();
            for ctrl in &ctrls {
                sync_custom_control_to_global(state, ctrl);
            }
            {
                let mut core = state.lock_ui();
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
        .lock_ui()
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
        .lock_ui()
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
            CustomControlKind::ComboBox => match val {
                Value::Int(idx) => {
                    SendMessageW(c.hwnd, CB_SETCURSEL, (*idx).max(0) as usize, 0);
                }
                _ => {
                    let s = val.to_string_val();
                    let w = to_wide(&s);
                    let found = SendMessageW(
                        c.hwnd,
                        CB_FINDSTRINGEXACT,
                        usize::MAX,
                        w.as_ptr() as LPARAM,
                    );
                    if found != CB_ERR as isize {
                        SendMessageW(c.hwnd, CB_SETCURSEL, found as usize, 0);
                    }
                }
            },
            CustomControlKind::ListBox => match val {
                Value::Int(idx) => {
                    SendMessageW(c.hwnd, LB_SETCURSEL, (*idx).max(0) as usize, 0);
                }
                _ => {
                    let s = val.to_string_val();
                    let w = to_wide(&s);
                    let found = SendMessageW(
                        c.hwnd,
                        LB_FINDSTRINGEXACT,
                        usize::MAX,
                        w.as_ptr() as LPARAM,
                    );
                    if found != LB_ERR as isize {
                        SendMessageW(c.hwnd, LB_SETCURSEL, found as usize, 0);
                    }
                }
            },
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
                .lock_ui()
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
        .lock_ui()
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
    let Some(action) = u8::try_from(args.get(1).map_or(0, Value::to_i64))
        .ok()
        .and_then(UiControlAction::from_u8)
    else {
        return Value::Null;
    };
    unsafe {
        match action {
            UiControlAction::SetEnabled => {
                let en = args.get(2).is_some_and(Value::is_truthy);
                EnableWindow(hwnd, i32::from(en));
                Value::Null
            }
            UiControlAction::SetVisible => {
                let vis = args.get(2).is_some_and(Value::is_truthy);
                ShowWindow(hwnd, if vis { SW_SHOW } else { SW_HIDE });
                Value::Null
            }
            UiControlAction::GetState => Value::Bool(SendMessageW(hwnd, BM_GETCHECK, 0, 0) != 0),
            UiControlAction::SetState => {
                let checked = args.get(2).is_some_and(Value::is_truthy);
                SendMessageW(hwnd, BM_SETCHECK, usize::from(checked), 0);
                Value::Null
            }
            UiControlAction::SetColors => {
                let fg_raw = args.get(2).map_or(-1, Value::to_i64);
                let bg_raw = args.get(3).map_or(-1, Value::to_i64);
                let fg_opt = (fg_raw >= 0).then(|| colorref_from_nsis_rgb(fg_raw as u32));
                let bg_opt = (bg_raw >= 0).then(|| colorref_from_nsis_rgb(bg_raw as u32));
                apply_ctl_color(state, hwnd, fg_opt, bg_opt);
                Value::Null
            }
            UiControlAction::SetFont => {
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
            UiControlAction::AddItem => {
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
            UiControlAction::GetSelection => {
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
            UiControlAction::SetImage => {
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
            UiControlAction::GetText => Value::Str(get_window_text_unbounded(hwnd)),
            UiControlAction::SetText => {
                let txt = args.get(2).map(Value::to_string_val).unwrap_or_default();
                set_window_text_w(hwnd, &txt);
                Value::Null
            }
            UiControlAction::SetBounds => {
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
            UiControlAction::SetPlaceholder => {
                let txt = args.get(2).map(Value::to_string_val).unwrap_or_default();
                set_edit_placeholder(hwnd, &txt);
                Value::Null
            }
            UiControlAction::SetProgress => {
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
            UiControlAction::SetMarquee => {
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
            UiControlAction::SetTooltip => {
                let txt = args.get(2).map(Value::to_string_val).unwrap_or_default();
                let dlg = GetParent(hwnd);
                if !dlg.is_null() {
                    attach_control_tooltip(state, dlg, hwnd, &txt);
                }
                Value::Null
            }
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
    let Some(subop) = u8::try_from(args.get(1).map_or(0, Value::to_i64))
        .ok()
        .and_then(UiCanvasAction::from_u8)
    else {
        return Value::Bool(false);
    };
    match subop {
        UiCanvasAction::Clear => {
            let color = args.get(2).map_or(0x0000_0000, Value::to_i64) as u32;
            let alpha = val_to_f32(args.get(3), 1.0).clamp(0.0, 1.0);
            Value::Bool(d2d::push_canvas_cmd(hwnd, D2dCmd::Clear { color, alpha }, true))
        }
        UiCanvasAction::FillRect => {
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
        UiCanvasAction::StrokeRect => {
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
        UiCanvasAction::FillGradient => {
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
        UiCanvasAction::FillCircle => {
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
        UiCanvasAction::StrokeCircle => {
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
        UiCanvasAction::DrawLine => {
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
        UiCanvasAction::DrawText => {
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
        UiCanvasAction::DrawImage => {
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
        UiCanvasAction::Flush => {
            d2d::flush_canvas(hwnd);
            Value::Bool(true)
        }
    }
}

/// Re-applies theme colors and UxTheme styles across all controls on an active `NativeCustom`
/// page after a live `ctx.ui.setTheme(...)` switch, preserving card surface inheritance and
/// explicit per-control style overrides.
unsafe fn reapply_native_custom_theme(state: &StubState, hwnd_dlg: HWND, page_idx: usize) {
    let Some(page) = state.manifest.pages.get(page_idx) else {
        return;
    };
    let dark = state.lock_ui().dark_mode;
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

    let ctrls = state.lock_ui().custom_controls.clone();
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
        let mut core = state.lock_ui();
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
        let core = state.lock_ui();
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
                    state.free_hwnd_ctl_color(cur);
                    EnumChildWindows(cur, Some(dark_mode_enum_child_proc), 0);
                    // Preserve white MUI2 Welcome/Finish page surface when switching Dark -> Light.
                    if is_mui2(state) && state.lock_ui().mui2_full_window {
                        let (bg, fg) = mui2_page_surface_colors(state);
                        apply_ctl_color(state, cur, Some(fg), Some(bg));
                        for cid in [
                            IDC_WELCOME_TITLE,
                            IDC_FINISH_TITLE,
                            IDC_INTROTEXT,
                            IDC_FINISH_RUN,
                            IDC_FINISH_README,
                        ] {
                            let h_ctl = GetDlgItem(cur, cid);
                            if !h_ctl.is_null() {
                                apply_ctl_color(state, h_ctl, Some(fg), Some(bg));
                            }
                        }
                    }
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
    let cls = crate::vm::get_hwnd_class_name(hwnd);
    if !crate::vm::is_safe_send_message_for_class(
        msg,
        Some(&cls),
        false,
        wp_raw,
        lp_is_str,
        lp_raw,
        true,
    ) || !crate::vm::validate_send_message_handles(state, hwnd, msg, wp_raw, lp_raw)
    {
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
    state_arc: Option<Arc<StubState>>,
}

unsafe extern "system" fn async_worker_thread_proc(param: *mut c_void) -> u32 {
    if param.is_null() {
        return 0;
    }
    let payload = Box::from_raw(param as *mut AsyncTaskPayload);
    let run_with = |state: &StubState| {
        if state.is_shutting_down() {
            return;
        }
        let ole_hr = OleInitialize(null());
        let _ = execute_function_status(state, payload.task_func_id, null_mut());
        if !state.is_shutting_down() {
            if let Some(done_fid) = payload.on_done_func_id {
                state.lock_ui().async_done_callbacks.push(done_fid);
                let parent = state.hwnd_parent();
                if !parent.is_null() {
                    PostMessageW(parent, WM_RSIS_ASYNC_DONE, 0, 0);
                }
            }
        }
        if ole_hr >= 0 {
            OleUninitialize();
        }
    };
    if let Some(ref arc) = payload.state_arc {
        run_with(arc);
    } else {
        let _ = with_active_state(run_with);
    }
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
        state_arc: clone_active_state_arc(),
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
    let Some(which) = u8::try_from(args.first().map_or(0, Value::to_i64))
        .ok()
        .and_then(UiWizardButtonId::from_u8)
    else {
        return Value::Null;
    };
    let Some(action) = u8::try_from(args.get(1).map_or(0, Value::to_i64))
        .ok()
        .and_then(UiWizardButtonAction::from_u8)
    else {
        return Value::Null;
    };
    let dlg_id = match which {
        UiWizardButtonId::Next => IDOK,
        UiWizardButtonId::Back => IDC_BACK,
        UiWizardButtonId::Cancel => IDCANCEL,
    };
    unsafe {
        let hwnd = GetDlgItem(parent, dlg_id);
        if hwnd.is_null() {
            return Value::Null;
        }
        match action {
            UiWizardButtonAction::SetEnabled => {
                let en = args.get(2).is_some_and(Value::is_truthy);
                EnableWindow(hwnd, i32::from(en));
            }
            UiWizardButtonAction::SetVisible => {
                let vis = args.get(2).is_some_and(Value::is_truthy);
                ShowWindow(hwnd, if vis { SW_SHOW } else { SW_HIDE });
            }
            UiWizardButtonAction::SetText => {
                let txt = args.get(2).map(Value::to_string_val).unwrap_or_default();
                set_window_text_w(hwnd, &txt);
            }
        }
    }
    Value::Null
}

