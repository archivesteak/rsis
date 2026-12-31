#![allow(dead_code, unused_imports)]
use super::*;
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
        .lock_ui()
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
        .lock_ui()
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

pub(super) unsafe extern "system" fn dir_proc(
    hwnd_dlg: HWND,
    mut u_msg: u32,
    w_param: WPARAM,
    l_param: LPARAM,
) -> isize {
    if u_msg == WM_NOTIFY_INIGO_MONTOYA {
        let _ = with_active_state(|state| {
            let cur = state.lock_ui().cur_page as usize;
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
                let cur = state.lock_ui().cur_page as usize;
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
                    let mut path_buf = [0u16; WIN32_PATH_BUF_LEN];
                    let got_path = SHGetPathFromIDListW(idlist, path_buf.as_mut_ptr()) != 0;
                    CoTaskMemFree(idlist as *const c_void);
                    let mut dir = if got_path {
                        from_wide(&path_buf)
                    } else {
                        state.get_var_str(var_idx)
                    };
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
                    state.lock_ui().dir_dont_set_def_style = true;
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
                let core = state.lock_ui();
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
                let mut core = state.lock_ui();
                let prev = core.dir_dont_set_def_style;
                core.dir_dont_set_def_style = false;
                prev
            };
            if error == 0 && !dont_set_def {
                set_next_def(state);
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
                let mut core = state.lock_ui();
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

    let old_proc = with_active_state(|s| s.lock_ui().selcom.old_tree_wndproc).flatten();
    if let Some(proc) = old_proc {
        CallWindowProcW(Some(proc), hwnd, u_msg, w_param, l_param)
    } else {
        0
    }
}

unsafe fn refresh_components(state: &StubState, hw_tree: HWND) {
    const TVIS_BOLD_MASK: u32 = 0x0010;
    let updates: Vec<(HTREEITEM, u32, Option<String>)> = {
        let mut core = state.lock_ui();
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

pub(super) unsafe extern "system" fn sel_proc(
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
                let mut core = state.lock_ui();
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
                let mut core = state.lock_ui();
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

            state.lock_ui().selcom.tree_items = new_tree_items;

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
                    let mut core = state.lock_ui();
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
                        let mut core = state.lock_ui();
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
                let mut core = state.lock_ui();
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
            let mut core = state.lock_ui();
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
                let mut core = state.lock_ui();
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
                    let mut core = state.lock_ui();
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
                let mut core = state.lock_ui();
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
    let num = state.lock_ui().sections.len();
    for i in 0..num {
        if state.is_shutting_down() || state.quit_flag() != 0 {
            state.with_exec_flags(|ef| ef.abort = ef.abort.wrapping_add(1));
            break;
        }
        let (selected, func_id) = {
            let core = state.lock_ui();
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

struct InstallThreadPayload {
    progress_hwnd: HWND,
    state_arc: Option<Arc<StubState>>,
}

unsafe extern "system" fn install_thread_proc(param: *mut c_void) -> u32 {
    if param.is_null() {
        return 0;
    }
    let payload = Box::from_raw(param as *mut InstallThreadPayload);
    let progress_hwnd = payload.progress_hwnd;
    let run_with = |state: &StubState| -> u32 {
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
    };
    if let Some(ref arc) = payload.state_arc {
        run_with(arc)
    } else {
        with_active_state(run_with).unwrap_or(0)
    }
}

pub(super) unsafe extern "system" fn inst_proc(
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
            let total_code_size = sum_selected_code_size(state);
            state.reset_progress(total_code_size);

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
        let payload = Box::new(InstallThreadPayload {
            progress_hwnd,
            state_arc: clone_active_state_arc(),
        });
        let raw_payload = Box::into_raw(payload) as *mut c_void;
        let mut tid = 0u32;
        let h_thread = CreateThread(
            null(),
            0,
            Some(install_thread_proc),
            raw_payload,
            0,
            &mut tid,
        );
        if !h_thread.is_null() {
            let _ = with_active_state(|state| {
                state.track_worker_thread(h_thread);
            });
        } else {
            drop(Box::from_raw(raw_payload as *mut InstallThreadPayload));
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
                state.lock_ui().retcode = 2;
                outer_notify(state, NOTIFY_BYE_BYE);
            } else {
                ShowWindow(state.hwnd_parent(), SW_SHOWNA);
                if state.exec_flags_snapshot().abort == 0 {
                    let cur = state.lock_ui().cur_page as usize;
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

    if u_msg == WM_DESTROY {
        let _ = with_active_state(|state| {
            state.set_hwnd_inst_list(null_mut());
            state.set_hwnd_inst_text(null_mut());
            state.set_hwnd_inst_button(null_mut());
            state.lock_ui().pending_status_updates.clear();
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
