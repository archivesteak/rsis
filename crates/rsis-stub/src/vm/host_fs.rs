#![allow(dead_code, unused_imports)]

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::rc::Rc;

use rsis_core::common::{
    CallbackKind, CtlColorsSpec, ExecFlagId, IntWidth, OverwriteMode, RegRoot, RegValueKind,
    RegView, CC_BK, CC_BKB, CC_TEXT, LASIF_EXERES, LASIF_FITCTLH, LASIF_FITCTLW,
    LASIF_STRID, LASIM_IMAGE, LASIM_LR, SF_NAMECHG,
};
use rsis_core::vm::{
    CodeTarget, ConstValue, HostOp, InstTypePropAction, KnownFolderId, SectionPropAction,
    SystemIntrinsicOp, UiStringId, UninstallerPayload, UserInfoOp, WinVerField, BIT_AND, BIT_NOT,
    BIT_OR, BIT_SAR, BIT_SHL, BIT_SHR, BIT_XOR, CMP_EQ, CMP_GE, CMP_GT, CMP_LE, CMP_LT, CMP_NE,
    CMP_STREQ, CMP_STREQ_CI, CMP_STRNE, CMP_STRNE_CI, CMP_UGE, CMP_UGT, CMP_ULE, CMP_ULT,
    FUNC_FLAG_THROW_ON_HOST_ERR, LIST_CONTAINS, LIST_JOIN, LIST_LEN, LIST_POP, LIST_PUSH,
    MAP_DELETE, MAP_HAS, MAP_KEYS, STR_CONTAINS, STR_ENDS_WITH, STR_FMT32, STR_FMT64, STR_INDEX_OF,
    STR_LEN, STR_LOWER, STR_REPLACE, STR_SLICE, STR_SPLIT, STR_STARTS_WITH, STR_TRIM, STR_UPPER,
    VmInstr, VmModule,
};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, ERROR_CALL_NOT_IMPLEMENTED, ERROR_NO_MORE_ITEMS, FILETIME,
    GENERIC_READ, GENERIC_WRITE, HANDLE, HMODULE, HWND, INVALID_HANDLE_VALUE, LPARAM, POINT, RECT,
    SYSTEMTIME, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, DeleteObject, InvalidateRect, MapWindowPoints, HBITMAP, HFONT,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CheckTokenMembership, FreeSid, SID_IDENTIFIER_AUTHORITY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DeleteFileW, FileTimeToLocalFileTime, FindClose, FindFirstFileW, FindNextFileW,
    GetDiskFreeSpaceExW, GetDriveTypeW, GetFileAttributesExW, GetFileAttributesW, GetFileSizeEx,
    GetFullPathNameW, GetLogicalDriveStringsW, GetLongPathNameW, GetShortPathNameW, MoveFileW,
    ReadFile, SearchPathW, SetFilePointer, SetFilePointerEx, SetFileTime, CREATE_ALWAYS,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BEGIN,
    FILE_CURRENT, FILE_END, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
    GET_FILEEX_INFO_LEVELS, INVALID_FILE_ATTRIBUTES, OPEN_ALWAYS, OPEN_EXISTING,
    TRUNCATE_EXISTING, WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Com::{CoCreateGuid, CoFreeUnusedLibraries};
use windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Environment::SetCurrentDirectoryW;
use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetProcAddress};
use windows_sys::Win32::System::Time::FileTimeToSystemTime;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyW, RegEnumValueW, RegQueryInfoKeyW, RegSetValueExW, HKEY, KEY_READ,
    KEY_WRITE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_NONE, REG_QWORD, REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::{
    GetLocalTime, GetNativeSystemInfo, GetSystemTime, SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, Sleep, TerminateProcess,
    WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Controls::{InitCommonControlsEx, INITCOMMONCONTROLSEX, PBM_SETPOS};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::Shell::{
    SHChangeNotify, SHFileOperationW, FOF_FILESONLY, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
    FO_COPY, SHFILEOPSTRUCTW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyCursor, DestroyIcon, FindWindowExW, GetClassNameW, GetClientRect, GetDlgItem,
    GetSystemMetrics, GetWindowRect, GetWindowThreadProcessId, IsWindow, LoadImageW, PostMessageW,
    SendMessageTimeoutW, SendMessageW, SetForegroundWindow, SetWindowPos, SetWindowTextW,
    ShowWindow, SystemParametersInfoW, BM_SETIMAGE, HCURSOR, HICON, IDABORT, IDIGNORE, IDRETRY,
    IMAGE_BITMAP, IMAGE_CURSOR, IMAGE_ICON, LR_LOADFROMFILE, LR_SHARED, MB_ABORTRETRYIGNORE,
    MB_ICONSTOP, MB_RETRYCANCEL, SMTO_ABORTIFHUNG, STM_SETIMAGE, WM_GETFONT, WM_SETREDRAW,
};

use crate::container::{
    apply_uninstaller_icon_patches, strip_pe_authenticode_header, PeChecksum,
};
use crate::resource_ids::IDC_VERSTR;
use crate::state::{GlobalValue, SortedStrMap, StubState, INST_0};
use crate::tchar::{
    add_trailing_slash, char_is_alpha, char_is_lower, char_is_upper, format_int_64,
    format_nsis_int, from_wide, i64tostr, iptrtostr, myatoi, myitoa, replace_all_str,
    slice_utf16_str, str_cmp_ignore_case, str_contains_sub, str_eq_ignore_case, str_find_sub,
    str_to_lower, str_to_upper, strtoi64, strtoiptr, to_wide, validate_filename_str,
    validpathspec, WIN32_PATH_BUF_LEN,
};
use crate::ui::{
    get_window_long_ptr, get_window_text_unbounded, set_window_long_ptr, update_status_text_raw,
    update_status_ui_str,
};
use crate::win32_util::{
    create_directories_recursive, create_shortcut, decode_reg_multi_sz, encode_reg_multi_sz,
    env_delete_var, env_set_var, env_set_var_path, expand_env_unbounded, file_exists,
    get_dll_version_pair, get_env_unbounded, get_reg_root_key_from_enum, get_system_proc,
    has_parent_dir_segment, has_reparse_point_in_ancestors, load_dll_safe, move_file_on_reboot,
    my_create_process_with_app_and_dir, my_delete, my_get_temp_file_name, my_message_box,
    my_open_file_no_reparse, my_open_file_no_reparse_in_base, my_read_file, my_shell_execute_ex,
    my_write_file, reg_delete_script_key, reg_delete_value, reg_key_create, reg_key_open,
    reg_query_value_raw, remove_ro_attr, resolve_known_folder_by_guid, resolve_known_folder_id,
    set_file_attributes_no_reparse, system32_dir_path, user_is_admin_grp_member, utf16le_bom,
    validate_absolute_dest_path, validate_extract_path, ShortcutParams, DEL_DIR, DEL_REBOOT,
    DEL_RECURSE, KEY_FROMSCRIPT,
};

use super::*;

// ============================================================================
// Uninstaller Generation & Add/Remove Programs Registry
// ============================================================================

#[inline(never)]
pub(super) fn host_write_uninstaller(state: &StubState, args: &[Value]) -> VmRes {
    let raw_dest = arg_str(args, 0);
    let out_path = if validpathspec(&raw_dest) {
        validate_absolute_dest_path(&raw_dest)
            .map_err(|_| "invalid or unsafe uninstaller destination path")?
    } else {
        let mut base = state.instdir();
        if base.is_empty() {
            base = state.outdir();
        }
        validate_extract_path(&base, &raw_dest)
            .map_err(|_| "path traversal blocked in WriteUninstaller")?
    };

    let Some(uninst_payload) = state.manifest.uninstaller else {
        update_status_ui_str(state, UiStringId::ErrCreating, Some(&out_path));
        return Err("no uninstaller payload in manifest");
    };

    remove_ro_attr(&out_path);
    let h_file = my_open_file_no_reparse(&out_path, GENERIC_WRITE, CREATE_ALWAYS);
    let mut ok = false;

    if h_file != INVALID_HANDLE_VALUE {
        let verify = state.solid_verify_ctx();
        if let Some(mut container) = state.take_container() {
            match uninst_payload {
                UninstallerPayload::Compact {
                    icon_patch_asset,
                    overlay_asset,
                } => {
                    if let Ok(mut prefix) = container.read_stub_pe_prefix() {
                        let mut patch_ok = true;
                        if let Some(patch_id) = icon_patch_asset {
                            // Cap icon patch stream size strictly to stub PE prefix length.
                            match container.extract_asset_to_vec(patch_id, prefix.len(), verify) {
                                Ok(patch_bytes) => {
                                    apply_uninstaller_icon_patches(&mut prefix, &patch_bytes);
                                }
                                Err(_) => {
                                    patch_ok = false;
                                }
                            }
                        }
                        if patch_ok {
                            let csum_off = strip_pe_authenticode_header(&mut prefix);
                            let mut pe_csum = PeChecksum::new();
                            if csum_off.is_some() {
                                pe_csum.update(&prefix);
                            }
                            if my_write_file(h_file, &prefix) {
                                let csum_arg = csum_off.map(|_| &mut pe_csum);
                                if container
                                    .extract_asset_to_handle_with_checksum(
                                        overlay_asset,
                                        h_file,
                                        verify,
                                        None,
                                        csum_arg,
                                    )
                                    .is_ok()
                                {
                                    if let Some(off) = csum_off {
                                        if off.checked_add(4).is_some_and(|e| e <= prefix.len()) {
                                            let final_csum = pe_csum.finalize().to_le_bytes();
                                            unsafe {
                                                SetFilePointer(
                                                    h_file,
                                                    off as i32,
                                                    null_mut(),
                                                    FILE_BEGIN,
                                                );
                                            }
                                            let _ = my_write_file(h_file, &final_csum);
                                        }
                                    }
                                    ok = true;
                                }
                            }
                        }
                    }
                }
                UninstallerPayload::Standalone { exe_asset } => {
                    if container
                        .extract_asset_to_handle(exe_asset, h_file, verify, None)
                        .is_ok()
                    {
                        ok = true;
                    }
                }
            }
        }
        unsafe {
            CloseHandle(h_file);
        }
    }

    if ok {
        crate::upgrade::record_uninstaller_in_receipt(state, &out_path);
        update_status_ui_str(state, UiStringId::CreatedUninst, Some(&out_path));
        Ok(Value::Bool(true))
    } else {
        let w = to_wide(&out_path);
        unsafe {
            DeleteFileW(w.as_ptr());
        }
        update_status_ui_str(state, UiStringId::ErrCreating, Some(&out_path));
        Err("failed to write uninstaller")
    }
}

fn canonical_arp_value_name(k: &str) -> &str {
    match k {
        "displayName" => "DisplayName",
        "displayVersion" => "DisplayVersion",
        "publisher" => "Publisher",
        "installLocation" => "InstallLocation",
        "displayIcon" => "DisplayIcon",
        "uninstallString" => "UninstallString",
        "quietUninstallString" => "QuietUninstallString",
        "urlInfoAbout" => "URLInfoAbout",
        "helpLink" => "HelpLink",
        "urlUpdateInfo" => "URLUpdateInfo",
        "contact" => "Contact",
        "comments" => "Comments",
        "estimatedSize" => "EstimatedSize",
        "noModify" => "NoModify",
        "noRepair" => "NoRepair",
        other => other,
    }
}

#[inline(never)]
pub(super) fn host_write_uninstall_registry(state: &StubState, args: &[Value]) -> VmRes {
    let ef = state.exec_flags_snapshot();

    // Support both calling conventions:
    // 1. 1-arg Map `{ root, key, displayName, displayVersion, ... }` emitted by `spec::lower`.
    // 2. 2+-arg `(key_name, map_or_positional_fields...)`.
    let (root, subkey, single_arg_map) = if args.len() == 1 {
        let Some(Value::Map(map)) = args.first() else {
            return Err("missing uninstall registry key name");
        };
        let borrowed = map.borrow();
        let root_val = borrowed.iter().find(|(k, _)| k == "root").map(|(_, v)| v);
        let root = parse_reg_root(root_val, ef.all_user_var);
        let key_raw = borrowed
            .iter()
            .find(|(k, _)| k == "key")
            .map(|(_, v)| v.to_string_val())
            .unwrap_or_default();
        if key_raw.is_empty() {
            return Err("missing uninstall registry key name");
        }
        let subkey = if key_raw.contains('\\') {
            key_raw
        } else {
            let mut s = String::from(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\");
            s.push_str(&key_raw);
            s
        };
        (root, subkey, Some(map.clone()))
    } else {
        let root = get_reg_root_key_from_enum(RegRoot::ShCtx, ef.all_user_var);
        let key_name = arg_str(args, 0);
        if key_name.is_empty() {
            return Err("missing uninstall registry key name");
        }
        let subkey = if key_name.contains('\\') {
            key_name
        } else {
            let mut s = String::from(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\");
            s.push_str(&key_name);
            s
        };
        (root, subkey, None)
    };

    let hkey = reg_key_create(
        &state.os_info,
        ef.reg_view_sam_bits(),
        root,
        &subkey,
        KEY_WRITE | KEY_FROMSCRIPT,
    )
    .map_err(|_| "failed to create uninstall registry key")?;

    let write_sz = |name: &str, val: &str| {
        if val.is_empty() {
            return;
        }
        let nw = to_wide(name);
        let vw = to_wide(val);
        unsafe {
            RegSetValueExW(
                hkey,
                nw.as_ptr(),
                0,
                REG_SZ,
                vw.as_ptr() as *const u8,
                (vw.len() * 2) as u32,
            );
        }
    };
    let write_dw = |name: &str, val: u32| {
        let nw = to_wide(name);
        let bytes = val.to_le_bytes();
        unsafe {
            RegSetValueExW(hkey, nw.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4);
        }
    };

    if let Some(map) = single_arg_map {
        for (k, v) in map.borrow().iter() {
            if k == "root" || k == "key" {
                continue;
            }
            let reg_name = canonical_arp_value_name(k);
            match v {
                Value::Int(i) => write_dw(reg_name, (*i).max(0) as u32),
                Value::Bool(b) => write_dw(reg_name, u32::from(*b)),
                other => write_sz(reg_name, &other.to_string_val()),
            }
        }
    } else if let Some(Value::Map(map)) = args.get(1) {
        for (k, v) in map.borrow().iter() {
            let reg_name = canonical_arp_value_name(k);
            match v {
                Value::Int(i) => write_dw(reg_name, (*i).max(0) as u32),
                Value::Bool(b) => write_dw(reg_name, u32::from(*b)),
                other => write_sz(reg_name, &other.to_string_val()),
            }
        }
    } else {
        write_sz("DisplayName", &arg_str(args, 1));
        write_sz("UninstallString", &arg_str(args, 2));
        write_sz("DisplayVersion", &arg_str(args, 3));
        write_sz("Publisher", &arg_str(args, 4));
        write_sz("InstallLocation", &arg_str(args, 5));
        write_sz("DisplayIcon", &arg_str(args, 6));
        if let Some(sz) = args.get(7) {
            write_dw("EstimatedSize", sz.to_i64().max(0) as u32);
        }
        write_dw("NoModify", 1);
        write_dw("NoRepair", 1);
    }

    unsafe {
        RegCloseKey(hkey);
    }
    Ok(Value::Bool(true))
}

// ============================================================================
// Filesystem / Asset Extraction Host Ops
// ============================================================================

#[inline(never)]
pub(super) fn host_extract_asset(
    state: &StubState,
    args: &[Value],
    progress_hwnd: HWND,
) -> VmRes {
    let asset_id = arg_i64(args, 0).max(0) as u32;
    let raw_dest = arg_str(args, 1);
    let overwrite = args
        .get(2)
        .and_then(|v| OverwriteMode::from_u8(v.to_i64() as u8))
        .unwrap_or_else(|| state.exec_flags_snapshot().overwrite_mode);
    let allow_skip = args
        .get(3)
        .map(Value::is_truthy)
        .unwrap_or_else(|| state.exec_flags_snapshot().skip_files != 0);
    let ft_low = args.get(4).map(Value::to_i64).unwrap_or(0) as u32;
    let ft_high = args.get(5).map(Value::to_i64).unwrap_or(0) as u32;
    let attrs = args.get(6).map(Value::to_i64).unwrap_or(0) as u32;

    let outdir = state.outdir();
    let is_abs_dest = validpathspec(&raw_dest);
    let dest_path = if is_abs_dest {
        validate_absolute_dest_path(&raw_dest)
            .map_err(|_| "path traversal or reparse point blocked in ExtractAsset")?
    } else {
        validate_extract_path(&outdir, &raw_dest)
            .map_err(|_| "path traversal blocked in ExtractAsset")?
    };
    let base_dir_opt = (!is_abs_dest).then_some(outdir.as_str());

    // Check overwrite policy against existing file.
    let existing_opt = file_exists(&dest_path);
    let existed_before = existing_opt.is_some();
    if let Some(existing) = existing_opt {
        let should_skip = match overwrite {
            OverwriteMode::Off => true,
            OverwriteMode::IfNewer => {
                let new_t = ((ft_high as u64) << 32) | (ft_low as u64);
                let old_t = ((existing.ftLastWriteTime.dwHighDateTime as u64) << 32)
                    | (existing.ftLastWriteTime.dwLowDateTime as u64);
                new_t <= old_t
            }
            OverwriteMode::IfDiff => {
                let new_t = ((ft_high as u64) << 32) | (ft_low as u64);
                let old_t = ((existing.ftLastWriteTime.dwHighDateTime as u64) << 32)
                    | (existing.ftLastWriteTime.dwLowDateTime as u64);
                new_t == old_t
            }
            OverwriteMode::On | OverwriteMode::Try => false,
        };
        if should_skip {
            update_status_ui_str(state, UiStringId::Skipped, Some(&raw_dest));
            return Ok(Value::Bool(false));
        }
    }

    // Open target file with Retry / Abort / Ignore handling per `AllowSkipFiles`.
    let h_out = loop {
        remove_ro_attr(&dest_path);
        let h = my_open_file_no_reparse_in_base(
            base_dir_opt,
            &dest_path,
            GENERIC_WRITE,
            CREATE_ALWAYS,
        );
        if h != INVALID_HANDLE_VALUE {
            break h;
        }
        if overwrite == OverwriteMode::Try {
            update_status_ui_str(state, UiStringId::Skipped, Some(&raw_dest));
            return Err("locked file skipped (OverwriteMode::Try)");
        }
        let ef = state.exec_flags_snapshot();
        if ef.silent != 0 {
            update_status_ui_str(state, UiStringId::ErrWriting, Some(&dest_path));
            return Err("failed to open destination file");
        }
        let saved_v0 = state.get_var_str(INST_0 as usize);
        state.set_var_str(INST_0 as usize, &dest_path);
        let (msg_id, mb_flags) = if allow_skip {
            (
                UiStringId::FileError,
                MB_ABORTRETRYIGNORE | MB_ICONSTOP | ((IDIGNORE as u32) << 21),
            )
        } else {
            (
                UiStringId::FileErrorNoIgnore,
                MB_RETRYCANCEL | MB_ICONSTOP | ((IDABORT as u32) << 21),
            )
        };
        let msg = state.resolve_ui_string(msg_id);
        state.set_var_str(INST_0 as usize, &saved_v0);
        let choice = my_message_box(state, &msg, mb_flags);
        if choice == IDRETRY {
            continue;
        }
        if choice == IDIGNORE && allow_skip {
            update_status_ui_str(state, UiStringId::Skipped, Some(&raw_dest));
            return Ok(Value::Bool(false));
        }
        state.with_exec_flags(|f| f.abort = f.abort.wrapping_add(1));
        return Err("user aborted extraction");
    };

    update_status_ui_str(state, UiStringId::Extract, Some(&raw_dest));
    let verify = state.solid_verify_ctx();
    let base_pos = state.progress_bar_pos().max(0) as u64;
    let bar_len = state.progress_bar_len().max(0) as u64;
    let mut on_progress_cb = |pct: u32| {
        if progress_hwnd.is_null() {
            return;
        }
        let pct_clamped = pct.min(100) as u64;
        let scaled = if bar_len > 1 {
            // Interpolate smoothly within the current instruction's slice of the 0..=30000 bar.
            let step_start = (base_pos * 30000 / bar_len).min(30000);
            let step_end = ((base_pos.saturating_add(1)) * 30000 / bar_len).min(30000);
            let span = step_end.saturating_sub(step_start);
            (step_start + (span * pct_clamped) / 100).min(30000) as usize
        } else {
            ((pct_clamped * 30000) / 100) as usize
        };
        let prev = state.last_progress_scaled();
        if scaled > prev || prev == usize::MAX {
            state.swap_last_progress_scaled(scaled);
            unsafe {
                PostMessageW(progress_hwnd, PBM_SETPOS, scaled, 0);
            }
        }
    };
    let cb_opt: Option<&mut dyn FnMut(u32)> = if !progress_hwnd.is_null() {
        Some(&mut on_progress_cb)
    } else {
        None
    };
    let res = if let Some(mut container) = state.take_container() {
        container.extract_asset_to_handle(asset_id, h_out, verify, cb_opt)
    } else {
        Err(-3)
    };

    if res.is_ok() && (ft_low != 0 || ft_high != 0) {
        let ft = FILETIME {
            dwLowDateTime: ft_low,
            dwHighDateTime: ft_high,
        };
        let _ = unsafe { SetFileTime(h_out, null(), null(), &ft) };
    }
    unsafe {
        CloseHandle(h_out);
    }

    match res {
        Ok(bytes_written) => {
            if attrs != 0 && !set_file_attributes_no_reparse(&dest_path, attrs) {
                return Err("failed to set file attributes on extracted asset");
            }
            Ok(Value::Int(bytes_written as i64))
        }
        Err(_) => {
            if !existed_before {
                let w = to_wide(&dest_path);
                let _ = unsafe { DeleteFileW(w.as_ptr()) };
            }
            update_status_ui_str(state, UiStringId::ErrDecompressing, None);
            Err("failed to extract asset")
        }
    }
}

#[inline(never)]
pub(super) fn host_create_dir(state: &StubState, args: &[Value]) -> VmRes {
    let raw = arg_str(args, 0);
    if raw.is_empty() || raw.contains('\0') || has_parent_dir_segment(&raw) {
        return Err("invalid directory path");
    }
    let set_outdir = arg_bool(args, 1);
    let restrict_acl = arg_bool(args, 2);
    let path = validate_filename_str(&raw);

    let err = create_directories_recursive(&path, restrict_acl);
    if !err && set_outdir {
        let w = to_wide(&path);
        if unsafe { SetCurrentDirectoryW(w.as_ptr()) } == 0 {
            return Err("failed to set current working directory");
        }
        state.set_outdir(&path);
        if args.get(3).is_some_and(Value::is_truthy) {
            state.set_orig_outdir(&path);
        }
        update_status_ui_str(state, UiStringId::OutputDir, Some(&path));
    } else if !err {
        update_status_ui_str(state, UiStringId::CreateDir, Some(&path));
    }
    if err {
        Err("failed to create directory")
    } else {
        Ok(Value::Bool(true))
    }
}

#[inline(never)]
pub(super) fn host_rename(state: &StubState, args: &[Value]) -> VmRes {
    let src = arg_str(args, 0);
    let dst = arg_str(args, 1);
    let reboot_ok = arg_bool(args, 2);
    if src.is_empty()
        || dst.is_empty()
        || src.contains('\0')
        || dst.contains('\0')
        || has_reparse_point_in_ancestors(&src)
        || has_reparse_point_in_ancestors(&dst)
    {
        return Err("invalid or reparse-traversed rename path");
    }
    let src_w = to_wide(&src);
    let dst_w = to_wide(&dst);
    let dst_attr = unsafe { GetFileAttributesW(dst_w.as_ptr()) };
    if dst_attr != INVALID_FILE_ATTRIBUTES && (dst_attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err("destination rename target is a reparse point");
    }
    if unsafe { MoveFileW(src_w.as_ptr(), dst_w.as_ptr()) } != 0 {
        let mut msg = src;
        msg.push_str("->");
        msg.push_str(&dst);
        update_status_ui_str(state, UiStringId::Rename, Some(&msg));
        Ok(Value::Bool(true))
    } else if reboot_ok {
        move_file_on_reboot(&src, Some(&dst), state)
            .map_err(|_| "MoveFileExW rename on reboot failed")?;
        let mut msg = src;
        msg.push_str("->");
        msg.push_str(&dst);
        update_status_ui_str(state, UiStringId::RenameOnReboot, Some(&msg));
        Ok(Value::Bool(true))
    } else {
        Err("MoveFileW failed")
    }
}

#[inline(never)]
pub(super) fn host_copy_files(state: &StubState, args: &[Value]) -> VmRes {
    let src = arg_str(args, 0);
    let dst = arg_str(args, 1);
    if src.is_empty()
        || dst.is_empty()
        || src.contains('\0')
        || dst.contains('\0')
        || has_reparse_point_in_ancestors(&src)
        || has_reparse_point_in_ancestors(&dst)
    {
        update_status_ui_str(state, UiStringId::CopyFailed, None);
        return Err("invalid or reparse-traversed CopyFiles path");
    }
    let dst_check_w = to_wide(&dst);
    let dst_attr = unsafe { GetFileAttributesW(dst_check_w.as_ptr()) };
    if dst_attr != INVALID_FILE_ATTRIBUTES && (dst_attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        update_status_ui_str(state, UiStringId::CopyFailed, None);
        return Err("CopyFiles destination is a reparse point");
    }

    let mut from_w = to_wide(&src);
    from_w.push(0); // double-NUL terminated
    let mut to_w = to_wide(&dst);
    to_w.push(0);

    // Canonical 4-arg compiler/spec ABI: `(src, dst, silent_bool, files_only_bool)`.
    let mut fof: u16 = 0;
    if arg_bool(args, 2) {
        fof |= (FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI) as u16;
    }
    if arg_bool(args, 3) {
        fof |= FOF_FILESONLY as u16;
    }
    if state.exec_flags_snapshot().silent != 0 {
        fof |= (FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI) as u16;
    }

    let mut op: SHFILEOPSTRUCTW = unsafe { zeroed() };
    op.hwnd = state.hwnd_parent();
    op.wFunc = FO_COPY;
    op.pFrom = from_w.as_ptr();
    op.pTo = to_w.as_ptr();
    op.fFlags = fof;

    update_status_ui_str(state, UiStringId::CopyTo, Some(&dst));
    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc == 0 && op.fAnyOperationsAborted == 0 {
        Ok(Value::Bool(true))
    } else {
        update_status_ui_str(state, UiStringId::CopyFailed, None);
        Err("SHFileOperationW failed")
    }
}

#[inline(never)]
pub(super) fn host_get_file_time(_state: &StubState, args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let Some(fd) = file_exists(&path) else {
        return Err("file not found");
    };
    Ok(Value::List(Rc::new(RefCell::new(vec![
        Value::Int(fd.ftLastWriteTime.dwHighDateTime as i64),
        Value::Int(fd.ftLastWriteTime.dwLowDateTime as i64),
    ]))))
}

#[inline(never)]
pub(super) fn host_set_file_attributes(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let attrs = arg_i64(args, 1) as u32;
    if path.is_empty() || path.contains('\0') {
        return Err("invalid file path");
    }
    if set_file_attributes_no_reparse(&path, attrs) {
        Ok(Value::Bool(true))
    } else {
        Err("SetFileAttributes failed or blocked reparse point")
    }
}

#[inline(never)]
pub(super) fn host_get_file_size(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let w = to_wide(&path);
    let mut info: WIN32_FILE_ATTRIBUTE_DATA = unsafe { zeroed() };
    let ok = unsafe {
        GetFileAttributesExW(
            w.as_ptr(),
            0 as GET_FILEEX_INFO_LEVELS,
            &mut info as *mut _ as *mut c_void,
        )
    };
    if ok != 0 {
        let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        Ok(Value::Int(size as i64))
    } else {
        Err("GetFileAttributesExW failed")
    }
}

#[inline(never)]
pub(super) fn host_get_full_path_name(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let short = arg_bool(args, 1);
    let w = to_wide(&path);
    let needed = unsafe { GetFullPathNameW(w.as_ptr(), 0, null_mut(), null_mut()) };
    if needed == 0 {
        return Err("GetFullPathNameW failed");
    }
    let mut buf = vec![0u16; needed as usize + 1];
    let n = unsafe { GetFullPathNameW(w.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), null_mut()) };
    if n == 0 {
        return Err("GetFullPathNameW failed");
    }
    if short {
        let sn = unsafe { GetShortPathNameW(buf.as_ptr(), null_mut(), 0) };
        if sn > 0 {
            let mut sbuf = vec![0u16; sn as usize + 1];
            if unsafe { GetShortPathNameW(buf.as_ptr(), sbuf.as_mut_ptr(), sbuf.len() as u32) } > 0 {
                return Ok(Value::Str(from_wide(&sbuf)));
            }
        }
    }
    Ok(Value::Str(from_wide(&buf)))
}

#[inline(never)]
pub(super) fn host_search_path(args: &[Value]) -> VmRes {
    let name = arg_str(args, 0);
    let w = to_wide(&name);
    let needed = unsafe { SearchPathW(null(), w.as_ptr(), null(), 0, null_mut(), null_mut()) };
    if needed == 0 {
        return Err("SearchPathW failed");
    }
    let mut buf = vec![0u16; needed as usize + 1];
    let n = unsafe {
        SearchPathW(
            null(),
            w.as_ptr(),
            null(),
            buf.len() as u32,
            buf.as_mut_ptr(),
            null_mut(),
        )
    };
    if n == 0 {
        return Err("SearchPathW failed");
    }
    Ok(Value::Str(from_wide(&buf)))
}

#[inline(never)]
pub(super) fn host_get_dll_version(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let fixed_offset = if arg_bool(args, 1) { 2 } else { 0 };
    let Some((high, low)) = get_dll_version_pair(&path, fixed_offset) else {
        return Err("GetDllVersion failed");
    };
    Ok(Value::List(Rc::new(RefCell::new(vec![
        Value::Int(high as i64),
        Value::Int(low as i64),
    ]))))
}

#[inline(never)]
pub(super) fn host_file_open(state: &StubState, args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    if path.is_empty() || path.contains('\0') {
        return Err("invalid file path");
    }
    let (access, disp) = match (args.get(1), args.get(2)) {
        (Some(Value::Str(mode)), _) => match mode.trim() {
            "r" | "R" => (GENERIC_READ, OPEN_EXISTING),
            "w" | "W" => (GENERIC_WRITE, CREATE_ALWAYS),
            "a" | "A" => (GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS),
            "rw" | "r+" => (GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING),
            _ => (strtoi64(mode) as u32, arg_i64(args, 2) as u32),
        },
        (Some(Value::Int(0)), None) => (GENERIC_READ, OPEN_EXISTING),
        (Some(Value::Int(1)), None) => (GENERIC_WRITE, CREATE_ALWAYS),
        (Some(Value::Int(2)), None) => (GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS),
        _ => {
            let a = arg_i64(args, 1) as u32;
            let d = arg_i64(args, 2) as u32;
            (
                if a == 0 { GENERIC_READ } else { a },
                if d == 0 { OPEN_EXISTING } else { d },
            )
        }
    };

    let is_write_or_create = (access & (GENERIC_WRITE | FILE_WRITE_DATA)) != 0
        || matches!(disp, CREATE_ALWAYS | OPEN_ALWAYS | TRUNCATE_EXISTING);
    let h = if is_write_or_create {
        my_open_file_no_reparse(&path, access, disp)
    } else {
        let w = to_wide(&path);
        unsafe {
            CreateFileW(
                w.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                disp,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        }
    };
    if h == INVALID_HANDLE_VALUE {
        return Err("FileOpen failed");
    }
    let mut vm_state = state.lock_vm();
    let id = vm_state.resources.next_file_id;
    vm_state.resources.next_file_id = id.wrapping_add(1);
    vm_state.resources.open_files.insert(id, h);
    Ok(Value::Int(id))
}

#[inline(never)]
pub(super) fn host_file_close(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    let h = state.lock_vm().resources.open_files.remove(id);
    if let Some(handle) = h {
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(handle);
            }
        }
        Ok(Value::Bool(true))
    } else {
        Ok(Value::Bool(false))
    }
}

#[inline(never)]
fn lookup_open_file(state: &StubState, id: i64) -> Option<HANDLE> {
    state.lock_vm().resources.open_files.get(id).copied()
}

#[inline(never)]
pub(super) fn host_file_read(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    let Some(h) = lookup_open_file(state, id) else {
        return Err("invalid file handle");
    };
    let max_len = match args.get(1) {
        None | Some(Value::Null) => 4096usize,
        Some(v) => v.to_i64().clamp(0, MAX_MANAGED_ALLOC_BYTES as i64) as usize,
    };
    let (is_utf16, is_getchar) = if args.len() >= 4 {
        (arg_bool(args, 3), arg_bool(args, 2))
    } else {
        let mode = arg_i64(args, 2) as u32; // bit 0 = utf16, bit 1 = single char/byte
        ((mode & 1) != 0, (mode & 2) != 0)
    };

    if max_len == 0 && !is_getchar {
        return Ok(Value::Str(String::new()));
    }

    if is_utf16 {
        if is_getchar {
            let mut wbuf = [0u8; 2];
            if !my_read_file(h, &mut wbuf) {
                return Err("EOF");
            }
            return Ok(Value::Int(u16::from_le_bytes(wbuf) as i64));
        }
        if utf16le_bom(h, false).is_err() {
            return Err("EOF");
        }
        // Buffered 512-byte chunk reader for UTF-16LE (STUB-030) with single rewind at exit.
        let mut units = Vec::new();
        let mut lc: u16 = 0;
        let mut chunk = [0u8; 512];
        let mut cpos = 0usize;
        let mut clen = 0usize;
        let mut eof = false;

        let next_u16 = |h: HANDLE,
                        chunk: &mut [u8; 512],
                        cpos: &mut usize,
                        clen: &mut usize,
                        eof: &mut bool|
         -> Option<u16> {
            if *clen - *cpos < 2 {
                if *eof {
                    return None;
                }
                let rem = *clen - *cpos;
                if rem == 1 {
                    chunk[0] = chunk[*cpos];
                }
                *cpos = 0;
                *clen = rem;
                let mut read = 0u32;
                let ok = unsafe {
                    ReadFile(
                        h,
                        chunk[rem..].as_mut_ptr(),
                        (chunk.len() - rem) as u32,
                        &mut read,
                        null_mut(),
                    )
                };
                if ok == 0 || read == 0 {
                    *eof = true;
                    return None;
                }
                *clen = rem + read as usize;
                if *clen < 2 {
                    *eof = true;
                    return None;
                }
            }
            let c = u16::from_le_bytes([chunk[*cpos], chunk[*cpos + 1]]);
            *cpos += 2;
            Some(c)
        };

        while units.len() < max_len {
            let Some(c) = next_u16(h, &mut chunk, &mut cpos, &mut clen, &mut eof) else {
                break;
            };
            if lc == b'\r' as u16 || lc == b'\n' as u16 {
                if lc == c || (c != b'\r' as u16 && c != b'\n' as u16) {
                    cpos -= 2;
                } else {
                    units.push(c);
                }
                break;
            }
            units.push(c);
            lc = c;
            if c == 0 {
                break;
            }
        }
        let unconsumed = (clen - cpos) as i64;
        if unconsumed > 0 {
            unsafe {
                let mut _p: i64 = 0;
                SetFilePointerEx(h, -unconsumed, &mut _p, FILE_CURRENT);
            }
        }
        if units.is_empty() {
            return Err("EOF");
        }
        Ok(Value::Str(String::from_utf16_lossy(&units)))
    } else if is_getchar {
        let mut b = [0u8; 1];
        let mut read = 0u32;
        let ok = unsafe { ReadFile(h, b.as_mut_ptr(), 1, &mut read, null_mut()) };
        if ok == 0 || read == 0 {
            return Err("EOF");
        }
        Ok(Value::Int(b[0] as i64))
    } else {
        let mut bytes = Vec::new();
        let mut lc: u8 = 0;
        let mut hit_max = false;
        let mut chunk = [0u8; 512];
        let mut cpos = 0usize;
        let mut clen = 0usize;
        let mut eof = false;

        let next_byte = |h: HANDLE,
                         chunk: &mut [u8; 512],
                         cpos: &mut usize,
                         clen: &mut usize,
                         eof: &mut bool|
         -> Option<u8> {
            if *cpos < *clen {
                let b = chunk[*cpos];
                *cpos += 1;
                return Some(b);
            }
            if *eof {
                return None;
            }
            let mut read = 0u32;
            let ok = unsafe { ReadFile(h, chunk.as_mut_ptr(), chunk.len() as u32, &mut read, null_mut()) };
            if ok == 0 || read == 0 {
                *eof = true;
                return None;
            }
            *clen = read as usize;
            *cpos = 1;
            Some(chunk[0])
        };

        loop {
            if bytes.len() >= max_len {
                hit_max = true;
                break;
            }
            let Some(c) = next_byte(h, &mut chunk, &mut cpos, &mut clen, &mut eof) else {
                break;
            };
            if lc == b'\r' || lc == b'\n' {
                if lc == c || (c != b'\r' && c != b'\n') {
                    // Put back `c` logically into the chunk cursor.
                    cpos -= 1;
                } else {
                    bytes.push(c);
                }
                break;
            }
            bytes.push(c);
            lc = c;
            if c == 0 {
                break;
            }
        }

        // Avoid splitting a valid multibyte UTF-8 sequence when stopping strictly at `max_len`,
        // tracking exact lookahead bytes consumed so `SetFilePointerEx` rewinds cleanly even
        // across 512-byte chunk refills (STUB-017).
        let mut extra_rewind: usize = 0;
        if hit_max && lc != b'\r' && lc != b'\n' && lc != 0 && !bytes.is_empty() {
            let tail_start = bytes.len().saturating_sub(4);
            if let Some(rel) = bytes[tail_start..].iter().rposition(|&b| (b & 0xC0) != 0x80) {
                let lead_idx = tail_start + rel;
                let lead = bytes[lead_idx];
                let expected_len = if (0xC2..=0xDF).contains(&lead) {
                    2
                } else if (0xE0..=0xEF).contains(&lead) {
                    3
                } else if (0xF0..=0xF4).contains(&lead) {
                    4
                } else {
                    1
                };
                let have = bytes.len() - lead_idx;
                if have < expected_len {
                    let need = expected_len - have;
                    let mut extra = [0u8; 3];
                    let mut got = 0usize;
                    let mut peeked_count = 0usize;
                    let mut all_cont = true;
                    while got < need {
                        let Some(b) = next_byte(h, &mut chunk, &mut cpos, &mut clen, &mut eof) else {
                            all_cont = false;
                            break;
                        };
                        peeked_count += 1;
                        if (b & 0xC0) != 0x80 {
                            all_cont = false;
                            break;
                        }
                        extra[got] = b;
                        got += 1;
                    }
                    if all_cont && got == need {
                        bytes.extend_from_slice(&extra[..need]);
                    } else {
                        extra_rewind = peeked_count;
                    }
                }
            }
        }

        // Seek file handle back to exact consumed position (64-bit safe).
        let unconsumed = ((clen - cpos) + extra_rewind) as i64;
        if unconsumed > 0 {
            unsafe {
                let mut _p: i64 = 0;
                SetFilePointerEx(h, -unconsumed, &mut _p, FILE_CURRENT);
            }
        }

        if bytes.is_empty() {
            return Err("EOF");
        }
        Ok(Value::Str(String::from_utf8_lossy(&bytes).into_owned()))
    }
}

#[inline(never)]
pub(super) fn host_file_write(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    let Some(h) = lookup_open_file(state, id) else {
        return Err("invalid file handle");
    };
    let (is_utf16, is_raw, write_bom) = if args.len() >= 4 {
        (
            arg_bool(args, 3),
            arg_bool(args, 2),
            args.get(4).is_none_or(Value::is_truthy),
        )
    } else {
        let mode = arg_i64(args, 2) as u32; // bit 0 = utf16, bit 1 = raw byte/word int
        let utf16 = (mode & 1) != 0;
        (utf16, (mode & 2) != 0, utf16)
    };

    let ok = if is_raw {
        let v = arg_i64(args, 1);
        if is_utf16 {
            my_write_file(h, &(v as u16).to_le_bytes())
        } else {
            my_write_file(h, &[v as u8])
        }
    } else if is_utf16 {
        let text = arg_str(args, 1);
        if write_bom && utf16le_bom(h, true).is_err() {
            return Err("failed to write UTF-16 BOM");
        }
        let mut bytes = Vec::with_capacity(text.len() * 2);
        for cu in text.encode_utf16() {
            bytes.extend_from_slice(&cu.to_le_bytes());
        }
        my_write_file(h, &bytes)
    } else {
        let text = arg_str(args, 1);
        my_write_file(h, text.as_bytes())
    };
    if ok {
        Ok(Value::Bool(true))
    } else {
        Err("FileWrite failed")
    }
}

#[inline(never)]
pub(super) fn host_file_seek(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    let Some(h) = lookup_open_file(state, id) else {
        return Err("invalid file handle");
    };
    let offset = arg_i64(args, 1);
    let method = match args.get(2) {
        Some(Value::Str(s)) => {
            if s.eq_ignore_ascii_case("CUR") {
                FILE_CURRENT
            } else if s.eq_ignore_ascii_case("END") {
                FILE_END
            } else {
                FILE_BEGIN
            }
        }
        Some(v) => v.to_i64() as u32,
        None => FILE_BEGIN,
    };
    let mut new_pos: i64 = 0;
    if unsafe { SetFilePointerEx(h, offset, &mut new_pos, method) } != 0 {
        Ok(Value::Int(new_pos))
    } else {
        Err("FileSeek failed")
    }
}

#[inline(never)]
pub(super) fn host_find_first(state: &StubState, args: &[Value]) -> VmRes {
    let spec = arg_str(args, 0);
    let w = to_wide(&spec);
    let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
    let h = unsafe { FindFirstFileW(w.as_ptr(), &mut fd) };
    if h == INVALID_HANDLE_VALUE {
        return Err("FindFirstFileW failed");
    }
    let id = {
        let mut vm_state = state.lock_vm();
        let id = vm_state.resources.next_find_id;
        vm_state.resources.next_find_id = id.wrapping_add(1);
        vm_state.resources.open_finds.insert(id, h);
        id
    };
    Ok(Value::List(Rc::new(RefCell::new(vec![
        Value::Int(id),
        Value::Str(from_wide(&fd.cFileName)),
    ]))))
}

#[inline(never)]
pub(super) fn host_find_next(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    let Some(h) = state.lock_vm().resources.open_finds.get(id).copied() else {
        return Err("invalid find handle");
    };
    let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
    if unsafe { FindNextFileW(h, &mut fd) } != 0 {
        Ok(Value::Str(from_wide(&fd.cFileName)))
    } else {
        Err("no more files")
    }
}

#[inline(never)]
pub(super) fn host_find_close(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    if let Some(h) = state.lock_vm().resources.open_finds.remove(id) {
        if !h.is_null() && h != INVALID_HANDLE_VALUE {
            unsafe {
                FindClose(h);
            }
        }
        Ok(Value::Bool(true))
    } else {
        Ok(Value::Bool(false))
    }
}

#[inline(never)]
pub(super) fn host_read_text_file(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let w = to_wide(&path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err("ReadTextFile failed");
    }
    let mut size: i64 = 0;
    let ok_sz = unsafe { GetFileSizeEx(h, &mut size) != 0 };
    if !ok_sz || size < 0 || (size as u64) > (MAX_MANAGED_ALLOC_BYTES as u64) {
        unsafe {
            CloseHandle(h);
        }
        return Err(if ok_sz && size >= 0 {
            "file exceeds maximum text read cap"
        } else {
            "ReadTextFile failed"
        });
    }
    let len = size as usize;
    let mut data = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        let chunk = (len - off).min(65536) as u32;
        let mut read = 0u32;
        if unsafe { ReadFile(h, data[off..].as_mut_ptr(), chunk, &mut read, null_mut()) } == 0 {
            unsafe {
                CloseHandle(h);
            }
            return Err("ReadTextFile failed");
        }
        if read == 0 {
            data.truncate(off);
            break;
        }
        off += read as usize;
    }
    unsafe {
        CloseHandle(h);
    }

    if data.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        Ok(Value::Str(String::from_utf16_lossy(&units)))
    } else if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        Ok(Value::Str(String::from_utf8_lossy(&data[3..]).into_owned()))
    } else {
        Ok(Value::Str(String::from_utf8_lossy(&data).into_owned()))
    }
}

#[inline(never)]
pub(super) fn host_write_text_file(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let content = arg_str(args, 1);
    if path.is_empty() || path.contains('\0') {
        return Err("invalid file path");
    }
    let h = my_open_file_no_reparse(&path, GENERIC_WRITE, CREATE_ALWAYS);
    if h == INVALID_HANDLE_VALUE {
        return Err("WriteTextFile failed");
    }
    let mut ok = true;
    for chunk in content.as_bytes().chunks(65536) {
        if !my_write_file(h, chunk) {
            ok = false;
            break;
        }
    }
    unsafe {
        CloseHandle(h);
    }
    if ok {
        Ok(Value::Bool(true))
    } else {
        Err("WriteTextFile failed")
    }
}

#[inline(never)]
pub(super) fn host_read_dir(args: &[Value]) -> VmRes {
    let mut spec = arg_str(args, 0);
    if !spec.ends_with('*') {
        add_trailing_slash(&mut spec);
        spec.push('*');
    }
    let w = to_wide(&spec);
    let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
    let h = unsafe { FindFirstFileW(w.as_ptr(), &mut fd) };
    if h == INVALID_HANDLE_VALUE {
        return Err("ReadDir failed");
    }
    let mut out = Vec::new();
    loop {
        let name = from_wide(&fd.cFileName);
        if name != "." && name != ".." {
            out.push(Value::Str(name));
        }
        if unsafe { FindNextFileW(h, &mut fd) } == 0 {
            break;
        }
    }
    unsafe {
        FindClose(h);
    }
    Ok(Value::List(Rc::new(RefCell::new(out))))
}

