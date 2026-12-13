//! Complete NSIS v3.12 VM bytecode executor — all 72 `Opcode` (`EW_*`) instructions.
//!
//! Exact Rust port of `ref/nsis/Source/exehead/exec.c`.

use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use rsis::format::{
    CallbackKind, Entry, ExecFlagId, Opcode, ABI_OSINFOADDRESS, CRC_SKIP_PREFIX_BYTES, CS_HK_MASK,
    CS_HK_SHIFT, CS_II_MASK, CS_II_SHIFT, CS_NWD, CS_SC_MASK, CS_SC_SHIFT, DELREGKEYFLAGSSHIFT,
    GETOSINFO_KNOWNFOLDER, GETOSINFO_READMEMORY, LANG_CANNOTFINDSYMBOL, LANG_CANTWRITE,
    LANG_COPYFAILED, LANG_COULDNOTLOAD, LANG_CREATEDIR, LANG_CREATEDUNINST, LANG_CREATESHORTCUT,
    LANG_ERRORCREATING, LANG_ERRORCREATINGSHORTCUT, LANG_ERRORDECOMPRESSING, LANG_ERRORWRITING,
    LANG_EXECSHELL, LANG_EXECUTE, LANG_EXTRACT, LANG_INSTCORRUPTED, LANG_NOOLE, LANG_OUTPUTDIR,
    LANG_RENAME, LANG_RENAMEONREBOOT, LANG_SKIPPED, LASIF_EXERES, LASIF_FITCTLH, LASIF_HWND,
    LASIF_STRID, LASIM_IMAGE, LASIM_LR, LASIS_FITCTLW, NSIS_MAX_INST_TYPES, NSIS_MAX_STRLEN,
    SF_NAMECHG,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, FILETIME, GENERIC_WRITE, HANDLE, HMODULE, HWND, INVALID_HANDLE_VALUE,
    LPARAM, WPARAM,
};
#[cfg(any(feature = "unicode", not(feature = "ansi")))]
use windows_sys::Win32::Globalization::{
    IsDBCSLeadByte, MultiByteToWideChar, CP_ACP, MB_ERR_INVALID_CHARS,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, DeleteObject, GetDC, GetDeviceCaps, InvalidateRect, ReleaseDC,
    DEFAULT_CHARSET, LOGFONTW, LOGPIXELSY,
};
#[cfg(any(feature = "unicode", not(feature = "ansi")))]
use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::Storage::FileSystem::{
    CompareFileTime, DeleteFileW, FindClose, FindFirstFileW, FindNextFileW, GetFullPathNameW,
    GetShortPathNameW, MoveFileW, SearchPathW, SetFileAttributesW, SetFilePointer, SetFileTime,
    CREATE_ALWAYS, CREATE_NEW, FILE_BEGIN, FILE_CURRENT, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Environment::{ExpandEnvironmentStringsW, SetCurrentDirectoryW};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
#[cfg(all(feature = "ansi", not(feature = "unicode")))]
use windows_sys::Win32::System::Registry::RegSetValueExA;
#[cfg(any(feature = "unicode", not(feature = "ansi")))]
use windows_sys::Win32::System::Registry::RegSetValueExW;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegEnumKeyW, RegEnumValueW, RegQueryValueExW, KEY_READ,
    KEY_SET_VALUE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::Threading::Sleep;
use windows_sys::Win32::System::WindowsProgramming::{
    GetPrivateProfileStringW, WritePrivateProfileStringW,
};
use windows_sys::Win32::UI::Controls::PBM_SETPOS;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::Shell::{
    SHFileOperationW, FO_COPY, SEE_MASK_NOCLOSEPROCESS, SHFILEOPSTRUCTW,
};
#[cfg(all(feature = "ansi", not(feature = "unicode")))]
use windows_sys::Win32::UI::WindowsAndMessaging::{SendMessageA, SendMessageTimeoutA};
#[cfg(any(feature = "unicode", not(feature = "ansi")))]
use windows_sys::Win32::UI::WindowsAndMessaging::SendMessageTimeoutW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowExW, GetClientRect, GetDlgItem, IsWindow, LoadImageW, PostQuitMessage, SendMessageW,
    SetForegroundWindow, ShowWindow, GWLP_USERDATA, IDIGNORE, IDOK, IDRETRY, IMAGE_BITMAP,
    MB_ICONSTOP, MB_OK, SMTO_NORMAL, STM_SETIMAGE, WM_SETREDRAW,
};

use crate::components::{
    get_inst_type, refresh_section_groups, section_flags_changed, set_inst_type,
};
use crate::fileform::PeChecksum;
use crate::plugin::{load_dll_safe, PluginEntryFn};
use crate::resource_ids::EXEC_ERROR;
use crate::state::{ExecFlagsAndOsInfo, StubState};
use crate::string_eval::{get_nsis_filename, get_nsis_string};
#[cfg(all(feature = "ansi", not(feature = "unicode")))]
use crate::tchar::acp_bytes_to_str;
use crate::tchar::{
    add_trailing_slash, format_nsis_int, from_wide, iptrtostr, myatoi, myitoa, push_u32_dec,
    str_to_acp_bytes, strtoiptr, to_acp_nul, to_wide, tstr_eq_ignore_case, validate_filename_str,
    validpathspec, IS_UNICODE, TChar,
};
use crate::ui::{set_window_long_ptr, update_status_text};
use crate::win32_util::{
    create_directories_recursive, create_shortcut, file_exists, get_dll_version_pair,
    get_reg_root_key, move_file_on_reboot, my_create_process, my_delete, my_get_temp_file_name,
    my_message_box, my_open_file, my_read_file, my_shell_execute_ex, my_write_file,
    reg_delete_script_key, reg_key_create, reg_key_open, remove_ro_attr, resolve_known_folder,
    utf16le_bom, wait_for_process, ShortcutParams, KEY_FROMSCRIPT,
};

/// Resolves a possibly-negative jump address (stored in `g_usrvars[-(v + 1)]`).
#[inline]
fn resolve_addr(state: &StubState, v: i32) -> i32 {
    if v < 0 {
        let var_idx = (-(v + 1)) as usize;
        myatoi(&state.get_var(var_idx))
    } else {
        v
    }
}

/// Executes NSIS bytecode starting at entry index `pos`, updating optional `hwnd_progress`.
/// Returns `0` on normal `EW_RET` / completion, or `EXEC_ERROR` on `Abort`/`Quit`/error.
pub fn execute_code_segment(state: &StubState, mut pos: i32, hwnd_progress: HWND) -> i32 {
    while pos >= 0 && (pos as usize) < state.entries.len() {
        let entry = state.entries[pos as usize];
        if entry.which == Opcode::Ret {
            return 0;
        }
        let mut rv = execute_entry(state, entry);
        if rv == EXEC_ERROR {
            return EXEC_ERROR;
        }

        rv = resolve_addr(state, rv);
        if rv == 0 {
            rv = 1;
            pos += 1;
        } else {
            let prev = pos;
            rv -= 1; // Encoded as target + 1
            pos = rv;
            rv -= prev;
        }

        if !hwnd_progress.is_null() {
            let send_scaled = {
                let mut core = state.lock_core();
                core.progress_bar_pos = core.progress_bar_pos.wrapping_add(rv);
                let denom = core.progress_bar_len;
                let scaled = if denom > 0 {
                    ((core.progress_bar_pos as i64 * 30000) / denom as i64).clamp(0, 30000) as usize
                } else {
                    0
                };
                if scaled != core.last_progress_scaled {
                    core.last_progress_scaled = scaled;
                    Some(scaled)
                } else {
                    None
                }
            };
            if let Some(scaled) = send_scaled {
                unsafe {
                    SendMessageW(hwnd_progress, PBM_SETPOS, scaled, 0);
                }
            }
        }
    }
    0
}

/// Executes one of the 10 built-in script callbacks (`CB_*`).
pub fn execute_callback_function(state: &StubState, cb: CallbackKind) -> i32 {
    let addr = state.lock_core().header.callback(cb);
    execute_code_segment(state, addr, null_mut())
}

#[inline]
fn get_int_ptr_from_parm(state: &StubState, strtab: i32) -> isize {
    strtoiptr(&get_nsis_string(state, strtab))
}

#[inline]
fn get_int_from_parm(state: &StubState, strtab: i32) -> i32 {
    get_int_ptr_from_parm(state, strtab) as i32
}

#[inline]
fn get_hwnd_from_parm(state: &StubState, strtab: i32) -> HWND {
    get_int_ptr_from_parm(state, strtab) as HWND
}

/// Shared slicing logic for `EW_ASSIGNVAR` (`StrCpy`) over native `TChar` units (`u16` or `u8`).
fn slice_tchar_units<'a, T>(units: &'a [T], maxlen_str: &str, start_raw: i32) -> &'a [T] {
    let srclen = units.len() as i32;
    let mut newlen = if maxlen_str.is_empty() {
        srclen
    } else {
        myatoi(maxlen_str)
    };
    if newlen == 0 {
        return &[];
    }
    let mut start = start_raw;
    if start < 0 {
        start += srclen;
    }
    if start < 0 {
        return &[];
    }
    let start_u = start.min(srclen) as usize;
    let tail = &units[start_u..];
    let tail_len = tail.len() as i32;
    if newlen < 0 {
        newlen += tail_len;
    }
    if newlen <= 0 {
        return &[];
    }
    let take_n = (newlen as usize).min(tail.len()).min(NSIS_MAX_STRLEN - 1);
    &tail[..take_n]
}

/// Executes a single NSIS bytecode instruction (`ExecuteEntry` in `exec.c`).
pub fn execute_entry(state: &StubState, entry: Entry) -> i32 {
    let p = entry.offsets;
    let parm0 = p[0];
    let parm1 = p[1];
    let parm2 = p[2];
    let parm3 = p[3];
    let parm4 = p[4];
    let parm5 = p[5];

    let mut exec_error: i32 = 0;

    match entry.which {
        Opcode::InvalidOpcode
        | Opcode::Ret
        | Opcode::ReservedOpcode
        | Opcode::GetLabelAddr
        | Opcode::GetFunctionAddr => {}

        Opcode::Nop => return parm0,

        Opcode::Abort => {
            update_status_text(state, parm0, None);
            return EXEC_ERROR;
        }

        Opcode::Quit => {
            state.inc_quit_flag();
            if !state.hwnd_parent().is_null() {
                unsafe {
                    PostQuitMessage(0);
                }
            }
            return EXEC_ERROR;
        }

        Opcode::Call => {
            let target = resolve_addr(state, parm0) - 1;
            return execute_code_segment(state, target, null_mut());
        }

        Opcode::UpdateText => {
            update_status_text(state, parm0, None);
        }

        Opcode::Sleep => {
            let ms = get_int_from_parm(state, parm0).max(1) as u32;
            unsafe {
                Sleep(ms);
            }
        }

        Opcode::BringToFront => {
            let parent = state.hwnd_parent();
            if !parent.is_null() {
                unsafe {
                    SetForegroundWindow(parent);
                }
            }
        }

        Opcode::ChDetailsView => {
            let btn = state.hwnd_inst_button();
            if !btn.is_null() {
                unsafe {
                    ShowWindow(btn, parm1);
                }
            }
            let list = state.hwnd_inst_list();
            if !list.is_null() {
                unsafe {
                    ShowWindow(list, parm0);
                }
            }
        }

        Opcode::SetFileAttributes => {
            let path = get_nsis_filename(state, parm0);
            let w = to_wide(&path);
            if unsafe { SetFileAttributesW(w.as_ptr(), parm1 as u32) } == 0 {
                exec_error += 1;
            }
        }

        Opcode::CreateDir => {
            let path = get_nsis_filename(state, parm0);
            if create_directories_recursive(&path, parm2 != 0) {
                exec_error += 1;
            }
            if parm1 != 0 {
                update_status_text(state, LANG_OUTPUTDIR, Some(&path));
                state.set_outdir(&path);
                let w = to_wide(&path);
                if unsafe { SetCurrentDirectoryW(w.as_ptr()) } == 0 {
                    exec_error += 1;
                }
            } else {
                update_status_text(state, LANG_CREATEDIR, Some(&path));
            }
        }

        Opcode::IfFileExists => {
            let path = get_nsis_string(state, parm0);
            return if file_exists(&path).is_some() {
                parm1
            } else {
                parm2
            };
        }

        Opcode::SetFlag => {
            if parm2 <= 0 {
                let cur = state.get_flag_by_id(parm0);
                let val = get_int_from_parm(state, parm1);
                {
                    let mut core = state.lock_core();
                    if parm2 < 0 {
                        core.status_update_hack = cur;
                    } else if let Some(fid) = ExecFlagId::from_u32(parm0 as u32) {
                        core.exec_flags_last_used.set_field(fid, cur);
                    }
                }
                state.set_flag_by_id(parm0, val);
            } else {
                let restored = {
                    let core = state.lock_core();
                    if parm3 < 0 {
                        core.status_update_hack
                    } else {
                        ExecFlagId::from_u32(parm0 as u32)
                            .map(|fid| core.exec_flags_last_used.get_field(fid))
                            .unwrap_or(0)
                    }
                };
                state.set_flag_by_id(parm0, restored);
            }
        }

        Opcode::IfFlag => {
            let cur = state.get_flag_by_id(parm2);
            let target = if cur != 0 { parm0 } else { parm1 };
            state.set_flag_by_id(parm2, cur & parm3);
            return target;
        }

        Opcode::GetFlag => {
            let val = state.get_flag_by_id(parm1);
            state.set_var(parm0.max(0) as usize, &myitoa(val));
        }

        Opcode::Rename => {
            let src = get_nsis_filename(state, parm0);
            let dst = get_nsis_filename(state, parm1);
            let disp = get_nsis_string(state, parm3);
            let src_w = to_wide(&src);
            let dst_w = to_wide(&dst);
            if unsafe { MoveFileW(src_w.as_ptr(), dst_w.as_ptr()) } != 0 {
                update_status_text(state, LANG_RENAME, Some(&disp));
            } else if parm2 != 0 && file_exists(&src).is_some() {
                move_file_on_reboot(&src, Some(&dst), state);
                update_status_text(state, LANG_RENAMEONREBOOT, Some(&disp));
            } else {
                exec_error += 1;
            }
        }

        Opcode::GetFullPathName => {
            exec_error += exec_get_full_path_name(state, parm0, parm1, parm2);
        }

        Opcode::SearchPath => {
            exec_error += exec_search_path(state, parm0, parm1);
        }

        Opcode::GetTempFileName => {
            let base_dir = get_nsis_filename(state, parm1);
            if let Some(tmp) = my_get_temp_file_name(&base_dir) {
                state.set_var(parm0.max(0) as usize, &tmp);
            } else {
                state.set_var(parm0.max(0) as usize, "");
                exec_error += 1;
            }
        }

        Opcode::ExtractFile => {
            let (rv, err) = exec_extract_file(state, parm0, parm1, parm2, parm3, parm4, parm5);
            if rv != 0 {
                return rv;
            }
            exec_error += err;
        }

        Opcode::DeleteFile => {
            let path = get_nsis_string(state, parm0);
            my_delete(state, &path, parm1 as u32);
        }

        Opcode::MessageBox => {
            let text = get_nsis_string(state, parm1);
            let v = my_message_box(state, &text, parm0 as u32);
            if v != 0 {
                if v == parm2 {
                    return parm3;
                }
                if v == parm4 {
                    return parm5;
                }
            } else {
                exec_error += 1;
            }
        }

        Opcode::RmDir => {
            let path = get_nsis_filename(state, parm0);
            my_delete(state, &path, parm1 as u32);
        }

        Opcode::StrLen => {
            let s = get_nsis_string(state, parm1);
            let len = if IS_UNICODE {
                s.encode_utf16().count()
            } else {
                str_to_acp_bytes(&s).len()
            };
            state.set_var(parm0.max(0) as usize, &myitoa(len as i32));
        }

        Opcode::AssignVar => {
            let maxlen_str = get_nsis_string(state, parm2);
            let start_raw = get_int_from_parm(state, parm3);
            let src = get_nsis_string(state, parm1);
            #[cfg(any(feature = "unicode", not(feature = "ansi")))]
            let result = {
                let units: Vec<u16> = src.encode_utf16().collect();
                let sliced = slice_tchar_units(&units, &maxlen_str, start_raw);
                String::from_utf16_lossy(sliced)
            };
            #[cfg(all(feature = "ansi", not(feature = "unicode")))]
            let result = {
                let bytes = str_to_acp_bytes(&src);
                let sliced = slice_tchar_units(&bytes, &maxlen_str, start_raw);
                acp_bytes_to_str(sliced)
            };
            state.set_var(parm0.max(0) as usize, &result);
        }

        Opcode::StrCmp => {
            let s1 = get_nsis_string(state, parm0);
            let s2 = get_nsis_string(state, parm1);
            let eq = if parm4 == 0 {
                tstr_eq_ignore_case(&s1, &s2)
            } else {
                s1 == s2
            };
            return if eq { parm2 } else { parm3 };
        }

        Opcode::ReadEnvStr => {
            exec_error += exec_read_env_str(state, parm0, parm1, parm2);
        }

        Opcode::IntCmp => {
            let supp64 = cfg!(target_pointer_width = "64");
            let opu = if supp64 {
                (parm5 as u8) != 0
            } else {
                parm5 != 0
            };
            let op64 = supp64 && (parm5 as i16) < 0;

            let v = get_int_ptr_from_parm(state, parm0);
            let v2 = get_int_ptr_from_parm(state, parm1);

            if !opu {
                if op64 {
                    if (v as i64) < (v2 as i64) {
                        return parm3;
                    }
                    if (v as i64) > (v2 as i64) {
                        return parm4;
                    }
                } else {
                    if (v as i32) < (v2 as i32) {
                        return parm3;
                    }
                    if (v as i32) > (v2 as i32) {
                        return parm4;
                    }
                }
            } else if op64 {
                if (v as u64) < (v2 as u64) {
                    return parm3;
                }
                if (v as u64) > (v2 as u64) {
                    return parm4;
                }
            } else {
                if (v as u32) < (v2 as u32) {
                    return parm3;
                }
                if (v as u32) > (v2 as u32) {
                    return parm4;
                }
            }
            return parm2;
        }

        Opcode::IntOp => {
            let mut v = get_int_from_parm(state, parm1);
            let v2 = get_int_from_parm(state, parm2);
            match parm3 {
                0 => v = v.wrapping_add(v2),
                1 => v = v.wrapping_sub(v2),
                2 => v = v.wrapping_mul(v2),
                3 => {
                    if v2 != 0 {
                        v = v.wrapping_div(v2);
                    } else {
                        v = 0;
                        exec_error += 1;
                    }
                }
                4 => v |= v2,
                5 => v &= v2,
                6 => v ^= v2,
                7 => v = if v == 0 { 1 } else { 0 },
                8 => v = if v != 0 || v2 != 0 { 1 } else { 0 },
                9 => v = if v != 0 && v2 != 0 { 1 } else { 0 },
                10 => {
                    if v2 != 0 {
                        v = v.wrapping_rem(v2);
                    } else {
                        v = 0;
                        exec_error += 1;
                    }
                }
                11 => v = v.wrapping_shl(v2 as u32),
                12 => v = v.wrapping_shr(v2 as u32),
                13 => v = ((v as u32).wrapping_shr(v2 as u32)) as i32,
                _ => {}
            }
            state.set_var(parm0.max(0) as usize, &myitoa(v));
        }

        Opcode::IntFmt => {
            let fmt = get_nsis_string(state, parm1);
            let val = get_int_ptr_from_parm(state, parm2);
            let op64 = cfg!(target_pointer_width = "64") && parm3 != 0;
            let formatted = format_nsis_int(&fmt, val, op64);
            state.set_var(parm0.max(0) as usize, &formatted);
        }

        Opcode::PushPop => {
            if parm2 != 0 {
                if state.exch_stack(parm2 as usize).is_err() {
                    let msg = get_nsis_string(state, LANG_INSTCORRUPTED);
                    my_message_box(
                        state,
                        &msg,
                        MB_OK | MB_ICONSTOP | ((IDOK as u32) << 21),
                    );
                    return EXEC_ERROR;
                }
            } else if parm1 != 0 {
                match state.pop_stack() {
                    Some(s) => state.set_var(parm0.max(0) as usize, &s),
                    None => exec_error += 1,
                }
            } else {
                let s = get_nsis_string(state, parm0);
                state.push_stack(&s);
            }
        }

        Opcode::FindWindow => {
            let b3 = get_int_ptr_from_parm(state, parm3);
            let b4 = get_int_ptr_from_parm(state, parm4);
            let cls = get_nsis_string(state, parm1);
            let title = get_nsis_string(state, parm2);
            let cls_w = if cls.is_empty() {
                None
            } else {
                Some(to_wide(&cls))
            };
            let title_w = if title.is_empty() {
                None
            } else {
                Some(to_wide(&title))
            };
            let result = unsafe {
                FindWindowExW(
                    b3 as HWND,
                    b4 as HWND,
                    cls_w.as_ref().map_or(null(), |v| v.as_ptr()),
                    title_w.as_ref().map_or(null(), |v| v.as_ptr()),
                ) as isize
            };
            if parm0 >= 0 {
                state.set_var(parm0 as usize, &iptrtostr(result));
            }
        }

        Opcode::SendMessage => {
            exec_error += exec_send_message(state, parm0, parm1, parm2, parm3, parm4, parm5);
        }

        Opcode::IsWindow => {
            let hwnd = get_hwnd_from_parm(state, parm0);
            return if unsafe { IsWindow(hwnd) } != 0 {
                parm1
            } else {
                parm2
            };
        }

        Opcode::GetDlgItem => {
            let dlg = get_hwnd_from_parm(state, parm1);
            let item_id = get_int_from_parm(state, parm2);
            let h = unsafe { GetDlgItem(dlg, item_id) };
            state.set_var(parm0.max(0) as usize, &iptrtostr(h as isize));
        }

        Opcode::SetCtlColors => {
            let hwnd = get_hwnd_from_parm(state, parm0);
            let c_ptr = state.ctl_colors_ptr(parm1);
            unsafe {
                set_window_long_ptr(hwnd, GWLP_USERDATA, c_ptr as isize);
            }
        }

        Opcode::LoadAndSetImage => {
            exec_load_and_set_image(state, parm0, parm1, parm2, parm3);
        }

        Opcode::CreateFont => {
            exec_create_font(state, parm0, parm1, parm2, parm3, parm4);
        }

        Opcode::ShowWindow => {
            let hw = get_hwnd_from_parm(state, parm0);
            let a = get_int_from_parm(state, parm1);
            unsafe {
                if parm3 == 0 {
                    ShowWindow(hw, a);
                } else {
                    EnableWindow(hw, a);
                }
            }
        }

        Opcode::ShellExec => {
            let verb = get_nsis_string(state, parm0);
            let file = get_nsis_string(state, parm1);
            let params = get_nsis_string(state, parm2);
            let status_txt = get_nsis_string(state, parm5);
            update_status_text(state, LANG_EXECSHELL, Some(&status_txt));

            let outdir = state.outdir();
            let mask = parm4 as u32;
            match my_shell_execute_ex(
                state.hwnd_parent(),
                mask,
                Some(&verb),
                &file,
                Some(&params),
                Some(&outdir),
                parm3,
            ) {
                Some(h_proc) => {
                    if (mask & SEE_MASK_NOCLOSEPROCESS) != 0 && !h_proc.is_null() {
                        wait_for_process(h_proc);
                        unsafe {
                            CloseHandle(h_proc);
                        }
                    }
                }
                None => exec_error += 1,
            }
        }

        Opcode::Execute => {
            let cmd = get_nsis_string(state, parm0);
            update_status_text(state, LANG_EXECUTE, Some(&cmd));
            if let Some(h_proc) = my_create_process(&cmd) {
                if parm2 != 0 {
                    let exit_code = wait_for_process(h_proc);
                    if parm1 >= 0 {
                        state.set_var(parm1 as usize, &myitoa(exit_code as i32));
                    } else if exit_code != 0 {
                        exec_error += 1;
                    }
                }
                unsafe {
                    CloseHandle(h_proc);
                }
            } else {
                exec_error += 1;
            }
        }

        Opcode::GetFileTime => {
            let file = get_nsis_string(state, parm2);
            if let Some(ffd) = file_exists(&file) {
                state.set_var(
                    parm0.max(0) as usize,
                    &myitoa(ffd.ftLastWriteTime.dwHighDateTime as i32),
                );
                state.set_var(
                    parm1.max(0) as usize,
                    &myitoa(ffd.ftLastWriteTime.dwLowDateTime as i32),
                );
            } else {
                state.set_var(parm0.max(0) as usize, "");
                state.set_var(parm1.max(0) as usize, "");
                exec_error += 1;
            }
        }

        Opcode::GetDllVersion => {
            let file = get_nsis_filename(state, parm2);
            if let Some((hi, lo)) = get_dll_version_pair(&file, parm3.max(0) as usize) {
                state.set_var(parm0.max(0) as usize, &myitoa(hi as i32));
                state.set_var(parm1.max(0) as usize, &myitoa(lo as i32));
            } else {
                state.set_var(parm0.max(0) as usize, "");
                state.set_var(parm1.max(0) as usize, "");
                exec_error += 1;
            }
        }

        Opcode::RegisterDll => {
            exec_error += exec_register_dll(state, parm0, parm1, parm2, parm3, parm4);
        }

        Opcode::CreateShortcut => {
            exec_error += exec_create_shortcut(state, parm0, parm1, parm2, parm3, parm4, parm5);
        }

        Opcode::CopyFiles => {
            exec_error += exec_copy_files(state, parm0, parm1, parm2, parm3);
        }

        Opcode::Reboot => {
            if parm0 as u32 != 0x0bad_f00d {
                let msg = get_nsis_string(state, LANG_INSTCORRUPTED);
                my_message_box(
                    state,
                    &msg,
                    MB_OK | MB_ICONSTOP | ((IDOK as u32) << 21),
                );
                return EXEC_ERROR;
            }
            state.with_exec_flags(|ef| ef.reboot_called += 1);
        }

        Opcode::WriteIni => {
            let sec_w = if parm0 != 0 {
                Some(to_wide(&get_nsis_string(state, parm0)))
            } else {
                None
            };
            let key_w = if parm1 != 0 {
                Some(to_wide(&get_nsis_string(state, parm1)))
            } else {
                None
            };
            let val_w = if parm4 != 0 {
                Some(to_wide(&get_nsis_string(state, parm2)))
            } else {
                None
            };
            let file_w = to_wide(&get_nsis_filename(state, parm3));

            let ok = unsafe {
                WritePrivateProfileStringW(
                    sec_w.as_ref().map_or(null(), |v| v.as_ptr()),
                    key_w.as_ref().map_or(null(), |v| v.as_ptr()),
                    val_w.as_ref().map_or(null(), |v| v.as_ptr()),
                    file_w.as_ptr(),
                )
            };
            if ok == 0 {
                exec_error += 1;
            }
        }

        Opcode::ReadIniStr => {
            exec_error += exec_read_ini_str(state, parm0, parm1, parm2, parm3);
        }

        Opcode::DelReg => {
            let root_key = parm1;
            let subkey = get_nsis_string(state, parm2);
            let ef = state.exec_flags_snapshot();
            let osi = state.os_info();
            let res = if parm4 == 0 {
                // DeleteRegValue
                let root = get_reg_root_key(root_key, ef.all_user_var);
                match reg_key_open(
                    &osi,
                    ef.alter_reg_view,
                    root,
                    &subkey,
                    KEY_SET_VALUE | KEY_FROMSCRIPT,
                ) {
                    Ok(hkey) => {
                        let val_w = to_wide(&get_nsis_string(state, parm3));
                        let r = unsafe { RegDeleteValueW(hkey, val_w.as_ptr()) };
                        unsafe {
                            RegCloseKey(hkey);
                        }
                        r
                    }
                    Err(e) => e,
                }
            } else {
                // DeleteRegKey
                reg_delete_script_key(
                    &osi,
                    ef.alter_reg_view,
                    ef.all_user_var,
                    root_key,
                    &subkey,
                    (parm4 as u32) >> DELREGKEYFLAGSSHIFT,
                )
            };
            if res != 0 {
                exec_error += 1;
            }
        }

        Opcode::WriteReg => {
            exec_error += exec_write_reg(state, parm0, parm1, parm2, parm3, parm4, parm5);
        }

        Opcode::ReadRegStr => {
            exec_error += exec_read_reg_str(state, parm0, parm1, parm2, parm3, parm4);
        }

        Opcode::RegEnum => {
            exec_error += exec_reg_enum(state, parm0, parm1, parm2, parm3, parm4);
        }

        Opcode::FClose => {
            let h = strtoiptr(&state.get_var(parm0.max(0) as usize)) as HANDLE;
            if !h.is_null() {
                unsafe {
                    CloseHandle(h);
                }
            }
        }

        Opcode::FOpen => {
            let path = get_nsis_filename(state, parm3);
            let h = my_open_file(&path, parm1 as u32, parm2 as u32);
            if h == INVALID_HANDLE_VALUE {
                state.set_var(parm0.max(0) as usize, "");
                exec_error += 1;
            } else {
                state.set_var(parm0.max(0) as usize, &iptrtostr(h as isize));
            }
        }

        Opcode::FPuts | Opcode::FPutWs => {
            let ansi = entry.which == Opcode::FPuts;
            let write_cod_pt = parm2 != 0;
            let handle_str = state.get_var(parm0.max(0) as usize);

            let bytes: Vec<u8> = if write_cod_pt {
                let code = get_int_from_parm(state, parm1) as u16;
                if ansi {
                    vec![code as u8]
                } else {
                    code.to_le_bytes().to_vec()
                }
            } else if ansi {
                str_to_acp_bytes(&get_nsis_string(state, parm1))
            } else {
                let s = get_nsis_string(state, parm1);
                let mut v = Vec::with_capacity(s.len() * 2);
                for cu in s.encode_utf16() {
                    v.extend_from_slice(&cu.to_le_bytes());
                }
                v
            };

            let mut ok = false;
            if !handle_str.is_empty() {
                let h = strtoiptr(&handle_str) as HANDLE;
                let bom_ok = if ansi || write_cod_pt || parm3 == 0 {
                    true
                } else {
                    utf16le_bom(h, true).is_ok()
                };
                if bom_ok && my_write_file(h, &bytes) {
                    ok = true;
                }
            }
            if !ok {
                exec_error += 1;
            }
        }

        Opcode::FGets | Opcode::FGetWs => {
            exec_error += exec_fgets(
                state,
                entry.which == Opcode::FGets,
                parm0,
                parm1,
                parm2,
                parm3,
            );
        }

        Opcode::FSeek => {
            let handle_str = state.get_var(parm0.max(0) as usize);
            if !handle_str.is_empty() {
                let h = strtoiptr(&handle_str) as HANDLE;
                let off = get_int_from_parm(state, parm2);
                let pos = unsafe { SetFilePointer(h, off, null_mut(), parm3 as u32) };
                if parm1 >= 0 {
                    state.set_var(parm1 as usize, &myitoa(pos as i32));
                }
            }
        }

        Opcode::FindClose => {
            let h = strtoiptr(&state.get_var(parm0.max(0) as usize)) as HANDLE;
            if !h.is_null() {
                unsafe {
                    FindClose(h);
                }
            }
        }

        Opcode::FindNext => {
            exec_error += exec_find_next(state, parm0, parm1);
        }

        Opcode::FindFirst => {
            exec_error += exec_find_first(state, parm0, parm1, parm2);
        }

        Opcode::WriteUninstaller => {
            exec_error += exec_write_uninstaller(state, parm0, parm1, parm2, parm3);
        }

        Opcode::SectionSet => {
            let x = get_int_from_parm(state, parm0);
            let num_sections = state.lock_core().sections.len();
            if x >= 0 && (x as usize) < num_sections {
                let idx = x as usize;
                if parm2 >= 0 {
                    // Get section property
                    let out_str = {
                        let core = state.lock_core();
                        if parm2 == 0 {
                            core.sections[idx].name.clone()
                        } else {
                            let sec = &core.sections[idx].meta;
                            let val = match parm2 {
                                1 => sec.install_types as i32,
                                2 => sec.flags as i32,
                                3 => sec.code,
                                4 => sec.code_size,
                                5 => sec.size_kb,
                                _ => 0,
                            };
                            myitoa(val)
                        }
                    };
                    state.set_var(parm1.max(0) as usize, &out_str);
                } else {
                    // Set section property
                    let field = -parm2 - 1;
                    if field == 0 {
                        let new_name = get_nsis_string(state, parm4);
                        let mut core = state.lock_core();
                        core.sections[idx].name = new_name;
                        core.sections[idx].meta.flags |= SF_NAMECHG;
                        core.sections[idx].meta.name_ptr = parm1;
                        if parm3 != 0 {
                            section_flags_changed(&mut core.sections, idx);
                        }
                    } else {
                        let val = get_int_from_parm(state, parm1);
                        let mut core = state.lock_core();
                        let sec = &mut core.sections[idx].meta;
                        match field {
                            1 => sec.install_types = val as u32,
                            2 => sec.flags = val as u32,
                            3 => sec.code = val,
                            4 => sec.code_size = val,
                            5 => sec.size_kb = val,
                            _ => {}
                        }
                        if parm3 != 0 {
                            section_flags_changed(&mut core.sections, idx);
                        }
                    }
                }
            } else {
                exec_error += 1;
            }
        }

        Opcode::InstTypeSet => {
            let x = get_int_from_parm(state, parm0);
            if x >= 0 && (x as usize) < NSIS_MAX_INST_TYPES {
                let idx = x as usize;
                if parm3 != 0 {
                    if parm2 != 0 {
                        let mut core = state.lock_core();
                        set_inst_type(&mut core.sections, idx);
                        refresh_section_groups(&mut core.sections);
                    } else {
                        let cur = {
                            let core = state.lock_core();
                            get_inst_type(&core.header, &core.sections, None)
                        };
                        state.set_var(parm1.max(0) as usize, &myitoa(cur as i32));
                    }
                } else if parm2 != 0 {
                    state.lock_core().header.install_types[idx] = parm1;
                } else {
                    let it_strtab = state.lock_core().header.install_types[idx];
                    let text = get_nsis_string(state, it_strtab);
                    state.set_var(parm1.max(0) as usize, &text);
                }
            } else {
                exec_error += 1;
            }
        }

        Opcode::GetOsInfo => match parm3 {
            GETOSINFO_KNOWNFOLDER => {
                let guid_str = get_nsis_string(state, parm2);
                if let Some(path) = resolve_known_folder(&guid_str, 0) {
                    state.set_var(parm1.max(0) as usize, &path);
                } else {
                    exec_error += 1;
                    state.set_var(parm1.max(0) as usize, "");
                }
            }
            GETOSINFO_READMEMORY => {
                let addr = get_int_ptr_from_parm(state, parm2) as usize;
                let spec = get_int_ptr_from_parm(state, parm4) as usize;
                let cb = (spec & 0xFF).min(size_of::<usize>());
                let offset = ((spec as u32) >> 24) as usize;
                let mut val: usize = 0;
                if addr == ABI_OSINFOADDRESS
                    && cb > 0
                    && offset
                        .checked_add(cb)
                        .is_some_and(|end| end <= size_of::<ExecFlagsAndOsInfo>())
                {
                    let base = state.exec_flags_and_osinfo_addr();
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            (base + offset) as *const u8,
                            (&mut val as *mut usize) as *mut u8,
                            cb,
                        );
                    }
                }
                state.set_var(parm1.max(0) as usize, &iptrtostr(val as isize));
            }
            _ => {}
        },

        Opcode::LockWindow => {
            let parent = state.hwnd_parent();
            if !parent.is_null() {
                let vis_bit = if state.ui_dlg_visible() { 1usize } else { 0usize };
                unsafe {
                    SendMessageW(parent, WM_SETREDRAW, (parm0 as usize) & vis_bit, 0);
                    if parm0 != 0 {
                        InvalidateRect(parent, null(), 0);
                    }
                }
            }
        }
    }

    state.add_exec_error(exec_error);
    0
}

// ============================================================================
// Outlined cold / stack-heavy opcode handlers (`#[inline(never)]`)
// ============================================================================

#[inline(never)]
fn exec_get_full_path_name(state: &StubState, parm0: i32, parm1: i32, parm2: i32) -> i32 {
    let mut exec_error = 0;
    let input = get_nsis_string(state, parm0);
    let input_w = to_wide(&input);
    let mut out_buf = [0u16; NSIS_MAX_STRLEN];
    let mut file_part: *mut u16 = null_mut();
    let n = unsafe {
        GetFullPathNameW(
            input_w.as_ptr(),
            out_buf.len() as u32,
            out_buf.as_mut_ptr(),
            &mut file_part,
        )
    };
    if n == 0 || n as usize >= out_buf.len() {
        exec_error += 1;
        state.set_var(parm1.max(0) as usize, "");
    } else {
        let mut result = from_wide(&out_buf);
        if !file_part.is_null() && unsafe { *file_part } != 0 {
            if let Some(fd) = file_exists(&input) {
                let actual_name = from_wide(&fd.cFileName);
                let prefix_units =
                    unsafe { file_part.offset_from(out_buf.as_ptr()) }.max(0) as usize;
                result = String::from_utf16_lossy(&out_buf[..prefix_units]);
                result.push_str(&actual_name);
            } else {
                exec_error += 1;
                result.clear();
            }
        }
        if parm2 == 0 && !result.is_empty() {
            let res_w = to_wide(&result);
            let mut short_buf = [0u16; NSIS_MAX_STRLEN];
            let sn = unsafe {
                GetShortPathNameW(
                    res_w.as_ptr(),
                    short_buf.as_mut_ptr(),
                    short_buf.len() as u32,
                )
            };
            if sn > 0 && (sn as usize) < short_buf.len() {
                result = from_wide(&short_buf);
            }
        }
        state.set_var(parm1.max(0) as usize, &result);
    }
    exec_error
}

#[inline(never)]
fn exec_search_path(state: &StubState, parm0: i32, parm1: i32) -> i32 {
    let fname = get_nsis_filename(state, parm1);
    let fname_w = to_wide(&fname);
    let mut out_buf = [0u16; NSIS_MAX_STRLEN];
    let mut file_part: *mut u16 = null_mut();
    let n = unsafe {
        SearchPathW(
            null(),
            fname_w.as_ptr(),
            null(),
            out_buf.len() as u32,
            out_buf.as_mut_ptr(),
            &mut file_part,
        )
    };
    if n == 0 || n as usize >= out_buf.len() {
        state.set_var(parm0.max(0) as usize, "");
        1
    } else {
        state.set_var(parm0.max(0) as usize, &from_wide(&out_buf));
        0
    }
}

#[inline(never)]
fn exec_extract_file(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
    parm4: i32,
    parm5: i32,
) -> (i32, i32) {
    let mut exec_error = 0;
    let rel_name = get_nsis_string(state, parm1);
    let mut full_path = if validpathspec(&rel_name) {
        rel_name.clone()
    } else {
        let mut base = state.outdir();
        add_trailing_slash(&mut base);
        base.push_str(&rel_name);
        base
    };
    full_path = validate_filename_str(&full_path);

    let mut overwriteflag = parm0 & 7;
    let ft_new = FILETIME {
        dwLowDateTime: parm3 as u32,
        dwHighDateTime: parm4 as u32,
    };

    let h_out: HANDLE = loop {
        if overwriteflag >= 3 {
            let cmp = if let Some(ffd) = file_exists(&full_path) {
                unsafe { CompareFileTime(&ffd.ftLastWriteTime, &ft_new) }
            } else {
                0
            };
            let mask = (0x8000_0000u32 | ((overwriteflag - 3) as u32)) as i32;
            overwriteflag = if (cmp & mask) == 0 { 1 } else { 0 };
        }

        if overwriteflag == 0 {
            remove_ro_attr(&full_path);
        }

        let cd = if overwriteflag == 1 {
            CREATE_NEW
        } else {
            CREATE_ALWAYS
        };
        let h = my_open_file(&full_path, GENERIC_WRITE, cd);
        if h != INVALID_HANDLE_VALUE {
            break h;
        }

        if overwriteflag != 0 {
            update_status_text(state, LANG_SKIPPED, Some(&rel_name));
            if overwriteflag == 2 {
                exec_error += 1;
            }
            break INVALID_HANDLE_VALUE;
        }

        let saved_r0 = state.get_var(0);
        state.set_var(0, &full_path);
        let err_msg = get_nsis_string(state, parm5);
        state.set_var(0, &saved_r0);

        match my_message_box(state, &err_msg, (parm0 as u32) >> 3) {
            IDRETRY => continue,
            IDIGNORE => return (0, 1),
            _ => {
                update_status_text(state, LANG_CANTWRITE, Some(&full_path));
                return (EXEC_ERROR, 0);
            }
        }
    };

    if h_out != INVALID_HANDLE_VALUE {
        update_status_text(state, LANG_EXTRACT, Some(&rel_name));
        state.with_exec_flags(|ef| ef.status_update += 1);

        let verify = state.solid_verify_ctx();
        let ret = if let Some(mut db) = state.take_datablock() {
            let mut on_progress = |pct: u32| {
                if (state.exec_flags_snapshot().status_update & 1) != 0 {
                    let mut pct_str = String::with_capacity(10);
                    pct_str.push_str("... ");
                    push_u32_dec(&mut pct_str, pct);
                    pct_str.push('%');
                    update_status_text(state, 0, Some(&pct_str));
                }
            };
            db.extract_to_handle(parm2, h_out, verify, Some(&mut on_progress))
        } else {
            Err(-3)
        };
        state.with_exec_flags(|ef| ef.status_update -= 1);

        if parm3 != -1 || parm4 != -1 {
            unsafe {
                SetFileTime(h_out, &ft_new, null(), &ft_new);
            }
        }
        unsafe {
            CloseHandle(h_out);
        }

        if let Err(err_code) = ret {
            let msg = if err_code == -2 {
                let mut s = get_nsis_string(state, LANG_ERRORWRITING);
                s.push_str(&rel_name);
                s
            } else {
                get_nsis_string(state, LANG_ERRORDECOMPRESSING)
            };
            my_message_box(
                state,
                &msg,
                MB_OK | MB_ICONSTOP | ((IDOK as u32) << 21),
            );
            return (EXEC_ERROR, 0);
        }
    }

    (0, exec_error)
}

#[inline(never)]
fn exec_read_env_str(state: &StubState, parm0: i32, parm1: i32, parm2: i32) -> i32 {
    let src = get_nsis_string(state, parm1);
    let src_w = to_wide(&src);
    let mut out_buf = [0u16; NSIS_MAX_STRLEN];
    let n = unsafe {
        ExpandEnvironmentStringsW(src_w.as_ptr(), out_buf.as_mut_ptr(), out_buf.len() as u32)
    };
    out_buf[NSIS_MAX_STRLEN - 1] = 0;
    let expanded = from_wide(&out_buf);
    if n == 0 || (parm2 != 0 && expanded == src) {
        state.set_var(parm0.max(0) as usize, "");
        1
    } else {
        state.set_var(parm0.max(0) as usize, &expanded);
        0
    }
}

#[inline(never)]
fn exec_send_message(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
    parm4: i32,
    parm5: i32,
) -> i32 {
    let mut exec_error = 0;
    let mut b3 = get_int_ptr_from_parm(state, parm3);
    let mut b4 = get_int_ptr_from_parm(state, parm4);
    let hwnd = get_hwnd_from_parm(state, parm1);
    let msg = get_int_from_parm(state, parm2) as u32;
    let timeout = (parm5 as u32) >> 2;

    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
    let result: isize = {
        let s3_w = if (parm5 & 1) != 0 {
            let v = to_wide(&get_nsis_string(state, parm3));
            b3 = v.as_ptr() as isize;
            Some(v)
        } else {
            None
        };
        let s4_w = if (parm5 & 2) != 0 {
            let v = to_wide(&get_nsis_string(state, parm4));
            b4 = v.as_ptr() as isize;
            Some(v)
        } else {
            None
        };
        let res = if timeout != 0 {
            let mut out_res: usize = 0;
            let ok = unsafe {
                SendMessageTimeoutW(
                    hwnd,
                    msg,
                    b3 as WPARAM,
                    b4 as LPARAM,
                    SMTO_NORMAL,
                    timeout,
                    &mut out_res,
                )
            };
            if ok == 0 {
                exec_error += 1;
            }
            out_res as isize
        } else {
            unsafe { SendMessageW(hwnd, msg, b3 as WPARAM, b4 as LPARAM) }
        };
        drop(s3_w);
        drop(s4_w);
        res
    };

    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    let result: isize = {
        let s3_a = if (parm5 & 1) != 0 {
            let v = to_acp_nul(&get_nsis_string(state, parm3));
            b3 = v.as_ptr() as isize;
            Some(v)
        } else {
            None
        };
        let s4_a = if (parm5 & 2) != 0 {
            let v = to_acp_nul(&get_nsis_string(state, parm4));
            b4 = v.as_ptr() as isize;
            Some(v)
        } else {
            None
        };
        let res = if timeout != 0 {
            let mut out_res: usize = 0;
            let ok = unsafe {
                SendMessageTimeoutA(
                    hwnd,
                    msg,
                    b3 as WPARAM,
                    b4 as LPARAM,
                    SMTO_NORMAL,
                    timeout,
                    &mut out_res,
                )
            };
            if ok == 0 {
                exec_error += 1;
            }
            out_res as isize
        } else {
            unsafe { SendMessageA(hwnd, msg, b3 as WPARAM, b4 as LPARAM) }
        };
        drop(s3_a);
        drop(s4_a);
        res
    };

    if parm0 >= 0 {
        state.set_var(parm0 as usize, &iptrtostr(result));
    }
    exec_error
}

#[inline(never)]
fn exec_load_and_set_image(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
) {
    let flags = parm3 as u32;
    let h_ctl = if (flags & LASIF_HWND) != 0 {
        get_hwnd_from_parm(state, parm2)
    } else {
        unsafe { GetDlgItem(state.hwnd_parent(), parm2) }
    };
    let img_type = flags & LASIM_IMAGE;
    let exeres = (flags & LASIF_EXERES) != 0;
    let fit_w = (flags >> LASIS_FITCTLW) as i32;
    let fit_h = if (flags & LASIF_FITCTLH) != 0 { 1 } else { 0 };
    let lr_flags = flags & LASIM_LR;

    let str_id_w = if (flags & LASIF_STRID) != 0 {
        Some(to_wide(&get_nsis_string(state, parm1)))
    } else {
        None
    };
    let img_ptr = match &str_id_w {
        Some(v) => v.as_ptr(),
        None => (parm1 as u16) as usize as *const u16,
    };

    let h_new = unsafe {
        let mut r = zeroed();
        GetClientRect(h_ctl, &mut r);
        let h_new = LoadImageW(
            if exeres { state.hinstance } else { null_mut() },
            img_ptr,
            img_type,
            fit_w * r.right,
            fit_h * r.bottom,
            lr_flags,
        );
        let h_prev = SendMessageW(h_ctl, STM_SETIMAGE, img_type as usize, h_new as LPARAM) as HANDLE;
        if !h_prev.is_null() && img_type == IMAGE_BITMAP {
            DeleteObject(h_prev);
        }
        h_new
    };
    if parm0 >= 0 {
        state.set_var(parm0 as usize, &iptrtostr(h_new as isize));
    }
}

#[inline(never)]
fn exec_create_font(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
    parm4: i32,
) {
    let face = get_nsis_string(state, parm1);
    let height_pt = get_int_from_parm(state, parm2);
    let weight = get_int_from_parm(state, parm3);
    let parent = state.hwnd_parent();
    let hfont = unsafe {
        let hdc = GetDC(parent);
        let log_py = GetDeviceCaps(hdc, LOGPIXELSY as i32);
        ReleaseDC(parent, hdc);

        let mut lf: LOGFONTW = zeroed();
        let num = height_pt as i64 * log_py as i64;
        let scaled = if num >= 0 {
            (num + 36) / 72
        } else {
            (num - 36) / 72
        };
        lf.lfHeight = -(scaled as i32);
        lf.lfWeight = weight;
        lf.lfItalic = (parm4 & 1) as u8;
        lf.lfUnderline = if (parm4 & 2) != 0 { 1 } else { 0 };
        lf.lfStrikeOut = if (parm4 & 4) != 0 { 1 } else { 0 };
        lf.lfCharSet = DEFAULT_CHARSET;
        for (i, cu) in face.encode_utf16().take(31).enumerate() {
            lf.lfFaceName[i] = cu;
        }
        CreateFontIndirectW(&lf)
    };
    state.set_var(parm0.max(0) as usize, &iptrtostr(hfont as isize));
}

#[inline(never)]
fn exec_register_dll(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
    parm4: i32,
) -> i32 {
    let mut exec_error = 1;
    if state.ole_hr() >= 0 {
        let dll_path = get_nsis_filename(state, parm0);
        let func_name = get_nsis_string(state, parm1);

        let mut h: HMODULE = null_mut();
        if parm4 != 0 {
            let dll_w = to_wide(&dll_path);
            h = unsafe { GetModuleHandleW(dll_w.as_ptr()) };
        }
        if h.is_null() {
            h = load_dll_safe(&dll_path);
        }

        if !h.is_null() {
            let func_c = to_acp_nul(&func_name);
            let funke = unsafe { GetProcAddress(h, func_c.as_ptr()) };
            if let Some(fp) = funke {
                exec_error -= 1;
                if parm2 != 0 {
                    // RegDLL / UnRegDLL (`DllRegisterServer` / `DllUnregisterServer` = __stdcall)
                    update_status_text(state, parm2, Some(&dll_path));
                    let reg_fn: unsafe extern "system" fn() -> i32 =
                        unsafe { std::mem::transmute(fp) };
                    if unsafe { reg_fn() } != 0 {
                        exec_error += 1;
                    }
                } else {
                    // NSIS plug-in call (`__cdecl` = `extern "C"`) — ZERO locks held!
                    let plugin_fn: PluginEntryFn = unsafe { std::mem::transmute(fp) };
                    let (hwnd, vars_ptr, stack_ptr, extra_ptr) = state.plugin_call_args();
                    unsafe {
                        plugin_fn(
                            hwnd,
                            NSIS_MAX_STRLEN as i32,
                            vars_ptr,
                            stack_ptr,
                            extra_ptr,
                        );
                    }
                }
            } else {
                update_status_text(state, LANG_CANNOTFINDSYMBOL, Some(&func_name));
            }

            if parm3 == 0 && state.can_unload_plugin(h) {
                unsafe {
                    FreeLibrary(h);
                }
            }
        } else {
            update_status_text(state, LANG_COULDNOTLOAD, Some(&dll_path));
        }
    } else {
        update_status_text(state, LANG_NOOLE, None);
    }
    exec_error
}

#[inline(never)]
fn exec_create_shortcut(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
    parm4: i32,
    parm5: i32,
) -> i32 {
    let link_file = get_nsis_filename(state, parm0);
    let mut target_file = get_nsis_filename(state, parm1);
    if !validpathspec(&target_file) {
        target_file = get_nsis_string(state, parm1);
    }
    let args = get_nsis_string(state, parm2);
    let icon_file = get_nsis_filename(state, parm3);
    let description = get_nsis_string(state, parm5);

    let p4 = parm4 as u32;
    let icoi = ((p4 & CS_II_MASK) >> CS_II_SHIFT) as i32;
    let nwd = (p4 & CS_NWD) != 0;
    let sc = ((p4 & CS_SC_MASK) >> CS_SC_SHIFT) as i32;
    let hk = ((p4 & CS_HK_MASK) >> CS_HK_SHIFT) as u16;
    let outdir = state.outdir();

    let hr = create_shortcut(&ShortcutParams {
        link_file: &link_file,
        target_file: &target_file,
        args: &args,
        icon_file: &icon_file,
        icon_index: icoi,
        show_cmd: sc,
        hotkey: hk,
        working_dir: if nwd { None } else { Some(&outdir) },
        description: &description,
    });
    if hr < 0 {
        update_status_text(state, LANG_ERRORCREATINGSHORTCUT, Some(&link_file));
        1
    } else {
        update_status_text(state, LANG_CREATESHORTCUT, Some(&link_file));
        0
    }
}

#[inline(never)]
fn exec_copy_files(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
) -> i32 {
    let src = get_nsis_string(state, parm0);
    let dst = get_nsis_string(state, parm1);
    let progress_title = get_nsis_string(state, parm3);

    if file_exists(&src).is_none() {
        update_status_text(state, LANG_COPYFAILED, None);
        return 1;
    }
    let mut src_w = to_wide(&src);
    src_w.push(0); // Double-NUL terminated
    let mut dst_w = to_wide(&dst);
    dst_w.push(0);
    let title_w = to_wide(&progress_title);

    update_status_text(state, 0, Some(&progress_title));
    unsafe {
        let mut op: SHFILEOPSTRUCTW = zeroed();
        op.hwnd = state.hwnd_parent();
        op.wFunc = FO_COPY;
        op.pFrom = src_w.as_ptr();
        op.pTo = dst_w.as_ptr();
        op.fFlags = parm2 as u16;
        op.lpszProgressTitle = title_w.as_ptr();
        if SHFileOperationW(&mut op) != 0 {
            update_status_text(state, LANG_COPYFAILED, None);
            return 1;
        }
    }
    0
}

#[inline(never)]
fn exec_read_ini_str(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
) -> i32 {
    let sec_w = to_wide(&get_nsis_string(state, parm1));
    let key_w = to_wide(&get_nsis_string(state, parm2));
    let file_w = to_wide(&get_nsis_filename(state, parm3));
    let err_sentinel: [u16; 2] = [b'\n' as u16, 0];
    let mut out_buf = [0u16; NSIS_MAX_STRLEN];

    unsafe {
        GetPrivateProfileStringW(
            sec_w.as_ptr(),
            key_w.as_ptr(),
            err_sentinel.as_ptr(),
            out_buf.as_mut_ptr(),
            (NSIS_MAX_STRLEN - 1) as u32,
            file_w.as_ptr(),
        );
    }
    if out_buf[0] == b'\n' as u16 {
        state.set_var(parm0.max(0) as usize, "");
        1
    } else {
        state.set_var(parm0.max(0) as usize, &from_wide(&out_buf));
        0
    }
}

#[inline(never)]
fn exec_write_reg(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
    parm4: i32,
    parm5: i32,
) -> i32 {
    let root_key = parm0;
    let subkey = get_nsis_string(state, parm1);
    let val_name = get_nsis_string(state, parm2);
    let kind = parm4 as u32;
    let rtype = parm5 as u32;
    let ef = state.exec_flags_snapshot();
    let osi = state.os_info();
    let root = get_reg_root_key(root_key, ef.all_user_var);

    let mut exec_error = 1;
    if let Ok(hkey) = reg_key_create(
        &osi,
        ef.alter_reg_view,
        root,
        &subkey,
        KEY_SET_VALUE | KEY_FROMSCRIPT,
    ) {
        let data_opt: Option<Vec<u8>> = if kind == REG_SZ {
            let s = get_nsis_string(state, parm3);
            #[cfg(any(feature = "unicode", not(feature = "ansi")))]
            {
                let mut bytes = Vec::with_capacity((s.len() + 1) * 2);
                for cu in s.encode_utf16() {
                    bytes.extend_from_slice(&cu.to_le_bytes());
                }
                bytes.extend_from_slice(&[0, 0]);
                Some(bytes)
            }
            #[cfg(all(feature = "ansi", not(feature = "unicode")))]
            {
                Some(to_acp_nul(&s))
            }
        } else if kind == REG_DWORD {
            let dw = get_int_from_parm(state, parm3) as u32;
            Some(dw.to_le_bytes().to_vec())
        } else if kind == REG_BINARY {
            let max_sz = 3 * NSIS_MAX_STRLEN * size_of::<TChar>();
            let mut buf = vec![0u8; max_sz];
            let verify = state.solid_verify_ctx();
            state.take_datablock().and_then(|mut db| {
                db.extract_to_memory(parm3, &mut buf, verify).ok().map(|n| {
                    buf.truncate(n);
                    buf
                })
            })
        } else {
            Some(Vec::new())
        };

        if let Some(bytes) = data_opt {
            #[cfg(any(feature = "unicode", not(feature = "ansi")))]
            let ec = {
                let val_w = to_wide(&val_name);
                unsafe {
                    RegSetValueExW(
                        hkey,
                        val_w.as_ptr(),
                        0,
                        rtype,
                        bytes.as_ptr(),
                        bytes.len() as u32,
                    )
                }
            };
            #[cfg(all(feature = "ansi", not(feature = "unicode")))]
            let ec = {
                let val_a = to_acp_nul(&val_name);
                unsafe {
                    RegSetValueExA(
                        hkey,
                        val_a.as_ptr(),
                        0,
                        rtype,
                        bytes.as_ptr(),
                        bytes.len() as u32,
                    )
                }
            };
            if ec == 0 {
                exec_error -= 1;
            }
        }
        unsafe {
            RegCloseKey(hkey);
        }
    }
    exec_error
}

#[inline(never)]
fn exec_read_reg_str(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
    parm4: i32,
) -> i32 {
    let subkey = get_nsis_string(state, parm2);
    let val_name = get_nsis_string(state, parm3);
    let ef = state.exec_flags_snapshot();
    let osi = state.os_info();
    let root = get_reg_root_key(parm1, ef.all_user_var);
    state.set_var(parm0.max(0) as usize, "");

    let mut exec_error = 0;
    if let Ok(hkey) = reg_key_open(
        &osi,
        ef.alter_reg_view,
        root,
        &subkey,
        KEY_READ | KEY_FROMSCRIPT,
    ) {
        let val_w = to_wide(&val_name);
        let mut raw_buf = vec![0u8; NSIS_MAX_STRLEN * 2];
        let mut cb = raw_buf.len() as u32;
        let mut reg_type = 0u32;
        let ec = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                null(),
                &mut reg_type,
                raw_buf.as_mut_ptr(),
                &mut cb,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }

        if ec != 0
            || (reg_type != REG_DWORD && reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
        {
            exec_error += 1;
        } else if reg_type == REG_DWORD {
            if parm4 == 0 {
                exec_error += 1;
            }
            let dw = if cb >= 4 {
                u32::from_le_bytes([raw_buf[0], raw_buf[1], raw_buf[2], raw_buf[3]])
            } else {
                0
            };
            state.set_var(parm0.max(0) as usize, &myitoa(dw as i32));
        } else {
            if parm4 != 0 {
                exec_error += 1;
            }
            let byte_len = (cb as usize).min(raw_buf.len());
            let mut units = Vec::with_capacity(byte_len / 2);
            for &[lo, hi] in raw_buf[..byte_len].as_chunks::<2>().0 {
                let cu = u16::from_le_bytes([lo, hi]);
                if cu == 0 {
                    break;
                }
                units.push(cu);
            }
            state.set_var(parm0.max(0) as usize, &String::from_utf16_lossy(&units));
        }
    } else {
        exec_error += 1;
    }
    exec_error
}

#[inline(never)]
fn exec_reg_enum(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
    parm4: i32,
) -> i32 {
    let subkey = get_nsis_string(state, parm2);
    let idx = get_int_from_parm(state, parm3) as u32;
    let ef = state.exec_flags_snapshot();
    let osi = state.os_info();
    let root = get_reg_root_key(parm1, ef.all_user_var);
    state.set_var(parm0.max(0) as usize, "");

    let mut exec_error = 0;
    if let Ok(hkey) = reg_key_open(
        &osi,
        ef.alter_reg_view,
        root,
        &subkey,
        KEY_READ | KEY_FROMSCRIPT,
    ) {
        let mut out_buf = [0u16; NSIS_MAX_STRLEN];
        let mut cap = (NSIS_MAX_STRLEN - 1) as u32;
        if parm4 != 0 {
            let ec = unsafe { RegEnumKeyW(hkey, idx, out_buf.as_mut_ptr(), cap) };
            if ec == 0 {
                state.set_var(parm0.max(0) as usize, &from_wide(&out_buf));
            }
        } else {
            let ec = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    out_buf.as_mut_ptr(),
                    &mut cap,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if ec == 0 {
                state.set_var(parm0.max(0) as usize, &from_wide(&out_buf));
            } else {
                exec_error += 1;
            }
        }
        unsafe {
            RegCloseKey(hkey);
        }
    } else {
        exec_error += 1;
    }
    exec_error
}

#[inline(never)]
fn exec_fgets(
    state: &StubState,
    ansi: bool,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
) -> i32 {
    let is_getchar = parm3 != 0;
    let maxlen = get_int_from_parm(state, parm2).min((NSIS_MAX_STRLEN - 1) as i32);
    if maxlen < 1 {
        return 0;
    }

    let handle_str = state.get_var(parm0.max(0) as usize);

    // ANSI stub `EW_FGETS`: read raw 1-byte `u8` chunks (`exec.c:1486`, H5).
    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    if ansi {
        let mut out_bytes: Vec<u8> = Vec::new();
        if !handle_str.is_empty() {
            let h = strtoiptr(&handle_str) as HANDLE;
            let mut lc: u8 = 0;
            while (out_bytes.len() as i32) < maxlen {
                let mut byte = [0u8; 1];
                if !my_read_file(h, &mut byte) {
                    break;
                }
                let c = byte[0];
                if is_getchar {
                    state.set_var(parm1.max(0) as usize, &myitoa(c as i32));
                    return 0;
                }
                if lc == b'\r' || lc == b'\n' {
                    if lc == c || (c != b'\r' && c != b'\n') {
                        unsafe {
                            SetFilePointer(h, -1, null_mut(), FILE_CURRENT);
                        }
                    } else {
                        out_bytes.push(c);
                    }
                    break;
                }
                out_bytes.push(c);
                lc = c;
                if c == 0 {
                    break;
                }
            }
        }
        let s = acp_bytes_to_str(&out_bytes);
        state.set_var(parm1.max(0) as usize, &s);
        return if out_bytes.is_empty() { 1 } else { 0 };
    }

    let mut out_units: Vec<u16> = Vec::new();
    if !handle_str.is_empty() {
        let h = strtoiptr(&handle_str) as HANDLE;
        let mut lc: u16 = 0;

        while (out_units.len() as i32) < maxlen {
            let (c, unget_seek): (u16, i32) = {
                #[cfg(any(feature = "unicode", not(feature = "ansi")))]
                if ansi {
                    let mut tmpc = [0u8; 2];
                    let mut cbio = 0u32;
                    let read_ok = unsafe { ReadFile(h, tmpc.as_mut_ptr(), 1, &mut cbio, null_mut()) };
                    if read_ok == 0 || cbio == 0 {
                        break;
                    }
                    let b0 = tmpc[0];
                    if is_getchar || b0 < 0x80 {
                        (b0 as u16, 1)
                    } else if unsafe { IsDBCSLeadByte(b0) } != 0 {
                        let mut cbio2 = 0u32;
                        let ok2 =
                            unsafe { ReadFile(h, tmpc.as_mut_ptr().add(1), 1, &mut cbio2, null_mut()) };
                        let mut wc = 0u16;
                        if ok2 != 0 && cbio2 == 1 {
                            let converted = unsafe {
                                MultiByteToWideChar(
                                    CP_ACP,
                                    MB_ERR_INVALID_CHARS,
                                    tmpc.as_ptr(),
                                    2,
                                    &mut wc,
                                    1,
                                )
                            };
                            if converted != 0 {
                                (wc, 2)
                            } else {
                                unsafe {
                                    SetFilePointer(h, -1, null_mut(), FILE_CURRENT);
                                }
                                let conv1 = unsafe {
                                    MultiByteToWideChar(
                                        CP_ACP,
                                        MB_ERR_INVALID_CHARS,
                                        tmpc.as_ptr(),
                                        1,
                                        &mut wc,
                                        1,
                                    )
                                };
                                (if conv1 != 0 { wc } else { 0xFFFD }, 1)
                            }
                        } else {
                            let conv1 = unsafe {
                                MultiByteToWideChar(
                                    CP_ACP,
                                    MB_ERR_INVALID_CHARS,
                                    tmpc.as_ptr(),
                                    1,
                                    &mut wc,
                                    1,
                                )
                            };
                            (if conv1 != 0 { wc } else { 0xFFFD }, 1)
                        }
                    } else {
                        let mut wc = 0u16;
                        let conv1 = unsafe {
                            MultiByteToWideChar(
                                CP_ACP,
                                MB_ERR_INVALID_CHARS,
                                tmpc.as_ptr(),
                                1,
                                &mut wc,
                                1,
                            )
                        };
                        (if conv1 != 0 { wc } else { 0xFFFD }, 1)
                    }
                } else {
                    if !is_getchar && out_units.is_empty() && utf16le_bom(h, false).is_err() {
                        break;
                    }
                    let mut wbuf = [0u8; 2];
                    if !my_read_file(h, &mut wbuf) {
                        break;
                    }
                    (u16::from_le_bytes(wbuf), 2)
                }
                #[cfg(all(feature = "ansi", not(feature = "unicode")))]
                {
                    let _ = ansi;
                    if !is_getchar && out_units.is_empty() && utf16le_bom(h, false).is_err() {
                        break;
                    }
                    let mut wbuf = [0u8; 2];
                    if !my_read_file(h, &mut wbuf) {
                        break;
                    }
                    (u16::from_le_bytes(wbuf), 2)
                }
            };

            if is_getchar {
                state.set_var(parm1.max(0) as usize, &myitoa(c as i32));
                return 0;
            }

            if lc == b'\r' as u16 || lc == b'\n' as u16 {
                if lc == c || (c != b'\r' as u16 && c != b'\n' as u16) {
                    unsafe {
                        SetFilePointer(h, -unget_seek, null_mut(), FILE_CURRENT);
                    }
                } else {
                    out_units.push(c);
                }
                break;
            }

            out_units.push(c);
            lc = c;
            if c == 0 {
                break;
            }
        }
    }
    let s = String::from_utf16_lossy(&out_units);
    state.set_var(parm1.max(0) as usize, &s);
    if out_units.is_empty() { 1 } else { 0 }
}

#[inline(never)]
fn exec_find_next(state: &StubState, parm0: i32, parm1: i32) -> i32 {
    let h = strtoiptr(&state.get_var(parm1.max(0) as usize)) as HANDLE;
    let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
    if !h.is_null() && unsafe { FindNextFileW(h, &mut fd) } != 0 {
        state.set_var(parm0.max(0) as usize, &from_wide(&fd.cFileName));
        0
    } else {
        state.set_var(parm0.max(0) as usize, "");
        1
    }
}

#[inline(never)]
fn exec_find_first(state: &StubState, parm0: i32, parm1: i32, parm2: i32) -> i32 {
    let spec = get_nsis_string(state, parm2);
    let spec_w = to_wide(&spec);
    let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
    let h = unsafe { FindFirstFileW(spec_w.as_ptr(), &mut fd) };
    if h == INVALID_HANDLE_VALUE {
        state.set_var(parm0.max(0) as usize, "");
        state.set_var(parm1.max(0) as usize, "");
        1
    } else {
        state.set_var(parm0.max(0) as usize, &from_wide(&fd.cFileName));
        state.set_var(parm1.max(0) as usize, &iptrtostr(h as isize));
        0
    }
}

/// Safely parses a PE32 (`0x010B`) or PE32+ (`0x020B`) stub prefix with full bounds checks,
/// zeroes the 8-byte `DataDirectory[4]` (Authenticode Certificate Table) and the 4-byte
/// `OptionalHeader.CheckSum`, and returns `Some(checksum_offset)` if the PE header is valid.
pub fn strip_pe_authenticode_header(filebuf: &mut [u8]) -> Option<usize> {
    if filebuf.len() < 64 || &filebuf[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([filebuf[60], filebuf[61], filebuf[62], filebuf[63]]) as usize;
    let opt_off = e_lfanew.checked_add(24)?;
    if opt_off > filebuf.len() || &filebuf[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let size_of_opt = u16::from_le_bytes([filebuf[e_lfanew + 20], filebuf[e_lfanew + 21]]) as usize;
    let opt_end = opt_off.checked_add(size_of_opt)?;
    if opt_end > filebuf.len() || size_of_opt < 68 {
        return None;
    }

    let magic = u16::from_le_bytes([filebuf[opt_off], filebuf[opt_off + 1]]);
    let (num_rva_rel, dd_base_rel) = match magic {
        0x010B => (92usize, 96usize),   // PE32
        0x020B => (108usize, 112usize), // PE32+
        _ => return None,
    };

    // Zero 4-byte OptionalHeader.CheckSum (`opt_off + 64..opt_off + 68`).
    let csum_off = opt_off + 64;
    filebuf[csum_off..csum_off + 4].fill(0);

    // Zero 8-byte DataDirectory[4] (IMAGE_DIRECTORY_ENTRY_SECURITY) if present.
    if size_of_opt >= num_rva_rel + 4 {
        let num_rva_off = opt_off + num_rva_rel;
        let num_rva = u32::from_le_bytes([
            filebuf[num_rva_off],
            filebuf[num_rva_off + 1],
            filebuf[num_rva_off + 2],
            filebuf[num_rva_off + 3],
        ]);
        if num_rva > 4 && size_of_opt >= dd_base_rel + 5 * 8 {
            let dd4_off = opt_off + dd_base_rel + 4 * 8;
            filebuf[dd4_off..dd4_off + 8].fill(0);
        }
    }

    Some(csum_off)
}

#[inline(never)]
fn exec_write_uninstaller(
    state: &StubState,
    parm0: i32,
    parm1: i32,
    parm2: i32,
    parm3: i32,
) -> i32 {
    let mut out_path = get_nsis_filename(state, parm0);
    if !validpathspec(&out_path) {
        out_path = get_nsis_filename(state, parm3);
    }
    remove_ro_attr(&out_path);
    let h_file = my_open_file(&out_path, GENERIC_WRITE, CREATE_ALWAYS);
    let mut ok = false;

    if h_file != INVALID_HANDLE_VALUE {
        let mut dboffset = parm1;
        let verify = state.solid_verify_ctx();
        if let Some(mut db) = state.take_datablock() {
            let mut prefix_ok = true;
            let mut csum_off: Option<usize> = None;
            let mut pe_csum = PeChecksum::new();
            if parm2 != 0 {
                prefix_ok = false;
                // Cap unicon patch stream size to `file_hdr_size` (defense-in-depth).
                if parm2 > 0 && (parm2 as u32) <= db.file_hdr_size {
                    if let Ok(mut filebuf) = db.read_stub_pe_prefix() {
                        let mut unicon_data = vec![0u8; parm2 as usize];
                        if db.extract_to_memory(parm1, &mut unicon_data, verify).is_ok() {
                            apply_uninstaller_icon_patches(&mut filebuf, &unicon_data);
                            csum_off = strip_pe_authenticode_header(&mut filebuf);
                            if csum_off.is_some() {
                                pe_csum.update(&filebuf);
                            }
                            if my_write_file(h_file, &filebuf) {
                                prefix_ok = true;
                                dboffset = -1;
                            }
                        }
                    }
                }
            }
            if prefix_ok {
                let csum_arg = csum_off.map(|_| &mut pe_csum);
                if db
                    .extract_to_handle_with_checksum(dboffset, h_file, verify, None, csum_arg)
                    .is_ok()
                {
                    if let Some(off) = csum_off {
                        // Only patch non-zero CheckSum when strictly within the 512-byte NSIS CRC
                        // skip prefix so updating OptionalHeader.CheckSum never affects NSIS CRC32.
                        if off
                            .checked_add(4)
                            .is_some_and(|end| end <= CRC_SKIP_PREFIX_BYTES)
                        {
                            let final_csum = pe_csum.finalize().to_le_bytes();
                            unsafe {
                                SetFilePointer(h_file, off as i32, null_mut(), FILE_BEGIN);
                            }
                            let _ = my_write_file(h_file, &final_csum);
                        }
                    }
                    ok = true;
                }
            }
        }
        unsafe {
            CloseHandle(h_file);
        }
    }

    if ok {
        update_status_text(state, LANG_CREATEDUNINST, Some(&out_path));
        0
    } else {
        let w = to_wide(&out_path);
        unsafe {
            DeleteFileW(w.as_ptr());
        }
        update_status_text(state, LANG_ERRORCREATING, Some(&out_path));
        1
    }
}

/// Applies NSIS `unicons_offsets` patch stream (`[dwSize: u32, dwOffset: u32, bytes...]* [0u32]`)
/// onto `filebuf` (stub PE bytes `0..g_filehdrsize`), using checked arithmetic against overflow.
pub fn apply_uninstaller_icon_patches(filebuf: &mut [u8], unicon_data: &[u8]) {
    let mut pos = 0usize;
    while pos + 4 <= unicon_data.len() {
        let size = u32::from_le_bytes([
            unicon_data[pos],
            unicon_data[pos + 1],
            unicon_data[pos + 2],
            unicon_data[pos + 3],
        ]) as usize;
        if size == 0 {
            break;
        }
        let Some(hdr_end) = pos.checked_add(8) else {
            break;
        };
        if hdr_end > unicon_data.len() {
            break;
        }
        let offset = u32::from_le_bytes([
            unicon_data[pos + 4],
            unicon_data[pos + 5],
            unicon_data[pos + 6],
            unicon_data[pos + 7],
        ]) as usize;
        pos = hdr_end;
        let Some(src_end) = pos.checked_add(size) else {
            break;
        };
        if src_end > unicon_data.len() {
            break;
        }
        if let Some(dst_end) = offset.checked_add(size) {
            if dst_end <= filebuf.len() {
                filebuf[offset..dst_end].copy_from_slice(&unicon_data[pos..src_end]);
            }
        }
        pos = src_end;
    }
}
