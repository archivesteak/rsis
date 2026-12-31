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
// Win32 UI Parity Host Ops
// ============================================================================

#[inline(never)]
pub(super) fn host_find_window(args: &[Value]) -> VmRes {
    let class_w = arg_opt_nonempty_str(args, 0).map(|s| to_wide(&s));
    let title_w = arg_opt_nonempty_str(args, 1).map(|s| to_wide(&s));
    let parent = arg_i64(args, 2) as isize as HWND;
    let after = arg_i64(args, 3) as isize as HWND;
    let h = unsafe {
        FindWindowExW(
            parent,
            after,
            class_w.as_ref().map_or(null(), |v| v.as_ptr()),
            title_w.as_ref().map_or(null(), |v| v.as_ptr()),
        )
    };
    Ok(Value::Int(h as isize as i64))
}

/// Returns `true` iff `index` is safe for `SystemIntrinsicOp::User32SetWindowLong`
/// (forbids `GWLP_WNDPROC`, `DWLP_DLGPROC`, `GWLP_USERDATA`, `GWLP_HINSTANCE`, `GWLP_HWNDPARENT`).
pub(crate) fn is_allowed_set_window_long_index(index: i32) -> bool {
    matches!(index, -16 | -20 | -12) // GWL_STYLE, GWL_EXSTYLE, GWL_ID
}

/// Reads the Win32 window class name of `hwnd` (empty string on failure).
pub(crate) fn get_hwnd_class_name(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return String::new();
    }
    let mut buf = [0u16; 128];
    let n = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if n <= 0 {
        String::new()
    } else {
        from_wide(&buf[..(n as usize).min(buf.len())])
    }
}

/// Validates a `SendMessageW` call against raw pointer writes, message-number aliasing across
/// control classes (`STUB-002`), and unsafe cross-process calls.
pub(crate) fn is_safe_send_message_for_class(
    msg: u32,
    class_name: Option<&str>,
    wp_is_str: bool,
    wp_raw: usize,
    lp_is_str: bool,
    lp_raw: usize,
    same_process: bool,
) -> bool {
    // Allow WM_CLOSE with zero args on external windows (common installer pre-close pattern).
    if msg == 0x0010 {
        return !wp_is_str && wp_raw == 0 && !lp_is_str && lp_raw == 0;
    }
    // Allow WM_SETTINGCHANGE broadcast strictly with scalar wParam=0 and STR:/null lParam.
    if msg == 0x001A {
        return !wp_is_str && wp_raw == 0 && (lp_is_str || lp_raw == 0);
    }
    if !same_process {
        return false;
    }

    let class_is = |allowed: &[&str]| -> bool {
        match class_name {
            None => true,
            Some(c) => allowed.iter().any(|&a| c.eq_ignore_ascii_case(a)),
        }
    };

    match msg {
        // Universal same-process messages (safe across standard windows/dialogs).
        0x000C /* WM_SETTEXT */ => !wp_is_str && (lp_is_str || lp_raw == 0),
        0x0000 /* WM_NULL */
        | 0x000E /* WM_GETTEXTLENGTH */
        | 0x000B /* WM_SETREDRAW */
        | 0x0030 /* WM_SETFONT */
        | 0x000A /* WM_ENABLE */
        | 0x0007 /* WM_SETFOCUS */
        | 0x0008 /* WM_KILLFOCUS */
        | 0x0111 /* WM_COMMAND */
        | 0x0112 /* WM_SYSCOMMAND */ => !wp_is_str && !lp_is_str,

        // Dialog-only messages (prevents WM_USER/0x0400 aliasing on non-dialog controls).
        0x0028 /* WM_NEXTDLGCTL */
        | 0x0400 /* DM_GETDEFID */
        | 0x0401 /* DM_SETDEFID */ => class_is(&["#32770"]) && !wp_is_str && !lp_is_str,

        // Button-only messages.
        0x00F0 /* BM_GETCHECK */
        | 0x00F1 /* BM_SETCHECK */
        | 0x00F2 /* BM_GETSTATE */
        | 0x00F3 /* BM_SETSTATE */
        | 0x00F5 /* BM_CLICK */
        | 0x00F6 /* BM_GETIMAGE */
        | 0x00F7 /* BM_SETIMAGE */ => class_is(&["Button"]) && !wp_is_str && !lp_is_str,

        // Static-only messages.
        0x0172 /* STM_SETIMAGE */
        | 0x0173 /* STM_GETIMAGE */ => class_is(&["Static"]) && !wp_is_str && !lp_is_str,

        // Edit / RichEdit messages.
        0x00C2 /* EM_REPLACESEL */ => {
            class_is(&["Edit", "RichEdit20W", "RICHEDIT50W", "RichEdit20A"])
                && !wp_is_str
                && (lp_is_str || lp_raw == 0)
        }
        0x00B1 /* EM_SETSEL */
        | 0x00B8 /* EM_GETMODIFY */
        | 0x00B9 /* EM_SETMODIFY */
        | 0x00BA /* EM_GETLINECOUNT */
        | 0x00BB /* EM_LINEINDEX */
        | 0x00C1 /* EM_LINELENGTH */
        | 0x00C5 /* EM_LIMITTEXT */
        | 0x00CC /* EM_SETPASSWORDCHAR */
        | 0x00CF /* EM_SETREADONLY */ => {
            class_is(&["Edit", "RichEdit20W", "RICHEDIT50W", "RichEdit20A"])
                && !wp_is_str
                && !lp_is_str
        }

        // ComboBox messages.
        0x0143 /* CB_ADDSTRING */
        | 0x014A /* CB_INSERTSTRING */
        | 0x014C /* CB_FINDSTRING */
        | 0x0158 /* CB_FINDSTRINGEXACT */ => {
            class_is(&["ComboBox"]) && !wp_is_str && (lp_is_str || lp_raw == 0)
        }
        0x0144 /* CB_DELETESTRING */
        | 0x0146 /* CB_GETCOUNT */
        | 0x0147 /* CB_GETCURSEL */
        | 0x014B /* CB_RESETCONTENT */
        | 0x014E /* CB_SETCURSEL */ => class_is(&["ComboBox"]) && !wp_is_str && !lp_is_str,

        // ListBox messages.
        0x0180 /* LB_ADDSTRING */
        | 0x0181 /* LB_INSERTSTRING */
        | 0x018F /* LB_FINDSTRING */
        | 0x01A2 /* LB_FINDSTRINGEXACT */ => {
            class_is(&["ListBox"]) && !wp_is_str && (lp_is_str || lp_raw == 0)
        }
        0x0182 /* LB_DELETESTRING */
        | 0x0184 /* LB_RESETCONTENT */
        | 0x0186 /* LB_SETCURSEL */
        | 0x0188 /* LB_GETCURSEL */
        | 0x018B /* LB_GETCOUNT */ => class_is(&["ListBox"]) && !wp_is_str && !lp_is_str,

        // ProgressBar-only WM_USER+ messages (never alias onto RichEdit/ListView/Custom classes).
        0x0402 /* PBM_SETPOS */
        | 0x0403 /* PBM_DELTAPOS */
        | 0x0404 /* PBM_SETSTEP */
        | 0x0405 /* PBM_STEPIT */
        | 0x0406 /* PBM_SETRANGE32 */
        | 0x0408 /* PBM_GETPOS */
        | 0x040A /* PBM_SETMARQUEE */ => {
            class_is(&["msctls_progress32"]) && !wp_is_str && !lp_is_str
        }

        // ListView messages.
        0x1004 /* LVM_GETITEMCOUNT */
        | 0x100C /* LVM_GETNEXTITEM */
        | 0x1032 /* LVM_GETSELECTEDCOUNT */ => {
            class_is(&["SysListView32"]) && !wp_is_str && !lp_is_str
        }

        // TreeView messages.
        0x1105 /* TVM_GETCOUNT */ => class_is(&["SysTreeView32"]) && !wp_is_str && !lp_is_str,

        // TabControl messages.
        0x130B /* TCM_GETCURSEL */
        | 0x130C /* TCM_SETCURSEL */ => {
            class_is(&["SysTabControl32"]) && !wp_is_str && !lp_is_str
        }

        _ => false,
    }
}

/// Validates GDI/image handle arguments carried by `WM_SETFONT`, `BM_SETIMAGE`, and `STM_SETIMAGE`
/// against tracked script/dialog resources (`STUB-002`).
pub(crate) fn validate_send_message_handles(
    state: &StubState,
    _hwnd: HWND,
    msg: u32,
    wp_raw: usize,
    lp_raw: usize,
) -> bool {
    match msg {
        0x0030 /* WM_SETFONT */ => {
            if wp_raw == 0 {
                return true;
            }
            let hfont = wp_raw as HFONT;
            if state.is_tracked_font(hfont) {
                return true;
            }
            let parent = state.hwnd_parent();
            if !parent.is_null() && state.is_gui_thread() {
                let dlg_font = unsafe { SendMessageW(parent, WM_GETFONT, 0, 0) } as usize;
                if dlg_font != 0 && dlg_font == wp_raw {
                    return true;
                }
            }
            false
        }
        0x00F7 /* BM_SETIMAGE */ | 0x0172 /* STM_SETIMAGE */ => {
            lp_raw == 0 || state.is_tracked_image(wp_raw as u32, lp_raw as *mut c_void)
        }
        _ => true,
    }
}

/// Validates a `SendMessageW` call against raw pointer writes and unsafe cross-process calls
/// (class-agnostic compatibility wrapper for unit tests).
#[cfg(test)]
pub(crate) fn is_safe_send_message(
    msg: u32,
    wp_is_str: bool,
    wp_raw: usize,
    lp_is_str: bool,
    lp_raw: usize,
    same_process: bool,
) -> bool {
    is_safe_send_message_for_class(msg, None, wp_is_str, wp_raw, lp_is_str, lp_raw, same_process)
}

/// Validates allowlisted `SystemParametersInfoW` actions and exact output buffer sizes (`STUB-010`).
pub(crate) fn validate_spi_buffer(ui_action: u32, ui_param: u32, buf_len: usize) -> bool {
    // HIGHCONTRASTW: UINT cbSize (4) + DWORD dwFlags (4) + LPWSTR lpszDefaultScheme (ptr)
    const MIN_HIGHCONTRASTW_BYTES: usize = 8 + size_of::<usize>();
    // NONCLIENTMETRICSW (pre-Vista minimum without iPaddedBorderWidth): 500 bytes
    const MIN_NONCLIENTMETRICSW_BYTES: usize = 500;
    // ICONMETRICSW: 4*i32 (16) + LOGFONTW (92) = 108 bytes
    const MIN_ICONMETRICSW_BYTES: usize = 108;

    match ui_action {
        0x0030 /* SPI_GETWORKAREA */ => buf_len >= size_of::<RECT>(),
        0x0073 /* SPI_GETDESKWALLPAPER */ => {
            ui_param >= 1 && (ui_param as usize).checked_mul(2).is_some_and(|need| buf_len >= need)
        }
        0x0003 /* SPI_GETMOUSE */ => buf_len >= 12,
        0x0042 /* SPI_GETHIGHCONTRAST */ => {
            (ui_param as usize) >= MIN_HIGHCONTRASTW_BYTES && buf_len >= ui_param as usize
        }
        0x0029 /* SPI_GETNONCLIENTMETRICS */ => {
            (ui_param as usize) >= MIN_NONCLIENTMETRICSW_BYTES && buf_len >= ui_param as usize
        }
        0x002D /* SPI_GETICONMETRICS */ => {
            (ui_param as usize) >= MIN_ICONMETRICSW_BYTES && buf_len >= ui_param as usize
        }
        0x0001 /* SPI_GETBEEP */
        | 0x0005 /* SPI_GETBORDER */
        | 0x000A /* SPI_GETKEYBOARDSPEED */
        | 0x000E /* SPI_GETSCREENSAVETIMEOUT */
        | 0x0010 /* SPI_GETSCREENSAVEACTIVE */
        | 0x0016 /* SPI_GETKEYBOARDDELAY */
        | 0x0019 /* SPI_GETICONTITLEWRAP */
        | 0x001B /* SPI_GETMENUDROPALIGNMENT */
        | 0x0026 /* SPI_GETDRAGFULLWINDOWS */
        | 0x004A /* SPI_GETFONTSMOOTHING */
        | 0x0068 /* SPI_GETWHEELSCROLLLINES */
        | 0x100A /* SPI_GETKEYBOARDCUES */
        | 0x1022 /* SPI_GETFLATMENU */
        | 0x1024 /* SPI_GETDROPSHADOW */
        | 0x1042 /* SPI_GETCLIENTAREAANIMATION */
        | 0x200A /* SPI_GETFONTSMOOTHINGTYPE */
        | 0x200E /* SPI_GETFOCUSBORDERWIDTH */
        | 0x2010 /* SPI_GETFOCUSBORDERHEIGHT */ => buf_len >= size_of::<u32>(),
        _ => false,
    }
}

pub(crate) fn is_same_process_hwnd(hwnd: HWND) -> bool {
    if hwnd.is_null() {
        return false;
    }
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
        pid != 0 && pid == GetCurrentProcessId()
    }
}

#[inline(never)]
pub(super) fn host_send_message(state: &StubState, args: &[Value]) -> VmRes {
    let hwnd = arg_i64(args, 0) as isize as HWND;
    let msg = arg_i64(args, 1) as u32;
    let mut wp_buf: Option<Vec<u16>> = None;
    let mut lp_buf: Option<Vec<u16>> = None;

    // Canonical 7-arg ABI: `(hwnd, msg, wp_is_str, wp, lp_is_str, lp, timeout)`
    let wp_str_flag = arg_bool(args, 2);
    let (wp_is_str, wp_raw, wp) = if wp_str_flag {
        let w = to_wide(&arg_str(args, 3));
        let p = w.as_ptr() as WPARAM;
        wp_buf = Some(w);
        (true, 0usize, p)
    } else {
        let raw = arg_i64(args, 3) as isize as usize;
        (false, raw, raw as WPARAM)
    };
    let lp_str_flag = arg_bool(args, 4);
    let (lp_is_str, lp_raw, lp) = if lp_str_flag {
        let w = to_wide(&arg_str(args, 5));
        let p = w.as_ptr() as LPARAM;
        lp_buf = Some(w);
        (true, 0usize, p)
    } else {
        let raw = arg_i64(args, 5) as isize as usize;
        (false, raw, raw as LPARAM)
    };
    let raw_timeout = arg_i64(args, 6);

    let same_proc = is_same_process_hwnd(hwnd);
    let is_broadcast_setting = msg == 0x001A && hwnd == (0xFFFFusize as HWND);
    let cls_opt = same_proc.then(|| get_hwnd_class_name(hwnd));
    if !is_safe_send_message_for_class(
        msg,
        cls_opt.as_deref(),
        wp_is_str,
        wp_raw,
        lp_is_str,
        lp_raw,
        same_proc,
    ) || (msg == 0x001A && !same_proc && !is_broadcast_setting)
        || (same_proc && !validate_send_message_handles(state, hwnd, msg, wp_raw, lp_raw))
    {
        return Err("disallowed SendMessage operation");
    }
    let timeout = if raw_timeout > 0 {
        raw_timeout.clamp(0, u32::MAX as i64) as u32
    } else if !state.is_gui_thread() {
        // Prevent worker-thread SendMessageW deadlocks during shutdown (STUB-016).
        5000
    } else {
        0
    };

    let res = if timeout > 0 {
        let mut out: usize = 0;
        let ok = unsafe {
            SendMessageTimeoutW(hwnd, msg, wp, lp, SMTO_ABORTIFHUNG, timeout, &mut out)
        };
        if ok == 0 {
            return Err("SendMessageTimeoutW timed out");
        }
        out as isize
    } else {
        unsafe { SendMessageW(hwnd, msg, wp, lp) }
    };
    let _ = (&wp_buf, &lp_buf);
    Ok(Value::Int(res as i64))
}

#[inline(never)]
pub(super) fn host_set_branding_text(state: &StubState, args: &[Value]) -> VmRes {
    let text = arg_str(args, 0);
    let parent = state.hwnd_parent();
    if !parent.is_null() {
        let w = to_wide(&text);
        let mut strip = String::with_capacity(text.len() + 1);
        strip.push_str(&text);
        strip.push(' ');
        let sw = to_wide(&strip);
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::SetDlgItemTextW(
                parent,
                IDC_VERSTR,
                w.as_ptr(),
            );
            windows_sys::Win32::UI::WindowsAndMessaging::SetDlgItemTextW(
                parent,
                crate::resource_ids::IDC_MUI_BRANDING_BG,
                sw.as_ptr(),
            );
        }
    }
    Ok(Value::Null)
}

#[inline(never)]
pub(super) fn host_set_ctl_colors(state: &StubState, args: &[Value]) -> VmRes {
    let hwnd = arg_i64(args, 0) as isize as HWND;
    if hwnd.is_null()
        || !state.is_gui_thread()
        || !unsafe { crate::ui::is_safe_ctl_color_hwnd(hwnd) }
    {
        return Ok(Value::Null);
    }
    // Canonical 2-arg ABI: `(hwnd, manifest_ctl_color_idx)`
    let idx = arg_i64(args, 1);
    if idx >= 0 {
        state.set_hwnd_manifest_ctl_color(hwnd, idx as usize);
    } else {
        state.free_hwnd_ctl_color(hwnd);
    }
    unsafe {
        InvalidateRect(hwnd, null(), 1);
    }
    Ok(Value::Null)
}

#[inline(never)]
pub(super) fn host_load_and_set_image(state: &StubState, args: &[Value]) -> VmRes {
    // Canonical 9-arg ABI:
    // `(is_hwnd, ctrl_or_id, img_type, lr_flags, is_str_id, image_id, exe_resource, fit_w, fit_h)`
    let is_hwnd = arg_bool(args, 0);
    let hwnd = if is_hwnd {
        arg_i64(args, 1) as isize as HWND
    } else {
        let dlg_id = arg_i64(args, 1) as i32;
        let cur = state.hwnd_cur();
        let mut h = if !cur.is_null() {
            unsafe { GetDlgItem(cur, dlg_id) }
        } else {
            null_mut()
        };
        if h.is_null() {
            let parent = state.hwnd_parent();
            if !parent.is_null() {
                h = unsafe { GetDlgItem(parent, dlg_id) };
            }
        }
        h
    };
    let img_type = (arg_i64(args, 2) as u32) & LASIM_IMAGE;
    let mut lr = (arg_i64(args, 3) as u32) & LASIM_LR;
    let is_str_id = arg_bool(args, 4);
    let img_src = arg_str(args, 5);
    let img_res_id = arg_i64(args, 5) as u16;
    let exe_resource = arg_bool(args, 6);
    let fit_w = arg_bool(args, 7);
    let fit_h = arg_bool(args, 8);
    let mut cx = 0i32;
    let mut cy = 0i32;

    if !hwnd.is_null() && !is_same_process_hwnd(hwnd) {
        return Err("LoadAndSetImage target HWND must belong to current process");
    }

    if !hwnd.is_null() && (fit_w || fit_h) {
        let mut r: RECT = unsafe { zeroed() };
        unsafe {
            GetClientRect(hwnd, &mut r);
        }
        if fit_w {
            cx = r.right - r.left;
        }
        if fit_h {
            cy = r.bottom - r.top;
        }
    }

    let hinst: HMODULE = if exe_resource {
        state.hinstance
    } else {
        lr |= LR_LOADFROMFILE;
        null_mut()
    };

    let name_w = to_wide(&img_src);
    let name_ptr = if exe_resource && !is_str_id {
        img_res_id as usize as *const u16
    } else {
        name_w.as_ptr()
    };

    let h_img = unsafe { LoadImageW(hinst, name_ptr, img_type, cx, cy, lr) };
    if h_img.is_null() {
        return Err("LoadImageW failed");
    }

    let is_shared = (lr & LR_SHARED) != 0;
    let send_set_image = |target: HWND, msg: u32| -> isize {
        if state.is_gui_thread() {
            unsafe { SendMessageW(target, msg, img_type as usize, h_img as LPARAM) }
        } else {
            let mut out = 0usize;
            let ok = unsafe {
                SendMessageTimeoutW(
                    target,
                    msg,
                    img_type as usize,
                    h_img as LPARAM,
                    SMTO_ABORTIFHUNG,
                    5000,
                    &mut out,
                )
            };
            if ok != 0 {
                out as isize
            } else {
                0
            }
        }
    };

    let prev_raw: isize = if !hwnd.is_null() {
        let prev = send_set_image(hwnd, STM_SETIMAGE);
        if prev == 0 && (img_type == IMAGE_BITMAP || img_type == IMAGE_ICON) {
            send_set_image(hwnd, BM_SETIMAGE)
        } else {
            prev
        }
    } else {
        0
    };

    // Track non-LR_SHARED image handles across all three types (bitmap/icon/cursor) and never
    // track or free LR_SHARED handles (STUB-027).
    if !is_shared {
        let mut vm = state.lock_vm();
        match img_type {
            IMAGE_BITMAP => {
                vm.resources.created_bitmaps.push(h_img as HBITMAP);
                let old_h = prev_raw as HBITMAP;
                if !old_h.is_null() && old_h != (h_img as HBITMAP) {
                    if let Some(pos) = vm
                        .resources
                        .created_bitmaps
                        .iter()
                        .position(|&b| b == old_h)
                    {
                        vm.resources.created_bitmaps.swap_remove(pos);
                        unsafe {
                            DeleteObject(old_h as _);
                        }
                    }
                }
            }
            IMAGE_ICON => {
                vm.resources.created_icons.push(h_img as HICON);
                let old_h = prev_raw as HICON;
                if !old_h.is_null() && old_h != (h_img as HICON) {
                    if let Some(pos) = vm
                        .resources
                        .created_icons
                        .iter()
                        .position(|&ico| ico == old_h)
                    {
                        vm.resources.created_icons.swap_remove(pos);
                        unsafe {
                            DestroyIcon(old_h);
                        }
                    }
                }
            }
            IMAGE_CURSOR => {
                vm.resources.created_cursors.push(h_img as HCURSOR);
                let old_h = prev_raw as HCURSOR;
                if !old_h.is_null() && old_h != (h_img as HCURSOR) {
                    if let Some(pos) = vm
                        .resources
                        .created_cursors
                        .iter()
                        .position(|&cur| cur == old_h)
                    {
                        vm.resources.created_cursors.swap_remove(pos);
                        unsafe {
                            DestroyCursor(old_h);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(Value::Int(h_img as isize as i64))
}

#[inline(never)]
pub(super) fn host_create_font(state: &StubState, args: &[Value]) -> VmRes {
    let face = arg_str(args, 0);
    let height = arg_i64(args, 1) as i32;
    let weight = arg_i64(args, 2) as i32;
    // Canonical 6-arg ABI: `(face, height, weight, italic, underline, strike_out)`
    let italic = u32::from(arg_bool(args, 3));
    let underline = u32::from(arg_bool(args, 4));
    let strikeout = u32::from(arg_bool(args, 5));
    let face_w = to_wide(&face);
    let hfont: HFONT = unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            italic,
            underline,
            strikeout,
            1, // DEFAULT_CHARSET
            0,
            0,
            0,
            0,
            face_w.as_ptr(),
        )
    };
    if !hfont.is_null() {
        state.lock_vm().resources.created_fonts.push(hfont);
    }
    Ok(Value::Int(hfont as isize as i64))
}

#[inline(never)]
pub(super) fn host_section_prop(state: &StubState, args: &[Value]) -> VmRes {
    let action_raw = arg_i64(args, 0);
    let Some(action) = u8::try_from(action_raw)
        .ok()
        .and_then(SectionPropAction::from_u8)
    else {
        return Err("unknown SectionProp action");
    };
    let idx = arg_i64(args, 1);
    if idx < 0 {
        return Err("invalid section index");
    }
    let idx = idx as usize;
    let mut ui = state.lock_ui();
    if idx >= ui.sections.len() {
        return Err("section index out of range");
    }
    match action {
        SectionPropAction::GetFlags => Ok(Value::Int(ui.sections[idx].meta.flags as i64)),
        SectionPropAction::SetFlags => {
            ui.sections[idx].meta.flags = arg_i64(args, 2) as u32;
            crate::components::section_flags_changed(&mut ui.sections, idx);
            crate::components::refresh_section_groups(&mut ui.sections);
            Ok(Value::Null)
        }
        SectionPropAction::GetText => Ok(Value::Str(ui.sections[idx].name.clone())),
        SectionPropAction::SetText => {
            ui.sections[idx].name = arg_str(args, 2);
            ui.sections[idx].meta.flags |= SF_NAMECHG;
            Ok(Value::Null)
        }
        SectionPropAction::GetInstTypes => {
            Ok(Value::Int(ui.sections[idx].meta.inst_types_mask as i64))
        }
        SectionPropAction::SetInstTypes => {
            ui.sections[idx].meta.inst_types_mask = arg_i64(args, 2) as u32;
            Ok(Value::Null)
        }
        SectionPropAction::GetSize => Ok(Value::Int(ui.sections[idx].meta.size_kb)),
        SectionPropAction::SetSize => {
            ui.sections[idx].meta.size_kb = arg_i64(args, 2);
            Ok(Value::Null)
        }
        SectionPropAction::AddSize => {
            ui.sections[idx].meta.size_kb =
                ui.sections[idx].meta.size_kb.saturating_add(arg_i64(args, 2));
            Ok(Value::Null)
        }
    }
}

#[inline(never)]
pub(super) fn host_inst_type_prop(state: &StubState, args: &[Value]) -> VmRes {
    let action_raw = arg_i64(args, 0);
    let Some(action) = u8::try_from(action_raw)
        .ok()
        .and_then(InstTypePropAction::from_u8)
    else {
        return Err("unknown InstTypeProp action");
    };
    let mut ui = state.lock_ui();
    match action {
        InstTypePropAction::GetCurrent => {
            let cur = crate::components::get_inst_type(&ui.inst_types, &ui.sections, None);
            Ok(Value::Int(cur as i64))
        }
        InstTypePropAction::SetCurrent => {
            let it = arg_i64(args, 1).max(0) as usize;
            crate::components::set_inst_type(&mut ui.sections, it);
            crate::components::refresh_section_groups(&mut ui.sections);
            drop(ui);
            state.with_exec_flags(|ef| ef.cur_insttype = it as i32);
            Ok(Value::Null)
        }
        InstTypePropAction::GetText => {
            let idx = arg_i64(args, 1).max(0) as usize;
            Ok(Value::Str(
                ui.inst_types.get(idx).cloned().unwrap_or_default(),
            ))
        }
        InstTypePropAction::SetText => {
            let idx = arg_i64(args, 1).max(0) as usize;
            let text = arg_str(args, 2);
            if idx < rsis_core::common::NSIS_MAX_INST_TYPES {
                if idx >= ui.inst_types.len() {
                    ui.inst_types.resize(idx + 1, String::new());
                }
                ui.inst_types[idx] = text;
            }
            Ok(Value::Null)
        }
    }
}

