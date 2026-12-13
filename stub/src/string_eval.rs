//! Exact port of `GetNSISString` / `GetNSISStringTT` from `ref/nsis/Source/exehead/util.c`.
//!
//! Expands:
//! - `NS_LANG_CODE (0x01)`: recursive language string table lookup
//! - `NS_SHELL_CODE (0x02)`: special folders (`$DESKTOP`, `$SMPROGRAMS`, `$PROGRAMFILES`,
//!   `$PROGRAMFILES64`, `$APPDATA`, `$LOCALAPPDATA`, `$WINDIR`, `$SYSDIR`, `$STARTMENU`,
//!   `$DOCUMENTS`, `$QUICKLAUNCH`, etc.) via registry, `GetSystemDirectoryW`, `GetWindowsDirectoryW`,
//!   and `SHGetFolderPathW` / `SHGetSpecialFolderLocation`
//! - `NS_VAR_CODE (0x03)`: built-in and user variables (`$0..$9`, `$R0..$R9`, `$INSTDIR`,
//!   `$OUTDIR`, `$CMDLINE`, `$EXEDIR`, `$EXEFILE`, `$EXEPATH`, `$PLUGINSDIR`, `$TEMP`,
//!   `$HWNDPARENT`, `$LANGUAGE`, user `Var`s)
//! - `NS_SKIP_CODE (0x04)`: escaped literal character

use rsis::format::{
    decode_short, decode_short_u16, INST_EXEDIR, INST_EXEPATH, INST_HWNDPARENT, INST_INSTDIR,
    INST_LANG, INST_OUTDIR, INST_PLUGINSDIR, INST_TEMP, NSIS_MAX_STRLEN, NS_LANG_CODE,
    NS_SHELL_CODE, NS_SKIP_CODE, NS_VAR_CODE,
};
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows_sys::Win32::UI::Shell::{CSIDL_APPDATA, CSIDL_FLAG_CREATE, CSIDL_SYSTEM, CSIDL_WINDOWS};

use crate::state::StubState;
use crate::tchar::{
    acp_bytes_to_str, from_wide, iptrtostr, validate_filename_str, IS_UNICODE,
};
use crate::win32_util::{my_reg_get_str, resolve_shell_folder};

const SYS_REG_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion";
const QUICK_LAUNCH_SUFFIX: &str = r"\Microsoft\Internet Explorer\Quick Launch";

/// Maximum recursion depth for nested `NS_LANG_CODE` / registry fallback expansions.
const MAX_RECURSION: usize = 16;

/// Evaluates an NSIS string table entry (positive raw offset or negative language string index)
/// matching `GetNSISString` / `GetNSISStringTT` in `util.c`.
pub fn get_nsis_string(state: &StubState, strtab: i32) -> String {
    let mut out = String::new();
    expand_into(state, strtab, &mut out, 0);
    // Truncate to NSIS_MAX_STRLEN - 1 characters
    if out.chars().count() >= NSIS_MAX_STRLEN {
        out = out.chars().take(NSIS_MAX_STRLEN - 1).collect();
    }
    out
}

/// Evaluates an NSIS string and applies `validate_filename` (`GetStringFromParm` with negative id).
pub fn get_nsis_filename(state: &StubState, strtab: i32) -> String {
    validate_filename_str(&get_nsis_string(state, strtab))
}

fn expand_into(state: &StubState, strtab: i32, out: &mut String, depth: usize) {
    if depth >= MAX_RECURSION {
        return;
    }
    let resolved = state.resolve_strtab(strtab);
    if IS_UNICODE {
        expand_unicode(state, resolved, out, depth);
    } else {
        expand_ansi(state, resolved, out, depth);
    }
}

fn expand_unicode(state: &StubState, offset_units: usize, out: &mut String, depth: usize) {
    let raw = &state.strings_raw;
    let mut byte_pos = offset_units.saturating_mul(2);
    let mut lit_units: Vec<u16> = Vec::new();

    let flush_lit = |buf: &mut Vec<u16>, dst: &mut String| {
        if !buf.is_empty() {
            dst.push_str(&String::from_utf16_lossy(buf));
            buf.clear();
        }
    };

    while byte_pos + 1 < raw.len() && out.chars().count() + lit_units.len() < NSIS_MAX_STRLEN {
        let cu = u16::from_le_bytes([raw[byte_pos], raw[byte_pos + 1]]);
        byte_pos += 2;
        if cu == 0 {
            break;
        }
        if cu < NS_SKIP_CODE as u16 {
            flush_lit(&mut lit_units, out);
            if byte_pos + 1 >= raw.len() {
                break;
            }
            let word = u16::from_le_bytes([raw[byte_pos], raw[byte_pos + 1]]);
            byte_pos += 2;

            if cu == NS_SHELL_CODE as u16 {
                let [cu_code, au_code] = word.to_le_bytes();
                let resolved = eval_shell_code(state, cu_code, au_code, depth);
                out.push_str(&resolved);
            } else if cu == NS_VAR_CODE as u16 {
                let var_idx = decode_short_u16(word);
                let val = eval_var_code(state, var_idx);
                out.push_str(&val);
            } else if cu == NS_LANG_CODE as u16 {
                let lang_idx = decode_short_u16(word) as i32;
                expand_into(state, -lang_idx - 1, out, depth + 1);
            }
        } else if cu == NS_SKIP_CODE as u16 {
            if byte_pos + 1 >= raw.len() {
                break;
            }
            let next = u16::from_le_bytes([raw[byte_pos], raw[byte_pos + 1]]);
            byte_pos += 2;
            if next == 0 {
                break;
            }
            lit_units.push(next);
        } else {
            lit_units.push(cu);
        }
    }
    flush_lit(&mut lit_units, out);
}

fn expand_ansi(state: &StubState, offset_bytes: usize, out: &mut String, depth: usize) {
    let raw = &state.strings_raw;
    let mut pos = offset_bytes;
    let mut lit_bytes: Vec<u8> = Vec::new();

    let flush_lit = |buf: &mut Vec<u8>, dst: &mut String| {
        if !buf.is_empty() {
            dst.push_str(&acp_bytes_to_str(buf));
            buf.clear();
        }
    };

    while pos < raw.len() && out.chars().count() + lit_bytes.len() < NSIS_MAX_STRLEN {
        let b = raw[pos];
        pos += 1;
        if b == 0 {
            break;
        }
        if b < NS_SKIP_CODE {
            flush_lit(&mut lit_bytes, out);
            if pos + 1 >= raw.len() {
                break;
            }
            let lo = raw[pos];
            let hi = raw[pos + 1];
            pos += 2;

            if b == NS_SHELL_CODE {
                let resolved = eval_shell_code(state, lo, hi, depth);
                out.push_str(&resolved);
            } else if b == NS_VAR_CODE {
                let var_idx = decode_short(lo, hi);
                let val = eval_var_code(state, var_idx);
                out.push_str(&val);
            } else if b == NS_LANG_CODE {
                let lang_idx = decode_short(lo, hi) as i32;
                expand_into(state, -lang_idx - 1, out, depth + 1);
            }
        } else if b == NS_SKIP_CODE {
            if pos >= raw.len() || raw[pos] == 0 {
                break;
            }
            lit_bytes.push(raw[pos]);
            pos += 1;
        } else {
            lit_bytes.push(b);
        }
    }
    flush_lit(&mut lit_bytes, out);
}

/// Evaluates `NS_VAR_CODE` matching `util.c` lines 939-951.
pub fn eval_var_code(state: &StubState, var_idx: u16) -> String {
    let mut val = if var_idx == INST_HWNDPARENT {
        iptrtostr(state.hwnd_parent as isize)
    } else {
        state.get_var(var_idx as usize)
    };

    // Matches `if ((unsigned int)(nData - 21) < 7)` in util.c:
    // validates $INSTDIR(21), $OUTDIR(22), $EXEDIR(23), $LANGUAGE(24),
    // $TEMP(25), $PLUGINSDIR(26), $EXEPATH(27).
    if matches!(
        var_idx,
        INST_INSTDIR
            | INST_OUTDIR
            | INST_EXEDIR
            | INST_LANG
            | INST_TEMP
            | INST_PLUGINSDIR
            | INST_EXEPATH
    ) {
        val = validate_filename_str(&val);
    }
    val
}

/// Evaluates `NS_SHELL_CODE` (`[cu_code, au_code]`) matching `util.c` lines 846-938.
pub fn eval_shell_code(state: &StubState, cu_code: u8, au_code: u8, depth: usize) -> String {
    let fldrs: [u32; 4] = [
        (cu_code as u32) | CSIDL_FLAG_CREATE,
        cu_code as u32,
        (au_code as u32) | CSIDL_FLAG_CREATE,
        au_code as u32,
    ];

    let mut result = String::new();
    let mut attempts: usize = if state.exec_flags().all_user_var != 0 {
        4
    } else {
        2
    };

    if (cu_code & 0x80) != 0 {
        // Registry lookup for $PROGRAMFILES / $PROGRAMFILES32 / $PROGRAMFILES64 / $COMMONFILES*
        let val_name = state.get_nsis_string_np((cu_code & 0x3F) as usize);
        let alt_view = (cu_code & 0x40) != 0;
        result = my_reg_get_str(
            state.os_info(),
            state.exec_flags().alter_reg_view,
            HKEY_LOCAL_MACHINE,
            SYS_REG_KEY,
            &val_name,
            alt_view,
        );
        if result.is_empty() {
            expand_into(state, au_code as i32, &mut result, depth + 1);
        }
        attempts = 0;
    } else if (cu_code as u32) == CSIDL_SYSTEM {
        let mut buf = [0u16; NSIS_MAX_STRLEN];
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 {
            result = from_wide(&buf[..len.min(buf.len() as u32) as usize]);
        }
        attempts = 0;
    } else if (cu_code as u32) == CSIDL_WINDOWS {
        let mut buf = [0u16; NSIS_MAX_STRLEN];
        let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 {
            result = from_wide(&buf[..len.min(buf.len() as u32) as usize]);
        }
        attempts = 0;
    }

    while attempts > 0 {
        attempts -= 1;
        let id_and_flags = (fldrs[attempts] & !0x40) as i32;
        if let Some(path) = resolve_shell_folder(state.hwnd_parent, id_and_flags) {
            result = path;
            break;
        }
    }

    if !result.is_empty() && (au_code as u32) == CSIDL_APPDATA {
        result.push_str(QUICK_LAUNCH_SUFFIX);
    }

    validate_filename_str(&result)
}
