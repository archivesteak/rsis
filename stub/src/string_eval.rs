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
//!
//! Runs in O(N) time by accumulating native `TChar` units (`u16` in Unicode builds, `CP_ACP`
//! `u8` bytes in ANSI builds) capped at `NSIS_MAX_STRLEN - 1` units.

#[cfg(all(feature = "ansi", not(feature = "unicode")))]
use rsis::format::decode_short;
#[cfg(any(feature = "unicode", not(feature = "ansi")))]
use rsis::format::decode_short_u16;
use rsis::format::{
    INST_EXEDIR, INST_EXEPATH, INST_HWNDPARENT, INST_INSTDIR, INST_LANG, INST_OUTDIR,
    INST_PLUGINSDIR, INST_TEMP, NSIS_MAX_STRLEN, NS_LANG_CODE, NS_SHELL_CODE, NS_SKIP_CODE,
    NS_VAR_CODE,
};
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows_sys::Win32::UI::Shell::{CSIDL_APPDATA, CSIDL_FLAG_CREATE, CSIDL_SYSTEM, CSIDL_WINDOWS};

use crate::state::StubState;
#[cfg(all(feature = "ansi", not(feature = "unicode")))]
use crate::tchar::{acp_bytes_to_str, str_to_acp_bytes};
use crate::tchar::{from_wide, iptrtostr, validate_filename_str, TChar};
use crate::win32_util::{my_reg_get_str, resolve_shell_folder};

const SYS_REG_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion";
const QUICK_LAUNCH_SUFFIX: &str = r"\Microsoft\Internet Explorer\Quick Launch";

/// Maximum recursion depth for nested `NS_LANG_CODE` / registry fallback expansions.
const MAX_RECURSION: usize = 16;

/// Maximum `TChar` output units (`NSIS_MAX_STRLEN - 1`, leaving room for NUL).
const MAX_OUT_UNITS: usize = NSIS_MAX_STRLEN - 1;

/// Evaluates an NSIS string table entry (positive raw offset or negative language string index)
/// matching `GetNSISString` / `GetNSISStringTT` in `util.c`.
pub fn get_nsis_string(state: &StubState, strtab: i32) -> String {
    let mut out: Vec<TChar> = Vec::new();
    expand_into(state, strtab, &mut out, 0);
    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
    {
        String::from_utf16_lossy(&out)
    }
    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    {
        acp_bytes_to_str(&out)
    }
}

/// Evaluates an NSIS string and applies `validate_filename` (`GetStringFromParm` with negative id).
pub fn get_nsis_filename(state: &StubState, strtab: i32) -> String {
    validate_filename_str(&get_nsis_string(state, strtab))
}

fn push_str_capped(out: &mut Vec<TChar>, s: &str) {
    let rem = MAX_OUT_UNITS.saturating_sub(out.len());
    if rem == 0 || s.is_empty() {
        return;
    }
    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
    {
        out.extend(s.encode_utf16().take(rem));
    }
    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    {
        let bytes = str_to_acp_bytes(s);
        let copy_len = bytes.len().min(rem);
        out.extend_from_slice(&bytes[..copy_len]);
    }
}

fn expand_into(state: &StubState, strtab: i32, out: &mut Vec<TChar>, depth: usize) {
    if depth >= MAX_RECURSION || out.len() >= MAX_OUT_UNITS {
        return;
    }
    let resolved = state.resolve_strtab(strtab);
    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
    expand_unicode(state, resolved, out, depth);
    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    expand_ansi(state, resolved, out, depth);
}

#[cfg(any(feature = "unicode", not(feature = "ansi")))]
fn expand_unicode(state: &StubState, offset_units: usize, out: &mut Vec<u16>, depth: usize) {
    let raw = &state.strings_raw;
    let mut byte_pos = offset_units.saturating_mul(2);

    while byte_pos + 1 < raw.len() && out.len() < MAX_OUT_UNITS {
        let cu = u16::from_le_bytes([raw[byte_pos], raw[byte_pos + 1]]);
        byte_pos += 2;
        if cu == 0 {
            break;
        }
        if cu < NS_SKIP_CODE as u16 {
            if byte_pos + 1 >= raw.len() {
                break;
            }
            let word = u16::from_le_bytes([raw[byte_pos], raw[byte_pos + 1]]);
            byte_pos += 2;

            if cu == NS_SHELL_CODE as u16 {
                let [cu_code, au_code] = word.to_le_bytes();
                let resolved = eval_shell_code(state, cu_code, au_code, depth);
                push_str_capped(out, &resolved);
            } else if cu == NS_VAR_CODE as u16 {
                let var_idx = decode_short_u16(word);
                let val = eval_var_code(state, var_idx);
                push_str_capped(out, &val);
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
            out.push(next);
        } else {
            out.push(cu);
        }
    }
}

#[cfg(all(feature = "ansi", not(feature = "unicode")))]
fn expand_ansi(state: &StubState, offset_bytes: usize, out: &mut Vec<u8>, depth: usize) {
    let raw = &state.strings_raw;
    let mut pos = offset_bytes;

    while pos < raw.len() && out.len() < MAX_OUT_UNITS {
        let b = raw[pos];
        pos += 1;
        if b == 0 {
            break;
        }
        if b < NS_SKIP_CODE {
            if pos + 1 >= raw.len() {
                break;
            }
            let lo = raw[pos];
            let hi = raw[pos + 1];
            pos += 2;

            if b == NS_SHELL_CODE {
                let resolved = eval_shell_code(state, lo, hi, depth);
                push_str_capped(out, &resolved);
            } else if b == NS_VAR_CODE {
                let var_idx = decode_short(lo, hi);
                let val = eval_var_code(state, var_idx);
                push_str_capped(out, &val);
            } else if b == NS_LANG_CODE {
                let lang_idx = decode_short(lo, hi) as i32;
                expand_into(state, -lang_idx - 1, out, depth + 1);
            }
        } else if b == NS_SKIP_CODE {
            if pos >= raw.len() || raw[pos] == 0 {
                break;
            }
            out.push(raw[pos]);
            pos += 1;
        } else {
            out.push(b);
        }
    }
}

/// Evaluates `NS_VAR_CODE` matching `util.c` lines 939-951.
pub fn eval_var_code(state: &StubState, var_idx: u16) -> String {
    let mut val = if var_idx == INST_HWNDPARENT {
        iptrtostr(state.hwnd_parent() as isize)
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

    let ef = state.exec_flags_snapshot();
    let mut result = String::new();
    let mut attempts: usize = if ef.all_user_var != 0 { 4 } else { 2 };

    if (cu_code & 0x80) != 0 {
        // Registry lookup for $PROGRAMFILES / $PROGRAMFILES32 / $PROGRAMFILES64 / $COMMONFILES*
        let val_name = state.get_nsis_string_np((cu_code & 0x3F) as usize);
        let alt_view = (cu_code & 0x40) != 0;
        result = my_reg_get_str(
            &state.os_info(),
            ef.alter_reg_view,
            HKEY_LOCAL_MACHINE,
            SYS_REG_KEY,
            &val_name,
            alt_view,
        );
        if result.is_empty() {
            let mut fb_units: Vec<TChar> = Vec::new();
            expand_into(state, au_code as i32, &mut fb_units, depth + 1);
            #[cfg(any(feature = "unicode", not(feature = "ansi")))]
            {
                result = String::from_utf16_lossy(&fb_units);
            }
            #[cfg(all(feature = "ansi", not(feature = "unicode")))]
            {
                result = acp_bytes_to_str(&fb_units);
            }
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

    let hwnd_parent = state.hwnd_parent();
    while attempts > 0 {
        attempts -= 1;
        let id_and_flags = (fldrs[attempts] & !0x40) as i32;
        if let Some(path) = resolve_shell_folder(hwnd_parent, id_and_flags) {
            result = path;
            break;
        }
    }

    if !result.is_empty() && (au_code as u32) == CSIDL_APPDATA {
        result.push_str(QUICK_LAUNCH_SUFFIX);
    }

    validate_filename_str(&result)
}
