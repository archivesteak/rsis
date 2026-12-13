//! Feature-selected `TChar` (`u16` for Unicode, `u8` for ANSI) and NSIS string/path utilities.
//!
//! Faithful Rust port of the string, number, and path manipulation helpers from
//! `ref/nsis/Source/exehead/util.c`.

use rsis::format::NSIS_MAX_STRLEN;
#[cfg(all(feature = "ansi", not(feature = "unicode")))]
use windows_sys::Win32::Globalization::lstrcmpiA;
#[cfg(any(feature = "unicode", not(feature = "ansi")))]
use windows_sys::Win32::Globalization::lstrcmpiW;
use windows_sys::Win32::Globalization::{MultiByteToWideChar, WideCharToMultiByte, CP_ACP};

#[link(name = "user32")]
extern "C" {
    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
    fn wsprintfW(lp_out: *mut u16, lp_fmt: *const u16, ...) -> i32;
    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    fn wsprintfA(lp_out: *mut u8, lp_fmt: *const u8, ...) -> i32;
}

/// True when compiled as a Unicode NSIS stub (`TChar = u16`).
pub const IS_UNICODE: bool = cfg!(any(feature = "unicode", not(feature = "ansi")));

/// Native NSIS character unit (`WCHAR` = `u16` in Unicode builds, `CHAR` = `u8` in ANSI builds).
#[cfg(any(feature = "unicode", not(feature = "ansi")))]
pub type TChar = u16;

/// Native NSIS character unit (`CHAR` = `u8` in ANSI-only builds).
#[cfg(all(feature = "ansi", not(feature = "unicode")))]
pub type TChar = u8;

/// Convert a Rust `&str` to a NUL-terminated UTF-16 `Vec<u16>` for Win32 `*W` calls.
pub fn to_wide(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

/// Convert a NUL-terminated (or bounded) UTF-16 slice to a Rust `String`.
pub fn from_wide(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..len])
}

/// Read a NUL-terminated wide string pointer into a Rust `String` (up to `max_chars`).
///
/// # Safety
/// `ptr` must either be null or point to a valid NUL-terminated UTF-16 string.
pub unsafe fn from_wide_ptr(ptr: *const u16, max_chars: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < max_chars && *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice)
}

/// Convert a Rust `&str` into Win32 `CP_ACP` ANSI bytes (without trailing NUL).
pub fn str_to_acp_bytes(s: &str) -> Vec<u8> {
    if s.is_empty() {
        return Vec::new();
    }
    let wide: Vec<u16> = s.encode_utf16().collect();
    unsafe {
        let needed = WideCharToMultiByte(
            CP_ACP,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        if needed <= 0 {
            return s.chars().map(|c| if (c as u32) <= 0xFF { c as u8 } else { b'?' }).collect();
        }
        let mut out = vec![0u8; needed as usize];
        let written = WideCharToMultiByte(
            CP_ACP,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            out.as_mut_ptr(),
            needed,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        if written <= 0 {
            return s.chars().map(|c| if (c as u32) <= 0xFF { c as u8 } else { b'?' }).collect();
        }
        out.truncate(written as usize);
        out
    }
}

/// Convert Win32 `CP_ACP` ANSI bytes (stopping at first NUL) into a Rust `String`.
pub fn acp_bytes_to_str(bytes: &[u8]) -> String {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let slice = &bytes[..len];
    if slice.is_empty() {
        return String::new();
    }
    unsafe {
        let needed = MultiByteToWideChar(
            CP_ACP,
            0,
            slice.as_ptr(),
            slice.len() as i32,
            std::ptr::null_mut(),
            0,
        );
        if needed <= 0 {
            return slice.iter().map(|&b| b as char).collect();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(
            CP_ACP,
            0,
            slice.as_ptr(),
            slice.len() as i32,
            wide.as_mut_ptr(),
            needed,
        );
        if written <= 0 {
            return slice.iter().map(|&b| b as char).collect();
        }
        String::from_utf16_lossy(&wide[..written as usize])
    }
}

/// Convert a Rust `&str` to a NUL-terminated `CP_ACP` byte vector.
pub fn to_acp_nul(s: &str) -> Vec<u8> {
    let mut v = str_to_acp_bytes(s);
    v.push(0);
    v
}

/// Write a Rust `&str` into a raw `*mut TChar` buffer of length `cap` (always NUL-terminated,
/// truncating to `cap - 1` units). Uses raw pointer writes so sibling raw pointers (e.g. held by
/// active NSIS plug-ins) are never invalidated by `&mut` retags.
///
/// # Safety
/// `dst` must point to at least `cap` writable `TChar` elements and not overlap with `s`.
pub unsafe fn write_tstr_raw(dst: *mut TChar, cap: usize, s: &str) {
    if dst.is_null() || cap == 0 {
        return;
    }
    let max_units = cap - 1;
    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
    {
        let mut i = 0usize;
        for cu in s.encode_utf16().take(max_units) {
            dst.add(i).write(cu);
            i += 1;
        }
        dst.add(i).write(0);
    }
    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    {
        let bytes = str_to_acp_bytes(s);
        let copy_len = bytes.len().min(max_units);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, copy_len);
        dst.add(copy_len).write(0);
    }
}

/// Write a Rust `&str` into a fixed-size `TChar` buffer (always NUL-terminated, truncating if needed).
pub fn write_tstr(dst: &mut [TChar], s: &str) {
    unsafe {
        write_tstr_raw(dst.as_mut_ptr(), dst.len(), s);
    }
}

/// Read a NUL-terminated `TChar` slice into a Rust `String`.
pub fn read_tstr(src: &[TChar]) -> String {
    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
    {
        from_wide(src)
    }
    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    {
        acp_bytes_to_str(src)
    }
}

/// Read a NUL-terminated `*const TChar` pointer (up to `NSIS_MAX_STRLEN`) into a Rust `String`.
///
/// # Safety
/// `ptr` must either be null or point to a valid NUL-terminated `TChar` buffer.
pub unsafe fn read_tstr_ptr(ptr: *const TChar) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < NSIS_MAX_STRLEN && *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    read_tstr(slice)
}

/// Case-insensitive string equality matching NSIS `lstrcmpi` (`lstrcmpiW` / `lstrcmpiA`).
pub fn tstr_eq_ignore_case(a: &str, b: &str) -> bool {
    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
    {
        let aw = to_wide(a);
        let bw = to_wide(b);
        unsafe { lstrcmpiW(aw.as_ptr(), bw.as_ptr()) == 0 }
    }
    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    {
        let aa = to_acp_nul(a);
        let ba = to_acp_nul(b);
        unsafe { lstrcmpiA(aa.as_ptr(), ba.as_ptr()) == 0 }
    }
}

/// Length of a NUL-terminated `TChar` slice (excluding NUL).
#[cfg(test)]
pub fn tstr_len(slice: &[TChar]) -> usize {
    slice.iter().position(|&c| c == 0).unwrap_or(slice.len())
}

/// Exact port of `util.c::strtoiptr`: parses optional leading `-`, `0x`/`0X` hex,
/// leading `0` octal (`0..=7`), or decimal into `isize`.
pub fn strtoiptr(s: &str) -> isize {
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut sign: isize = 1;
    let mut base: usize = 10;
    let mut top_digit: u8 = b'9';

    if bytes.get(idx) == Some(&b'-') {
        idx += 1;
        sign = -1;
    }

    if bytes.get(idx) == Some(&b'0') {
        idx += 1;
        if let Some(&next) = bytes.get(idx) {
            if (b'0'..=b'7').contains(&next) {
                base = 8;
                top_digit = b'7';
            }
            if (next & !0x20) == b'X' {
                base = 16;
                idx += 1;
            }
        }
    }

    let mut v: usize = 0;
    while let Some(&c) = bytes.get(idx) {
        idx += 1;
        let digit = if c >= b'0' && c <= top_digit {
            (c - b'0') as usize
        } else if base == 16 && (c & !0x20) >= b'A' && (c & !0x20) <= b'F' {
            ((c & 7) + 9) as usize
        } else {
            break;
        };
        v = v.wrapping_mul(base).wrapping_add(digit);
    }

    (v as isize).wrapping_mul(sign)
}

/// Exact port of `util.c::myatoi`.
#[inline]
pub fn myatoi(s: &str) -> i32 {
    strtoiptr(s) as i32
}

/// Appends an unsigned 32-bit decimal integer to `out` without pulling in `core::fmt`.
pub fn push_u32_dec(out: &mut String, mut n: u32) {
    let mut buf = [0u8; 10];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    // SAFETY: buf[i..] contains only ASCII digits.
    out.push_str(unsafe { std::str::from_utf8_unchecked(&buf[i..]) });
}

/// Appends a fixed 16-character uppercase hexadecimal `u64` without `core::fmt`.
pub fn push_u64_hex_upper_fixed(out: &mut String, val: u64) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut buf = [0u8; 16];
    for (i, slot) in buf.iter_mut().enumerate() {
        let shift = (15 - i) * 4;
        *slot = HEX[((val >> shift) & 0xF) as usize];
    }
    // SAFETY: buf contains only ASCII hex digits.
    out.push_str(unsafe { std::str::from_utf8_unchecked(&buf) });
}

/// Exact port of `util.c::iptrtostr` (`%d` on 32-bit, `%Id` on 64-bit) using a stack buffer.
pub fn iptrtostr(d: isize) -> String {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let neg = d < 0;
    let mut n = d.unsigned_abs();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    // SAFETY: buf[i..] contains only ASCII '-' and '0'..='9'.
    unsafe { String::from_utf8_unchecked(buf[i..].to_vec()) }
}

/// Exact port of `util.c::myitoa` (32-bit signed integer).
#[inline]
pub fn myitoa(d: i32) -> String {
    iptrtostr(d as isize)
}

/// Exact port of `util.c::validpathspec`: returns true for `\\...` or `<letter>:...`.
pub fn validpathspec(s: &str) -> bool {
    let mut chars = s.chars();
    let c0 = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    let c1 = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    if c0 == '\\' && c1 == '\\' {
        return true;
    }
    if c0.is_ascii() {
        let dl = (c0 as u8) | 0x20;
        if dl.is_ascii_lowercase() && c1 == ':' {
            return true;
        }
    }
    false
}

/// Exact port of `util.c::skip_root`: returns the byte index right after `X:\` or `\\host\share\`,
/// or `None` if `path` does not begin with a valid root.
pub fn skip_root_index(path: &str) -> Option<usize> {
    let mut iter = path.char_indices();
    let (_, c0) = iter.next()?;
    let (_, c1) = iter.next()?;
    let (idx2, c2) = iter.next()?;

    if c0 != '\0' && c1 == ':' && c2 == '\\' {
        return Some(idx2 + c2.len_utf8());
    }
    if c0 == '\\' && c1 == '\\' {
        // Skip host and share name: find two '\' starting from idx2.
        let mut cur = idx2;
        for _ in 0..2 {
            let slash_rel = path.as_bytes()[cur..].iter().position(|&b| b == b'\\')?;
            cur += slash_rel + 1;
        }
        return Some(cur);
    }
    None
}

/// Returns the subslice after the drive/UNC root (matching `skip_root` in `util.c`).
pub fn skip_root(path: &str) -> Option<&str> {
    skip_root_index(path).map(|idx| &path[idx..])
}

/// Appends `\` if the string does not already end with `\`.
pub fn add_trailing_slash(s: &mut String) {
    if !s.ends_with('\\') {
        s.push('\\');
    }
}

/// Exact port of `util.c::trimslashtoend`: splits `path` at the last `\`,
/// returning `(dir_before_slash, filename_after_slash)`.
/// If no `\` exists, `dir` is empty and `filename` is `&path[1..]` (Wait: in C `*buf = 0; return buf + 1;`,
/// which strips everything when no slash is present). For general Rust callers, we return
/// `(dir, file)` matching `trimslashtoend` exactly when a backslash exists, or `("", "")` if empty.
pub fn trim_slash_to_end(path: &str) -> (&str, &str) {
    if let Some(pos) = path.as_bytes().iter().rposition(|&b| b == b'\\') {
        (&path[..pos], &path[pos + 1..])
    } else if path.is_empty() {
        ("", "")
    } else {
        // Matches C `trimslashtoend`: `*buf = 0; return buf + 1;`
        let first_len = path.chars().next().map_or(0, char::len_utf8);
        ("", &path[first_len..])
    }
}

/// Exact port of `util.c::validate_filename`:
/// - Preserves leading `\\?\` prefix if present
/// - Preserves leading `X:` or `\\` prefix (`validpathspec`) if present
/// - Strips control characters (`<= 31`) and `*?|<>/":` from the remainder
/// - Trims trailing spaces and backslashes from the remainder
pub fn validate_filename_str(input: &str) -> String {
    let mut prefix_len = 0usize;
    if input.as_bytes().starts_with(br"\\?\") {
        prefix_len += 4;
    }
    if validpathspec(&input[prefix_len..]) {
        prefix_len += 2;
    }

    let (prefix, rest) = input.split_at(prefix_len);
    let mut cleaned = String::with_capacity(input.len());
    cleaned.push_str(prefix);

    let body_start = cleaned.len();
    for ch in rest.chars() {
        if (ch as u32) > 31 && !matches!(ch, '*' | '?' | '|' | '<' | '>' | '"' | '/' | ':') {
            cleaned.push(ch);
        }
    }

    while cleaned.len() > body_start {
        if cleaned.ends_with(' ') || cleaned.ends_with('\\') {
            cleaned.pop();
        } else {
            break;
        }
    }

    cleaned
}

/// In-place `validate_filename` operating on a raw `*mut TChar` buffer (used by the plugin ABI callback).
///
/// # Safety
/// `ptr` must either be null or point to a valid NUL-terminated writable `TChar` buffer.
pub unsafe fn validate_filename_in_place(ptr: *mut TChar) {
    if ptr.is_null() {
        return;
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts_mut(ptr, len + 1);
    let orig = read_tstr(slice);
    let validated = validate_filename_str(&orig);
    // validated is always <= orig in units because validate_filename only removes characters.
    write_tstr(slice, &validated);
}

/// Validated conversion kind for `IntFmt` / `Int64Fmt` (prevents CWE-134 varargs crashes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SafeIntFmtKind {
    NoSpec,
    Int32,
    Int64Signed,
    Int64Unsigned,
}

/// Validates an NSIS `IntFmt` / `Int64Fmt` format string before passing it to Win32 `wsprintf`.
///
/// Permits literal text, escaped `%%`, and AT MOST ONE integer conversion specifier matching
/// `%[flags][width][.prec][h|l|ll|I|I32|I64]?[diuxXoc]`. Rejects pointer/write specifiers
/// (`%s`, `%S`, `%p`, `%n`), dynamic width/precision (`*`), dangling `%`, and multiple specifiers.
pub(crate) fn validate_nsis_int_fmt(fmt: &str) -> Option<SafeIntFmtKind> {
    let b = fmt.as_bytes();
    let mut i = 0usize;
    let mut kind: Option<SafeIntFmtKind> = None;

    while i < b.len() {
        if b[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if i >= b.len() {
            return None;
        }
        if b[i] == b'%' {
            i += 1;
            continue;
        }
        if kind.is_some() {
            // Multiple format specifiers would read uninitialized varargs from stack/registers.
            return None;
        }

        // Optional flags
        while i < b.len() && matches!(b[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            i += 1;
        }
        // Optional width (digits only; reject '*')
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        // Optional precision ('.' + digits only; reject '*')
        if i < b.len() && b[i] == b'.' {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
        }
        // Optional length modifier
        let mut is_wide64 = false;
        if i + 3 <= b.len() && &b[i..i + 3] == b"I64" {
            is_wide64 = true;
            i += 3;
        } else if i + 3 <= b.len() && &b[i..i + 3] == b"I32" {
            i += 3;
        } else if i + 2 <= b.len() && &b[i..i + 2] == b"ll" {
            is_wide64 = true;
            i += 2;
        } else if i < b.len() && matches!(b[i], b'l' | b'h' | b'I') {
            i += 1;
        }

        if i >= b.len() {
            return None;
        }
        let spec = b[i];
        i += 1;

        kind = match spec {
            b'd' | b'i' => Some(if is_wide64 {
                SafeIntFmtKind::Int64Signed
            } else {
                SafeIntFmtKind::Int32
            }),
            b'u' | b'x' | b'X' | b'o' => Some(if is_wide64 {
                SafeIntFmtKind::Int64Unsigned
            } else {
                SafeIntFmtKind::Int32
            }),
            b'c' if !is_wide64 => Some(SafeIntFmtKind::Int32),
            _ => return None,
        };
    }

    Some(kind.unwrap_or(SafeIntFmtKind::NoSpec))
}

/// Exact Win32 `wsprintf` formatter for NSIS `EW_INTFMT` (`IntFmt` / `Int64Fmt`),
/// matching `ref/nsis/Source/exehead/exec.c:766-771` with format-string validation (CWE-134).
pub fn format_nsis_int(fmt: &str, val: isize, is_64bit: bool) -> String {
    let Some(kind) = validate_nsis_int_fmt(fmt) else {
        return String::new();
    };
    let arg: usize = if cfg!(target_pointer_width = "64") && is_64bit {
        val as usize
    } else {
        (val as u32) as usize
    };
    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
    {
        let fmt_w = to_wide(fmt);
        // `wsprintfW` caps output at 1024 WCHARs + NUL (1025 WCHARs max).
        let mut out = [0u16; NSIS_MAX_STRLEN + 1];
        unsafe {
            match kind {
                SafeIntFmtKind::Int64Signed => {
                    let arg64: i64 = if cfg!(target_pointer_width = "64") && is_64bit {
                        val as i64
                    } else {
                        val as i32 as i64
                    };
                    wsprintfW(out.as_mut_ptr(), fmt_w.as_ptr(), arg64);
                }
                SafeIntFmtKind::Int64Unsigned => {
                    let arg64: u64 = if cfg!(target_pointer_width = "64") && is_64bit {
                        val as u64
                    } else {
                        (val as u32) as u64
                    };
                    wsprintfW(out.as_mut_ptr(), fmt_w.as_ptr(), arg64);
                }
                SafeIntFmtKind::NoSpec | SafeIntFmtKind::Int32 => {
                    wsprintfW(out.as_mut_ptr(), fmt_w.as_ptr(), arg);
                }
            }
        }
        out[NSIS_MAX_STRLEN - 1] = 0;
        from_wide(&out)
    }
    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    {
        let fmt_a = to_acp_nul(fmt);
        // `wsprintfA` caps output at 1024 CHARs + NUL (1025 bytes max).
        let mut out = [0u8; NSIS_MAX_STRLEN + 1];
        unsafe {
            match kind {
                SafeIntFmtKind::Int64Signed => {
                    let arg64: i64 = if cfg!(target_pointer_width = "64") && is_64bit {
                        val as i64
                    } else {
                        val as i32 as i64
                    };
                    wsprintfA(out.as_mut_ptr(), fmt_a.as_ptr(), arg64);
                }
                SafeIntFmtKind::Int64Unsigned => {
                    let arg64: u64 = if cfg!(target_pointer_width = "64") && is_64bit {
                        val as u64
                    } else {
                        (val as u32) as u64
                    };
                    wsprintfA(out.as_mut_ptr(), fmt_a.as_ptr(), arg64);
                }
                SafeIntFmtKind::NoSpec | SafeIntFmtKind::Int32 => {
                    wsprintfA(out.as_mut_ptr(), fmt_a.as_ptr(), arg);
                }
            }
        }
        out[NSIS_MAX_STRLEN - 1] = 0;
        acp_bytes_to_str(&out)
    }
}
