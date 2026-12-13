//! Feature-selected `TChar` (`u16` for Unicode, `u8` for ANSI) and NSIS string/path utilities.
//!
//! Faithful Rust port of the string, number, and path manipulation helpers from
//! `ref/nsis/Source/exehead/util.c`.

use rsis_format::NSIS_MAX_STRLEN;
use windows_sys::Win32::Globalization::{
    MultiByteToWideChar, WideCharToMultiByte, CP_ACP,
};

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
            let (enc, _, _) = encoding_rs::WINDOWS_1252.encode(s);
            return enc.into_owned();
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
            let (enc, _, _) = encoding_rs::WINDOWS_1252.encode(s);
            return enc.into_owned();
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
            return encoding_rs::WINDOWS_1252
                .decode_without_bom_handling(slice)
                .0
                .into_owned();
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
            return encoding_rs::WINDOWS_1252
                .decode_without_bom_handling(slice)
                .0
                .into_owned();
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

/// Write a Rust `&str` into a fixed-size `TChar` buffer (always NUL-terminated, truncating if needed).
pub fn write_tstr(dst: &mut [TChar], s: &str) {
    if dst.is_empty() {
        return;
    }
    let max_units = dst.len() - 1;
    #[cfg(any(feature = "unicode", not(feature = "ansi")))]
    {
        let mut i = 0usize;
        for cu in s.encode_utf16().take(max_units) {
            dst[i] = cu;
            i += 1;
        }
        dst[i] = 0;
    }
    #[cfg(all(feature = "ansi", not(feature = "unicode")))]
    {
        let bytes = str_to_acp_bytes(s);
        let copy_len = bytes.len().min(max_units);
        dst[..copy_len].copy_from_slice(&bytes[..copy_len]);
        dst[copy_len] = 0;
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
#[cfg(test)]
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

/// Exact port of `util.c::iptrtostr` (`%d` on 32-bit, `%Id` on 64-bit).
#[inline]
pub fn iptrtostr(d: isize) -> String {
    d.to_string()
}

/// Exact port of `util.c::myitoa` (32-bit signed integer).
#[inline]
pub fn myitoa(d: i32) -> String {
    d.to_string()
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
            let rest = &path[cur..];
            let slash_rel = rest.find('\\')?;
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
    if let Some(pos) = path.rfind('\\') {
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
    const NONO: &str = "*?|<>\"/:";

    let mut prefix_len = 0usize;
    if input.starts_with(r"\\?\") {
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
        if (ch as u32) > 31 && !NONO.contains(ch) {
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

/// Safe Rust formatter for NSIS `EW_INTFMT` (`IntFmt` / `Int64Fmt`), supporting Win32 `wsprintf`
/// integer format specifiers (`%d`, `%i`, `%u`, `%x`, `%X`, `%o`, `%c`, `%p`, `%%`) with flags
/// (`-`, `+`, ` `, `#`, `0`), width, precision, and length modifiers (`h`, `l`, `ll`, `I`, `I64`).
pub fn format_nsis_int(fmt: &str, val: isize, is_64bit: bool) -> String {
    let mut out = String::with_capacity(fmt.len() + 16);
    let bytes = fmt.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'%' {
            // Copy UTF-8 char cleanly.
            let ch = fmt[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        let start = i;
        i += 1;
        if i >= bytes.len() {
            out.push('%');
            break;
        }
        if bytes[i] == b'%' {
            out.push('%');
            i += 1;
            continue;
        }

        // Parse flags
        let mut left_align = false;
        let mut force_sign = false;
        let mut space_sign = false;
        let mut alt_form = false;
        let mut zero_pad = false;
        while i < bytes.len() {
            match bytes[i] {
                b'-' => left_align = true,
                b'+' => force_sign = true,
                b' ' => space_sign = true,
                b'#' => alt_form = true,
                b'0' => zero_pad = true,
                _ => break,
            }
            i += 1;
        }

        // Parse width
        let mut width: usize = 0;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            width = width
                .saturating_mul(10)
                .saturating_add((bytes[i] - b'0') as usize);
            i += 1;
        }

        // Parse optional precision
        let mut precision: Option<usize> = None;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            let mut prec: usize = 0;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                prec = prec
                    .saturating_mul(10)
                    .saturating_add((bytes[i] - b'0') as usize);
                i += 1;
            }
            precision = Some(prec);
        }

        // Parse length modifier (`h`, `l`, `ll`, `I`, `I64`, `I32`)
        let mut force_64 = is_64bit;
        if i < bytes.len() {
            if fmt[i..].starts_with("I64") {
                force_64 = true;
                i += 3;
            } else if fmt[i..].starts_with("I32") {
                force_64 = false;
                i += 3;
            } else if fmt[i..].starts_with("ll") {
                force_64 = true;
                i += 2;
            } else if matches!(bytes[i], b'l' | b'h' | b'I') {
                if bytes[i] == b'I' && cfg!(target_pointer_width = "64") {
                    force_64 = true;
                }
                i += 1;
            }
        }

        if i >= bytes.len() {
            out.push_str(&fmt[start..]);
            break;
        }

        let spec = bytes[i];
        i += 1;

        let effective_64 = force_64 && cfg!(target_pointer_width = "64");
        let signed_val: i64 = if effective_64 {
            val as i64
        } else {
            (val as i32) as i64
        };
        let unsigned_val: u64 = if effective_64 {
            val as u64
        } else {
            (val as u32) as u64
        };

        let (prefix, mut digits) = match spec {
            b'd' | b'i' => {
                if signed_val < 0 {
                    ("-", signed_val.unsigned_abs().to_string())
                } else if force_sign {
                    ("+", (signed_val as u64).to_string())
                } else if space_sign {
                    (" ", (signed_val as u64).to_string())
                } else {
                    ("", (signed_val as u64).to_string())
                }
            }
            b'u' => ("", unsigned_val.to_string()),
            b'x' => (
                if alt_form && unsigned_val != 0 {
                    "0x"
                } else {
                    ""
                },
                format!("{unsigned_val:x}"),
            ),
            b'X' => (
                if alt_form && unsigned_val != 0 {
                    "0X"
                } else {
                    ""
                },
                format!("{unsigned_val:X}"),
            ),
            b'o' => (
                if alt_form && unsigned_val != 0 {
                    "0"
                } else {
                    ""
                },
                format!("{unsigned_val:o}"),
            ),
            b'p' => {
                let pwidth = std::mem::size_of::<usize>() * 2;
                ("", format!("{:0width$X}", val as usize, width = pwidth))
            }
            b'c' | b'C' => {
                let ch = char::from_u32((val as u32) & 0xFFFF).unwrap_or('\0');
                let mut s = String::new();
                if ch != '\0' {
                    s.push(ch);
                }
                ("", s)
            }
            _ => {
                out.push_str(&fmt[start..i]);
                continue;
            }
        };

        if let Some(prec) = precision {
            if spec != b'c' && spec != b'C' {
                if prec == 0 && digits == "0" {
                    digits.clear();
                } else if digits.len() < prec {
                    let pad = prec - digits.len();
                    let mut padded = String::with_capacity(prec);
                    for _ in 0..pad {
                        padded.push('0');
                    }
                    padded.push_str(&digits);
                    digits = padded;
                }
            }
        }

        let total_len = prefix.len() + digits.len();
        let pad_len = width.saturating_sub(total_len);

        if left_align {
            out.push_str(prefix);
            out.push_str(&digits);
            for _ in 0..pad_len {
                out.push(' ');
            }
        } else if zero_pad && precision.is_none() && spec != b'c' && spec != b'C' {
            out.push_str(prefix);
            for _ in 0..pad_len {
                out.push('0');
            }
            out.push_str(&digits);
        } else {
            for _ in 0..pad_len {
                out.push(' ');
            }
            out.push_str(prefix);
            out.push_str(&digits);
        }
    }

    // Truncate to NSIS_MAX_STRLEN - 1 chars
    if out.chars().count() >= NSIS_MAX_STRLEN {
        out = out.chars().take(NSIS_MAX_STRLEN - 1).collect();
    }
    out
}
