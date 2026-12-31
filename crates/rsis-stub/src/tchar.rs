//! Unicode UTF-16/UTF-8 string utilities, number parsing, path sanitization, and a pure-Rust
//! validated integer formatter (replacing C `wsprintfW` with zero `core::fmt` bloat).

use windows_sys::Win32::Globalization::{lstrcmpiW, WideCharToMultiByte, CP_ACP};

#[link(name = "user32")]
extern "system" {
    fn CharLowerBuffW(lpsz: *mut u16, cch_length: u32) -> u32;
    fn CharUpperBuffW(lpsz: *mut u16, cch_length: u32) -> u32;
    fn IsCharAlphaW(ch: u16) -> i32;
    fn IsCharUpperW(ch: u16) -> i32;
    fn IsCharLowerW(ch: u16) -> i32;
}

/// Default stack buffer character count for Win32 path/dialog APIs (not a VM string cap!).
pub const WIN32_PATH_BUF_LEN: usize = 1024;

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
            return s
                .chars()
                .map(|c| if (c as u32) <= 0xFF { c as u8 } else { b'?' })
                .collect();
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
            return s
                .chars()
                .map(|c| if (c as u32) <= 0xFF { c as u8 } else { b'?' })
                .collect();
        }
        out.truncate(written as usize);
        out
    }
}

/// Case-insensitive lexicographical comparison matching Win32 `lstrcmpiW`.
pub fn str_cmp_ignore_case(a: &str, b: &str) -> i32 {
    let aw = to_wide(a);
    let bw = to_wide(b);
    unsafe { lstrcmpiW(aw.as_ptr(), bw.as_ptr()) }
}

/// Case-insensitive string equality matching Win32 `lstrcmpiW`.
pub fn str_eq_ignore_case(a: &str, b: &str) -> bool {
    str_cmp_ignore_case(a, b) == 0
}

/// Converts a string to lowercase using Win32 `CharLowerBuffW` (avoids Rust Unicode case tables).
pub fn str_to_lower(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    unsafe {
        CharLowerBuffW(wide.as_mut_ptr(), wide.len() as u32);
    }
    String::from_utf16_lossy(&wide)
}

/// Converts a string to uppercase using Win32 `CharUpperBuffW` (avoids Rust Unicode case tables).
pub fn str_to_upper(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    unsafe {
        CharUpperBuffW(wide.as_mut_ptr(), wide.len() as u32);
    }
    String::from_utf16_lossy(&wide)
}

pub fn char_is_alpha(ch: char) -> bool {
    u16::try_from(ch as u32).is_ok_and(|u| unsafe { IsCharAlphaW(u) != 0 })
}

pub fn char_is_upper(ch: char) -> bool {
    u16::try_from(ch as u32).is_ok_and(|u| unsafe { IsCharUpperW(u) != 0 })
}

pub fn char_is_lower(ch: char) -> bool {
    u16::try_from(ch as u32).is_ok_and(|u| unsafe { IsCharLowerW(u) != 0 })
}

/// Compact byte-level substring search (avoids `core::str::pattern::TwoWaySearcher` code bloat).
pub fn str_find_sub(haystack: &str, needle: &str) -> Option<usize> {
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return Some(0);
    }
    let hb = haystack.as_bytes();
    if nb.len() > hb.len() {
        return None;
    }
    let limit = hb.len() - nb.len();
    let first = nb[0];
    let mut i = 0usize;
    while i <= limit {
        if hb[i] == first && &hb[i..i + nb.len()] == nb {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Compact substring check backed by [`str_find_sub`].
#[inline]
pub fn str_contains_sub(haystack: &str, needle: &str) -> bool {
    str_find_sub(haystack, needle).is_some()
}

/// Replaces all non-overlapping occurrences of `needle` with `replacement` without `TwoWaySearcher`.
pub fn replace_all_str(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || needle.len() > haystack.len() {
        return String::from(haystack);
    }
    let mut out = String::with_capacity(haystack.len());
    let mut rest = haystack;
    while let Some(pos) = str_find_sub(rest, needle) {
        out.push_str(&rest[..pos]);
        out.push_str(replacement);
        rest = &rest[pos + needle.len()..];
    }
    out.push_str(rest);
    out
}

/// Parses optional leading `-` or `+`, `0x`/`0X` hex, leading `0` octal (`0..=7`),
/// or decimal into a signed 64-bit integer with wrapping arithmetic.
pub fn strtoi64(s: &str) -> i64 {
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut sign: i64 = 1;
    let mut base: u64 = 10;
    let mut top_digit: u8 = b'9';

    if bytes.get(idx) == Some(&b'-') {
        idx += 1;
        sign = -1;
    } else if bytes.get(idx) == Some(&b'+') {
        idx += 1;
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

    let mut v: u64 = 0;
    while let Some(&c) = bytes.get(idx) {
        idx += 1;
        let digit = if c >= b'0' && c <= top_digit {
            (c - b'0') as u64
        } else if base == 16 && (c & !0x20) >= b'A' && (c & !0x20) <= b'F' {
            ((c & 7) + 9) as u64
        } else {
            break;
        };
        v = v.wrapping_mul(base).wrapping_add(digit);
    }

    (v as i64).wrapping_mul(sign)
}

/// Parses an integer expression into pointer-sized `isize`.
#[inline]
pub fn strtoiptr(s: &str) -> isize {
    strtoi64(s) as isize
}

/// Parses an integer expression into 32-bit `i32`.
#[inline]
pub fn myatoi(s: &str) -> i32 {
    strtoi64(s) as i32
}

/// Appends an unsigned 64-bit decimal integer to `out` without pulling in `core::fmt`.
pub fn push_u64_dec(out: &mut String, mut n: u64) {
    let mut buf = [0u8; 20];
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

/// Appends a signed 64-bit decimal integer to `out` without pulling in `core::fmt`.
pub fn push_i64_dec(out: &mut String, d: i64) {
    if d < 0 {
        out.push('-');
    }
    push_u64_dec(out, d.unsigned_abs());
}

/// Appends an unsigned 32-bit decimal integer to `out` without pulling in `core::fmt`.
#[inline]
pub fn push_u32_dec(out: &mut String, n: u32) {
    push_u64_dec(out, n as u64);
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

/// Formats a signed 64-bit integer as decimal without `core::fmt`.
pub fn i64tostr(d: i64) -> String {
    let mut out = String::with_capacity(21);
    push_i64_dec(&mut out, d);
    out
}

/// Formats a pointer-sized integer as decimal without `core::fmt`.
#[inline]
pub fn iptrtostr(d: isize) -> String {
    i64tostr(d as i64)
}

/// Formats a 32-bit signed integer as decimal without `core::fmt`.
#[inline]
pub fn myitoa(d: i32) -> String {
    i64tostr(d as i64)
}

/// Returns `true` for `\\...` or `<letter>:...`.
pub fn validpathspec(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(c0) = chars.next() else {
        return false;
    };
    let Some(c1) = chars.next() else {
        return false;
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

/// Returns the byte index right after `X:\`, `\\?\X:\`, `\\?\UNC\host\share\`, or
/// `\\host\share\` (rejecting empty server/share names and unknown device prefixes), or `None` if
/// `path` has no valid filesystem root.
pub fn skip_root_index(path: &str) -> Option<usize> {
    let bytes = path.as_bytes();
    // 1. Extended-length prefix: `\\?\UNC\server\share\...` or `\\?\X:\...`
    if bytes.starts_with(br"\\?\") {
        let rest = &bytes[4..];
        if rest.len() >= 4
            && rest[0..3].eq_ignore_ascii_case(b"UNC")
            && rest[3] == b'\\'
        {
            let mut cur = 8usize;
            for _ in 0..2 {
                let slash_rel = bytes.get(cur..)?.iter().position(|&b| b == b'\\')?;
                if slash_rel == 0 {
                    return None;
                }
                cur += slash_rel + 1;
            }
            return Some(cur);
        }
        if rest.len() >= 3 && rest[0].is_ascii_alphabetic() && rest[1] == b':' && rest[2] == b'\\' {
            return Some(7);
        }
        return None;
    }

    // 2. Drive root: `X:\`
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
    {
        return Some(3);
    }

    // 3. Standard UNC root: `\\server\share\` (reject `\\.\...` and empty server/share)
    if bytes.len() >= 6 && bytes[0] == b'\\' && bytes[1] == b'\\' {
        if matches!(bytes[2], b'\\' | b'.' | b'?') {
            return None;
        }
        let mut cur = 2usize;
        for _ in 0..2 {
            let slash_rel = bytes.get(cur..)?.iter().position(|&b| b == b'\\')?;
            if slash_rel == 0 {
                return None;
            }
            cur += slash_rel + 1;
        }
        return Some(cur);
    }
    None
}

/// Returns the subslice after the drive/UNC root.
pub fn skip_root(path: &str) -> Option<&str> {
    skip_root_index(path).map(|idx| &path[idx..])
}

/// Appends `\` if the string does not already end with `\`.
pub fn add_trailing_slash(s: &mut String) {
    if !s.ends_with('\\') {
        s.push('\\');
    }
}

/// Splits `path` at the last `\`, returning `(dir_before_slash, filename_after_slash)`.
pub fn trim_slash_to_end(path: &str) -> (&str, &str) {
    if let Some(pos) = path.as_bytes().iter().rposition(|&b| b == b'\\') {
        (&path[..pos], &path[pos + 1..])
    } else {
        ("", path)
    }
}

/// Sanitizes a Windows path:
/// - Preserves leading `\\?\` prefix if present
/// - Preserves leading `X:` or `\\` prefix (`validpathspec`) if present
/// - Normalizes `/` separators to `\`
/// - Strips control characters (`<= 31`) and `*?|<>":` from the remainder
/// - Trims trailing spaces and backslashes from the remainder while preserving a bare drive root
///   trailing backslash (`C:\` or `\\?\C:\`).
pub fn validate_filename_str(input: &str) -> String {
    let mut prefix_len = 0usize;
    if input.as_bytes().starts_with(br"\\?\") {
        prefix_len += 4;
    }
    let has_drive_prefix = {
        let rem = input[prefix_len..].as_bytes();
        rem.len() >= 2 && rem[0].is_ascii_alphabetic() && rem[1] == b':'
    };
    if validpathspec(&input[prefix_len..]) {
        prefix_len += 2;
    }

    let (prefix, rest) = input.split_at(prefix_len);
    let had_root_slash = has_drive_prefix && (rest.starts_with('\\') || rest.starts_with('/'));
    let mut cleaned = String::with_capacity(input.len());
    cleaned.push_str(prefix);

    let body_start = cleaned.len();
    for ch in rest.chars() {
        if ch == '/' {
            cleaned.push('\\');
        } else if (ch as u32) > 31 && !matches!(ch, '*' | '?' | '|' | '<' | '>' | '"' | ':') {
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

    if had_root_slash && cleaned.len() == body_start {
        cleaned.push('\\');
    }

    cleaned
}

/// Unbounded UTF-16 unit slicing matching NSIS `StrCpy $dst $src [maxlen] [start]`.
pub fn slice_utf16_str(src: &str, start_raw: i64, maxlen: Option<i64>) -> String {
    let units: Vec<u16> = src.encode_utf16().collect();
    let srclen = units.len() as i64;
    let mut newlen = maxlen.unwrap_or(srclen);
    if newlen == 0 {
        return String::new();
    }
    let mut start = start_raw;
    if start < 0 {
        start += srclen;
    }
    if start < 0 {
        return String::new();
    }
    let start_u = start.min(srclen) as usize;
    let tail = &units[start_u..];
    let tail_len = tail.len() as i64;
    if newlen < 0 {
        newlen += tail_len;
    }
    if newlen <= 0 {
        return String::new();
    }
    let take_n = (newlen as usize).min(tail.len());
    String::from_utf16_lossy(&tail[..take_n])
}

/// Validated conversion kind for `IntFmt` / `Int64Fmt` (CWE-134 defense).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SafeIntFmtKind {
    NoSpec,
    Int32,
    Int64Signed,
    Int64Unsigned,
}

#[derive(Debug, Clone, Copy)]
struct ParsedIntSpec {
    spec_start: usize,
    spec_end: usize,
    left_align: bool,
    plus_sign: bool,
    space_sign: bool,
    alt_form: bool,
    zero_pad: bool,
    width: usize,
    precision: Option<usize>,
    is_wide64: bool,
    spec: u8,
    #[cfg(test)]
    kind: SafeIntFmtKind,
}

/// Validates and parses an integer format string (rejects `%s`, `%S`, `%n`, `%p`, `%*`, multiple
/// specifiers, dangling `%`, `%I64c`, etc.).
fn parse_validated_int_fmt(fmt: &str) -> Option<Option<ParsedIntSpec>> {
    let b = fmt.as_bytes();
    let mut i = 0usize;
    let mut parsed: Option<ParsedIntSpec> = None;

    while i < b.len() {
        if b[i] != b'%' {
            i += 1;
            continue;
        }
        let spec_start = i;
        i += 1;
        if i >= b.len() {
            return None;
        }
        if b[i] == b'%' {
            i += 1;
            continue;
        }
        if parsed.is_some() {
            return None;
        }

        let (mut left_align, mut plus_sign, mut space_sign, mut alt_form, mut zero_pad) =
            (false, false, false, false, false);
        while i < b.len() {
            match b[i] {
                b'-' => left_align = true,
                b'+' => plus_sign = true,
                b' ' => space_sign = true,
                b'#' => alt_form = true,
                b'0' => zero_pad = true,
                _ => break,
            }
            i += 1;
        }

        let mut width: usize = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            width = width.saturating_mul(10).saturating_add((b[i] - b'0') as usize);
            i += 1;
        }
        width = width.min(1024);

        let precision = if i < b.len() && b[i] == b'.' {
            i += 1;
            let mut prec: usize = 0;
            while i < b.len() && b[i].is_ascii_digit() {
                prec = prec.saturating_mul(10).saturating_add((b[i] - b'0') as usize);
                i += 1;
            }
            Some(prec.min(1024))
        } else {
            None
        };

        let mut is_wide64 = false;
        if i + 3 <= b.len() && &b[i..i + 3] == b"I64" {
            is_wide64 = true;
            i += 3;
        } else if i + 3 <= b.len() && &b[i..i + 3] == b"I32" {
            i += 3;
        } else if i + 2 <= b.len() && &b[i..i + 2] == b"ll" {
            is_wide64 = true;
            i += 2;
        } else if i < b.len() && b[i] == b'I' {
            is_wide64 = cfg!(target_pointer_width = "64");
            i += 1;
        } else if i < b.len() && matches!(b[i], b'l' | b'h') {
            i += 1;
        }

        if i >= b.len() {
            return None;
        }
        let spec = b[i];
        i += 1;

        match spec {
            b'd' | b'i' | b'u' | b'x' | b'X' | b'o' => {}
            b'c' if !is_wide64 => {}
            _ => return None,
        }

        #[cfg(test)]
        let kind = match spec {
            b'd' | b'i' => {
                if is_wide64 {
                    SafeIntFmtKind::Int64Signed
                } else {
                    SafeIntFmtKind::Int32
                }
            }
            b'u' | b'x' | b'X' | b'o' => {
                if is_wide64 {
                    SafeIntFmtKind::Int64Unsigned
                } else {
                    SafeIntFmtKind::Int32
                }
            }
            b'c' => SafeIntFmtKind::Int32,
            _ => unreachable!(),
        };

        parsed = Some(ParsedIntSpec {
            spec_start,
            spec_end: i,
            left_align,
            plus_sign,
            space_sign,
            alt_form,
            zero_pad,
            width,
            precision,
            is_wide64,
            spec,
            #[cfg(test)]
            kind,
        });
    }

    Some(parsed)
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn validate_nsis_int_fmt(fmt: &str) -> Option<SafeIntFmtKind> {
    parse_validated_int_fmt(fmt).map(|opt| opt.map_or(SafeIntFmtKind::NoSpec, |s| s.kind))
}

fn push_unescaped_percent(out: &mut String, s: &str) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 1 < bytes.len() && bytes[i + 1] == b'%' {
            out.push('%');
            i += 2;
        } else {
            let Some(ch) = s[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
}

#[inline(never)]
fn push_repeat_ascii(out: &mut String, ch: char, count: usize) {
    for _ in 0..count {
        out.push(ch);
    }
}

/// Pure-Rust validated integer formatter (~80 LOC) replacing Win32 `wsprintfW`.
///
/// Rejects unsafe/CWE-134 format strings cleanly (returning `""`) and matches Win32 `wsprintfW`
/// formatting semantics for `d`, `i`, `u`, `x`, `X`, `o`, `c` without any `core::fmt` overhead.
pub fn format_int_64(fmt: &str, val: i64, is_64bit: bool) -> String {
    let Some(spec_opt) = parse_validated_int_fmt(fmt) else {
        return String::new();
    };
    let Some(sp) = spec_opt else {
        let mut out = String::with_capacity(fmt.len());
        push_unescaped_percent(&mut out, fmt);
        return out;
    };

    let mut out = String::with_capacity(fmt.len() + 32);
    push_unescaped_percent(&mut out, &fmt[..sp.spec_start]);

    let use_64 = is_64bit && sp.is_wide64;
    let mut prefix = "";
    let mut digits = [0u8; 24];
    let mut dstart = digits.len();

    if sp.spec == b'c' {
        let ch = char::from_u32((val as u16) as u32).unwrap_or('\u{FFFD}');
        let pad = sp.width.saturating_sub(1);
        if !sp.left_align {
            push_repeat_ascii(&mut out, ' ', pad);
        }
        out.push(ch);
        if sp.left_align {
            push_repeat_ascii(&mut out, ' ', pad);
        }
        push_unescaped_percent(&mut out, &fmt[sp.spec_end..]);
        return out;
    }

    let uval = if use_64 { val as u64 } else { (val as u32) as u64 };
    let (radix, upper, mag): (u64, bool, u64) = match sp.spec {
        b'd' | b'i' => {
            let signed = if use_64 { val } else { val as i32 as i64 };
            if signed < 0 {
                prefix = "-";
            } else if sp.plus_sign {
                prefix = "+";
            } else if sp.space_sign {
                prefix = " ";
            }
            (10, false, signed.unsigned_abs())
        }
        b'u' => (10, false, uval),
        b'o' => {
            if sp.alt_form && uval != 0 {
                prefix = "0";
            }
            (8, false, uval)
        }
        b'x' | b'X' => {
            let up = sp.spec == b'X';
            if sp.alt_form && uval != 0 {
                prefix = if up { "0X" } else { "0x" };
            }
            (16, up, uval)
        }
        _ => unreachable!(),
    };

    let hex_tbl = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    if !(mag == 0 && sp.precision == Some(0)) {
        let mut n = mag;
        loop {
            dstart -= 1;
            digits[dstart] = hex_tbl[(n % radix) as usize];
            n /= radix;
            if n == 0 {
                break;
            }
        }
    }
    let dlen = digits.len() - dstart;
    let prec_zeros = sp.precision.unwrap_or(0).saturating_sub(dlen);

    // Match Win32 `wsprintfW`: with `#` + `0` on `%#08x`, `0x` is emitted outside the zero-padded width.
    let zero_fill = sp.zero_pad && !sp.left_align && sp.precision.is_none();
    let effective_len = if zero_fill && sp.alt_form && matches!(sp.spec, b'x' | b'X') {
        dlen + prec_zeros
    } else {
        prefix.len() + dlen + prec_zeros
    };
    let pad = sp.width.saturating_sub(effective_len);

    if !sp.left_align && !zero_fill {
        push_repeat_ascii(&mut out, ' ', pad);
    }
    out.push_str(prefix);
    push_repeat_ascii(&mut out, '0', prec_zeros + if zero_fill { pad } else { 0 });
    // SAFETY: digits[dstart..] contains only ASCII hex/decimal characters.
    out.push_str(unsafe { std::str::from_utf8_unchecked(&digits[dstart..]) });
    if sp.left_align {
        push_repeat_ascii(&mut out, ' ', pad);
    }

    push_unescaped_percent(&mut out, &fmt[sp.spec_end..]);
    out
}

/// Convenience wrapper matching pointer-width integer formatting (`IntFmt` / `Int64Fmt`).
#[inline]
pub fn format_nsis_int(fmt: &str, val: isize, is_64bit: bool) -> String {
    format_int_64(fmt, val as i64, is_64bit)
}
