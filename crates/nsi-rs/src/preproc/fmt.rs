//! Date/time (`!define /date`, `/utcdate`) and C-`printf` integer (`!define /intfmt`) formatters.

use chrono::{DateTime, Local, Utc};

pub(super) fn utc_datetime_from_epoch(epoch: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(epoch, 0).unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

/// Translate Windows MSVC `%#` strftime modifiers into chrono-compatible specifiers.
fn normalize_windows_strftime(fmt: &str) -> String {
    let mut out = String::with_capacity(fmt.len());
    let mut chars = fmt.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match chars.peek().copied() {
            Some('%') => {
                chars.next();
                out.push_str("%%");
            }
            Some('#') => {
                chars.next();
                match chars.next() {
                    Some(
                        spec @ ('d' | 'm' | 'H' | 'I' | 'M' | 'S' | 'j' | 'U' | 'W' | 'y' | 'e'),
                    ) => {
                        out.push_str("%-");
                        out.push(spec);
                    }
                    Some('Y') => out.push_str("%Y"),
                    Some('c') => out.push_str("%A, %B %-d, %Y %H:%M:%S"),
                    Some('x') => out.push_str("%A, %B %-d, %Y"),
                    Some(other) => {
                        out.push('%');
                        out.push(other);
                    }
                    None => out.push_str("%#"),
                }
            }
            _ => out.push('%'),
        }
    }
    out
}

pub(super) fn format_strftime_local(fmt: &str, source_date_epoch: Option<i64>) -> String {
    if let Some(epoch) = source_date_epoch {
        return format_strftime_utc(fmt, Some(epoch));
    }
    let norm = normalize_windows_strftime(fmt);
    let now = Local::now();
    let mut out = String::new();
    if std::fmt::Write::write_fmt(&mut out, format_args!("{}", now.format(&norm))).is_ok() {
        out
    } else {
        String::new()
    }
}

pub(super) fn format_strftime_utc(fmt: &str, source_date_epoch: Option<i64>) -> String {
    let norm = normalize_windows_strftime(fmt);
    let now = match source_date_epoch {
        Some(epoch) => utc_datetime_from_epoch(epoch),
        None => Utc::now(),
    };
    let mut out = String::new();
    if std::fmt::Write::write_fmt(&mut out, format_args!("{}", now.format(&norm))).is_ok() {
        out
    } else {
        String::new()
    }
}

/// Maximum allowed field width in `format_intfmt` (`!define /intfmt`).
pub const MAX_INTFMT_WIDTH: usize = 4096;
/// Maximum allowed precision in `format_intfmt` (`!define /intfmt`).
pub const MAX_INTFMT_PRECISION: usize = 4096;
/// Maximum allowed total output length in bytes for `format_intfmt` (`!define /intfmt`).
pub const MAX_INTFMT_OUTPUT_BYTES: usize = 16_384;

fn push_bounded(out: &mut String, s: &str, max_bytes: usize, strict: bool) -> std::result::Result<(), String> {
    if out.len().saturating_add(s.len()) <= max_bytes {
        out.push_str(s);
        return Ok(());
    }
    if strict {
        return Err(format!(
            "!define /intfmt: formatted output exceeds maximum length ({max_bytes} bytes)"
        ));
    }
    let rem = max_bytes.saturating_sub(out.len());
    if rem > 0 {
        let mut end = rem.min(s.len());
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&s[..end]);
    }
    Ok(())
}

fn push_repeat_bounded(
    out: &mut String,
    ch: char,
    count: usize,
    max_bytes: usize,
    strict: bool,
) -> std::result::Result<(), String> {
    let ch_len = ch.len_utf8();
    let byte_count = count.saturating_mul(ch_len);
    if out.len().saturating_add(byte_count) <= max_bytes {
        out.extend(std::iter::repeat_n(ch, count));
        return Ok(());
    }
    if strict {
        return Err(format!(
            "!define /intfmt: formatted output exceeds maximum length ({max_bytes} bytes)"
        ));
    }
    let rem = max_bytes.saturating_sub(out.len()) / ch_len;
    out.extend(std::iter::repeat_n(ch, rem));
    Ok(())
}

/// Safe Rust C-`printf` integer formatter for `!define /intfmt` (`%d`, `%i`, `%u`, `%x`, `%X`, `%o`, `%c`, `%%`).
///
/// Clamps `width` / `precision` to [`MAX_INTFMT_WIDTH`] / [`MAX_INTFMT_PRECISION`] and caps total
/// output length at [`MAX_INTFMT_OUTPUT_BYTES`] so direct callers cannot trigger OOM allocations.
pub fn format_intfmt(fmt: &str, value: i32) -> String {
    format_intfmt_inner(fmt, value, false).unwrap_or_default()
}

/// Fallible variant used by `!define /intfmt` that rejects widths, precisions, or total outputs
/// exceeding [`MAX_INTFMT_WIDTH`], [`MAX_INTFMT_PRECISION`], or [`MAX_INTFMT_OUTPUT_BYTES`].
pub(super) fn try_format_intfmt(fmt: &str, value: i32) -> std::result::Result<String, String> {
    format_intfmt_inner(fmt, value, true)
}

fn format_intfmt_inner(fmt: &str, value: i32, strict: bool) -> std::result::Result<String, String> {
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if out.len() >= MAX_INTFMT_OUTPUT_BYTES {
            if strict {
                return Err(format!(
                    "!define /intfmt: formatted output exceeds maximum length ({MAX_INTFMT_OUTPUT_BYTES} bytes)"
                ));
            }
            break;
        }
        if chars[i] != '%' {
            let mut buf = [0u8; 4];
            push_bounded(&mut out, chars[i].encode_utf8(&mut buf), MAX_INTFMT_OUTPUT_BYTES, strict)?;
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            push_bounded(&mut out, "%", MAX_INTFMT_OUTPUT_BYTES, strict)?;
            break;
        }
        if chars[i] == '%' {
            push_bounded(&mut out, "%", MAX_INTFMT_OUTPUT_BYTES, strict)?;
            i += 1;
            continue;
        }

        let mut left_align = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        let mut alt_form = false;
        let mut zero_pad = false;

        while i < chars.len() {
            match chars[i] {
                '-' => left_align = true,
                '+' => plus_sign = true,
                ' ' => space_sign = true,
                '#' => alt_form = true,
                '0' => zero_pad = true,
                _ => break,
            }
            i += 1;
        }

        let mut width: usize = 0;
        while i < chars.len() && chars[i].is_ascii_digit() {
            width = width
                .saturating_mul(10)
                .saturating_add((chars[i] as u8 - b'0') as usize);
            i += 1;
        }
        if width > MAX_INTFMT_WIDTH {
            if strict {
                return Err(format!(
                    "!define /intfmt: field width {width} exceeds maximum ({MAX_INTFMT_WIDTH})"
                ));
            }
            width = MAX_INTFMT_WIDTH;
        }

        let mut precision: Option<usize> = None;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            let mut p = 0usize;
            while i < chars.len() && chars[i].is_ascii_digit() {
                p = p
                    .saturating_mul(10)
                    .saturating_add((chars[i] as u8 - b'0') as usize);
                i += 1;
            }
            if p > MAX_INTFMT_PRECISION {
                if strict {
                    return Err(format!(
                        "!define /intfmt: precision {p} exceeds maximum ({MAX_INTFMT_PRECISION})"
                    ));
                }
                p = MAX_INTFMT_PRECISION;
            }
            precision = Some(p);
        }

        // Optional length modifiers (`h`, `hh`, `l`, `ll`, `z`, `j`, `t`, `I32`, `I64`, `I`)
        if i + 2 < chars.len()
            && chars[i] == 'I'
            && ((chars[i + 1] == '3' && chars[i + 2] == '2')
                || (chars[i + 1] == '6' && chars[i + 2] == '4'))
        {
            i += 3;
        } else if i < chars.len() && chars[i] == 'I' {
            i += 1;
        } else {
            while i < chars.len() && matches!(chars[i], 'h' | 'l' | 'z' | 'j' | 't') {
                i += 1;
            }
        }

        if i >= chars.len() {
            break;
        }
        let spec = chars[i];
        i += 1;

        if spec == 'c' {
            // Safe non-NUL, non-zero-padded `%c` (precision and `0` flag do not apply to `%c`).
            let ch_str = match char::from_u32(value as u32) {
                Some(ch) if ch != '\0' => ch.to_string(),
                _ => String::new(),
            };
            let len = ch_str.chars().count();
            if len < width {
                let pad = width - len;
                if left_align {
                    push_bounded(&mut out, &ch_str, MAX_INTFMT_OUTPUT_BYTES, strict)?;
                    push_repeat_bounded(&mut out, ' ', pad, MAX_INTFMT_OUTPUT_BYTES, strict)?;
                } else {
                    push_repeat_bounded(&mut out, ' ', pad, MAX_INTFMT_OUTPUT_BYTES, strict)?;
                    push_bounded(&mut out, &ch_str, MAX_INTFMT_OUTPUT_BYTES, strict)?;
                }
            } else {
                push_bounded(&mut out, &ch_str, MAX_INTFMT_OUTPUT_BYTES, strict)?;
            }
            continue;
        }

        let (prefix, mut digits) = match spec {
            'd' | 'i' => {
                let sign = if value < 0 {
                    "-"
                } else if plus_sign {
                    "+"
                } else if space_sign {
                    " "
                } else {
                    ""
                };
                let mag = (value as i64).unsigned_abs();
                let d = if precision == Some(0) && mag == 0 {
                    String::new()
                } else {
                    mag.to_string()
                };
                (sign.to_string(), d)
            }
            'u' => {
                let mag = value as u32;
                let d = if precision == Some(0) && mag == 0 {
                    String::new()
                } else {
                    mag.to_string()
                };
                (String::new(), d)
            }
            'x' => {
                let mag = value as u32;
                let pfx = if alt_form && mag != 0 { "0x" } else { "" };
                let d = if precision == Some(0) && mag == 0 {
                    String::new()
                } else {
                    format!("{mag:x}")
                };
                (pfx.to_string(), d)
            }
            'X' => {
                let mag = value as u32;
                let pfx = if alt_form && mag != 0 { "0X" } else { "" };
                let d = if precision == Some(0) && mag == 0 {
                    String::new()
                } else {
                    format!("{mag:X}")
                };
                (pfx.to_string(), d)
            }
            'o' => {
                let mag = value as u32;
                let mut d = if precision == Some(0) && mag == 0 {
                    String::new()
                } else {
                    format!("{mag:o}")
                };
                // ISO C `#` flag for `%o`: increase precision if needed so first digit is `'0'`.
                if let Some(prec) = precision {
                    if d.len() < prec {
                        let zeros = "0".repeat(prec - d.len());
                        d.insert_str(0, &zeros);
                    }
                }
                if alt_form && !d.starts_with('0') {
                    d.insert(0, '0');
                }
                (String::new(), d)
            }
            other => {
                let mut buf = [0u8; 4];
                push_bounded(&mut out, "%", MAX_INTFMT_OUTPUT_BYTES, strict)?;
                push_bounded(&mut out, other.encode_utf8(&mut buf), MAX_INTFMT_OUTPUT_BYTES, strict)?;
                continue;
            }
        };

        if spec != 'o' {
            if let Some(prec) = precision {
                if digits.len() < prec {
                    let zeros = "0".repeat(prec - digits.len());
                    digits.insert_str(0, &zeros);
                }
            }
        }

        let total_len = prefix.len() + digits.len();
        if total_len < width {
            let pad = width - total_len;
            if left_align {
                push_bounded(&mut out, &prefix, MAX_INTFMT_OUTPUT_BYTES, strict)?;
                push_bounded(&mut out, &digits, MAX_INTFMT_OUTPUT_BYTES, strict)?;
                push_repeat_bounded(&mut out, ' ', pad, MAX_INTFMT_OUTPUT_BYTES, strict)?;
            } else if zero_pad && precision.is_none() {
                push_bounded(&mut out, &prefix, MAX_INTFMT_OUTPUT_BYTES, strict)?;
                push_repeat_bounded(&mut out, '0', pad, MAX_INTFMT_OUTPUT_BYTES, strict)?;
                push_bounded(&mut out, &digits, MAX_INTFMT_OUTPUT_BYTES, strict)?;
            } else {
                push_repeat_bounded(&mut out, ' ', pad, MAX_INTFMT_OUTPUT_BYTES, strict)?;
                push_bounded(&mut out, &prefix, MAX_INTFMT_OUTPUT_BYTES, strict)?;
                push_bounded(&mut out, &digits, MAX_INTFMT_OUTPUT_BYTES, strict)?;
            }
        } else {
            push_bounded(&mut out, &prefix, MAX_INTFMT_OUTPUT_BYTES, strict)?;
            push_bounded(&mut out, &digits, MAX_INTFMT_OUTPUT_BYTES, strict)?;
        }
    }

    Ok(out)
}
