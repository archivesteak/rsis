//! Primitive coercions, JS equality, `parseInt`, UTF-16 string helpers, and bounded JSON
//! conversions for compile-time values.

use std::rc::Rc;

use indexmap::IndexMap;

use super::{EvalValue, MAX_JSON_DEPTH};
use crate::ts::error::{TsError, TsSpan};

impl<'a> EvalValue<'a> {
    pub(super) fn is_truthy(&self) -> bool {
        match self {
            Self::Undefined | Self::Null => false,
            Self::Bool(b) => *b,
            Self::Number(n) => *n != 0.0 && !n.is_nan(),
            Self::String(s) => !s.is_empty(),
            Self::Array(_) | Self::Object(_) | Self::Function(_) | Self::Builtin(_) => true,
        }
    }

    pub(super) fn is_nullish(&self) -> bool {
        matches!(self, Self::Null | Self::Undefined)
    }

    pub(super) fn to_js_string(&self) -> String {
        self.to_js_string_bounded(MAX_JSON_DEPTH)
    }

    fn to_js_string_bounded(&self, remaining_depth: usize) -> String {
        if remaining_depth == 0 {
            return String::new();
        }
        match self {
            Self::Undefined => "undefined".to_string(),
            Self::Null => "null".to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Number(n) => {
                if n.is_nan() {
                    "NaN".to_string()
                } else if *n == 0.0 {
                    "0".to_string()
                } else if n.is_infinite() {
                    if n.is_sign_positive() {
                        "Infinity".to_string()
                    } else {
                        "-Infinity".to_string()
                    }
                } else if n.fract() == 0.0 && n.abs() < (i64::MAX as f64) {
                    format!("{}", *n as i64)
                } else {
                    format!("{n}")
                }
            }
            Self::String(s) => s.clone(),
            Self::Array(arr) => arr
                .borrow()
                .items
                .iter()
                .map(|v| {
                    if v.is_nullish() {
                        String::new()
                    } else {
                        v.to_js_string_bounded(remaining_depth - 1)
                    }
                })
                .collect::<Vec<_>>()
                .join(","),
            Self::Object(_) => "[object Object]".to_string(),
            Self::Function(_) | Self::Builtin(_) => "[Function]".to_string(),
        }
    }

    /// JS `ToNumber` coercion returning `None` when the result is `NaN` (e.g. `undefined`, `"abc"`).
    pub(super) fn to_number(&self) -> Option<f64> {
        self.to_number_bounded(MAX_JSON_DEPTH)
    }

    fn to_number_bounded(&self, remaining_depth: usize) -> Option<f64> {
        if remaining_depth == 0 {
            return None;
        }
        match self {
            Self::Number(n) => {
                if n.is_nan() {
                    None
                } else {
                    Some(*n)
                }
            }
            Self::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Self::Null => Some(0.0),
            Self::Undefined => None,
            Self::String(s) => parse_js_number_str(s),
            Self::Array(arr) => {
                let b = arr.borrow();
                match b.items.len() {
                    0 => Some(0.0),
                    1 => b.items[0].to_number_bounded(remaining_depth - 1),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub(super) fn type_of(&self) -> &'static str {
        match self {
            Self::Undefined => "undefined",
            Self::Null | Self::Array(_) | Self::Object(_) => "object",
            Self::Bool(_) => "boolean",
            Self::Number(_) => "number",
            Self::String(_) => "string",
            Self::Function(_) | Self::Builtin(_) => "function",
        }
    }

    /// Best-effort conversion of pure compile-time values to JSON with a strict recursion depth cap.
    pub(super) fn to_pure_json(&self) -> Option<serde_json::Value> {
        self.to_pure_json_bounded(MAX_JSON_DEPTH)
    }

    pub(super) fn to_pure_json_bounded(&self, remaining_depth: usize) -> Option<serde_json::Value> {
        if remaining_depth == 0 {
            return None;
        }
        match self {
            Self::Null | Self::Undefined => Some(serde_json::Value::Null),
            Self::Bool(b) => Some(serde_json::Value::Bool(*b)),
            Self::Number(n) => {
                if !n.is_finite() {
                    return None;
                }
                if n.fract() == 0.0 && *n >= (i64::MIN as f64) && *n < 9_223_372_036_854_775_808.0 {
                    Some(serde_json::Value::Number(serde_json::Number::from(
                        *n as i64,
                    )))
                } else {
                    serde_json::Number::from_f64(*n).map(serde_json::Value::Number)
                }
            }
            Self::String(s) => Some(serde_json::Value::String(s.clone())),
            Self::Array(arr) => {
                let b = arr.borrow();
                let mut out = Vec::with_capacity(b.items.len());
                for item in &b.items {
                    out.push(item.to_pure_json_bounded(remaining_depth - 1)?);
                }
                Some(serde_json::Value::Array(out))
            }
            Self::Object(map) => {
                let b = map.borrow();
                let mut out = serde_json::Map::with_capacity(b.entries.len());
                for (k, v) in &b.entries {
                    if let Some(jv) = v.to_pure_json_bounded(remaining_depth - 1) {
                        out.insert(k.clone(), jv);
                    }
                }
                Some(serde_json::Value::Object(out))
            }
            Self::Function(_) | Self::Builtin(_) => None,
        }
    }

    pub(super) fn from_json_checked(
        val: serde_json::Value,
        span: TsSpan,
    ) -> Result<Self, TsError> {
        Self::from_json_bounded(val, MAX_JSON_DEPTH, &span)
    }

    fn from_json_bounded(
        val: serde_json::Value,
        remaining_depth: usize,
        span: &TsSpan,
    ) -> Result<Self, TsError> {
        if remaining_depth == 0 {
            return Err(TsError::eval(
                span.clone(),
                format!("JSON nesting depth exceeded maximum ({MAX_JSON_DEPTH})"),
            ));
        }
        match val {
            serde_json::Value::Null => Ok(Self::Null),
            serde_json::Value::Bool(b) => Ok(Self::Bool(b)),
            serde_json::Value::Number(n) => Ok(Self::Number(n.as_f64().unwrap_or(0.0))),
            serde_json::Value::String(s) => Ok(Self::String(s)),
            serde_json::Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(Self::from_json_bounded(item, remaining_depth - 1, span)?);
                }
                Ok(Self::array(out))
            }
            serde_json::Value::Object(map) => {
                let mut out = IndexMap::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k, Self::from_json_bounded(v, remaining_depth - 1, span)?);
                }
                Ok(Self::object(out))
            }
        }
    }

    pub(super) fn strict_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Undefined, Self::Undefined) | (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Number(a), Self::Number(b)) => a == b,
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => Rc::ptr_eq(a, b),
            (Self::Object(a), Self::Object(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }

    /// ECMAScript Abstract Equality Comparison (`==`) without stringifying `null`/`undefined`/`bool`.
    pub(super) fn abstract_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Undefined, Self::Undefined)
            | (Self::Null, Self::Null)
            | (Self::Undefined, Self::Null)
            | (Self::Null, Self::Undefined) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Number(a), Self::Number(b)) => a == b,
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => Rc::ptr_eq(a, b),
            (Self::Object(a), Self::Object(b)) => Rc::ptr_eq(a, b),
            (Self::Number(n), Self::String(s)) | (Self::String(s), Self::Number(n)) => {
                match parse_js_number_str(s) {
                    Some(parsed) => *n == parsed,
                    None => false,
                }
            }
            (Self::Bool(b), rhs) => Self::Number(if *b { 1.0 } else { 0.0 }).abstract_eq(rhs),
            (lhs, Self::Bool(b)) => lhs.abstract_eq(&Self::Number(if *b { 1.0 } else { 0.0 })),
            _ => false,
        }
    }
}

fn parse_js_number_str(raw: &str) -> Option<f64> {
    let t = raw.trim();
    if t.is_empty() {
        return Some(0.0);
    }
    if t == "Infinity" || t == "+Infinity" {
        return Some(f64::INFINITY);
    }
    if t == "-Infinity" {
        return Some(f64::NEG_INFINITY);
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok().map(|v| v as f64);
    }
    if let Some(bin) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        if bin.is_empty() || !bin.bytes().all(|b| matches!(b, b'0' | b'1')) {
            return None;
        }
        return u64::from_str_radix(bin, 2).ok().map(|v| v as f64);
    }
    if let Some(oct) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        if oct.is_empty() || !oct.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        return u64::from_str_radix(oct, 8).ok().map(|v| v as f64);
    }
    // Reject Rust-accepted case-insensitive "inf"/"nan" spellings outside JS grammar.
    if t.eq_ignore_ascii_case("inf")
        || t.eq_ignore_ascii_case("+inf")
        || t.eq_ignore_ascii_case("-inf")
        || t.eq_ignore_ascii_case("infinity")
        || t.eq_ignore_ascii_case("+infinity")
        || t.eq_ignore_ascii_case("-infinity")
        || t.eq_ignore_ascii_case("nan")
        || t.eq_ignore_ascii_case("+nan")
        || t.eq_ignore_ascii_case("-nan")
    {
        return None;
    }
    let parsed = t.parse::<f64>().ok()?;
    if parsed.is_nan() {
        None
    } else {
        Some(parsed)
    }
}

/// ECMAScript-compatible `parseInt(string, radix?)`.
pub(super) fn js_parse_int(raw: &str, radix_arg: Option<f64>) -> f64 {
    let mut s = raw.trim_start();
    let mut sign = 1.0f64;
    if let Some(rest) = s.strip_prefix('-') {
        sign = -1.0;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    }

    let mut radix: i32 = match radix_arg {
        None => 0,
        Some(n) if !n.is_finite() => 0,
        Some(n) => {
            let truncated = n.trunc();
            // JS `ToInt32` wraps large numbers; for normal inputs just convert.
            if truncated < (i32::MIN as f64) || truncated > (i32::MAX as f64) {
                0
            } else {
                truncated as i32
            }
        }
    };

    let mut strip_prefix = true;
    if radix != 0 {
        if !(2..=36).contains(&radix) {
            return f64::NAN;
        }
        if radix != 16 {
            strip_prefix = false;
        }
    } else {
        radix = 10;
    }

    if strip_prefix {
        if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            radix = 16;
            s = rest;
        }
    }

    let base = radix as u32;
    let mut acc = 0.0f64;
    let mut saw_digit = false;
    for ch in s.chars() {
        let Some(digit) = ch.to_digit(base) else {
            break;
        };
        saw_digit = true;
        acc = acc * (base as f64) + (digit as f64);
    }
    if !saw_digit {
        f64::NAN
    } else {
        let result = sign * acc;
        if result == 0.0 {
            0.0
        } else {
            result
        }
    }
}

/// Convert a JS number to a string with an optional radix in `2..=36`.
pub(super) fn js_number_to_radix(n: f64, radix: u32) -> String {
    if radix == 10 || !n.is_finite() {
        return EvalValue::Number(n).to_js_string();
    }
    let neg = n < 0.0;
    let mut v = n.abs().trunc() as u128;
    if v == 0 {
        return "0".to_string();
    }
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut buf = Vec::new();
    let base = radix as u128;
    while v > 0 {
        buf.push(DIGITS[(v % base) as usize]);
        v /= base;
    }
    if neg {
        buf.push(b'-');
    }
    buf.reverse();
    String::from_utf8(buf).unwrap_or_else(|_| EvalValue::Number(n).to_js_string())
}

/// UTF-16 code-unit `indexOf`, matching `.length` and the stub VM.
pub(super) fn utf16_index_of(hay: &str, needle: &str, from_pos: Option<isize>) -> isize {
    let hay_units: Vec<u16> = hay.encode_utf16().collect();
    let needle_units: Vec<u16> = needle.encode_utf16().collect();
    let start = from_pos.unwrap_or(0).max(0) as usize;
    if start > hay_units.len() {
        return if needle_units.is_empty() {
            hay_units.len() as isize
        } else {
            -1
        };
    }
    if needle_units.is_empty() {
        return start as isize;
    }
    if needle_units.len() > hay_units.len() - start {
        return -1;
    }
    let last = hay_units.len() - needle_units.len();
    for i in start..=last {
        if hay_units[i..i + needle_units.len()] == needle_units[..] {
            return i as isize;
        }
    }
    -1
}

/// UTF-16 code-unit `slice` / `substring` (swapping bounds when `is_substring && start > end`).
pub(super) fn utf16_slice(
    s: &str,
    start_raw: Option<f64>,
    end_raw: Option<f64>,
    is_substring: bool,
) -> String {
    let units: Vec<u16> = s.encode_utf16().collect();
    let len = units.len() as isize;
    let to_idx = |raw: Option<f64>, default: isize| -> isize {
        match raw {
            None => default,
            Some(n) if n.is_nan() => 0,
            Some(n) if n.is_infinite() => {
                if n.is_sign_positive() {
                    len
                } else {
                    0
                }
            }
            Some(n) => n.trunc() as isize,
        }
    };
    let norm = |raw: isize| -> usize {
        let v = if raw < 0 && !is_substring {
            (len + raw).max(0)
        } else {
            raw.max(0)
        };
        v.min(len) as usize
    };
    let mut start = norm(to_idx(start_raw, 0));
    let mut end = norm(to_idx(end_raw, len));
    if is_substring && start > end {
        std::mem::swap(&mut start, &mut end);
    }
    if start < end {
        String::from_utf16_lossy(&units[start..end])
    } else {
        String::new()
    }
}

/// UTF-16 code-unit element lookup (`str[idx]`).
pub(super) fn utf16_char_at(s: &str, idx: usize) -> Option<String> {
    let unit = s.encode_utf16().nth(idx)?;
    Some(String::from_utf16_lossy(&[unit]))
}
