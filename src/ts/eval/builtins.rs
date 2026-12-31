//! Built-in namespaces, UTF-16 string methods, reference-mutating & higher-order array methods
//! (including `reduce`, `indexOf`, `findIndex`, `sort`, `shift`, `unshift`), primitive `.toString()`,
//! and explicitly gated `process.env` / `RSIS_DEFINES`.

use std::rc::Rc;

use indexmap::IndexMap;
use oxc_span::Span;

use super::value::{js_number_to_radix, utf16_char_at, utf16_index_of, utf16_slice};
use super::{
    BuiltinHelper, EvalEngine, EvalErr, EvalValue, FnAst, ModuleId, MAX_COLLECTION_ITEMS,
    MAX_EVAL_STRING_BYTES,
};
use crate::ts::error::TsError;

const MAX_REPEAT_COUNT: usize = 10_000;

/// Returns `true` if `(ns, method)` is a supported static compile-time builtin method.
pub(super) fn is_static_builtin(ns: &str, method: &str) -> bool {
    matches!(
        (ns, method),
        ("Array", "isArray")
            | ("Object", "keys" | "values" | "entries" | "fromEntries" | "assign")
            | ("Math", "floor" | "ceil" | "round" | "trunc" | "abs" | "min" | "max")
            | ("JSON", "stringify" | "parse")
    )
}

fn callback_wants_array_arg(cb: &EvalValue<'_>) -> bool {
    match cb {
        EvalValue::Function(closure) => match closure.ast {
            FnAst::Function(f) => f.params.items.len() >= 3 || f.params.rest.is_some(),
            FnAst::Arrow(a) => a.params.items.len() >= 3 || a.params.rest.is_some(),
        },
        _ => false,
    }
}

fn js_math_round(x: f64) -> f64 {
    if !x.is_finite() || x == 0.0 {
        return x;
    }
    if (-0.5..0.0).contains(&x) {
        return -0.0;
    }
    (x + 0.5).floor()
}

fn js_replace_bounded(
    src: &str,
    from: &str,
    to: &str,
    replace_all: bool,
    max_bytes: usize,
) -> Result<String, String> {
    if from.is_empty() {
        if !replace_all {
            let total = to.len().saturating_add(src.len());
            if total > max_bytes {
                return Err(format!(
                    "compile-time string size ({total} bytes) exceeds maximum ({max_bytes} bytes)"
                ));
            }
            let mut out = String::with_capacity(total);
            out.push_str(to);
            out.push_str(src);
            return Ok(out);
        }
        let mut out = String::with_capacity(src.len().min(max_bytes));
        if to.len() > max_bytes {
            return Err(format!(
                "compile-time string size ({} bytes) exceeds maximum ({max_bytes} bytes)",
                to.len()
            ));
        }
        out.push_str(to);
        for ch in src.chars() {
            let add = ch.len_utf8().saturating_add(to.len());
            if out.len().saturating_add(add) > max_bytes {
                return Err(format!(
                    "compile-time string size exceeds maximum ({max_bytes} bytes)"
                ));
            }
            out.push(ch);
            out.push_str(to);
        }
        return Ok(out);
    }

    let mut out = String::with_capacity(src.len().min(max_bytes));
    let mut rest = src;
    loop {
        match rest.find(from) {
            Some(pos) => {
                let add = pos.saturating_add(to.len());
                if out.len().saturating_add(add) > max_bytes {
                    return Err(format!(
                        "compile-time string size exceeds maximum ({max_bytes} bytes)"
                    ));
                }
                out.push_str(&rest[..pos]);
                out.push_str(to);
                rest = &rest[pos + from.len()..];
                if !replace_all {
                    if out.len().saturating_add(rest.len()) > max_bytes {
                        return Err(format!(
                            "compile-time string size exceeds maximum ({max_bytes} bytes)"
                        ));
                    }
                    out.push_str(rest);
                    break;
                }
            }
            None => {
                if out.len().saturating_add(rest.len()) > max_bytes {
                    return Err(format!(
                        "compile-time string size exceeds maximum ({max_bytes} bytes)"
                    ));
                }
                out.push_str(rest);
                break;
            }
        }
    }
    Ok(out)
}

fn pad_utf16(s: &str, target_len: usize, fill: &str, start: bool, max_bytes: usize) -> Result<String, String> {
    let cur_units = s.encode_utf16().count();
    if cur_units >= target_len || fill.is_empty() {
        return Ok(s.to_string());
    }
    let needed = target_len - cur_units;
    let fill_units: Vec<u16> = fill.encode_utf16().collect();
    if fill_units.is_empty() {
        return Ok(s.to_string());
    }
    let mut pad_units = Vec::with_capacity(needed.min(max_bytes / 2));
    while pad_units.len() < needed {
        let rem = needed - pad_units.len();
        let take = rem.min(fill_units.len());
        pad_units.extend_from_slice(&fill_units[..take]);
        if pad_units.len().saturating_mul(2) > max_bytes {
            return Err(format!(
                "compile-time padded string exceeds maximum ({max_bytes} bytes)"
            ));
        }
    }
    let pad_str = String::from_utf16_lossy(&pad_units);
    if pad_str.len().saturating_add(s.len()) > max_bytes {
        return Err(format!(
            "compile-time padded string exceeds maximum ({max_bytes} bytes)"
        ));
    }
    if start {
        Ok(format!("{pad_str}{s}"))
    } else {
        Ok(format!("{s}{pad_str}"))
    }
}

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn eval_static_builtin_call(
        &mut self,
        mid: ModuleId,
        ns: &str,
        method: &str,
        args: &[EvalValue<'a>],
        span: Span,
    ) -> Result<Option<EvalValue<'a>>, EvalErr<'a>> {
        match (ns, method) {
            ("Array", "isArray") => Ok(Some(EvalValue::Bool(matches!(
                args.first(),
                Some(EvalValue::Array(_))
            )))),
            ("Object", "keys") => {
                let keys: Vec<EvalValue<'a>> = match args.first() {
                    Some(EvalValue::Object(obj)) => {
                        let b = obj.borrow();
                        let len = b.entries.len();
                        let ks = b.entries.keys().cloned().map(EvalValue::String).collect();
                        drop(b);
                        self.check_collection_alloc(mid, span, len)?;
                        ks
                    }
                    _ => Vec::new(),
                };
                Ok(Some(EvalValue::array(keys)))
            }
            ("Object", "values") => {
                let vals: Vec<EvalValue<'a>> = match args.first() {
                    Some(EvalValue::Object(obj)) => {
                        let b = obj.borrow();
                        let len = b.entries.len();
                        let vs = b.entries.values().cloned().collect();
                        drop(b);
                        self.check_collection_alloc(mid, span, len)?;
                        vs
                    }
                    _ => Vec::new(),
                };
                Ok(Some(EvalValue::array(vals)))
            }
            ("Object", "entries") => {
                let entries: Vec<EvalValue<'a>> = match args.first() {
                    Some(EvalValue::Object(obj)) => {
                        let b = obj.borrow();
                        let len = b.entries.len();
                        let es = b
                            .entries
                            .iter()
                            .map(|(k, v)| {
                                EvalValue::array(vec![EvalValue::String(k.clone()), v.clone()])
                            })
                            .collect();
                        drop(b);
                        self.check_collection_alloc(mid, span, len)?;
                        es
                    }
                    _ => Vec::new(),
                };
                Ok(Some(EvalValue::array(entries)))
            }
            ("Object", "fromEntries") => {
                let mut out = IndexMap::new();
                if let Some(EvalValue::Array(pairs_rc)) = args.first() {
                    let pairs = pairs_rc.borrow().items.clone();
                    self.check_collection_alloc(mid, span, pairs.len())?;
                    for p in pairs {
                        if let EvalValue::Array(kv_rc) = p {
                            let kv = kv_rc.borrow();
                            if kv.items.len() >= 2 {
                                out.insert(kv.items[0].to_js_string(), kv.items[1].clone());
                            }
                        }
                    }
                }
                Ok(Some(EvalValue::object(out)))
            }
            ("Object", "assign") => {
                // Mutate target object in place (preserving JS reference semantics & source spans).
                let target_val = match args.first() {
                    Some(EvalValue::Object(t)) => EvalValue::Object(Rc::clone(t)),
                    _ => EvalValue::object(IndexMap::new()),
                };
                let EvalValue::Object(ref target_rc) = target_val else {
                    unreachable!();
                };
                for src in args.iter().skip(1) {
                    if let EvalValue::Object(src_rc) = src {
                        if Rc::ptr_eq(target_rc, src_rc) {
                            continue;
                        }
                        let (src_len, src_entries, src_kspans, src_vspans) = {
                            let s = src_rc.borrow();
                            (
                                s.entries.len(),
                                s.entries.clone(),
                                s.key_spans.clone(),
                                s.val_spans.clone(),
                            )
                        };
                        let projected = target_rc.borrow().entries.len().saturating_add(src_len);
                        self.check_collection_alloc(mid, span, projected)?;
                        let mut tgt = target_rc.borrow_mut();
                        for (k, v) in src_entries {
                            let ks = src_kspans.get(&k).copied();
                            let vs = src_vspans.get(&k).copied();
                            tgt.insert_spanned(k, v, ks, vs);
                        }
                    }
                }
                Ok(Some(target_val))
            }
            ("Math", "floor") => Ok(Some(EvalValue::Number(
                args.first()
                    .and_then(EvalValue::to_number)
                    .unwrap_or(f64::NAN)
                    .floor(),
            ))),
            ("Math", "ceil") => Ok(Some(EvalValue::Number(
                args.first()
                    .and_then(EvalValue::to_number)
                    .unwrap_or(f64::NAN)
                    .ceil(),
            ))),
            ("Math", "round") => Ok(Some(EvalValue::Number(js_math_round(
                args.first()
                    .and_then(EvalValue::to_number)
                    .unwrap_or(f64::NAN),
            )))),
            ("Math", "trunc") => Ok(Some(EvalValue::Number(
                args.first()
                    .and_then(EvalValue::to_number)
                    .unwrap_or(f64::NAN)
                    .trunc(),
            ))),
            ("Math", "abs") => Ok(Some(EvalValue::Number(
                args.first()
                    .and_then(EvalValue::to_number)
                    .unwrap_or(f64::NAN)
                    .abs(),
            ))),
            ("Math", "min") => {
                let mut acc = f64::INFINITY;
                for a in args {
                    let v = a.to_number().unwrap_or(f64::NAN);
                    if v.is_nan() {
                        return Ok(Some(EvalValue::Number(f64::NAN)));
                    }
                    if v < acc || (v == 0.0 && acc == 0.0 && v.is_sign_negative()) {
                        acc = v;
                    }
                }
                Ok(Some(EvalValue::Number(acc)))
            }
            ("Math", "max") => {
                let mut acc = f64::NEG_INFINITY;
                for a in args {
                    let v = a.to_number().unwrap_or(f64::NAN);
                    if v.is_nan() {
                        return Ok(Some(EvalValue::Number(f64::NAN)));
                    }
                    if v > acc || (v == 0.0 && acc == 0.0 && v.is_sign_positive()) {
                        acc = v;
                    }
                }
                Ok(Some(EvalValue::Number(acc)))
            }
            ("JSON", "stringify") => {
                let jv = args
                    .first()
                    .and_then(EvalValue::to_pure_json)
                    .unwrap_or(serde_json::Value::Null);
                let s = serde_json::to_string(&jv)
                    .map_err(|e| TsError::eval(self.span(mid, span), e.to_string()))?;
                self.check_string_alloc(mid, span, s.len())?;
                Ok(Some(EvalValue::String(s)))
            }
            ("JSON", "parse") => {
                let raw = args
                    .first()
                    .map(EvalValue::to_js_string)
                    .unwrap_or_default();
                self.charge_bytes(mid, span, raw.len())?;
                let jv: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
                    TsError::eval(self.span(mid, span), format!("JSON.parse failed: {e}"))
                })?;
                Ok(Some(EvalValue::from_json_checked(jv, self.span(mid, span))?))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn eval_method_call(
        &mut self,
        mid: ModuleId,
        receiver: EvalValue<'a>,
        method: &str,
        args: Vec<EvalValue<'a>>,
        span: Span,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        match receiver {
            EvalValue::Number(n) if method == "toString" => {
                let radix = match args.first() {
                    None | Some(EvalValue::Undefined) => 10u32,
                    Some(v) => {
                        let r = v.to_number().unwrap_or(f64::NAN).trunc();
                        if !(2.0..=36.0).contains(&r) {
                            return Err(TsError::eval(
                                self.span(mid, span),
                                "Number.prototype.toString() radix argument must be between 2 and 36",
                            )
                            .into());
                        }
                        r as u32
                    }
                };
                Ok(EvalValue::String(js_number_to_radix(n, radix)))
            }
            EvalValue::Bool(b) if method == "toString" => Ok(EvalValue::String(b.to_string())),
            EvalValue::Object(_) if method == "toString" => {
                Ok(EvalValue::String("[object Object]".to_string()))
            }
            EvalValue::String(s) => match method {
                "toString" => Ok(EvalValue::String(s)),
                "toLowerCase" => Ok(EvalValue::String(s.to_lowercase())),
                "toUpperCase" => Ok(EvalValue::String(s.to_uppercase())),
                "trim" => Ok(EvalValue::String(s.trim().to_string())),
                "trimStart" => Ok(EvalValue::String(s.trim_start().to_string())),
                "trimEnd" => Ok(EvalValue::String(s.trim_end().to_string())),
                "charAt" => {
                    let idx = args
                        .first()
                        .and_then(EvalValue::to_number)
                        .map(|n| if n.is_finite() && n >= 0.0 { n.trunc() as usize } else { usize::MAX })
                        .unwrap_or(0);
                    Ok(EvalValue::String(utf16_char_at(&s, idx).unwrap_or_default()))
                }
                "padStart" | "padEnd" => {
                    let target = args
                        .first()
                        .and_then(EvalValue::to_number)
                        .map(|n| if n.is_finite() && n > 0.0 { n.trunc() as usize } else { 0 })
                        .unwrap_or(0);
                    let fill = match args.get(1) {
                        None | Some(EvalValue::Undefined) => " ".to_string(),
                        Some(v) => v.to_js_string(),
                    };
                    let out = pad_utf16(&s, target, &fill, method == "padStart", MAX_EVAL_STRING_BYTES)
                        .map_err(|msg| TsError::eval(self.span(mid, span), msg))?;
                    self.charge_bytes(mid, span, out.len())?;
                    Ok(EvalValue::String(out))
                }
                "includes" => {
                    let sub = args
                        .first()
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    let pos = args
                        .get(1)
                        .and_then(EvalValue::to_number)
                        .map(|n| n.trunc() as isize);
                    Ok(EvalValue::Bool(utf16_index_of(&s, &sub, pos) >= 0))
                }
                "startsWith" => {
                    let sub = args
                        .first()
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    let pos = args
                        .get(1)
                        .and_then(EvalValue::to_number)
                        .map(|n| n.trunc().max(0.0) as usize)
                        .unwrap_or(0);
                    let hay_units: Vec<u16> = s.encode_utf16().collect();
                    let sub_units: Vec<u16> = sub.encode_utf16().collect();
                    let ok = pos <= hay_units.len() && hay_units[pos..].starts_with(&sub_units);
                    Ok(EvalValue::Bool(ok))
                }
                "endsWith" => {
                    let sub = args
                        .first()
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    let hay_units: Vec<u16> = s.encode_utf16().collect();
                    let sub_units: Vec<u16> = sub.encode_utf16().collect();
                    let end = match args.get(1) {
                        None | Some(EvalValue::Undefined) => hay_units.len(),
                        Some(v) => v
                            .to_number()
                            .map(|n| n.trunc().max(0.0) as usize)
                            .unwrap_or(0)
                            .min(hay_units.len()),
                    };
                    let ok = hay_units[..end].ends_with(&sub_units);
                    Ok(EvalValue::Bool(ok))
                }
                "indexOf" => {
                    let sub = args
                        .first()
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    let pos = args
                        .get(1)
                        .and_then(EvalValue::to_number)
                        .map(|n| n.trunc() as isize);
                    Ok(EvalValue::Number(utf16_index_of(&s, &sub, pos) as f64))
                }
                "replace" | "replaceAll" => {
                    let from = args
                        .first()
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    let to = args
                        .get(1)
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    let out = js_replace_bounded(
                        &s,
                        &from,
                        &to,
                        method == "replaceAll",
                        MAX_EVAL_STRING_BYTES,
                    )
                    .map_err(|msg| TsError::eval(self.span(mid, span), msg))?;
                    self.charge_bytes(mid, span, out.len())?;
                    Ok(EvalValue::String(out))
                }
                "split" => {
                    let limit = match args.get(1) {
                        None | Some(EvalValue::Undefined) => None,
                        Some(v) => Some(
                            v.to_number()
                                .map(|n| n.trunc().max(0.0) as usize)
                                .unwrap_or(0),
                        ),
                    };
                    if limit == Some(0) {
                        return Ok(EvalValue::array(Vec::new()));
                    }
                    let Some(sep_val) = args.first().filter(|v| !matches!(v, EvalValue::Undefined))
                    else {
                        return Ok(EvalValue::array(vec![EvalValue::String(s)]));
                    };
                    let sep = sep_val.to_js_string();
                    let max_take = limit.unwrap_or(MAX_COLLECTION_ITEMS + 1);
                    let mut parts: Vec<EvalValue<'a>> = Vec::new();
                    if sep.is_empty() {
                        for ch in s.chars().take(max_take) {
                            if parts.len() >= MAX_COLLECTION_ITEMS {
                                self.check_collection_alloc(mid, span, parts.len() + 1)?;
                            }
                            parts.push(EvalValue::String(ch.to_string()));
                        }
                    } else {
                        for p in s.split(&sep).take(max_take) {
                            if parts.len() >= MAX_COLLECTION_ITEMS {
                                self.check_collection_alloc(mid, span, parts.len() + 1)?;
                            }
                            parts.push(EvalValue::String(p.to_string()));
                        }
                    }
                    self.check_collection_alloc(mid, span, parts.len())?;
                    Ok(EvalValue::array(parts))
                }
                "slice" | "substring" => {
                    let is_substring = method == "substring";
                    let start = match args.first() {
                        None | Some(EvalValue::Undefined) => None,
                        Some(v) => Some(v.to_number().unwrap_or(f64::NAN)),
                    };
                    let end = match args.get(1) {
                        None | Some(EvalValue::Undefined) => None,
                        Some(v) => Some(v.to_number().unwrap_or(f64::NAN)),
                    };
                    let out = utf16_slice(&s, start, end, is_substring);
                    self.charge_bytes(mid, span, out.len())?;
                    Ok(EvalValue::String(out))
                }
                "repeat" => {
                    let count_f = args
                        .first()
                        .and_then(EvalValue::to_number)
                        .unwrap_or(f64::NAN);
                    if !count_f.is_finite() || count_f < 0.0 {
                        return Err(TsError::eval(
                            self.span(mid, span),
                            "String.prototype.repeat() count must be a non-negative finite integer",
                        )
                        .into());
                    }
                    let count = count_f.trunc() as usize;
                    if count > MAX_REPEAT_COUNT {
                        return Err(TsError::eval(
                            self.span(mid, span),
                            format!(
                                "String.prototype.repeat() count {count} exceeds maximum ({MAX_REPEAT_COUNT})"
                            ),
                        )
                        .into());
                    }
                    let total_bytes = s.len().saturating_mul(count);
                    self.check_string_alloc(mid, span, total_bytes)?;
                    Ok(EvalValue::String(s.repeat(count)))
                }
                _ => Err(TsError::eval(
                    self.span(mid, span),
                    format!("unsupported compile-time string method `.{method}()`"),
                )
                .into()),
            },
            EvalValue::Array(arr_rc) => match method {
                "toString" => Ok(EvalValue::String(EvalValue::Array(arr_rc).to_js_string())),
                "push" => {
                    let projected = arr_rc.borrow().items.len().saturating_add(args.len());
                    self.check_collection_alloc(mid, span, projected)?;
                    let mut arr = arr_rc.borrow_mut();
                    for item in args {
                        arr.push(item, Some((mid, span)));
                    }
                    Ok(EvalValue::Number(arr.items.len() as f64))
                }
                "pop" => Ok(arr_rc.borrow_mut().pop().unwrap_or(EvalValue::Undefined)),
                "shift" => {
                    let mut arr = arr_rc.borrow_mut();
                    if arr.items.is_empty() {
                        Ok(EvalValue::Undefined)
                    } else {
                        if !arr.item_spans.is_empty() {
                            arr.item_spans.remove(0);
                        }
                        Ok(arr.items.remove(0))
                    }
                }
                "unshift" => {
                    let projected = arr_rc.borrow().items.len().saturating_add(args.len());
                    self.check_collection_alloc(mid, span, projected)?;
                    let mut arr = arr_rc.borrow_mut();
                    let n = args.len();
                    let mut new_items = args;
                    new_items.append(&mut arr.items);
                    arr.items = new_items;
                    let mut new_spans = vec![Some((mid, span)); n];
                    new_spans.append(&mut arr.item_spans);
                    arr.item_spans = new_spans;
                    Ok(EvalValue::Number(arr.items.len() as f64))
                }
                "reverse" => {
                    arr_rc.borrow_mut().reverse();
                    Ok(EvalValue::Array(arr_rc))
                }
                "sort" => {
                    let cmp_cb = args.first().filter(|v| !matches!(v, EvalValue::Undefined)).cloned();
                    let (mut items, mut spans) = {
                        let b = arr_rc.borrow();
                        let mut sp = b.item_spans.clone();
                        sp.resize(b.items.len(), None);
                        (b.items.clone(), sp)
                    };
                    let mut pairs: Vec<(EvalValue<'a>, Option<(ModuleId, Span)>)> =
                        items.drain(..).zip(spans.drain(..)).collect();
                    // Stable insertion/merge sort so comparator callbacks can run safely without
                    // holding a RefCell borrow on `arr_rc`.
                    for i in 1..pairs.len() {
                        let mut j = i;
                        while j > 0 {
                            self.bump_step(mid, span)?;
                            let cmp_val = if let Some(ref cb) = cmp_cb {
                                let res = self.invoke_value(
                                    mid,
                                    cb.clone(),
                                    vec![pairs[j - 1].0.clone(), pairs[j].0.clone()],
                                    span,
                                )?;
                                res.to_number().unwrap_or(0.0)
                            } else {
                                let a = pairs[j - 1].0.to_js_string();
                                let b = pairs[j].0.to_js_string();
                                match a.cmp(&b) {
                                    std::cmp::Ordering::Less => -1.0,
                                    std::cmp::Ordering::Equal => 0.0,
                                    std::cmp::Ordering::Greater => 1.0,
                                }
                            };
                            if cmp_val > 0.0 {
                                pairs.swap(j - 1, j);
                                j -= 1;
                            } else {
                                break;
                            }
                        }
                    }
                    let mut arr = arr_rc.borrow_mut();
                    arr.items = pairs.iter().map(|(v, _)| v.clone()).collect();
                    arr.item_spans = pairs.iter().map(|(_, s)| *s).collect();
                    drop(arr);
                    Ok(EvalValue::Array(arr_rc))
                }
                "join" => {
                    let sep = args
                        .first()
                        .map(EvalValue::to_js_string)
                        .unwrap_or_else(|| ",".to_string());
                    let items = arr_rc.borrow().items.clone();
                    let mut joined = String::new();
                    for (idx, v) in items.iter().enumerate() {
                        if idx > 0 {
                            if joined.len().saturating_add(sep.len()) > MAX_EVAL_STRING_BYTES {
                                self.check_string_alloc(
                                    mid,
                                    span,
                                    joined.len().saturating_add(sep.len()),
                                )?;
                            }
                            joined.push_str(&sep);
                        }
                        if !v.is_nullish() {
                            let part = v.to_js_string();
                            if joined.len().saturating_add(part.len()) > MAX_EVAL_STRING_BYTES {
                                self.check_string_alloc(
                                    mid,
                                    span,
                                    joined.len().saturating_add(part.len()),
                                )?;
                            }
                            joined.push_str(&part);
                        }
                    }
                    self.charge_bytes(mid, span, joined.len())?;
                    Ok(EvalValue::String(joined))
                }
                "includes" | "indexOf" => {
                    let needle = args.first().cloned().unwrap_or(EvalValue::Undefined);
                    let b = arr_rc.borrow();
                    let len = b.items.len() as isize;
                    let from = match args.get(1) {
                        None | Some(EvalValue::Undefined) => 0usize,
                        Some(v) => {
                            let raw = v.to_number().map(|n| n.trunc() as isize).unwrap_or(0);
                            if raw < 0 {
                                (len + raw).max(0) as usize
                            } else {
                                raw.min(len) as usize
                            }
                        }
                    };
                    let found_idx = b.items[from..]
                        .iter()
                        .position(|v| v.strict_eq(&needle))
                        .map(|rel| from + rel);
                    if method == "includes" {
                        Ok(EvalValue::Bool(found_idx.is_some()))
                    } else {
                        Ok(EvalValue::Number(found_idx.map(|i| i as f64).unwrap_or(-1.0)))
                    }
                }
                "concat" => {
                    let (mut out_items, mut out_spans) = {
                        let b = arr_rc.borrow();
                        let mut sp = b.item_spans.clone();
                        sp.resize(b.items.len(), None);
                        (b.items.clone(), sp)
                    };
                    for a in args {
                        match a {
                            EvalValue::Array(more_rc) => {
                                let (more_items, more_spans) = {
                                    let mb = more_rc.borrow();
                                    let mut sp = mb.item_spans.clone();
                                    sp.resize(mb.items.len(), None);
                                    (mb.items.clone(), sp)
                                };
                                self.check_collection_alloc(
                                    mid,
                                    span,
                                    out_items.len().saturating_add(more_items.len()),
                                )?;
                                out_items.extend(more_items);
                                out_spans.extend(more_spans);
                            }
                            other => {
                                self.check_collection_alloc(
                                    mid,
                                    span,
                                    out_items.len().saturating_add(1),
                                )?;
                                out_items.push(other);
                                out_spans.push(Some((mid, span)));
                            }
                        }
                    }
                    Ok(EvalValue::array_spanned(out_items, out_spans, Some((mid, span))))
                }
                "slice" => {
                    let b = arr_rc.borrow();
                    let len = b.items.len() as isize;
                    let norm = |raw: isize| {
                        let v = if raw < 0 { (len + raw).max(0) } else { raw };
                        v.min(len) as usize
                    };
                    let start = norm(
                        args.first()
                            .and_then(EvalValue::to_number)
                            .map(|n| n as isize)
                            .unwrap_or(0),
                    );
                    let end = norm(
                        args.get(1)
                            .and_then(EvalValue::to_number)
                            .map(|n| n as isize)
                            .unwrap_or(len),
                    );
                    if start < end {
                        let items = b.items[start..end].to_vec();
                        let spans = (start..end)
                            .map(|i| b.item_spans.get(i).copied().flatten())
                            .collect();
                        Ok(EvalValue::array_spanned(items, spans, Some((mid, span))))
                    } else {
                        Ok(EvalValue::array(Vec::new()))
                    }
                }
                "flat" => {
                    let (src_items, src_spans) = {
                        let b = arr_rc.borrow();
                        let mut sp = b.item_spans.clone();
                        sp.resize(b.items.len(), None);
                        (b.items.clone(), sp)
                    };
                    let mut out_items = Vec::new();
                    let mut out_spans = Vec::new();
                    for (item, item_span) in src_items.into_iter().zip(src_spans) {
                        match item {
                            EvalValue::Array(sub_rc) => {
                                let (sub_items, sub_spans) = {
                                    let sb = sub_rc.borrow();
                                    let mut sp = sb.item_spans.clone();
                                    sp.resize(sb.items.len(), None);
                                    (sb.items.clone(), sp)
                                };
                                self.check_collection_alloc(
                                    mid,
                                    span,
                                    out_items.len().saturating_add(sub_items.len()),
                                )?;
                                out_items.extend(sub_items);
                                out_spans.extend(sub_spans);
                            }
                            other => {
                                self.check_collection_alloc(
                                    mid,
                                    span,
                                    out_items.len().saturating_add(1),
                                )?;
                                out_items.push(other);
                                out_spans.push(item_span);
                            }
                        }
                    }
                    Ok(EvalValue::array_spanned(out_items, out_spans, Some((mid, span))))
                }
                "map" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.map` requires a callback")
                    })?;
                    let wants_arr = callback_wants_array_arg(&cb);
                    let items = arr_rc.borrow().items.clone();
                    let arr_arg = wants_arr.then(|| EvalValue::Array(Rc::clone(&arr_rc)));
                    let mut out = Vec::with_capacity(items.len());
                    for (idx, item) in items.into_iter().enumerate() {
                        self.bump_step(mid, span)?;
                        let mut cb_args = vec![item, EvalValue::Number(idx as f64)];
                        if let Some(ref snap) = arr_arg {
                            cb_args.push(snap.clone());
                        }
                        let res = self.invoke_value(mid, cb.clone(), cb_args, span)?;
                        out.push(res);
                    }
                    self.check_collection_alloc(mid, span, out.len())?;
                    Ok(EvalValue::array(out))
                }
                "flatMap" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.flatMap` requires a callback")
                    })?;
                    let wants_arr = callback_wants_array_arg(&cb);
                    let items = arr_rc.borrow().items.clone();
                    let arr_arg = wants_arr.then(|| EvalValue::Array(Rc::clone(&arr_rc)));
                    let mut out = Vec::new();
                    for (idx, item) in items.into_iter().enumerate() {
                        self.bump_step(mid, span)?;
                        let mut cb_args = vec![item, EvalValue::Number(idx as f64)];
                        if let Some(ref snap) = arr_arg {
                            cb_args.push(snap.clone());
                        }
                        let res = self.invoke_value(mid, cb.clone(), cb_args, span)?;
                        match res {
                            EvalValue::Array(sub_rc) => {
                                let sub = sub_rc.borrow().items.clone();
                                self.check_collection_alloc(
                                    mid,
                                    span,
                                    out.len().saturating_add(sub.len()),
                                )?;
                                out.extend(sub);
                            }
                            other => {
                                self.check_collection_alloc(mid, span, out.len().saturating_add(1))?;
                                out.push(other);
                            }
                        }
                    }
                    Ok(EvalValue::array(out))
                }
                "filter" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.filter` requires a callback")
                    })?;
                    let wants_arr = callback_wants_array_arg(&cb);
                    let (items, spans) = {
                        let b = arr_rc.borrow();
                        let mut sp = b.item_spans.clone();
                        sp.resize(b.items.len(), None);
                        (b.items.clone(), sp)
                    };
                    let arr_arg = wants_arr.then(|| EvalValue::Array(Rc::clone(&arr_rc)));
                    let mut out_items = Vec::new();
                    let mut out_spans = Vec::new();
                    for (idx, (item, item_span)) in items.into_iter().zip(spans).enumerate() {
                        self.bump_step(mid, span)?;
                        let mut cb_args = vec![item.clone(), EvalValue::Number(idx as f64)];
                        if let Some(ref snap) = arr_arg {
                            cb_args.push(snap.clone());
                        }
                        let keep = self.invoke_value(mid, cb.clone(), cb_args, span)?;
                        if keep.is_truthy() {
                            out_items.push(item);
                            out_spans.push(item_span);
                        }
                    }
                    self.check_collection_alloc(mid, span, out_items.len())?;
                    Ok(EvalValue::array_spanned(out_items, out_spans, Some((mid, span))))
                }
                "find" | "findIndex" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(
                            self.span(mid, span),
                            format!("`Array.{method}` requires a callback"),
                        )
                    })?;
                    let wants_arr = callback_wants_array_arg(&cb);
                    let items = arr_rc.borrow().items.clone();
                    let arr_arg = wants_arr.then(|| EvalValue::Array(Rc::clone(&arr_rc)));
                    for (idx, item) in items.into_iter().enumerate() {
                        self.bump_step(mid, span)?;
                        let mut cb_args = vec![item.clone(), EvalValue::Number(idx as f64)];
                        if let Some(ref snap) = arr_arg {
                            cb_args.push(snap.clone());
                        }
                        let ok = self.invoke_value(mid, cb.clone(), cb_args, span)?;
                        if ok.is_truthy() {
                            return Ok(if method == "find" {
                                item
                            } else {
                                EvalValue::Number(idx as f64)
                            });
                        }
                    }
                    Ok(if method == "find" {
                        EvalValue::Undefined
                    } else {
                        EvalValue::Number(-1.0)
                    })
                }
                "reduce" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.reduce` requires a callback")
                    })?;
                    let items = arr_rc.borrow().items.clone();
                    let (mut acc, start_idx) = if args.len() >= 2 {
                        (args[1].clone(), 0usize)
                    } else if let Some(first) = items.first().cloned() {
                        (first, 1usize)
                    } else {
                        return Err(EvalErr::thrown(
                            self.span(mid, span),
                            EvalValue::String(
                                "TypeError: Reduce of empty array with no initial value".to_string(),
                            ),
                        ));
                    };
                    let arr_arg = EvalValue::Array(Rc::clone(&arr_rc));
                    for (idx, item) in items.into_iter().enumerate().skip(start_idx) {
                        self.bump_step(mid, span)?;
                        acc = self.invoke_value(
                            mid,
                            cb.clone(),
                            vec![acc, item, EvalValue::Number(idx as f64), arr_arg.clone()],
                            span,
                        )?;
                    }
                    Ok(acc)
                }
                "some" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.some` requires a callback")
                    })?;
                    let wants_arr = callback_wants_array_arg(&cb);
                    let items = arr_rc.borrow().items.clone();
                    let arr_arg = wants_arr.then(|| EvalValue::Array(Rc::clone(&arr_rc)));
                    for (idx, item) in items.into_iter().enumerate() {
                        self.bump_step(mid, span)?;
                        let mut cb_args = vec![item, EvalValue::Number(idx as f64)];
                        if let Some(ref snap) = arr_arg {
                            cb_args.push(snap.clone());
                        }
                        if self.invoke_value(mid, cb.clone(), cb_args, span)?.is_truthy() {
                            return Ok(EvalValue::Bool(true));
                        }
                    }
                    Ok(EvalValue::Bool(false))
                }
                "every" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.every` requires a callback")
                    })?;
                    let wants_arr = callback_wants_array_arg(&cb);
                    let items = arr_rc.borrow().items.clone();
                    let arr_arg = wants_arr.then(|| EvalValue::Array(Rc::clone(&arr_rc)));
                    for (idx, item) in items.into_iter().enumerate() {
                        self.bump_step(mid, span)?;
                        let mut cb_args = vec![item, EvalValue::Number(idx as f64)];
                        if let Some(ref snap) = arr_arg {
                            cb_args.push(snap.clone());
                        }
                        if !self.invoke_value(mid, cb.clone(), cb_args, span)?.is_truthy() {
                            return Ok(EvalValue::Bool(false));
                        }
                    }
                    Ok(EvalValue::Bool(true))
                }
                _ => Err(TsError::eval(
                    self.span(mid, span),
                    format!("unsupported compile-time array method `.{method}()`"),
                )
                .into()),
            },
            other => Err(TsError::eval(
                self.span(mid, span),
                format!(
                    "cannot call method `.{method}()` on value of type `{}`",
                    other.type_of()
                ),
            )
            .into()),
        }
    }

    pub(super) fn build_console_object(&self) -> EvalValue<'a> {
        let mut map = IndexMap::new();
        for name in ["log", "warn", "error", "info", "debug"] {
            map.insert(name.to_string(), EvalValue::Builtin(BuiltinHelper::ConsoleNoop));
        }
        EvalValue::object(map)
    }

    pub(super) fn build_defines_object(&self) -> EvalValue<'a> {
        let mut map = IndexMap::new();
        for (k, v) in &self.opts.defines {
            map.insert(k.clone(), EvalValue::String(v.clone()));
        }
        EvalValue::object(map)
    }

    pub(super) fn build_process_object(&self) -> EvalValue<'a> {
        let mut env_map = IndexMap::new();
        // Ambient host environment variables are opt-in so secrets are not accidentally captured.
        if self.opts.allow_host_env {
            for (k, v) in std::env::vars() {
                env_map.insert(k, EvalValue::String(v));
            }
        }
        for (k, v) in &self.opts.defines {
            env_map.insert(k.clone(), EvalValue::String(v.clone()));
        }
        let mut proc_obj = IndexMap::new();
        proc_obj.insert("env".to_string(), EvalValue::object(env_map));
        EvalValue::object(proc_obj)
    }
}
