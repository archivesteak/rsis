//! Built-in namespaces, UTF-16 string methods, array methods (with 3rd `array` callback arg),
//! primitive `.toString()`, and explicitly gated `process.env` / `RSIS_DEFINES`.

use indexmap::IndexMap;
use oxc_span::Span;

use super::value::{js_number_to_radix, utf16_index_of, utf16_slice};
use super::{EvalEngine, EvalErr, EvalValue, ModuleId};
use crate::ts::error::TsError;

const MAX_REPEAT_COUNT: usize = 10_000;

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn eval_static_builtin_call(
        &self,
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
                let keys = match args.first() {
                    Some(EvalValue::Object(m)) => {
                        m.keys().cloned().map(EvalValue::String).collect()
                    }
                    _ => Vec::new(),
                };
                Ok(Some(EvalValue::Array(keys)))
            }
            ("Object", "values") => {
                let vals = match args.first() {
                    Some(EvalValue::Object(m)) => m.values().cloned().collect(),
                    _ => Vec::new(),
                };
                Ok(Some(EvalValue::Array(vals)))
            }
            ("Object", "entries") => {
                let entries = match args.first() {
                    Some(EvalValue::Object(m)) => m
                        .iter()
                        .map(|(k, v)| {
                            EvalValue::Array(vec![EvalValue::String(k.clone()), v.clone()])
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                Ok(Some(EvalValue::Array(entries)))
            }
            ("Object", "fromEntries") => {
                let mut out = IndexMap::new();
                if let Some(EvalValue::Array(pairs)) = args.first() {
                    for p in pairs {
                        if let EvalValue::Array(kv) = p {
                            if kv.len() >= 2 {
                                out.insert(kv[0].to_js_string(), kv[1].clone());
                            }
                        }
                    }
                }
                Ok(Some(EvalValue::Object(out)))
            }
            ("Object", "assign") => {
                let mut out = match args.first() {
                    Some(EvalValue::Object(m)) => m.clone(),
                    _ => IndexMap::new(),
                };
                for src in args.iter().skip(1) {
                    if let EvalValue::Object(m) = src {
                        for (k, v) in m {
                            out.insert(k.clone(), v.clone());
                        }
                    }
                }
                Ok(Some(EvalValue::Object(out)))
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
            ("Math", "round") => Ok(Some(EvalValue::Number(
                args.first()
                    .and_then(EvalValue::to_number)
                    .unwrap_or(f64::NAN)
                    .round(),
            ))),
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
                    acc = acc.min(a.to_number().unwrap_or(f64::NAN));
                }
                Ok(Some(EvalValue::Number(acc)))
            }
            ("Math", "max") => {
                let mut acc = f64::NEG_INFINITY;
                for a in args {
                    acc = acc.max(a.to_number().unwrap_or(f64::NAN));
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
                Ok(Some(EvalValue::String(s)))
            }
            ("JSON", "parse") => {
                let raw = args
                    .first()
                    .map(EvalValue::to_js_string)
                    .unwrap_or_default();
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
            EvalValue::Bool(b) if method == "toString" => {
                Ok(EvalValue::String(b.to_string()))
            }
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
                "replace" => {
                    let from = args
                        .first()
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    let to = args
                        .get(1)
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    Ok(EvalValue::String(s.replacen(&from, &to, 1)))
                }
                "replaceAll" => {
                    let from = args
                        .first()
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    let to = args
                        .get(1)
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    Ok(EvalValue::String(s.replace(&from, &to)))
                }
                "split" => {
                    let sep = args
                        .first()
                        .map(EvalValue::to_js_string)
                        .unwrap_or_default();
                    let limit = match args.get(1) {
                        None | Some(EvalValue::Undefined) => None,
                        Some(v) => Some(
                            v.to_number()
                                .map(|n| n.trunc().max(0.0) as usize)
                                .unwrap_or(0),
                        ),
                    };
                    if limit == Some(0) {
                        return Ok(EvalValue::Array(Vec::new()));
                    }
                    let mut parts: Vec<EvalValue<'a>> = if sep.is_empty() {
                        s.chars().map(|c| EvalValue::String(c.to_string())).collect()
                    } else {
                        s.split(&sep)
                            .map(|p| EvalValue::String(p.to_string()))
                            .collect()
                    };
                    if let Some(max) = limit {
                        parts.truncate(max);
                    }
                    Ok(EvalValue::Array(parts))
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
                    Ok(EvalValue::String(utf16_slice(&s, start, end, is_substring)))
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
                    Ok(EvalValue::String(s.repeat(count)))
                }
                _ => Err(TsError::eval(
                    self.span(mid, span),
                    format!("unsupported compile-time string method `.{method}()`"),
                )
                .into()),
            },
            EvalValue::Array(arr) => match method {
                "toString" => Ok(EvalValue::String(EvalValue::Array(arr).to_js_string())),
                "push" => {
                    let mut out = arr;
                    out.extend(args);
                    Ok(EvalValue::Number(out.len() as f64))
                }
                "pop" => {
                    let mut out = arr;
                    Ok(out.pop().unwrap_or(EvalValue::Undefined))
                }
                "join" => {
                    let sep = args
                        .first()
                        .map(EvalValue::to_js_string)
                        .unwrap_or_else(|| ",".to_string());
                    let joined = arr
                        .iter()
                        .map(|v| {
                            if v.is_nullish() {
                                String::new()
                            } else {
                                v.to_js_string()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(&sep);
                    Ok(EvalValue::String(joined))
                }
                "includes" => {
                    let needle = args.first().cloned().unwrap_or(EvalValue::Undefined);
                    let len = arr.len() as isize;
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
                    Ok(EvalValue::Bool(
                        arr[from..].iter().any(|v| v.strict_eq(&needle)),
                    ))
                }
                "concat" => {
                    let mut out = arr;
                    for a in args {
                        match a {
                            EvalValue::Array(more) => out.extend(more),
                            other => out.push(other),
                        }
                    }
                    Ok(EvalValue::Array(out))
                }
                "slice" => {
                    let len = arr.len() as isize;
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
                        Ok(EvalValue::Array(arr[start..end].to_vec()))
                    } else {
                        Ok(EvalValue::Array(Vec::new()))
                    }
                }
                "flat" => {
                    let mut out = Vec::new();
                    for item in arr {
                        match item {
                            EvalValue::Array(sub) => out.extend(sub),
                            other => out.push(other),
                        }
                    }
                    Ok(EvalValue::Array(out))
                }
                "reverse" => {
                    let mut out = arr;
                    out.reverse();
                    Ok(EvalValue::Array(out))
                }
                "map" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.map` requires a callback")
                    })?;
                    let arr_snapshot = EvalValue::Array(arr.clone());
                    let mut out = Vec::with_capacity(arr.len());
                    for (idx, item) in arr.into_iter().enumerate() {
                        let res = self.invoke_value(
                            mid,
                            cb.clone(),
                            vec![item, EvalValue::Number(idx as f64), arr_snapshot.clone()],
                            span,
                        )?;
                        out.push(res);
                    }
                    Ok(EvalValue::Array(out))
                }
                "flatMap" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.flatMap` requires a callback")
                    })?;
                    let arr_snapshot = EvalValue::Array(arr.clone());
                    let mut out = Vec::new();
                    for (idx, item) in arr.into_iter().enumerate() {
                        let res = self.invoke_value(
                            mid,
                            cb.clone(),
                            vec![item, EvalValue::Number(idx as f64), arr_snapshot.clone()],
                            span,
                        )?;
                        match res {
                            EvalValue::Array(sub) => out.extend(sub),
                            other => out.push(other),
                        }
                    }
                    Ok(EvalValue::Array(out))
                }
                "filter" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.filter` requires a callback")
                    })?;
                    let arr_snapshot = EvalValue::Array(arr.clone());
                    let mut out = Vec::new();
                    for (idx, item) in arr.into_iter().enumerate() {
                        let keep = self.invoke_value(
                            mid,
                            cb.clone(),
                            vec![
                                item.clone(),
                                EvalValue::Number(idx as f64),
                                arr_snapshot.clone(),
                            ],
                            span,
                        )?;
                        if keep.is_truthy() {
                            out.push(item);
                        }
                    }
                    Ok(EvalValue::Array(out))
                }
                "find" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.find` requires a callback")
                    })?;
                    let arr_snapshot = EvalValue::Array(arr.clone());
                    for (idx, item) in arr.into_iter().enumerate() {
                        let ok = self.invoke_value(
                            mid,
                            cb.clone(),
                            vec![
                                item.clone(),
                                EvalValue::Number(idx as f64),
                                arr_snapshot.clone(),
                            ],
                            span,
                        )?;
                        if ok.is_truthy() {
                            return Ok(item);
                        }
                    }
                    Ok(EvalValue::Undefined)
                }
                "some" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.some` requires a callback")
                    })?;
                    let arr_snapshot = EvalValue::Array(arr.clone());
                    for (idx, item) in arr.into_iter().enumerate() {
                        if self
                            .invoke_value(
                                mid,
                                cb.clone(),
                                vec![item, EvalValue::Number(idx as f64), arr_snapshot.clone()],
                                span,
                            )?
                            .is_truthy()
                        {
                            return Ok(EvalValue::Bool(true));
                        }
                    }
                    Ok(EvalValue::Bool(false))
                }
                "every" => {
                    let cb = args.first().cloned().ok_or_else(|| {
                        TsError::eval(self.span(mid, span), "`Array.every` requires a callback")
                    })?;
                    let arr_snapshot = EvalValue::Array(arr.clone());
                    for (idx, item) in arr.into_iter().enumerate() {
                        if !self
                            .invoke_value(
                                mid,
                                cb.clone(),
                                vec![item, EvalValue::Number(idx as f64), arr_snapshot.clone()],
                                span,
                            )?
                            .is_truthy()
                        {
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

    pub(super) fn build_defines_object(&self) -> EvalValue<'a> {
        let mut map = IndexMap::new();
        for (k, v) in &self.opts.defines {
            map.insert(k.clone(), EvalValue::String(v.clone()));
        }
        EvalValue::Object(map)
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
        proc_obj.insert("env".to_string(), EvalValue::Object(env_map));
        EvalValue::Object(proc_obj)
    }
}
