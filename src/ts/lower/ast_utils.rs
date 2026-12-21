//! Pure Oxc AST unwrapping, static literal extraction, and JSON-to-VM literal helpers.

use indexmap::IndexMap;
use oxc_ast::ast::{Expression, PropertyKey, StringLiteral, TemplateElement, UnaryOperator};

use crate::spec::{BinaryOp, Expr};

/// Strip TypeScript type-only expression wrappers (`as`, `satisfies`, `<T>x`, `x!`, `(x)`, `f<T>`).
pub(crate) fn unwrap_ts_expr<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    loop {
        match expr {
            Expression::ParenthesizedExpression(p) => expr = &p.expression,
            Expression::TSAsExpression(ts) => expr = &ts.expression,
            Expression::TSSatisfiesExpression(ts) => expr = &ts.expression,
            Expression::TSTypeAssertion(ts) => expr = &ts.expression,
            Expression::TSNonNullExpression(ts) => expr = &ts.expression,
            Expression::TSInstantiationExpression(ts) => expr = &ts.expression,
            _ => return expr,
        }
    }
}

/// Extract cooked (or raw) text from an Oxc `TemplateElement` without naming `oxc_str`.
pub(crate) fn template_quasi_text(q: &TemplateElement<'_>) -> String {
    if let Some(cooked) = q.value.cooked {
        if let Some(s) = cooked.as_str() {
            return s.to_string();
        }
        return String::from_utf8_lossy(cooked.as_bytes()).into_owned();
    }
    q.value.raw.as_str().to_string()
}

/// Extract UTF-8 text from an Oxc `StringLiteral`.
pub(crate) fn string_lit_text(lit: &StringLiteral<'_>) -> String {
    if let Some(s) = lit.value.as_str() {
        s.to_string()
    } else {
        String::from_utf8_lossy(lit.value.as_bytes()).into_owned()
    }
}

/// Extract a static property key name (identifier, string, numeric, or constant string expr).
pub(crate) fn property_key_static_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StaticStringLiteral(s) => Some(string_lit_text(s)),
        PropertyKey::StaticNumericLiteral(n) => {
            if n.value.fract() == 0.0 && n.value.is_finite() {
                Some((n.value as i64).to_string())
            } else {
                Some(n.value.to_string())
            }
        }
        other => other.as_expression().and_then(eval_static_string),
    }
}

pub(super) fn eval_static_string(expr: &Expression<'_>) -> Option<String> {
    match unwrap_ts_expr(expr) {
        Expression::StringLiteral(s) => Some(string_lit_text(s)),
        Expression::TemplateLiteral(tpl) if tpl.expressions.is_empty() => {
            Some(tpl.quasis.iter().map(template_quasi_text).collect())
        }
        _ => None,
    }
}

pub(super) fn f64_to_exact_i64(n: f64) -> Option<i64> {
    if n.is_finite() && n.fract() == 0.0 && n >= (i64::MIN as f64) && n < 9_223_372_036_854_775_808.0 {
        Some(n as i64)
    } else {
        None
    }
}

pub(super) fn eval_static_int(expr: &Expression<'_>) -> Option<i64> {
    match unwrap_ts_expr(expr) {
        Expression::NumericLiteral(n) => f64_to_exact_i64(n.value),
        Expression::UnaryExpression(un) if un.operator == UnaryOperator::UnaryNegation => {
            eval_static_int(&un.argument).map(i64::wrapping_neg)
        }
        _ => None,
    }
}

pub(super) fn json_to_expr(val: &serde_json::Value) -> Option<Expr> {
    match val {
        serde_json::Value::Null => Some(Expr::Null),
        serde_json::Value::Bool(b) => Some(Expr::bool(*b)),
        serde_json::Value::Number(n) => n.as_i64().map(Expr::int),
        serde_json::Value::String(s) => Some(Expr::str(s.clone())),
        serde_json::Value::Array(arr) => {
            let mut items = Vec::with_capacity(arr.len());
            for item in arr {
                items.push(json_to_expr(item)?);
            }
            Some(Expr::List { items })
        }
        serde_json::Value::Object(map) => {
            let mut entries = IndexMap::with_capacity(map.len());
            for (k, v) in map {
                entries.insert(k.clone(), json_to_expr(v)?);
            }
            Some(Expr::Map { entries })
        }
    }
}

pub(super) fn join_exprs_with_space(args: Vec<Expr>) -> Expr {
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Expr::str("");
    };
    iter.fold(first, |acc, next| Expr::Binary {
        op: BinaryOp::Concat,
        lhs: Box::new(Expr::Binary {
            op: BinaryOp::Concat,
            lhs: Box::new(acc),
            rhs: Box::new(Expr::str(" ")),
        }),
        rhs: Box::new(next),
    })
}

pub(super) fn is_pure_literal(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Null | Expr::Bool { .. } | Expr::Int { .. } | Expr::Str { .. }
    )
}
