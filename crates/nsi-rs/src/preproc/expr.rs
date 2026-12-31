//! Preprocessor conditional and expression evaluator (`!if`, `!ifdef`, `!assert`).
//!
//! Tracks per-token quotedness from `LineParser` so quoted strings containing `(`, `)`, `!`, `~`,
//! or operators are never split or misparsed, and enforces `allow_logic_neg` (false for `!assert`).

use std::cmp::Ordering;

use crate::error::{NsiError, Result, SourceSpan};
use crate::lexer::{parse_int64, parse_number, LineParser};
use crate::preproc::PreprocState;

const MAX_EXPR_DEPTH: usize = 64;

impl PreprocState {
    /// Evaluate `!ifdef` / `!ifndef` / `!ifmacrodef` / `!ifmacrondef` left-to-right chain.
    pub fn eval_ifdef_chain(
        &self,
        args: &[String],
        is_macro: bool,
        invert: bool,
        span: &SourceSpan,
    ) -> Result<bool> {
        if args.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "conditional directive requires at least 1 symbol",
            ));
        }
        if args.len().is_multiple_of(2) {
            return Err(NsiError::preproc(
                span.clone(),
                format!(
                    "trailing operator '{}' in !if[macro][n]def",
                    args.last().map(String::as_str).unwrap_or("")
                ),
            ));
        }
        let mut is_true = false;
        let mut op_is_and = false;

        for (idx, tok) in args.iter().enumerate() {
            if idx % 2 == 0 {
                let mut val = if is_macro {
                    self.macro_exists(tok)
                } else {
                    self.defines.contains(tok)
                };
                if invert {
                    val = !val;
                }
                if op_is_and {
                    is_true = is_true && val;
                } else {
                    is_true = is_true || val;
                }
            } else {
                match tok.as_str() {
                    "|" | "||" => op_is_and = false,
                    "&" | "&&" => op_is_and = true,
                    _ => {
                        return Err(NsiError::preproc(
                            span.clone(),
                            format!("invalid operator '{tok}' in !if[macro][n]def"),
                        ));
                    }
                }
            }
        }
        Ok(is_true)
    }

    /// Evaluate `!if` / `!assert` expression directly from a `LineParser` slice `[start_idx..end_idx]`,
    /// preserving per-token quotedness.
    pub fn eval_if_line(
        &mut self,
        line: &LineParser,
        start_idx: usize,
        end_idx: usize,
        allow_logic_neg: bool,
        span: &SourceSpan,
    ) -> Result<bool> {
        let tokens: Vec<(&str, bool)> = (start_idx..end_idx)
            .map(|i| (line.get_str(i), line.is_quoted(i)))
            .collect();
        self.eval_if_tokens(&tokens, allow_logic_neg, span)
    }

    /// Evaluate `!if` / `!assert` expression from unquoted string slices (convenience API).
    pub fn eval_if_expr(
        &mut self,
        args: &[String],
        allow_logic_neg: bool,
        span: &SourceSpan,
    ) -> Result<bool> {
        let tokens: Vec<(&str, bool)> = args.iter().map(|s| (s.as_str(), false)).collect();
        self.eval_if_tokens(&tokens, allow_logic_neg, span)
    }

    fn eval_if_tokens(
        &mut self,
        args: &[(&str, bool)],
        allow_logic_neg: bool,
        span: &SourceSpan,
    ) -> Result<bool> {
        if args.is_empty() {
            return Err(NsiError::preproc(span.clone(), "!if requires an expression"));
        }

        let mut slice = args;
        let mut logic_neg = false;
        if allow_logic_neg && !slice[0].1 && slice[0].0 == "!" {
            logic_neg = true;
            slice = &slice[1..];
        }
        if slice.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "!if '!' requires an operand",
            ));
        }

        // Case 1: single token (`!if val`)
        if slice.len() == 1 {
            let (tok, quoted) = slice[0];
            if !quoted
                && (tok.starts_with('(')
                    || tok.starts_with('~')
                    || (allow_logic_neg && tok.starts_with('!')))
            {
                let val = eval_general_expr(slice, self, allow_logic_neg, span)?;
                return Ok(if logic_neg {
                    !val.as_bool()
                } else {
                    val.as_bool()
                });
            }
            let is_true = if let Some(i) = parse_int64(tok) {
                i != 0
            } else if let Some(n) = parse_number(tok) {
                n != 0.0
            } else {
                false
            };
            return Ok(if logic_neg { !is_true } else { is_true });
        }

        // Case 2: 2 tokens (`!if /fileexists path`)
        if slice.len() == 2 && !slice[0].1 && slice[0].0.eq_ignore_ascii_case("/fileexists") {
            let exists = self.check_file_exists(slice[1].0);
            return Ok(if logic_neg { !exists } else { exists });
        }

        // Case 3: `/S lhs == rhs` or `/S lhs != rhs` (case-sensitive string comparison switch)
        if slice.len() == 4 && !slice[0].1 && slice[0].0.eq_ignore_ascii_case("/S") && !slice[2].1 {
            let is_true = match slice[2].0 {
                "==" | "S==" | "s==" => slice[1].0 == slice[3].0,
                "!=" | "S!=" | "s!=" => slice[1].0 != slice[3].0,
                other => {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("invalid operator '{other}' with /S in !if"),
                    ));
                }
            };
            return Ok(if logic_neg { !is_true } else { is_true });
        }

        // Case 4: exact NSIS 3-token form `lhs op rhs` (operator must be unquoted).
        // When an unquoted operand carries grouping parens or unary prefix ops
        // (e.g. `(0x7FFFFFFFFFFFFFFF) = (0x7FFFFFFFFFFFFFFE)`, `~0 = -1`, `!(1 == 2)`),
        // defer to the general expression parser.
        if slice.len() == 3 && !slice[1].1 {
            let lhs = slice[0].0;
            let op = slice[1].0;
            let rhs = slice[2].0;
            let is_numeric_op = matches!(
                op,
                "=" | "<>" | "<=" | "<" | ">" | ">=" | "&" | "&&" | "|" | "||"
            );
            let is_compound = |s: &str, quoted: bool| {
                !quoted
                    && (s.starts_with('(')
                        || s.ends_with(')')
                        || (is_numeric_op && s.starts_with('~'))
                        || (allow_logic_neg
                            && (s.starts_with("!(")
                                || s.starts_with("~(")
                                || (is_numeric_op && s.starts_with('!')))))
            };
            let has_compound_operand =
                is_compound(lhs, slice[0].1) || is_compound(rhs, slice[2].1);
            if !has_compound_operand {
                if let Some(res) = self.eval_nsis_binary_cmp(lhs, op, rhs, span)? {
                    return Ok(if logic_neg { !res } else { res });
                }
            }
        }

        // Case 5: general multi-token expression evaluator
        let val = eval_general_expr(slice, self, allow_logic_neg, span)?;
        Ok(if logic_neg {
            !val.as_bool()
        } else {
            val.as_bool()
        })
    }

    fn eval_nsis_binary_cmp(
        &mut self,
        lhs: &str,
        op: &str,
        rhs: &str,
        span: &SourceSpan,
    ) -> Result<Option<bool>> {
        let op_upper = op.to_ascii_uppercase();
        match op_upper.as_str() {
            "==" => Ok(Some(lhs.eq_ignore_ascii_case(rhs))),
            "!=" => Ok(Some(!lhs.eq_ignore_ascii_case(rhs))),
            "S==" => Ok(Some(lhs == rhs)),
            "S!=" => Ok(Some(lhs != rhs)),
            "=" | "<>" | "<=" | "<" | ">" | ">=" => {
                let l_int = parse_int64(lhs);
                let r_int = parse_int64(rhs);
                let ord = if let (Some(a), Some(b)) = (l_int, r_int) {
                    a.cmp(&b)
                } else {
                    let l_num = l_int.map(|v| v as f64).or_else(|| parse_number(lhs));
                    let r_num = r_int.map(|v| v as f64).or_else(|| parse_number(rhs));
                    if l_num.is_none() {
                        self.emit_warning(
                            Some(6010),
                            format!("Invalid number: \"{lhs}\""),
                            Some(span.clone()),
                        )?;
                    } else if r_num.is_none() {
                        self.emit_warning(
                            Some(6010),
                            format!("Invalid number: \"{rhs}\""),
                            Some(span.clone()),
                        )?;
                    }
                    let a = l_num.unwrap_or(0.0);
                    let b = r_num.unwrap_or(0.0);
                    a.partial_cmp(&b).unwrap_or(Ordering::Equal)
                };
                let res = match op_upper.as_str() {
                    "=" => ord == Ordering::Equal,
                    "<>" => ord != Ordering::Equal,
                    "<=" => matches!(ord, Ordering::Less | Ordering::Equal),
                    "<" => ord == Ordering::Less,
                    ">" => ord == Ordering::Greater,
                    ">=" => matches!(ord, Ordering::Greater | Ordering::Equal),
                    _ => unreachable!(),
                };
                Ok(Some(res))
            }
            "&" | "&&" | "|" | "||" => {
                let l_int = parse_int64(lhs);
                let r_int = parse_int64(rhs);
                if l_int.is_none() {
                    self.emit_warning(
                        Some(6010),
                        format!("Invalid number: \"{lhs}\""),
                        Some(span.clone()),
                    )?;
                } else if r_int.is_none() {
                    self.emit_warning(
                        Some(6010),
                        format!("Invalid number: \"{rhs}\""),
                        Some(span.clone()),
                    )?;
                }
                let a = l_int.unwrap_or(0);
                let b = r_int.unwrap_or(0);
                let res = match op_upper.as_str() {
                    "&" => (a & b) != 0,
                    "&&" => a != 0 && b != 0,
                    "|" | "||" => a != 0 || b != 0,
                    _ => unreachable!(),
                };
                Ok(Some(res))
            }
            _ => Ok(None),
        }
    }
}

#[derive(Debug, Clone)]
enum ExprVal {
    Int(i64),
    Float(f64),
    Str(String),
}

impl ExprVal {
    fn as_bool(&self) -> bool {
        match self {
            Self::Int(v) => *v != 0,
            Self::Float(v) => *v != 0.0,
            Self::Str(s) => {
                if let Some(i) = parse_int64(s) {
                    i != 0
                } else if let Some(f) = parse_number(s) {
                    f != 0.0
                } else {
                    false
                }
            }
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            Self::Int(v) => *v,
            Self::Float(v) => *v as i64,
            Self::Str(s) => parse_int64(s)
                .or_else(|| parse_number(s).map(|f| f as i64))
                .unwrap_or(0),
        }
    }

    fn as_f64(&self) -> f64 {
        match self {
            Self::Int(v) => *v as f64,
            Self::Float(v) => *v,
            Self::Str(s) => parse_number(s).unwrap_or(0.0),
        }
    }

    fn as_str(&self) -> String {
        match self {
            Self::Int(v) => v.to_string(),
            Self::Float(v) => v.to_string(),
            Self::Str(s) => s.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExprTok {
    LParen,
    RParen,
    Op(String),
    Atom { val: String, quoted: bool },
}

impl std::fmt::Display for ExprTok {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LParen => f.write_str("("),
            Self::RParen => f.write_str(")"),
            Self::Op(op) => f.write_str(op),
            Self::Atom { val, quoted: true } => write!(f, "\"{val}\""),
            Self::Atom { val, quoted: false } => f.write_str(val),
        }
    }
}

fn tokenize_expr(args: &[(&str, bool)], allow_logic_neg: bool) -> Vec<ExprTok> {
    const OPS: &[&str] = &[
        "S==", "S!=", "s==", "s!=", ">>>", "<<", ">>", "==", "!=", "<=", ">=", "<>", "&&", "||",
        "=", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^", "~", "!",
    ];

    let mut out = Vec::new();
    for &(arg, quoted) in args {
        // Quoted strings are NEVER split on `(`, `)`, `!`, `~` or treated as operators.
        if quoted {
            out.push(ExprTok::Atom {
                val: arg.to_string(),
                quoted: true,
            });
            continue;
        }
        if arg.is_empty() {
            out.push(ExprTok::Atom {
                val: String::new(),
                quoted: false,
            });
            continue;
        }
        if arg.eq_ignore_ascii_case("/fileexists") || arg.eq_ignore_ascii_case("/S") {
            out.push(ExprTok::Op(arg.to_ascii_uppercase()));
            continue;
        }
        if arg == "(" {
            out.push(ExprTok::LParen);
            continue;
        }
        if arg == ")" {
            out.push(ExprTok::RParen);
            continue;
        }
        if OPS.contains(&arg) {
            out.push(ExprTok::Op(arg.to_string()));
            continue;
        }

        // Split leading/trailing parens and prefix `~`/`!` interchangeably attached to an unquoted atom
        // (e.g. `!(1`, `~(1`, `(!1`, `((!~0))`).
        let mut s = arg;
        let mut trailing_rparen = 0usize;
        while let Some(rest) = s.strip_suffix(')') {
            trailing_rparen += 1;
            s = rest;
        }
        loop {
            if let Some(rest) = s.strip_prefix('(') {
                out.push(ExprTok::LParen);
                s = rest;
                continue;
            }
            if let Some(first) = s.as_bytes().first().copied() {
                let is_prefix_op = first == b'~' || (allow_logic_neg && first == b'!');
                if is_prefix_op && s.len() > 1 {
                    out.push(ExprTok::Op((first as char).to_string()));
                    s = &s[1..];
                    continue;
                }
            }
            break;
        }
        if !s.is_empty() {
            out.push(ExprTok::Atom {
                val: s.to_string(),
                quoted: false,
            });
        }
        for _ in 0..trailing_rparen {
            out.push(ExprTok::RParen);
        }
    }
    out
}

struct ExprParser<'a> {
    tokens: Vec<ExprTok>,
    pos: usize,
    pp: &'a PreprocState,
    span: &'a SourceSpan,
    case_sensitive: bool,
    allow_logic_neg: bool,
    depth: usize,
    suppress_eval: bool,
}

fn eval_general_expr(
    args: &[(&str, bool)],
    pp: &PreprocState,
    allow_logic_neg: bool,
    span: &SourceSpan,
) -> Result<ExprVal> {
    let tokens = tokenize_expr(args, allow_logic_neg);
    let mut parser = ExprParser {
        tokens,
        pos: 0,
        pp,
        span,
        case_sensitive: false,
        allow_logic_neg,
        depth: 0,
        suppress_eval: false,
    };
    if matches!(parser.peek(), Some(ExprTok::Op(op)) if op == "/S") {
        parser.pos += 1;
        parser.case_sensitive = true;
    }
    let val = parser.parse_log_or()?;
    if parser.pos < parser.tokens.len() {
        return Err(NsiError::preproc(
            span.clone(),
            format!(
                "unexpected token '{}' in !if expression",
                parser.tokens[parser.pos]
            ),
        ));
    }
    Ok(val)
}

impl<'a> ExprParser<'a> {
    fn peek(&self) -> Option<&ExprTok> {
        self.tokens.get(self.pos)
    }

    fn consume_op(&mut self, ops: &[&str]) -> Option<String> {
        if let Some(ExprTok::Op(op)) = self.peek() {
            if ops.iter().any(|o| op.eq_ignore_ascii_case(o)) {
                let res = op.clone();
                self.pos += 1;
                return Some(res);
            }
        }
        None
    }

    fn compare_numeric(lhs: &ExprVal, rhs: &ExprVal) -> Option<Ordering> {
        let int_l = match lhs {
            ExprVal::Int(v) => Some(*v),
            ExprVal::Str(s) => parse_int64(s),
            ExprVal::Float(_) => None,
        };
        let int_r = match rhs {
            ExprVal::Int(v) => Some(*v),
            ExprVal::Str(s) => parse_int64(s),
            ExprVal::Float(_) => None,
        };
        if let (Some(a), Some(b)) = (int_l, int_r) {
            return Some(a.cmp(&b));
        }
        lhs.as_f64().partial_cmp(&rhs.as_f64())
    }

    fn parse_log_or(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_log_and()?;
        while self.consume_op(&["||"]).is_some() {
            let short = lhs.as_bool();
            let prev = self.suppress_eval;
            if short {
                self.suppress_eval = true;
            }
            let rhs_res = self.parse_log_and();
            self.suppress_eval = prev;
            let rhs = rhs_res?;
            lhs = ExprVal::Int(i64::from(short || rhs.as_bool()));
        }
        Ok(lhs)
    }

    fn parse_log_and(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_bit_or()?;
        while self.consume_op(&["&&"]).is_some() {
            let short = !lhs.as_bool();
            let prev = self.suppress_eval;
            if short {
                self.suppress_eval = true;
            }
            let rhs_res = self.parse_bit_or();
            self.suppress_eval = prev;
            let rhs = rhs_res?;
            lhs = ExprVal::Int(i64::from(!short && rhs.as_bool()));
        }
        Ok(lhs)
    }

    fn parse_bit_or(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_bit_xor()?;
        while self.consume_op(&["|"]).is_some() {
            let rhs = self.parse_bit_xor()?;
            lhs = ExprVal::Int(lhs.as_i64() | rhs.as_i64());
        }
        Ok(lhs)
    }

    fn parse_bit_xor(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_bit_and()?;
        while self.consume_op(&["^"]).is_some() {
            let rhs = self.parse_bit_and()?;
            lhs = ExprVal::Int(lhs.as_i64() ^ rhs.as_i64());
        }
        Ok(lhs)
    }

    fn parse_bit_and(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_equality()?;
        while self.consume_op(&["&"]).is_some() {
            let rhs = self.parse_equality()?;
            lhs = ExprVal::Int(lhs.as_i64() & rhs.as_i64());
        }
        Ok(lhs)
    }

    fn parse_equality(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_relational()?;
        while let Some(op) = self.consume_op(&["==", "!=", "S==", "S!=", "=", "<>"]) {
            let rhs = self.parse_relational()?;
            let res = match op.to_ascii_uppercase().as_str() {
                "==" => {
                    if self.case_sensitive {
                        lhs.as_str() == rhs.as_str()
                    } else {
                        lhs.as_str().eq_ignore_ascii_case(&rhs.as_str())
                    }
                }
                "!=" => {
                    if self.case_sensitive {
                        lhs.as_str() != rhs.as_str()
                    } else {
                        !lhs.as_str().eq_ignore_ascii_case(&rhs.as_str())
                    }
                }
                "S==" => lhs.as_str() == rhs.as_str(),
                "S!=" => lhs.as_str() != rhs.as_str(),
                "=" => Self::compare_numeric(&lhs, &rhs) == Some(Ordering::Equal),
                "<>" => Self::compare_numeric(&lhs, &rhs) != Some(Ordering::Equal),
                _ => unreachable!(),
            };
            lhs = ExprVal::Int(i64::from(res));
        }
        Ok(lhs)
    }

    fn parse_relational(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_shift()?;
        while let Some(op) = self.consume_op(&["<=", ">=", "<", ">"]) {
            let rhs = self.parse_shift()?;
            let ord = Self::compare_numeric(&lhs, &rhs);
            let res = match op.as_str() {
                "<=" => matches!(ord, Some(Ordering::Less | Ordering::Equal)),
                ">=" => matches!(ord, Some(Ordering::Greater | Ordering::Equal)),
                "<" => ord == Some(Ordering::Less),
                ">" => ord == Some(Ordering::Greater),
                _ => unreachable!(),
            };
            lhs = ExprVal::Int(i64::from(res));
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_add()?;
        while let Some(op) = self.consume_op(&["<<", ">>", ">>>"]) {
            let rhs = self.parse_add()?;
            let a = lhs.as_i64();
            let b = rhs.as_i64() as u32;
            let res = match op.as_str() {
                "<<" => a.wrapping_shl(b),
                ">>" => a.wrapping_shr(b),
                ">>>" => ((a as u64).wrapping_shr(b)) as i64,
                _ => unreachable!(),
            };
            lhs = ExprVal::Int(res);
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_mul()?;
        while let Some(op) = self.consume_op(&["+", "-"]) {
            let rhs = self.parse_mul()?;
            let res = match op.as_str() {
                "+" => lhs.as_i64().wrapping_add(rhs.as_i64()),
                "-" => lhs.as_i64().wrapping_sub(rhs.as_i64()),
                _ => unreachable!(),
            };
            lhs = ExprVal::Int(res);
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_unary()?;
        while let Some(op) = self.consume_op(&["*", "/", "%"]) {
            let rhs = self.parse_unary()?;
            let a = lhs.as_i64();
            let b = rhs.as_i64();
            let res = match op.as_str() {
                "*" => a.wrapping_mul(b),
                "/" => {
                    if b == 0 {
                        if self.suppress_eval {
                            0
                        } else {
                            return Err(NsiError::preproc(
                                self.span.clone(),
                                "division by zero in !if expression",
                            ));
                        }
                    } else {
                        a.wrapping_div(b)
                    }
                }
                "%" => {
                    if b == 0 {
                        if self.suppress_eval {
                            0
                        } else {
                            return Err(NsiError::preproc(
                                self.span.clone(),
                                "modulo by zero in !if expression",
                            ));
                        }
                    } else {
                        a.wrapping_rem(b)
                    }
                }
                _ => unreachable!(),
            };
            lhs = ExprVal::Int(res);
        }
        Ok(lhs)
    }

    fn enter_depth(&mut self) -> Result<()> {
        if self.depth >= MAX_EXPR_DEPTH {
            return Err(NsiError::preproc(
                self.span.clone(),
                format!("!if expression exceeded maximum nesting depth ({MAX_EXPR_DEPTH})"),
            ));
        }
        self.depth += 1;
        Ok(())
    }

    fn parse_unary(&mut self) -> Result<ExprVal> {
        let unary_ops: &[&str] = if self.allow_logic_neg {
            &["!", "~", "-", "+", "/FILEEXISTS"]
        } else {
            &["~", "-", "+", "/FILEEXISTS"]
        };
        if let Some(op) = self.consume_op(unary_ops) {
            self.enter_depth()?;
            let val_res = self.parse_unary();
            self.depth -= 1;
            let val = val_res?;
            return match op.as_str() {
                "!" => Ok(ExprVal::Int(i64::from(!val.as_bool()))),
                "~" => Ok(ExprVal::Int(!val.as_i64())),
                "-" => Ok(ExprVal::Int(val.as_i64().wrapping_neg())),
                "+" => Ok(ExprVal::Int(val.as_i64())),
                "/FILEEXISTS" => {
                    if self.suppress_eval {
                        Ok(ExprVal::Int(0))
                    } else {
                        Ok(ExprVal::Int(i64::from(
                            self.pp.check_file_exists(&val.as_str()),
                        )))
                    }
                }
                _ => unreachable!(),
            };
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<ExprVal> {
        match self.peek().cloned() {
            Some(ExprTok::LParen) => {
                self.pos += 1;
                self.enter_depth()?;
                let inner_res = self.parse_log_or();
                self.depth -= 1;
                let inner = inner_res?;
                if !matches!(self.peek(), Some(ExprTok::RParen)) {
                    return Err(NsiError::preproc(
                        self.span.clone(),
                        "missing closing ')' in !if expression",
                    ));
                }
                self.pos += 1;
                Ok(inner)
            }
            Some(ExprTok::Atom { val, quoted }) => {
                self.pos += 1;
                if quoted {
                    Ok(ExprVal::Str(val))
                } else if let Some(i) = parse_int64(&val) {
                    Ok(ExprVal::Int(i))
                } else if let Some(f) = parse_number(&val) {
                    Ok(ExprVal::Float(f))
                } else {
                    Ok(ExprVal::Str(val))
                }
            }
            Some(tok) => Err(NsiError::preproc(
                self.span.clone(),
                format!("unexpected token '{tok}' in !if expression"),
            )),
            None => Err(NsiError::preproc(
                self.span.clone(),
                "unexpected end of !if expression",
            )),
        }
    }
}
