//! NSIS file decoding, byte-sliced `LineParser` port, comment/escape/quote lexer, and numeric parsers.
//!
//! Faithfully mirrors `ref/nsis/Source/lineparse.cpp` and `ref/nsis/Source/utf.cpp`.

use encoding_rs::Encoding;

use crate::error::{NsiError, Result, SourceSpan};

/// Input/output character encoding specifier matching NSIS `/CHARSET=...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CharsetSpec {
    /// Auto-detect via BOM (UTF-8 / UTF-16LE / UTF-16BE), PEP 263 comment, or Unicode/ACP default.
    #[default]
    Auto,
    /// System ANSI codepage (Windows-1252).
    Acp,
    /// OEM codepage (Windows-1252 fallback when not in `encoding_rs`).
    Oem,
    /// UTF-8 without requiring a BOM.
    Utf8,
    /// UTF-8 with BOM (`UTF8SIG`).
    Utf8Sig,
    /// UTF-16 Little-Endian.
    Utf16Le,
    /// UTF-16 Little-Endian with BOM (`UTF16LEBOM`).
    Utf16LeBom,
    /// UTF-16 Big-Endian.
    Utf16Be,
    /// UTF-16 Big-Endian with BOM (`UTF16BEBOM`).
    Utf16BeBom,
    /// Explicit Windows codepage number (e.g. `CP1252`, `CP932`, `1251`).
    CodePage(u32),
}

impl CharsetSpec {
    /// Parse an NSIS `/CHARSET=` or PEP 263 charset name (case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        let compact: String = s
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        match compact.as_str() {
            "AUTO" => Some(Self::Auto),
            "ACP" | "ANSI" => Some(Self::Acp),
            "OEM" => Some(Self::Oem),
            "UTF8" => Some(Self::Utf8),
            "UTF8SIG" | "UTF8BOM" => Some(Self::Utf8Sig),
            "UTF16LE" | "UCS2LE" | "UNICODE" => Some(Self::Utf16Le),
            "UTF16LEBOM" => Some(Self::Utf16LeBom),
            "UTF16BE" | "UCS2BE" => Some(Self::Utf16Be),
            "UTF16BEBOM" => Some(Self::Utf16BeBom),
            "LATIN1" | "ISO88591" => Some(Self::CodePage(1252)),
            _ => {
                let digits = compact
                    .strip_prefix("CP")
                    .or_else(|| compact.strip_prefix("WINDOWS"))
                    .unwrap_or(&compact);
                if let Ok(cp) = digits.parse::<u32>() {
                    match cp {
                        65001 => Some(Self::Utf8),
                        1200 => Some(Self::Utf16Le),
                        1201 => Some(Self::Utf16Be),
                        other => Some(Self::CodePage(other)),
                    }
                } else {
                    None
                }
            }
        }
    }

    /// Detect charset from a leading BOM (`EF BB BF`, `FF FE`, `FE FF`).
    pub fn detect_bom(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            Some(Self::Utf8)
        } else if bytes.starts_with(&[0xFF, 0xFE]) {
            Some(Self::Utf16Le)
        } else if bytes.starts_with(&[0xFE, 0xFF]) {
            Some(Self::Utf16Be)
        } else {
            None
        }
    }

    /// Encode UTF-8 text into bytes using this charset (for `!appendfile /CHARSET=...`).
    pub fn encode_text(self, text: &str, include_bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Utf8 | Self::Utf8Sig | Self::Auto => {
                if include_bom && self == Self::Utf8Sig {
                    out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
                }
                out.extend_from_slice(text.as_bytes());
            }
            Self::Utf16Le | Self::Utf16LeBom => {
                if include_bom && self == Self::Utf16LeBom {
                    out.extend_from_slice(&[0xFF, 0xFE]);
                }
                for unit in text.encode_utf16() {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
            }
            Self::Utf16Be | Self::Utf16BeBom => {
                if include_bom && self == Self::Utf16BeBom {
                    out.extend_from_slice(&[0xFE, 0xFF]);
                }
                for unit in text.encode_utf16() {
                    out.extend_from_slice(&unit.to_be_bytes());
                }
            }
            Self::Acp | Self::Oem => {
                let (encoded, _, _) = encoding_rs::WINDOWS_1252.encode(text);
                out.extend_from_slice(&encoded);
            }
            Self::CodePage(cp) => {
                let enc = encoding_for_cp(cp).unwrap_or(encoding_rs::WINDOWS_1252);
                let (encoded, _, _) = enc.encode(text);
                out.extend_from_slice(&encoded);
            }
        }
        out
    }
}

fn encoding_for_cp(cp: u32) -> Option<&'static Encoding> {
    if let Some(enc) = crate::lang::encoding_for_codepage(cp) {
        return Some(enc);
    }
    match cp {
        65001 => Some(encoding_rs::UTF_8),
        1200 => Some(encoding_rs::UTF_16LE),
        1201 => Some(encoding_rs::UTF_16BE),
        28591 => Some(encoding_rs::WINDOWS_1252),
        28592 => Some(encoding_rs::ISO_8859_2),
        28595 => Some(encoding_rs::ISO_8859_5),
        28597 => Some(encoding_rs::ISO_8859_7),
        28598 => Some(encoding_rs::ISO_8859_8),
        28599 => Some(encoding_rs::WINDOWS_1254),
        28605 => Some(encoding_rs::ISO_8859_15),
        _ => Encoding::for_label(format!("cp{cp}").as_bytes()),
    }
}

/// Detect a PEP 263 `# coding: <charset>` comment in the first two lines using lossy ASCII scanning
/// (so non-UTF-8 bytes elsewhere on the line do not hide the ASCII coding directive).
fn detect_pep263_charset(raw: &[u8]) -> Option<CharsetSpec> {
    let mut lines_checked = 0;
    let mut i = 0;
    while i < raw.len() && lines_checked < 2 {
        let start = i;
        while i < raw.len() && raw[i] != b'\n' && raw[i] != b'\r' {
            i += 1;
        }
        let line = &raw[start..i];
        if i < raw.len() && raw[i] == b'\r' {
            i += 1;
        }
        if i < raw.len() && raw[i] == b'\n' {
            i += 1;
        }
        lines_checked += 1;

        let lossy = String::from_utf8_lossy(line);
        let trimmed = lossy.trim_start_matches([' ', '\t']);
        if !(trimmed.starts_with('#') || trimmed.starts_with(';')) {
            continue;
        }
        if let Some(pos) = trimmed.find("coding") {
            let before_ok = trimmed[..pos]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
            if !before_ok {
                continue;
            }
            let rest = &trimmed[pos + 6..];
            let rest = match rest.as_bytes().first() {
                Some(b':') | Some(b'=') => rest[1..].trim_start_matches([' ', '\t']),
                _ => continue,
            };
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
                .unwrap_or(rest.len());
            if end > 0 {
                if let Some(cs) = CharsetSpec::parse(&rest[..end]) {
                    return Some(cs);
                }
            }
        }
    }
    None
}

/// Decode raw script or text bytes into UTF-8 (defaulting `CharsetSpec::Auto` to Unicode mode).
pub fn decode_bytes(bytes: &[u8], charset: CharsetSpec, span: &SourceSpan) -> Result<String> {
    decode_bytes_with_default(bytes, charset, true, span)
}

/// Decode raw script or text bytes into UTF-8, respecting BOM detection vs explicit `/CHARSET=`,
/// PEP 263 comments, and `unicode_default` (`true` -> UTF-8 with CP1252 fallback, `false` -> ACP).
pub fn decode_bytes_with_default(
    bytes: &[u8],
    charset: CharsetSpec,
    unicode_default: bool,
    span: &SourceSpan,
) -> Result<String> {
    // In Auto mode, BOM takes precedence over PEP 263 and fallback heuristics.
    if charset == CharsetSpec::Auto {
        if let Some(body) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
            let text = std::str::from_utf8(body).map_err(|e| NsiError::Encoding {
                span: span.clone(),
                message: format!("invalid UTF-8 after BOM: {e}"),
            })?;
            return Ok(text.to_string());
        }
        if let Some(body) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            return decode_utf16le(body, span);
        }
        if let Some(body) = bytes.strip_prefix(&[0xFE, 0xFF]) {
            return decode_utf16be(body, span);
        }
    }

    let effective = if charset == CharsetSpec::Auto {
        detect_pep263_charset(bytes).unwrap_or(CharsetSpec::Auto)
    } else {
        charset
    };

    match effective {
        CharsetSpec::Auto => {
            if unicode_default {
                if let Ok(s) = std::str::from_utf8(bytes) {
                    Ok(s.strip_prefix('\u{FEFF}').unwrap_or(s).to_string())
                } else {
                    let (decoded, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(bytes);
                    Ok(decoded.into_owned())
                }
            } else {
                let (decoded, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(bytes);
                Ok(decoded.into_owned())
            }
        }
        CharsetSpec::Utf8 | CharsetSpec::Utf8Sig => {
            let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
            let text = std::str::from_utf8(body).map_err(|e| NsiError::Encoding {
                span: span.clone(),
                message: format!("invalid UTF-8: {e}"),
            })?;
            Ok(text.to_string())
        }
        CharsetSpec::Utf16Le | CharsetSpec::Utf16LeBom => {
            let body = bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes);
            decode_utf16le(body, span)
        }
        CharsetSpec::Utf16Be | CharsetSpec::Utf16BeBom => {
            let body = bytes.strip_prefix(&[0xFE, 0xFF]).unwrap_or(bytes);
            decode_utf16be(body, span)
        }
        CharsetSpec::Acp | CharsetSpec::Oem => {
            let (decoded, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(bytes);
            Ok(decoded.into_owned())
        }
        CharsetSpec::CodePage(cp) => {
            let enc = encoding_for_cp(cp).ok_or_else(|| NsiError::Encoding {
                span: span.clone(),
                message: format!("unsupported codepage {cp}"),
            })?;
            let (decoded, _) = enc.decode_without_bom_handling(bytes);
            Ok(decoded.into_owned())
        }
    }
}

fn decode_utf16le(bytes: &[u8], span: &SourceSpan) -> Result<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(NsiError::Encoding {
            span: span.clone(),
            message: format!("odd byte length ({}) for UTF-16LE input", bytes.len()),
        });
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

fn decode_utf16be(bytes: &[u8], span: &SourceSpan) -> Result<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(NsiError::Encoding {
            span: span.clone(),
            message: format!("odd byte length ({}) for UTF-16BE input", bytes.len()),
        });
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

/// Split decoded text into physical lines (stripping `\r\n`, `\n`, or standalone `\r`),
/// preserving 1-based line numbers for diagnostics.
pub fn split_physical_lines(content: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = content.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lines.push(&content[start..i]);
            i += 1;
            if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push(&content[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        lines.push(&content[start..]);
    }
    lines
}

/// Lexer error from `LineParser::parse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineParseError {
    /// Quoted string (`"`, `'`, or `` ` ``) reached end of line without a matching closing quote.
    UnterminatedString,
}

/// Faithful, byte-sliced Rust port of NSIS `LineParser` (`ref/nsis/Source/lineparse.cpp`).
#[derive(Debug, Clone)]
pub struct LineParser {
    in_comment_block: bool,
    in_comment: bool,
    tokens: Vec<String>,
    quoted: Vec<bool>,
    eat: usize,
}

impl LineParser {
    /// Construct a new `LineParser` carrying over multi-line `/* ... */` comment state.
    pub fn new(in_comment_block: bool) -> Self {
        Self {
            in_comment_block,
            in_comment: false,
            tokens: Vec::new(),
            quoted: Vec::new(),
            eat: 0,
        }
    }

    /// Parse `line` into tokens without intermediate `Vec<char>` allocation.
    ///
    /// When `ignore_escaping` is `true` (used by NSIS for `!define` and `!insertmacro`),
    /// `$\"`, `$\'`, and `$\`` do not terminate quotes AND preserve their `$\` prefix in the token.
    /// When `false`, they unescape to `"`, `'`, and `` ` ``.
    pub fn parse(
        &mut self,
        line: &str,
        ignore_escaping: bool,
    ) -> std::result::Result<(), LineParseError> {
        self.tokens.clear();
        self.quoted.clear();
        self.eat = 0;
        self.in_comment = false;

        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0;

        while i < len && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }

        while i < len {
            if self.in_comment_block {
                while i < len {
                    if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                        self.in_comment_block = false;
                        i += 2;
                        while i < len && matches!(bytes[i], b' ' | b'\t') {
                            i += 1;
                        }
                        break;
                    }
                    i += 1;
                }
            } else if bytes[i] == b';' || bytes[i] == b'#' {
                self.in_comment = true;
                break;
            } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                self.in_comment_block = true;
                i += 2;
            } else {
                let quote = match bytes[i] {
                    b'"' => {
                        i += 1;
                        Some(b'"')
                    }
                    b'\'' => {
                        i += 1;
                        Some(b'\'')
                    }
                    b'`' => {
                        i += 1;
                        Some(b'`')
                    }
                    _ => None,
                };

                let mut tok = String::new();
                let mut seg_start = i;

                while i < len {
                    if bytes[i] == b'$'
                        && i + 2 < len
                        && bytes[i + 1] == b'\\'
                        && matches!(bytes[i + 2], b'"' | b'\'' | b'`')
                    {
                        if ignore_escaping {
                            // Keep `$\"` verbatim in the current slice segment.
                            i += 3;
                        } else {
                            tok.push_str(&line[seg_start..i]);
                            tok.push(bytes[i + 2] as char);
                            i += 3;
                            seg_start = i;
                        }
                        continue;
                    }

                    if let Some(q) = quote {
                        if bytes[i] == q {
                            break;
                        }
                    } else {
                        if matches!(bytes[i], b' ' | b'\t' | b';' | b'#') {
                            break;
                        }
                        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                            break;
                        }
                    }

                    i += 1;
                }

                tok.push_str(&line[seg_start..i]);

                if quote.is_some() {
                    if i < len {
                        i += 1;
                    } else {
                        self.tokens.clear();
                        self.quoted.clear();
                        return Err(LineParseError::UnterminatedString);
                    }
                }

                self.tokens.push(tok);
                self.quoted.push(quote.is_some());
                while i < len && matches!(bytes[i], b' ' | b'\t') {
                    i += 1;
                }
            }
        }

        Ok(())
    }

    /// Returns `true` if a `;` or `#` line comment was encountered.
    #[inline]
    pub fn in_comment(&self) -> bool {
        self.in_comment
    }

    /// Returns `true` if a `/*` block comment remains open at the end of the line.
    #[inline]
    pub fn in_comment_block(&self) -> bool {
        self.in_comment_block
    }

    /// Number of remaining (uneaten) tokens.
    #[inline]
    pub fn num_tokens(&self) -> usize {
        self.tokens.len().saturating_sub(self.eat)
    }

    /// Consume the leading token (`LineParser::eattoken`).
    #[inline]
    pub fn eat_token(&mut self) {
        if self.eat < self.tokens.len() {
            self.eat += 1;
        }
    }

    /// Remaining tokens slice.
    #[inline]
    pub fn tokens(&self) -> &[String] {
        &self.tokens[self.eat..]
    }

    /// Returns `true` if token at relative index `idx` was quoted (`"..."`, `'...'`, or `` `...` ``).
    #[inline]
    pub fn is_quoted(&self, idx: usize) -> bool {
        self.quoted.get(self.eat + idx).copied().unwrap_or(false)
    }

    /// Get token string at relative index `idx` (or `""` if out of bounds, matching `gettoken_str`).
    #[inline]
    pub fn get_str(&self, idx: usize) -> &str {
        self.tokens
            .get(self.eat + idx)
            .map(String::as_str)
            .unwrap_or("")
    }

    /// Case-insensitive enum lookup matching `LineParser::gettoken_enum`.
    pub fn get_enum(&self, idx: usize, variants: &[&str]) -> Option<usize> {
        let tok = self.get_str(idx);
        if tok.is_empty() {
            return None;
        }
        variants.iter().position(|v| tok.eq_ignore_ascii_case(v))
    }

    /// Parse token `idx` as a 32-bit NSIS integer (`gettoken_int`).
    pub fn get_int(&self, idx: usize) -> Option<i32> {
        let tok = self.get_str(idx);
        if tok.is_empty() {
            return None;
        }
        parse_int(tok)
    }

    /// Parse token `idx` as a 32-bit NSIS integer with bitwise/logical operators (`gettoken_intx`).
    pub fn get_intx(&self, idx: usize) -> Option<i32> {
        let tok = self.get_str(idx);
        if tok.is_empty() {
            return None;
        }
        parse_intx(tok)
    }

    /// Parse token `idx` as a floating-point number (`gettoken_float`).
    pub fn get_float(&self, idx: usize) -> Option<f64> {
        let tok = self.get_str(idx);
        if tok.is_empty() {
            return None;
        }
        parse_float(tok)
    }

    /// Parse token `idx` as either a base-prefixed integer or decimal float (`gettoken_number`).
    pub fn get_number(&self, idx: usize) -> Option<f64> {
        let tok = self.get_str(idx);
        if tok.is_empty() {
            return None;
        }
        parse_number(tok)
    }

    /// Parse token `idx` as a hex byte string (`gettoken_binstrdata`).
    pub fn get_hex_bytes(&self, idx: usize) -> std::result::Result<Vec<u8>, &'static str> {
        parse_hex_bytes(self.get_str(idx))
    }
}

fn get_base_from_unsigned_prefix(s: &str) -> Option<u32> {
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'0' {
        match bytes[1].to_ascii_lowercase() {
            b'x' => Some(16),
            b'n' => Some(10),
            b'b' | b'y' => Some(2),
            b'o' | b't' => Some(8),
            _ => None,
        }
    } else {
        None
    }
}

/// Detect explicit NSIS radix prefix (`0x`, `0n`, `0b`, `0y`, `0o`, `0t`, case-insensitive)
/// after an optional leading `+` or `-`.
pub fn get_base_from_prefix(s: &str) -> Option<u32> {
    let s = s.strip_prefix('+').or_else(|| s.strip_prefix('-')).unwrap_or(s);
    get_base_from_unsigned_prefix(s)
}

fn parse_single_int_prefix(input: &str) -> Option<(i32, &str)> {
    let mut s = input;
    let mut neg = false;
    if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    } else if let Some(rest) = s.strip_prefix('-') {
        neg = true;
        s = rest;
    }

    let (radix, digits_str) = if let Some(base) = get_base_from_unsigned_prefix(s) {
        (base, &s[2..])
    } else if s.starts_with('0') && s.len() > 1 && s.as_bytes()[1].is_ascii_digit() {
        // C base-0 octal behavior (`010` == 8)
        (8, &s[1..])
    } else {
        (10, s)
    };

    let digit_end = digits_str
        .bytes()
        .take_while(|&b| (b as char).is_digit(radix))
        .count();
    if digit_end == 0 {
        return None;
    }

    let num_str = &digits_str[..digit_end];
    let rest = &digits_str[digit_end..];

    // Match `_tcstol` / `_tcstoul` 32-bit wrap semantics in `lineparse.cpp:140-148`
    let val_u64 = u64::from_str_radix(num_str, radix).ok()?;
    let val_i32 = if neg {
        (val_u64 as i32).wrapping_neg()
    } else {
        val_u64 as u32 as i32
    };
    Some((val_i32, rest))
}

/// Exact port of `LineParser::parse_int` (`lineparse.cpp:192`).
pub fn parse_int(s: &str) -> Option<i32> {
    let (val, rest) = parse_single_int_prefix(s)?;
    if rest.is_empty() {
        Some(val)
    } else {
        None
    }
}

/// Parse a 64-bit NSIS integer (supports `0x`, `0n`, `0b`/`0y`, `0o`/`0t`, leading-zero octal, decimal).
pub fn parse_int64(s: &str) -> Option<i64> {
    let mut s = s.trim();
    let mut neg = false;
    if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    } else if let Some(rest) = s.strip_prefix('-') {
        neg = true;
        s = rest;
    }

    let (radix, digits_str) = if let Some(base) = get_base_from_unsigned_prefix(s) {
        (base, &s[2..])
    } else if s.starts_with('0') && s.len() > 1 && s.as_bytes()[1].is_ascii_digit() {
        (8, &s[1..])
    } else {
        (10, s)
    };

    if digits_str.is_empty() || !digits_str.bytes().all(|b| (b as char).is_digit(radix)) {
        return None;
    }

    let val_u64 = u64::from_str_radix(digits_str, radix).ok()?;
    if neg {
        Some((val_u64 as i64).wrapping_neg())
    } else {
        Some(val_u64 as i64)
    }
}

/// Exact port of `LineParser::parse_intx` (`lineparse.cpp:197`) supporting unary `~`/`!`
/// and left-to-right `&`, `^`, `|`, `&&`, `||`.
pub fn parse_intx(input: &str) -> Option<i32> {
    #[derive(Clone, Copy)]
    enum XOp {
        None,
        BitAnd,
        BitXor,
        BitOr,
        LogAnd,
        LogOr,
    }

    let mut s = input;
    let mut tot: i32 = 0;
    let mut xop = XOp::None;

    loop {
        s = s.trim_start_matches([' ', '\t', '\r', '\n']);
        let mut prefixes = Vec::new();
        while let Some(first) = s.as_bytes().first().copied() {
            if first == b'~' || first == b'!' {
                prefixes.push(first);
                s = s[1..].trim_start_matches([' ', '\t', '\r', '\n']);
            } else {
                break;
            }
        }

        let (mut num, rest) = parse_single_int_prefix(s)?;
        // Note: `lineparse.cpp:154` iterates left-to-right across prefix ops.
        for op in prefixes {
            match op {
                b'~' => num = !num,
                b'!' => num = i32::from(num == 0),
                _ => {}
            }
        }

        tot = match xop {
            XOp::None => num,
            XOp::BitAnd => tot & num,
            XOp::BitXor => tot ^ num,
            XOp::BitOr => tot | num,
            XOp::LogAnd => i32::from(tot != 0 && num != 0),
            XOp::LogOr => i32::from(tot != 0 || num != 0),
        };

        s = rest.trim_start_matches([' ', '\t', '\r', '\n']);
        if let Some(after) = s.strip_prefix("&&") {
            xop = XOp::LogAnd;
            s = after;
        } else if let Some(after) = s.strip_prefix('&') {
            xop = XOp::BitAnd;
            s = after;
        } else if let Some(after) = s.strip_prefix('^') {
            xop = XOp::BitXor;
            s = after;
        } else if let Some(after) = s.strip_prefix("||") {
            xop = XOp::LogOr;
            s = after;
        } else if let Some(after) = s.strip_prefix('|') {
            xop = XOp::BitOr;
            s = after;
        } else {
            return if s.is_empty() { Some(tot) } else { None };
        }
    }
}

/// Exact port of `LineParser::parse_float` (`lineparse.cpp:214`).
pub fn parse_float(s: &str) -> Option<f64> {
    let body = s.strip_prefix('+').or_else(|| s.strip_prefix('-')).unwrap_or(s);
    if body.is_empty() {
        return None;
    }
    let mut dot_count = 0usize;
    for b in body.bytes() {
        if b == b'.' {
            dot_count += 1;
            if dot_count > 1 {
                return None;
            }
        } else if !b.is_ascii_digit() {
            return None;
        }
    }
    s.parse::<f64>().ok()
}

/// Exact port of `LineParser::parse_number` (`lineparse.cpp:238`).
pub fn parse_number(s: &str) -> Option<f64> {
    if get_base_from_prefix(s).is_some() {
        parse_int(s).map(|v| v as f64)
    } else {
        parse_float(s)
    }
}

/// Exact port of `LineParser::gettoken_binstrdata` (`lineparse.cpp:250`).
///
/// Parses pairs of hex digits, optionally separated by commas (Regedit5 format).
pub fn parse_hex_bytes(s: &str) -> std::result::Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b',' {
            i += 1;
            continue;
        }
        let hi = hex_nibble(bytes[i]).ok_or("invalid hex character")?;
        i += 1;
        if i >= bytes.len() {
            return Err("odd number of hex digits");
        }
        let lo = hex_nibble(bytes[i]).ok_or("invalid hex character")?;
        i += 1;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse an NSIS 24-bit RGB hex color (`RRGGBB`, e.g. `FFFFFF`, `00FF00`) into Win32 `COLORREF`
/// (`0x00BBGGRR`), matching `strtoul(s, &p, 16)` in `script.cpp`.
pub fn parse_nsis_color(s: &str) -> Option<u32> {
    let trimmed = s.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let rrggbb = u32::from_str_radix(hex, 16).ok()?;
    Some(crate::ir::colorref_from_nsis_rgb(rrggbb))
}
