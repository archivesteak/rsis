//! Exact NSIS `.nlf` (v2..=v6) parser matching `ref/nsis/Source/lang.cpp` (`CEXEBuild::LoadLangFile`).
//!
//! Handles:
//! - UTF-8 BOM (`EF BB BF`)
//! - UTF-16LE BOM (`FF FE`) and UTF-16BE BOM (`FE FF`)
//! - ANSI / MBCS codepages (no BOM) via `encoding_rs`, using the codepage declared on line 5
//!   (including re-decoding the font face line with the declared codepage)
//! - `#` and `;` comment lines and blank lines
//! - NLF v2..=v6 header validation (filling missing entries in v2..=v5 with English defaults)
//! - `-` default sentinels for font name, font size, codepage, and RTL
//! - Paired double-quote trimming (`"..."`) while preserving leading/trailing whitespace
//! - Exact NSIS C-like unescaping (`\r`, `\n`, `\t`, preserving all other `\x` verbatim)

use indexmap::IndexMap;

use crate::lang::error::LangError;
use crate::lang::spec::{encoding_for_codepage, is_unicode_codepage};
use crate::lang::{
    BuiltinStringId, LanguageSpec, DEFAULT_ASCII_CODEPAGE, MIN_NLF_VERSION, NLF_VERSION,
    UNICODE_CODEPAGE,
};

/// Detected byte-order mark at the beginning of an `.nlf` byte stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetectedBom {
    Utf8,
    Utf16Le,
    Utf16Be,
    None,
}

fn detect_bom(bytes: &[u8]) -> Result<(DetectedBom, &[u8]), LangError> {
    if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        return Ok((DetectedBom::Utf8, &bytes[3..]));
    }
    if bytes.len() >= 4 && bytes[0] == 0x00 && bytes[1] == 0x00 && bytes[2] == 0xFE && bytes[3] == 0xFF
    {
        return Err(LangError::UnsupportedEncoding(
            "UTF-32BE BOM is not supported".to_string(),
        ));
    }
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xFE && bytes[2] == 0x00 && bytes[3] == 0x00
    {
        return Err(LangError::UnsupportedEncoding(
            "UTF-32LE BOM is not supported".to_string(),
        ));
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        return Ok((DetectedBom::Utf16Le, &bytes[2..]));
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        return Ok((DetectedBom::Utf16Be, &bytes[2..]));
    }
    Ok((DetectedBom::None, bytes))
}

fn decode_utf16(bytes: &[u8], big_endian: bool) -> Result<String, LangError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(LangError::InvalidEncoding(
            "odd byte length in UTF-16 input".to_string(),
        ));
    }
    let units = bytes.as_chunks::<2>().0.iter().map(|&[a, b]| {
        if big_endian {
            u16::from_be_bytes([a, b])
        } else {
            u16::from_le_bytes([a, b])
        }
    });
    let mut out = String::with_capacity(bytes.len() / 2);
    for decoded in char::decode_utf16(units) {
        match decoded {
            Ok(ch) => out.push(ch),
            Err(err) => {
                return Err(LangError::InvalidEncoding(format!(
                    "unpaired UTF-16 surrogate 0x{:04X}",
                    err.unpaired_surrogate()
                )));
            }
        }
    }
    Ok(out)
}

/// Zero-copy line scanner matching NSIS `GetNextNLFLine` (skips empty lines and `#` / `;` comments).
struct StrLineScanner<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> StrLineScanner<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn next_line(&mut self) -> Option<&'a str> {
        let bytes = self.src.as_bytes();
        let len = bytes.len();
        while self.pos < len {
            let start = self.pos;
            let mut end = start;
            while end < len && bytes[end] != b'\n' && bytes[end] != b'\r' {
                end += 1;
            }
            if end < len {
                if bytes[end] == b'\r' && end + 1 < len && bytes[end + 1] == b'\n' {
                    self.pos = end + 2;
                } else {
                    self.pos = end + 1;
                }
            } else {
                self.pos = len;
            }

            if end == start {
                continue;
            }
            let first = bytes[start];
            if first == b'#' || first == b';' {
                continue;
            }
            return Some(&self.src[start..end]);
        }
        None
    }
}

/// Raw byte line scanner for no-BOM ANSI/MBCS `.nlf` headers (lines 0..=4 before codepage is known).
struct ByteLineScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteLineScanner<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn next_line(&mut self) -> Option<&'a [u8]> {
        let len = self.bytes.len();
        while self.pos < len {
            let start = self.pos;
            let mut end = start;
            while end < len && self.bytes[end] != b'\n' && self.bytes[end] != b'\r' {
                end += 1;
            }
            if end < len {
                if self.bytes[end] == b'\r' && end + 1 < len && self.bytes[end + 1] == b'\n' {
                    self.pos = end + 2;
                } else {
                    self.pos = end + 1;
                }
            } else {
                self.pos = len;
            }

            if end == start {
                continue;
            }
            let first = self.bytes[start];
            if first == b'#' || first == b';' {
                continue;
            }
            return Some(&self.bytes[start..end]);
        }
        None
    }
}

/// Parse an `.nlf` file (versions 2..=6) from raw bytes into a `LanguageSpec`.
///
/// For older NLF versions (v2..=v5), newer string entries absent from that format version
/// are filled with NSIS English defaults (matching `ref/nsis/Source/lang.cpp:1099-1138`).
pub fn parse_nlf(bytes: &[u8], name: Option<String>) -> Result<LanguageSpec, LangError> {
    let (bom, payload) = detect_bom(bytes)?;
    match bom {
        DetectedBom::Utf8 => parse_nlf_utf8_bytes(payload, name),
        DetectedBom::Utf16Le => {
            let text = decode_utf16(payload, false)?;
            parse_nlf_decoded(&text, name)
        }
        DetectedBom::Utf16Be => {
            let text = decode_utf16(payload, true)?;
            parse_nlf_decoded(&text, name)
        }
        DetectedBom::None => parse_nlf_ansi(payload, name),
    }
}

/// Parse a UTF-8 BOM `.nlf` stream, skipping `#` / `;` comments and blank lines before strict
/// UTF-8 validation of active lines so non-UTF-8 bytes inside comments do not abort parsing.
fn parse_nlf_utf8_bytes(bytes: &[u8], name: Option<String>) -> Result<LanguageSpec, LangError> {
    let mut raw = ByteLineScanner::new(bytes);
    let mut active_lines = Vec::new();
    while let Some(line_bytes) = raw.next_line() {
        let s = std::str::from_utf8(line_bytes)
            .map_err(|e| LangError::InvalidEncoding(format!("invalid UTF-8: {e}")))?;
        active_lines.push(s);
    }
    let joined = active_lines.join("\n");
    parse_nlf_decoded(&joined, name)
}

/// Compatibility alias for [`parse_nlf`] (accepts NLF versions `2..=6`).
pub fn parse_nlf_v6(bytes: &[u8], name: Option<String>) -> Result<LanguageSpec, LangError> {
    parse_nlf(bytes, name)
}

/// Parse an already-decoded UTF-8 `.nlf` text stream (from UTF-8/UTF-16 BOM).
fn parse_nlf_decoded(text: &str, name: Option<String>) -> Result<LanguageSpec, LangError> {
    let mut lines = StrLineScanner::new(text);

    // 1. NLF v2..=v6 header
    let header_line = lines.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "NLF header".to_string(),
    })?;
    let nlf_version = parse_nlf_header(header_line)?;

    // 2. Language ID
    let lang_id_line = lines.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "Language ID".to_string(),
    })?;
    let lang_id = parse_lang_id(lang_id_line)?;

    // 3. Font name
    let font_line = lines.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "font name".to_string(),
    })?;
    let font_trimmed = font_line.trim();
    let font_name = if font_trimmed == "-" {
        None
    } else {
        Some(font_trimmed.to_string())
    };

    // 4. Font size
    let font_size_line = lines.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "font size".to_string(),
    })?;
    let font_size = parse_font_size(font_size_line)?;

    // 5. Codepage
    let codepage_line = lines.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "codepage".to_string(),
    })?;
    let codepage = parse_codepage(codepage_line)?;

    // 6. RTL + version-filtered string entries
    parse_rtl_and_strings(
        &mut lines,
        nlf_version,
        lang_id,
        name,
        font_name,
        font_size,
        codepage,
    )
}

/// Parse a no-BOM ANSI/MBCS `.nlf` byte stream, reading lines 0..=4 first to determine
/// the codepage, then decoding the font line and remaining body via `encoding_rs`.
fn parse_nlf_ansi(bytes: &[u8], name: Option<String>) -> Result<LanguageSpec, LangError> {
    let mut raw = ByteLineScanner::new(bytes);

    // 1. NLF v2..=v6 header (ASCII)
    let header_bytes = raw.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "NLF header".to_string(),
    })?;
    let header_str = std::str::from_utf8(header_bytes).map_err(|_| {
        LangError::InvalidNlfHeader {
            found: String::from_utf8_lossy(header_bytes).into_owned(),
        }
    })?;
    let nlf_version = parse_nlf_header(header_str)?;

    // 2. Language ID (ASCII)
    let lang_id_bytes = raw.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "Language ID".to_string(),
    })?;
    let lang_id_str = std::str::from_utf8(lang_id_bytes).map_err(|_| LangError::InvalidLangId {
        value: String::from_utf8_lossy(lang_id_bytes).into_owned(),
    })?;
    let lang_id = parse_lang_id(lang_id_str)?;

    // 3. Font name (hold raw bytes until codepage is known!)
    let font_bytes = raw.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "font name".to_string(),
    })?;

    // 4. Font size (ASCII)
    let font_size_bytes = raw.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "font size".to_string(),
    })?;
    let font_size_str =
        std::str::from_utf8(font_size_bytes).map_err(|_| LangError::InvalidFontSize {
            value: String::from_utf8_lossy(font_size_bytes).into_owned(),
        })?;
    let font_size = parse_font_size(font_size_str)?;

    // 5. Codepage (ASCII)
    let codepage_bytes = raw.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "codepage".to_string(),
    })?;
    let codepage_str =
        std::str::from_utf8(codepage_bytes).map_err(|_| LangError::InvalidCodepage {
            value: String::from_utf8_lossy(codepage_bytes).into_owned(),
        })?;
    let codepage = parse_codepage(codepage_str)?;

    // Decode font name and active (non-comment) body lines using the declared codepage so
    // non-codepage bytes inside `#` / `;` comments do not abort parsing.
    let (font_name, body_text) = if codepage == UNICODE_CODEPAGE {
        let font = if font_bytes.trim_ascii() == b"-" {
            None
        } else {
            let s = std::str::from_utf8(font_bytes).map_err(|e| {
                LangError::InvalidEncoding(format!("invalid UTF-8 in font name: {e}"))
            })?;
            Some(s.trim().to_string())
        };
        let mut active = Vec::new();
        while let Some(line_bytes) = raw.next_line() {
            let s = std::str::from_utf8(line_bytes)
                .map_err(|e| LangError::InvalidEncoding(format!("invalid UTF-8 body: {e}")))?;
            active.push(s.to_string());
        }
        (font, active.join("\n"))
    } else {
        let encoding =
            encoding_for_codepage(codepage).ok_or(LangError::UnsupportedCodepage(codepage))?;

        let font = if font_bytes.trim_ascii() == b"-" {
            None
        } else {
            let decoded = encoding
                .decode_without_bom_handling_and_without_replacement(font_bytes)
                .ok_or_else(|| {
                    LangError::InvalidEncoding(format!(
                        "invalid CP{codepage} bytes in font name"
                    ))
                })?;
            Some(decoded.trim().to_string())
        };

        let mut active = Vec::new();
        while let Some(line_bytes) = raw.next_line() {
            let decoded = encoding
                .decode_without_bom_handling_and_without_replacement(line_bytes)
                .ok_or_else(|| {
                    LangError::InvalidEncoding(format!("invalid CP{codepage} bytes in NLF body"))
                })?;
            active.push(decoded.into_owned());
        }
        (font, active.join("\n"))
    };

    let mut body_lines = StrLineScanner::new(&body_text);
    parse_rtl_and_strings(
        &mut body_lines,
        nlf_version,
        lang_id,
        name,
        font_name,
        font_size,
        codepage,
    )
}

/// Minimum NLF version in which `id` appears as a line in the `.nlf` file body.
/// Matches the version fall-through table in `ref/nsis/Source/lang.cpp:1099-1138`.
const fn min_nlf_version_for_entry(id: BuiltinStringId) -> u32 {
    use BuiltinStringId as Id;
    match id {
        Id::BtnLicenseAgree | Id::BtnLicenseDisagree => 3,
        Id::LogInstallProcess
        | Id::Byte
        | Id::Kilo
        | Id::Mega
        | Id::Giga
        | Id::Registering
        | Id::Unregistering => 4,
        Id::FileErrorNoIgnore => 5,
        Id::UnSubCaptionOptions
        | Id::UnSubCaptionDir
        | Id::ClickNext
        | Id::ClickInstall
        | Id::ClickUninstall
        | Id::LicenseText
        | Id::LicenseTextFsCb
        | Id::LicenseTextFsRb
        | Id::UnLicenseText
        | Id::UnLicenseTextFsCb
        | Id::UnLicenseTextFsRb
        | Id::CompText
        | Id::UnCompText
        | Id::UnCompSubText1
        | Id::UnCompSubText1NoInstTypes
        | Id::UnCompSubText2
        | Id::DirText
        | Id::DirBrowseText
        | Id::UnDirText
        | Id::UnDirSubText
        | Id::UnDirBrowseText
        | Id::UninstText => 6,
        _ => 2,
    }
}

fn parse_rtl_and_strings(
    lines: &mut StrLineScanner<'_>,
    nlf_version: u32,
    lang_id: u16,
    name: Option<String>,
    font_name: Option<String>,
    font_size: Option<u32>,
    codepage: u32,
) -> Result<LanguageSpec, LangError> {
    // 6. RTL flag: exact "RTL" -> true, anything else -> false (lang.cpp line 1085)
    let rtl_line = lines.next_line().ok_or_else(|| LangError::UnexpectedEof {
        expected: "RTL setting".to_string(),
    })?;
    let rtl = rtl_line.trim() == "RTL";

    // 7. Read all non-virtual, non-special built-in strings in exact NLFStrings[] order,
    //    filling entries introduced after `nlf_version` with NSIS English defaults.
    let mut strings = IndexMap::with_capacity(BuiltinStringId::FILE_ENTRY_COUNT);
    for id in BuiltinStringId::file_entries() {
        if nlf_version < min_nlf_version_for_entry(id) {
            if let Some(default_val) = id.default_english() {
                strings.insert(id, default_val.to_string());
            }
            continue;
        }
        let raw_line = lines.next_line().ok_or_else(|| LangError::UnexpectedEof {
            expected: format!("string #{} ({})", id.index(), id.lang_string_name()),
        })?;
        let trimmed = trim_nlf_quotes(raw_line);
        let unescaped = unescape_nlf_string(trimmed);
        strings.insert(id, unescaped);
    }

    Ok(LanguageSpec {
        lang_id,
        name,
        font_name,
        font_size,
        codepage,
        rtl,
        strings,
    })
}

fn parse_nlf_header(line: &str) -> Result<u32, LangError> {
    let trimmed = line.trim();
    let version_str = trimmed
        .strip_prefix("NLF v")
        .ok_or_else(|| LangError::InvalidNlfHeader {
            found: line.to_string(),
        })?;
    let version: u32 = version_str
        .parse()
        .map_err(|_| LangError::InvalidNlfHeader {
            found: line.to_string(),
        })?;
    if !(MIN_NLF_VERSION..=NLF_VERSION).contains(&version) {
        return Err(LangError::UnsupportedNlfVersion {
            version,
            expected: NLF_VERSION,
        });
    }
    Ok(version)
}

fn parse_lang_id(line: &str) -> Result<u16, LangError> {
    let lang_id: u16 = line.trim().parse().map_err(|_| LangError::InvalidLangId {
        value: line.to_string(),
    })?;
    if lang_id == 0 {
        return Err(LangError::InvalidLangId {
            value: line.to_string(),
        });
    }
    Ok(lang_id)
}

fn parse_font_size(line: &str) -> Result<Option<u32>, LangError> {
    let trimmed = line.trim();
    if trimmed == "-" {
        return Ok(None);
    }
    let size: u32 = trimmed.parse().map_err(|_| LangError::InvalidFontSize {
        value: line.to_string(),
    })?;
    Ok(Some(size))
}

fn parse_codepage(line: &str) -> Result<u32, LangError> {
    let trimmed = line.trim();
    if trimmed == "-" {
        return Ok(DEFAULT_ASCII_CODEPAGE);
    }
    let cp: u32 = trimmed.parse().map_err(|_| LangError::InvalidCodepage {
        value: line.to_string(),
    })?;
    if is_unicode_codepage(cp) && cp != UNICODE_CODEPAGE {
        return Err(LangError::InvalidUnicodeCodepage(cp));
    }
    Ok(cp)
}

/// Trim surrounding double quotes exactly as NSIS `lang.cpp` lines 1156-1159:
/// only strips quotes when BOTH the first and last characters are `"` (and length >= 2).
#[inline]
pub fn trim_nlf_quotes(line: &str) -> &str {
    if line.len() >= 2 && line.starts_with('"') && line.ends_with('"') {
        &line[1..line.len() - 1]
    } else {
        line
    }
}

/// Unescape `\r`, `\n`, `\t` exactly as NSIS `lang.cpp` lines 1163-1182.
///
/// Any other escape sequence (`\\`, `\"`, `\I`, etc.) is preserved verbatim with its leading
/// backslash, matching NSIS's `default:` branch.
pub fn unescape_nlf_string(input: &str) -> String {
    if !input.contains('\\') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}
