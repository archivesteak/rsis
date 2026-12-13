//! NSIS v3.12 string pool (`NB_STRINGS`), shell constant registration,
//! string preprocessing (`$var`, `$SHELLCONST`, `$(LangString)`, `$$`),
//! and license string prefixing.
//!
//! Faithfully mirrors `CEXEBuild::init_shellconstantvalues`, `CEXEBuild::add_string`,
//! `CEXEBuild::ps_addtstack`, and `ExeHeadStringList` from `ref/nsis/Source/build.cpp`.

use encoding_rs::Encoding;
use indexmap::IndexMap;
use crate::format::strings::{
    encode_nsis_string_ansi_with_encoding, encode_nsis_string_unicode, NsisToken, StringTable,
};
use crate::format::FormatError;
use crate::ir::VariableTable;
use crate::lang::{
    encoding_for_codepage, is_unicode_codepage, parse_direct_lang_ref, LangError, LangTablePlanner,
    ResolvedLangTables,
};

use crate::compiler::error::CompileError;

// RichEdit EM_STREAMIN format flags (`Source/Platform.h` / `Source/script.cpp:751-756`).
const SF_TEXT: u16 = 0x0001;
const SF_RTF: u16 = 0x0002;
const SF_UNICODE: u16 = 0x0010;

// Win32 CSIDL folder identifiers (`ref/nsis/Source/Platform.h:358-489`).
const CSIDL_PROGRAMS: u8 = 0x02;
const CSIDL_PERSONAL: u8 = 0x05;
const CSIDL_FAVORITES: u8 = 0x06;
const CSIDL_STARTUP: u8 = 0x07;
const CSIDL_RECENT: u8 = 0x08;
const CSIDL_SENDTO: u8 = 0x09;
const CSIDL_STARTMENU: u8 = 0x0B;
const CSIDL_MYMUSIC: u8 = 0x0D;
const CSIDL_MYVIDEO: u8 = 0x0E;
const CSIDL_DESKTOPDIRECTORY: u8 = 0x10;
const CSIDL_NETHOOD: u8 = 0x13;
const CSIDL_FONTS: u8 = 0x14;
const CSIDL_TEMPLATES: u8 = 0x15;
const CSIDL_COMMON_STARTMENU: u8 = 0x16;
const CSIDL_COMMON_PROGRAMS: u8 = 0x17;
const CSIDL_COMMON_STARTUP: u8 = 0x18;
const CSIDL_COMMON_DESKTOPDIRECTORY: u8 = 0x19;
const CSIDL_APPDATA: u8 = 0x1A;
const CSIDL_PRINTHOOD: u8 = 0x1B;
const CSIDL_LOCAL_APPDATA: u8 = 0x1C;
const CSIDL_COMMON_FAVORITES: u8 = 0x1F;
const CSIDL_INTERNET_CACHE: u8 = 0x20;
const CSIDL_COOKIES: u8 = 0x21;
const CSIDL_HISTORY: u8 = 0x22;
const CSIDL_COMMON_APPDATA: u8 = 0x23;
const CSIDL_WINDOWS: u8 = 0x24;
const CSIDL_SYSTEM: u8 = 0x25;
const CSIDL_MYPICTURES: u8 = 0x27;
const CSIDL_PROFILE: u8 = 0x28;
const CSIDL_COMMON_TEMPLATES: u8 = 0x2D;
const CSIDL_COMMON_DOCUMENTS: u8 = 0x2E;
const CSIDL_COMMON_ADMINTOOLS: u8 = 0x2F;
const CSIDL_ADMINTOOLS: u8 = 0x30;
const CSIDL_COMMON_MUSIC: u8 = 0x35;
const CSIDL_COMMON_PICTURES: u8 = 0x36;
const CSIDL_COMMON_VIDEO: u8 = 0x37;
const CSIDL_RESOURCES: u8 = 0x38;
const CSIDL_RESOURCES_LOCALIZED: u8 = 0x39;
const CSIDL_CDBURN_AREA: u8 = 0x3B;

/// Complete NSIS v3.12 string pool with pre-initialized shell constants and string preprocessing.
#[derive(Debug, Clone)]
pub(crate) struct StringPool {
    table: StringTable,
    unicode: bool,
    default_codepage: u32,
    shell_constants: IndexMap<String, (u8, u8)>,
}

impl StringPool {
    /// Construct a new `StringPool` and pre-register the 6 NSIS shell-constant strings
    /// (`ProgramFilesDir`, `CommonFilesDir`, `C:\Program Files`, `$PROGRAMFILES`,
    /// `$PROGRAMFILES\Common Files`, `$COMMONFILES`) in exact `build.cpp:443-491` order.
    pub(crate) fn new(
        unicode: bool,
        is_64bit: bool,
        default_codepage: u32,
    ) -> Result<Self, CompileError> {
        let mut pool = Self {
            table: StringTable::new(unicode),
            unicode,
            default_codepage,
            shell_constants: build_base_shell_constants(),
        };
        pool.init_programfiles_constants(is_64bit)?;
        Ok(pool)
    }

    /// Return the default ANSI codepage for this string pool (from `LanguageCatalog::default_codepage`).
    #[inline]
    pub(crate) fn default_codepage(&self) -> u32 {
        self.default_codepage
    }

    fn init_programfiles_constants(&mut self, is_64bit: bool) -> Result<(), CompileError> {
        let reg: u8 = 0x80;
        let r32: u8 = if is_64bit { 0xC0 } else { reg };
        let r64: u8 = r32 ^ 0x40;
        let default_cp = self.default_codepage;

        let empty_vars = VariableTable::new();
        let mut dummy_resolve = |_name: &str| -> Result<Option<i32>, CompileError> { Ok(None) };

        let pf = self.add_unprocessed("ProgramFilesDir", default_cp)?;
        let cf = self.add_unprocessed("CommonFilesDir", default_cp)?;
        let pf_def = self.add_processed_with(
            "C:\\Program Files",
            &empty_vars,
            default_cp,
            &mut dummy_resolve,
        )?;

        if !(0..0x40).contains(&pf) || !(0..=0x40).contains(&cf) || !(0..=0xFF).contains(&pf_def) {
            return Err(CompileError::Overflow(
                "shell constant string offsets exceeded NSIS 8-bit encoding range".into(),
            ));
        }

        let pf_u8 = pf as u8;
        let cf_u8 = cf as u8;
        let pf_def_u8 = pf_def as u8;

        self.set_shell_const("PROGRAMFILES", reg | pf_u8, pf_def_u8);
        let pf_var = self.add_processed_with(
            "$PROGRAMFILES",
            &empty_vars,
            default_cp,
            &mut dummy_resolve,
        )?;
        if !(0..=0xFF).contains(&pf_var) {
            return Err(CompileError::Overflow(
                "$PROGRAMFILES fallback offset exceeded u8".into(),
            ));
        }
        let pf_var_u8 = pf_var as u8;
        self.set_shell_const(
            "PROGRAMFILES32",
            r32 | pf_u8,
            if reg != r32 { pf_var_u8 } else { pf_def_u8 },
        );
        self.set_shell_const(
            "PROGRAMFILES64",
            r64 | pf_u8,
            if reg != r64 { pf_var_u8 } else { pf_def_u8 },
        );

        let cf_def = self.add_processed_with(
            "$PROGRAMFILES\\Common Files",
            &empty_vars,
            default_cp,
            &mut dummy_resolve,
        )?;
        if !(0..=0xFF).contains(&cf_def) {
            return Err(CompileError::Overflow(
                "$COMMONFILES default offset exceeded u8".into(),
            ));
        }
        let cf_def_u8 = cf_def as u8;
        self.set_shell_const("COMMONFILES", reg | cf_u8, cf_def_u8);

        let cf_var = self.add_processed_with(
            "$COMMONFILES",
            &empty_vars,
            default_cp,
            &mut dummy_resolve,
        )?;
        if !(0..=0xFF).contains(&cf_var) {
            return Err(CompileError::Overflow(
                "$COMMONFILES fallback offset exceeded u8".into(),
            ));
        }
        let cf_var_u8 = cf_var as u8;
        self.set_shell_const(
            "COMMONFILES32",
            r32 | cf_u8,
            if reg != r32 { cf_var_u8 } else { cf_def_u8 },
        );
        self.set_shell_const(
            "COMMONFILES64",
            r64 | cf_u8,
            if reg != r64 { cf_var_u8 } else { cf_def_u8 },
        );

        Ok(())
    }

    fn set_shell_const(&mut self, name_upper: &str, current_user: u8, all_users: u8) {
        self.shell_constants
            .insert(name_upper.to_string(), (current_user, all_users));
    }

    fn lookup_shell_const(&self, name: &str) -> Option<(u8, u8)> {
        let bytes = name.as_bytes();
        // All NSIS shell constants are pure ASCII identifiers (longest is 19 bytes).
        if bytes.is_empty() || bytes.len() > 64 || !bytes.is_ascii() {
            return None;
        }
        let mut buf = [0u8; 64];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_uppercase();
        }
        let upper = std::str::from_utf8(&buf[..bytes.len()]).ok()?;
        self.shell_constants.get(upper).copied()
    }

    /// Add a processed NSIS string during codegen / page emission (allocating any `$(Name)`
    /// slots incrementally in `planner`).
    pub(crate) fn add_string(
        &mut self,
        text: &str,
        variables: &VariableTable,
        planner: &mut LangTablePlanner,
    ) -> Result<i32, CompileError> {
        let default_cp = self.default_codepage;
        self.add_processed_with(text, variables, default_cp, &mut |name| {
            let neg = planner.define_lang_string(name)?;
            Ok(Some(neg))
        })
    }

    /// Add an integer formatted as a decimal string (`add_intstring` in `build.cpp`).
    pub(crate) fn add_intstring(
        &mut self,
        value: i32,
        variables: &VariableTable,
        planner: &mut LangTablePlanner,
    ) -> Result<i32, CompileError> {
        self.add_string(&value.to_string(), variables, planner)
    }

    /// Add a processed string during `NB_LANGTABLES` packing against an already-finalized
    /// [`ResolvedLangTables`] using the target language's codepage.
    pub(crate) fn add_langtable_string(
        &mut self,
        text: &str,
        process: bool,
        is_license: bool,
        codepage: u32,
        variables: &VariableTable,
        resolved: &ResolvedLangTables,
    ) -> Result<i32, CompileError> {
        if text.is_empty() {
            return Ok(0);
        }
        if is_license {
            return self.add_license_string(text, codepage);
        }
        if !process {
            return self.add_unprocessed(text, codepage);
        }
        self.add_processed_with(text, variables, codepage, &mut |name| {
            Ok(resolved.nsis_ref(name))
        })
    }

    /// Add an unprocessed literal string (no `$` expansion and no `NS_SKIP_CODE` escaping,
    /// matching `add_string(..., process = 0)` in `build.cpp`).
    pub(crate) fn add_unprocessed(&mut self, text: &str, codepage: u32) -> Result<i32, CompileError> {
        if text.is_empty() {
            return Ok(0);
        }
        let encoded = if self.unicode {
            encode_raw_utf16le(text)?
        } else {
            encode_raw_ansi(text, codepage)?
        };
        let off = self.table.add_raw(&encoded)?;
        i32::try_from(off).map_err(|_| {
            CompileError::Overflow(format!("string table offset {off} exceeds i32::MAX"))
        })
    }

    /// Add a `LicenseData` string (unprocessed, prefixed with 1 `TCHAR` RichEdit stream flag:
    /// `SF_RTF = 0x02` for `{\rtf...}`, `SF_TEXT | SF_UNICODE = 0x11` for Unicode text,
    /// or `SF_TEXT = 0x01` for ANSI text; matching `script.cpp:751-756` and `Ui.c:779-789`).
    pub(crate) fn add_license_string(
        &mut self,
        text: &str,
        codepage: u32,
    ) -> Result<i32, CompileError> {
        if text.is_empty() {
            return Ok(0);
        }
        let is_rtf = text.starts_with("{\\rtf");
        let encoded = if self.unicode {
            // `Ui.c:758-789` & `script.cpp:751-756`: Unicode stores 1 UTF-16 `SF_*` prefix word
            // (`SF_RTF = 0x0002` for RTF, `SF_TEXT | SF_UNICODE = 0x0011` for plain text) followed
            // by raw UTF-16LE code units (`StreamLicenseRTF` converts UTF-16 RTF to ANSI on the fly).
            let prefix = if is_rtf { SF_RTF } else { SF_TEXT | SF_UNICODE };
            let mut buf = Vec::with_capacity(2 + text.len() * 2);
            buf.extend_from_slice(&prefix.to_le_bytes());
            buf.extend_from_slice(&encode_raw_utf16le(text)?);
            buf
        } else {
            let prefix = if is_rtf { SF_RTF as u8 } else { SF_TEXT as u8 };
            let body = encode_raw_ansi(text, codepage)?;
            let mut buf = Vec::with_capacity(1 + body.len());
            buf.push(prefix);
            buf.extend_from_slice(&body);
            buf
        };

        let off = self.table.add_raw(&encoded)?;
        i32::try_from(off).map_err(|_| {
            CompileError::Overflow(format!("license string offset {off} exceeds i32::MAX"))
        })
    }

    fn add_processed_with<F>(
        &mut self,
        text: &str,
        variables: &VariableTable,
        codepage: u32,
        resolve_lang: &mut F,
    ) -> Result<i32, CompileError>
    where
        F: FnMut(&str) -> Result<Option<i32>, CompileError>,
    {
        if text.is_empty() {
            return Ok(0);
        }

        // Exact `build.cpp:507-518` optimization: a string consisting solely of `$(Name)`
        // returns its negative LangTable slot reference directly without adding to `NB_STRINGS`.
        if let Some(direct_name) = parse_direct_lang_ref(text) {
            if let Some(neg_ref) = resolve_lang(direct_name)? {
                return Ok(neg_ref);
            }
        }

        let tokens = self.tokenize(text, variables, resolve_lang)?;
        let encoded = if self.unicode {
            encode_nsis_string_unicode(&tokens)?
        } else {
            let enc = ansi_encoding(codepage)?;
            encode_nsis_string_ansi_with_encoding(&tokens, enc)?
        };
        let off = self.table.add_raw(&encoded)?;
        i32::try_from(off).map_err(|_| {
            CompileError::Overflow(format!("string table offset {off} exceeds i32::MAX"))
        })
    }

    fn tokenize<F>(
        &self,
        text: &str,
        variables: &VariableTable,
        resolve_lang: &mut F,
    ) -> Result<Vec<NsisToken>, CompileError>
    where
        F: FnMut(&str) -> Result<Option<i32>, CompileError>,
    {
        let mut tokens = Vec::new();
        let mut lit = String::new();
        let bytes = text.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;

        while i < len {
            if bytes[i] == b'$' {
                if i + 1 < len && bytes[i + 1] == b'$' {
                    lit.push('$');
                    i += 2;
                    continue;
                }

                let start = i + 1;
                let mut processed = false;

                if start < len {
                    // Find maximal ASCII simple identifier run `[A-Za-z0-9_.]` (`build.cpp:67-70`)
                    let mut ident_end = start;
                    while ident_end < len && is_simple_char(bytes[ident_end]) {
                        ident_end += 1;
                    }

                    // 1. Variable match (longest prefix first, breaking on shell constant collision
                    //    identically to `build.cpp:623-650`)
                    let mut probe = ident_end;
                    while probe > start {
                        let cand = &text[start..probe];
                        if self.lookup_shell_const(cand).is_some() {
                            break;
                        }
                        if let Some(var_idx) = variables.resolve_name(cand) {
                            flush_lit(&mut lit, &mut tokens);
                            tokens.push(NsisToken::Var(var_idx));
                            i = probe;
                            processed = true;
                            break;
                        }
                        probe -= 1;
                    }

                    // 2. Shell constant match (longest prefix first, `build.cpp:651-684`)
                    if !processed {
                        let mut probe = ident_end;
                        while probe > start {
                            let cand = &text[start..probe];
                            if let Some((cu, au)) = self.lookup_shell_const(cand) {
                                flush_lit(&mut lit, &mut tokens);
                                tokens.push(NsisToken::Shell {
                                    current_user: cu,
                                    all_users: au,
                                });
                                i = probe;
                                processed = true;
                                break;
                            }
                            probe -= 1;
                        }
                    }

                    // 3. LangString reference `$(name)` (`build.cpp:685-705`)
                    if !processed && bytes[start] == b'(' {
                        if let Some(rel_close) = text[start + 1..].find(')') {
                            let name = &text[start + 1..start + 1 + rel_close];
                            if !name.is_empty() {
                                if let Some(neg_ref) = resolve_lang(name)? {
                                    if neg_ref < 0 {
                                        let slot = u16::try_from(-neg_ref - 1).map_err(|_| {
                                            CompileError::Overflow(format!(
                                                "lang string slot out of u16 range: {neg_ref}"
                                            ))
                                        })?;
                                        flush_lit(&mut lit, &mut tokens);
                                        tokens.push(NsisToken::LangString(slot));
                                        i = start + 1 + rel_close + 1;
                                        processed = true;
                                    }
                                }
                            }
                        }
                    }
                }

                if processed {
                    continue;
                }
                // Unknown `$...` stays literal `$` (`build.cpp:736`)
                lit.push('$');
                i += 1;
                continue;
            }

            let ch = text[i..].chars().next().unwrap();
            lit.push(ch);
            i += ch.len_utf8();
        }

        flush_lit(&mut lit, &mut tokens);
        Ok(tokens)
    }

    /// Return the serialized raw `NB_STRINGS` bytes.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.table.as_bytes()
    }
}

#[inline]
fn is_simple_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.'
}

#[inline]
fn flush_lit(lit: &mut String, tokens: &mut Vec<NsisToken>) {
    if !lit.is_empty() {
        tokens.push(NsisToken::Literal(std::mem::take(lit)));
    }
}

fn ansi_encoding(codepage: u32) -> Result<&'static Encoding, CompileError> {
    if is_unicode_codepage(codepage) {
        return Err(CompileError::Lang(LangError::UnsupportedCodepage(codepage)));
    }
    encoding_for_codepage(codepage)
        .ok_or(CompileError::Lang(LangError::UnsupportedCodepage(codepage)))
}

fn encode_raw_utf16le(text: &str) -> Result<Vec<u8>, CompileError> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for cu in text.encode_utf16() {
        if cu == 0 {
            return Err(CompileError::Format(FormatError::EmbeddedNull));
        }
        out.extend_from_slice(&cu.to_le_bytes());
    }
    Ok(out)
}

fn encode_raw_ansi(text: &str, codepage: u32) -> Result<Vec<u8>, CompileError> {
    if text.contains('\0') {
        return Err(CompileError::Format(FormatError::EmbeddedNull));
    }
    let enc = ansi_encoding(codepage)?;
    let (encoded, _, had_errors) = enc.encode(text);
    if had_errors {
        return Err(CompileError::Format(FormatError::AnsiEncodingFailed {
            encoding: enc.name(),
        }));
    }
    let bytes = encoded.into_owned();
    if bytes.contains(&0) {
        return Err(CompileError::Format(FormatError::EmbeddedNull));
    }
    Ok(bytes)
}

/// Base shell constant table matching `CEXEBuild::CEXEBuild` (`ref/nsis/Source/build.cpp:351-403`).
fn build_base_shell_constants() -> IndexMap<String, (u8, u8)> {
    let mut m = IndexMap::with_capacity(48);
    let entries: &[(&str, u8, u8)] = &[
        ("WINDIR", CSIDL_WINDOWS, CSIDL_WINDOWS),
        ("SYSDIR", CSIDL_SYSTEM, CSIDL_SYSTEM),
        ("SMPROGRAMS", CSIDL_PROGRAMS, CSIDL_COMMON_PROGRAMS),
        ("SMSTARTUP", CSIDL_STARTUP, CSIDL_COMMON_STARTUP),
        ("DESKTOP", CSIDL_DESKTOPDIRECTORY, CSIDL_COMMON_DESKTOPDIRECTORY),
        ("STARTMENU", CSIDL_STARTMENU, CSIDL_COMMON_STARTMENU),
        ("QUICKLAUNCH", CSIDL_APPDATA, CSIDL_APPDATA),
        ("DOCUMENTS", CSIDL_PERSONAL, CSIDL_COMMON_DOCUMENTS),
        ("SENDTO", CSIDL_SENDTO, CSIDL_SENDTO),
        ("RECENT", CSIDL_RECENT, CSIDL_RECENT),
        ("FAVORITES", CSIDL_FAVORITES, CSIDL_COMMON_FAVORITES),
        ("MUSIC", CSIDL_MYMUSIC, CSIDL_COMMON_MUSIC),
        ("PICTURES", CSIDL_MYPICTURES, CSIDL_COMMON_PICTURES),
        ("VIDEOS", CSIDL_MYVIDEO, CSIDL_COMMON_VIDEO),
        ("NETHOOD", CSIDL_NETHOOD, CSIDL_NETHOOD),
        ("FONTS", CSIDL_FONTS, CSIDL_FONTS),
        ("TEMPLATES", CSIDL_TEMPLATES, CSIDL_COMMON_TEMPLATES),
        ("APPDATA", CSIDL_APPDATA, CSIDL_COMMON_APPDATA),
        ("LOCALAPPDATA", CSIDL_LOCAL_APPDATA, CSIDL_COMMON_APPDATA),
        ("PRINTHOOD", CSIDL_PRINTHOOD, CSIDL_PRINTHOOD),
        ("INTERNET_CACHE", CSIDL_INTERNET_CACHE, CSIDL_INTERNET_CACHE),
        ("COOKIES", CSIDL_COOKIES, CSIDL_COOKIES),
        ("HISTORY", CSIDL_HISTORY, CSIDL_HISTORY),
        ("PROFILE", CSIDL_PROFILE, CSIDL_PROFILE),
        ("ADMINTOOLS", CSIDL_ADMINTOOLS, CSIDL_COMMON_ADMINTOOLS),
        ("RESOURCES", CSIDL_RESOURCES, CSIDL_RESOURCES),
        (
            "RESOURCES_LOCALIZED",
            CSIDL_RESOURCES_LOCALIZED,
            CSIDL_RESOURCES_LOCALIZED,
        ),
        ("CDBURN_AREA", CSIDL_CDBURN_AREA, CSIDL_CDBURN_AREA),
        // User/Common constants not affected by SetShellVarContext
        ("USERAPPDATA", CSIDL_APPDATA, CSIDL_APPDATA | 0x40),
        ("USERLOCALAPPDATA", CSIDL_LOCAL_APPDATA, CSIDL_LOCAL_APPDATA),
        ("USERTEMPLATES", CSIDL_TEMPLATES, CSIDL_TEMPLATES),
        ("USERSTARTMENU", CSIDL_STARTMENU, CSIDL_STARTMENU),
        ("USERSMPROGRAMS", CSIDL_PROGRAMS, CSIDL_PROGRAMS),
        ("USERDESKTOP", CSIDL_DESKTOPDIRECTORY, CSIDL_DESKTOPDIRECTORY),
        (
            "COMMONLOCALAPPDATA",
            CSIDL_COMMON_APPDATA,
            CSIDL_COMMON_APPDATA,
        ),
        (
            "COMMONPROGRAMDATA",
            CSIDL_COMMON_APPDATA,
            CSIDL_COMMON_APPDATA,
        ),
        (
            "COMMONTEMPLATES",
            CSIDL_COMMON_TEMPLATES,
            CSIDL_COMMON_TEMPLATES,
        ),
        (
            "COMMONSTARTMENU",
            CSIDL_COMMON_STARTMENU,
            CSIDL_COMMON_STARTMENU,
        ),
        (
            "COMMONSMPROGRAMS",
            CSIDL_COMMON_PROGRAMS,
            CSIDL_COMMON_PROGRAMS,
        ),
        (
            "COMMONDESKTOP",
            CSIDL_COMMON_DESKTOPDIRECTORY,
            CSIDL_COMMON_DESKTOPDIRECTORY,
        ),
        // Filled in by `init_programfiles_constants`
        ("PROGRAMFILES", 0, 0),
        ("PROGRAMFILES32", 0, 0),
        ("PROGRAMFILES64", 0, 0),
        ("COMMONFILES", 0, 0),
        ("COMMONFILES32", 0, 0),
        ("COMMONFILES64", 0, 0),
    ];
    for &(name, cu, au) in entries {
        m.insert(name.to_string(), (cu, au));
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{BuiltinVar, VarScope};

    #[test]
    fn tokenize_dotted_user_vars_and_dot_suffixes() {
        let pool = StringPool::new(true, false, 1200).expect("init string pool");
        let mut vars = VariableTable::new();
        let title_idx = vars
            .declare("mui.WelcomePage.Title", VarScope::Global)
            .expect("declare mui.WelcomePage.Title");
        let font_idx = vars
            .declare("mui.WelcomePage.Title.Font", VarScope::Global)
            .expect("declare mui.WelcomePage.Title.Font");
        assert_ne!(title_idx, font_idx);

        let mut no_lang = |_name: &str| -> Result<Option<i32>, CompileError> { Ok(None) };

        let t1 = pool
            .tokenize("$mui.WelcomePage.Title", &vars, &mut no_lang)
            .expect("tokenize title var");
        assert_eq!(t1, vec![NsisToken::Var(title_idx)]);

        let t2 = pool
            .tokenize("$mui.WelcomePage.Title.Font", &vars, &mut no_lang)
            .expect("tokenize title font var");
        assert_eq!(t2, vec![NsisToken::Var(font_idx)]);

        let inst_dot = pool
            .tokenize("$INSTDIR.bak", &vars, &mut no_lang)
            .expect("tokenize $INSTDIR.bak");
        assert_eq!(
            inst_dot,
            vec![
                NsisToken::Var(BuiltinVar::InstDir.index()),
                NsisToken::Literal(".bak".to_string()),
            ]
        );

        let shell_dot = pool
            .tokenize("$PROGRAMFILES.txt", &vars, &mut no_lang)
            .expect("tokenize $PROGRAMFILES.txt");
        assert!(matches!(
            shell_dot.as_slice(),
            [NsisToken::Shell { .. }, NsisToken::Literal(s)] if s == ".txt"
        ));
    }
}
