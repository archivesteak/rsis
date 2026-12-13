//! Shared argument-parsing, timestamp, attribute, variable, and jump-target helpers
//! for the NSI compiler.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ir::{
    BuiltinVar, FileAttributes, FileTimestamp, FrontendOptions, JumpTarget, LayoutUnit, PageKind,
    RegRoot, ResourcePatchId, SectionRef, ShowDetailsMode, StringExpr, VarRef,
};
use crate::lang::NSIS_DEFAULT_LANG;
use crate::nsi::error::{NsiError, Result, SourceSpan};
use crate::nsi::lexer::{parse_int, parse_intx, parse_nsis_color, LineParser};
use crate::nsi::preproc::PreprocState;
use crate::pe::{
    ANY_LANG_ID, RT_ACCELERATOR, RT_BITMAP, RT_CURSOR, RT_DIALOG, RT_FONT, RT_FONTDIR,
    RT_GROUP_CURSOR, RT_GROUP_ICON, RT_HTML, RT_ICON, RT_MANIFEST, RT_MENU, RT_MESSAGETABLE,
    RT_RCDATA, RT_STRING, RT_VERSION,
};

use super::NsiCompiler;

/// Check if a `FrontendOptions::defines` key represents `/NOCONFIG`.
pub fn is_noconfig_define_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("/NOCONFIG")
        || key.eq_ignore_ascii_case("-NOCONFIG")
        || key.eq_ignore_ascii_case("NOCONFIG")
}

/// Check whether `options.defines` requests `/NOCONFIG`.
pub fn options_has_noconfig(options: &FrontendOptions) -> bool {
    options.defines.iter().any(|(k, v)| {
        is_noconfig_define_key(k)
            && !v.eq_ignore_ascii_case("0")
            && !v.eq_ignore_ascii_case("false")
    })
}

pub(super) fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

pub(super) fn non_empty_opt(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// Parse a case-insensitive enum keyword at token `idx`, mapping directly to `T`.
pub(super) fn parse_enum<T: Copy>(
    line: &LineParser,
    idx: usize,
    variants: &[(&str, T)],
    span: &SourceSpan,
    cmd: &str,
) -> Result<T> {
    let tok = line.get_str(idx);
    if !tok.is_empty() {
        for &(name, val) in variants {
            if tok.eq_ignore_ascii_case(name) {
                return Ok(val);
            }
        }
    }
    let expected = variants
        .iter()
        .map(|(n, _)| *n)
        .collect::<Vec<_>>()
        .join("|");
    Err(NsiError::invalid_arg(
        span.clone(),
        cmd,
        format!("expected {expected}, got '{tok}'"),
    ))
}

/// Parse a required 32-bit integer token at `idx` or emit `NsiError::InvalidNumber`.
pub(super) fn parse_int_arg(
    line: &LineParser,
    idx: usize,
    span: &SourceSpan,
    cmd: &str,
) -> Result<i32> {
    line.get_int(idx).ok_or_else(|| NsiError::InvalidNumber {
        span: span.clone(),
        command: cmd.into(),
        value: line.get_str(idx).to_string(),
    })
}

/// Parse a required 32-bit bitwise/integer expression token at `idx` or emit `NsiError::InvalidNumber`.
pub(super) fn parse_intx_arg(
    line: &LineParser,
    idx: usize,
    span: &SourceSpan,
    cmd: &str,
) -> Result<i32> {
    parse_intx(line.get_str(idx)).ok_or_else(|| NsiError::InvalidNumber {
        span: span.clone(),
        command: cmd.into(),
        value: line.get_str(idx).to_string(),
    })
}

pub(super) fn parse_bool_token(
    line: &LineParser,
    idx: usize,
    span: &SourceSpan,
    cmd: &str,
) -> Result<bool> {
    parse_enum(line, idx, &[("false", false), ("true", true)], span, cmd)
}

pub(super) fn parse_on_off(
    line: &LineParser,
    idx: usize,
    span: &SourceSpan,
    cmd: &str,
) -> Result<bool> {
    parse_enum(line, idx, &[("off", false), ("on", true)], span, cmd)
}

pub(super) fn parse_show_details(
    line: &LineParser,
    idx: usize,
    span: &SourceSpan,
    cmd: &str,
) -> Result<ShowDetailsMode> {
    parse_enum(
        line,
        idx,
        &[
            ("hide", ShowDetailsMode::Hide),
            ("show", ShowDetailsMode::Show),
            ("nevershow", ShowDetailsMode::NeverShow),
        ],
        span,
        cmd,
    )
}

pub(super) fn parse_page_kind(s: &str, span: &SourceSpan, cmd: &str) -> Result<PageKind> {
    if s.eq_ignore_ascii_case("custom") {
        Ok(PageKind::Custom)
    } else if s.eq_ignore_ascii_case("license") {
        Ok(PageKind::License)
    } else if s.eq_ignore_ascii_case("components") {
        Ok(PageKind::Components)
    } else if s.eq_ignore_ascii_case("directory") {
        Ok(PageKind::Directory)
    } else if s.eq_ignore_ascii_case("instfiles") {
        Ok(PageKind::InstFiles)
    } else if s.eq_ignore_ascii_case("uninstconfirm") {
        Ok(PageKind::UninstConfirm)
    } else {
        Err(NsiError::invalid_arg(
            span.clone(),
            cmd,
            format!("unknown page type '{s}'"),
        ))
    }
}

/// Canonical unprefixed NSIS page kind string for `__PAGEEX__` (`H1`).
pub(super) fn canonical_page_kind_name(kind: PageKind) -> &'static str {
    match kind {
        PageKind::Custom => "custom",
        PageKind::License => "license",
        PageKind::Components => "components",
        PageKind::Directory => "directory",
        PageKind::InstFiles => "instfiles",
        PageKind::UninstConfirm => "uninstConfirm",
        PageKind::Completed => "completed",
    }
}

pub(super) fn validate_page_callback_name(
    name: &str,
    is_uninstall: bool,
    span: &SourceSpan,
) -> Result<()> {
    let starts_un = starts_with_ignore_ascii_case(name, "un.");
    if is_uninstall && !starts_un {
        return Err(NsiError::invalid_arg(
            span.clone(),
            "PageCallbacks",
            format!("uninstall page callback '{name}' must start with 'un.'"),
        ));
    }
    if !is_uninstall && starts_un {
        return Err(NsiError::invalid_arg(
            span.clone(),
            "PageCallbacks",
            format!("install page callback '{name}' cannot start with 'un.'"),
        ));
    }
    Ok(())
}

pub(super) fn parse_reg_root(
    line: &LineParser,
    idx: usize,
    span: &SourceSpan,
    cmd: &str,
) -> Result<RegRoot> {
    let raw = line.get_str(idx);
    RegRoot::parse_nsis(raw).ok_or_else(|| {
        NsiError::invalid_arg(span.clone(), cmd, format!("invalid registry root '{raw}'"))
    })
}

pub(super) fn parse_section_ref(raw: &str) -> SectionRef {
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(idx) = raw.parse::<usize>() {
            return SectionRef::Index(idx);
        }
    }
    SectionRef::Dynamic(StringExpr::new(raw))
}

pub(super) fn parse_lang_id(raw: &str) -> Option<u16> {
    let v = parse_int(raw)?;
    if (0..=u16::MAX as i32).contains(&v) {
        Some(v as u16)
    } else {
        None
    }
}

/// Parse an `AddBrandingImage` dimension (`N` in pixels or `Nu`/`NU` in dialog units).
pub(super) fn parse_layout_unit(raw: &str) -> Option<(u16, LayoutUnit)> {
    let (trimmed, unit) = if let Some(rest) = raw.strip_suffix(['u', 'U']) {
        (rest, LayoutUnit::DialogUnits)
    } else {
        (raw, LayoutUnit::Pixels)
    };
    let v = parse_int(trimmed)?;
    if (0..=u16::MAX as i32).contains(&v) {
        Some((v as u16, unit))
    } else {
        None
    }
}

pub(super) fn parse_ctl_color(raw: &str, flags: &mut u32, sys_flag: u32) -> u32 {
    if let Some(sys_part) = raw.strip_prefix("SYSCLR:") {
        *flags |= sys_flag;
        return match sys_part.to_ascii_uppercase().as_str() {
            "WINDOW" => 5,
            "WINDOWTEXT" => 8,
            "3DFACE" => 15,
            "BTNTEXT" => 18,
            "HIGHLIGHT" => 13,
            "HIGHLIGHTTEXT" => 14,
            "GRAYTEXT" => 17,
            "HOTLIGHT" => 26,
            _ => parse_int(sys_part).unwrap_or(0) as u32,
        };
    }
    parse_nsis_color(raw).unwrap_or(0)
}

pub(super) fn parse_resource_type_id(raw: &str) -> ResourcePatchId {
    if let Some(num) = raw.strip_prefix('#').and_then(parse_int) {
        if (0..=u16::MAX as i32).contains(&num) {
            return ResourcePatchId::Id(num as u16);
        }
    }
    if let Some(num) = parse_int(raw) {
        if (0..=u16::MAX as i32).contains(&num) {
            return ResourcePatchId::Id(num as u16);
        }
    }
    match raw.to_ascii_uppercase().as_str() {
        "CURSOR" | "RT_CURSOR" => ResourcePatchId::Id(RT_CURSOR),
        "BITMAP" | "RT_BITMAP" => ResourcePatchId::Id(RT_BITMAP),
        "ICON" | "RT_ICON" => ResourcePatchId::Id(RT_ICON),
        "MENU" | "RT_MENU" => ResourcePatchId::Id(RT_MENU),
        "DIALOG" | "RT_DIALOG" => ResourcePatchId::Id(RT_DIALOG),
        "STRING" | "RT_STRING" => ResourcePatchId::Id(RT_STRING),
        "FONTDIR" | "RT_FONTDIR" => ResourcePatchId::Id(RT_FONTDIR),
        "FONT" | "RT_FONT" => ResourcePatchId::Id(RT_FONT),
        "ACCELERATOR" | "RT_ACCELERATOR" => ResourcePatchId::Id(RT_ACCELERATOR),
        "RCDATA" | "RT_RCDATA" => ResourcePatchId::Id(RT_RCDATA),
        "MESSAGETABLE" | "RT_MESSAGETABLE" => ResourcePatchId::Id(RT_MESSAGETABLE),
        "GROUP_CURSOR" | "RT_GROUP_CURSOR" => ResourcePatchId::Id(RT_GROUP_CURSOR),
        "GROUP_ICON" | "RT_GROUP_ICON" => ResourcePatchId::Id(RT_GROUP_ICON),
        "VERSION" | "RT_VERSION" => ResourcePatchId::Id(RT_VERSION),
        "HTML" | "RT_HTML" => ResourcePatchId::Id(RT_HTML),
        "MANIFEST" | "RT_MANIFEST" => ResourcePatchId::Id(RT_MANIFEST),
        _ => ResourcePatchId::Name(raw.to_string()),
    }
}

pub(super) fn parse_resource_name_id(raw: &str) -> ResourcePatchId {
    if let Some(num) = raw.strip_prefix('#').and_then(parse_int) {
        if (0..=u16::MAX as i32).contains(&num) {
            return ResourcePatchId::Id(num as u16);
        }
    }
    if let Some(num) = parse_int(raw) {
        if (0..=u16::MAX as i32).contains(&num) {
            return ResourcePatchId::Id(num as u16);
        }
    }
    ResourcePatchId::Name(raw.to_string())
}

/// Strict `reslang` parser for `PEAddResource` (accepts `Default`, `Any`, or `0..=65535`; rejects `All`).
pub(super) fn parse_resource_lang_add(raw: &str, span: &SourceSpan) -> Result<u16> {
    if raw.is_empty() || raw.eq_ignore_ascii_case("default") {
        return Ok(NSIS_DEFAULT_LANG);
    }
    if raw.eq_ignore_ascii_case("any") {
        return Ok(ANY_LANG_ID);
    }
    if raw.eq_ignore_ascii_case("all") {
        return Err(NsiError::invalid_arg(
            span.clone(),
            "PEAddResource",
            "'ALL' is not valid as a resource language for PEAddResource",
        ));
    }
    parse_lang_id(raw).ok_or_else(|| {
        NsiError::invalid_arg(
            span.clone(),
            "PEAddResource",
            format!("invalid resource language '{raw}'"),
        )
    })
}

/// Strict `reslang` parser for `PERemoveResource` (accepts `All` -> `None`, `Default`, or `0..=65535`; rejects `Any`).
pub(super) fn parse_resource_lang_remove(raw: &str, span: &SourceSpan) -> Result<Option<u16>> {
    if raw.eq_ignore_ascii_case("all") {
        return Ok(None);
    }
    if raw.eq_ignore_ascii_case("default") {
        return Ok(Some(NSIS_DEFAULT_LANG));
    }
    if raw.eq_ignore_ascii_case("any") {
        return Err(NsiError::invalid_arg(
            span.clone(),
            "PERemoveResource",
            "'ANY' is not valid as a resource language for PERemoveResource",
        ));
    }
    parse_lang_id(raw).map(Some).ok_or_else(|| {
        NsiError::invalid_arg(
            span.clone(),
            "PERemoveResource",
            format!("invalid resource language '{raw}'"),
        )
    })
}

/// Resolve effective `SOURCE_DATE_EPOCH` from explicit frontend override, `FrontendOptions::defines`
/// (`SOURCE_DATE_EPOCH`), or the `SOURCE_DATE_EPOCH` environment variable.
pub fn resolve_source_date_epoch(
    explicit: Option<i64>,
    options: &FrontendOptions,
) -> Option<i64> {
    if explicit.is_some() {
        return explicit;
    }
    if let Some((_, val)) = options
        .defines
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("SOURCE_DATE_EPOCH"))
    {
        if let Ok(epoch) = val.trim().parse::<i64>() {
            return Some(epoch);
        }
    }
    PreprocState::parse_source_date_epoch_env()
}

/// Convert a [`SystemTime`] into a Windows 64-bit `FILETIME` (`100ns` ticks since 1601-01-01),
/// accurately handling pre-1970 timestamps (`1601..1969`).
///
/// When `fat_round` is `true` (used by `File`, matching `script.cpp:5420`), rounds down to the
/// nearest 2-second FAT boundary (`ticks -= ticks % 20_000_000`). `GetFileTimeLocal` uses `false`.
pub fn system_time_to_filetime(time: SystemTime, fat_round: bool) -> FileTimestamp {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    const EPOCH_DIFF_TICKS: u64 = 116_444_736_000_000_000;

    let mut ticks_100ns = match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => dur
            .as_secs()
            .saturating_add(EPOCH_DIFF_SECS)
            .saturating_mul(10_000_000)
            .saturating_add((dur.subsec_nanos() / 100) as u64),
        Err(err) => {
            let before = err.duration();
            let before_ticks = before
                .as_secs()
                .saturating_mul(10_000_000)
                .saturating_add((before.subsec_nanos() / 100) as u64);
            EPOCH_DIFF_TICKS.saturating_sub(before_ticks)
        }
    };
    if fat_round {
        ticks_100ns -= ticks_100ns % 20_000_000;
    }
    FileTimestamp {
        low: (ticks_100ns & 0xFFFF_FFFF) as u32,
        high: (ticks_100ns >> 32) as u32,
    }
}

/// Convert a Unix epoch timestamp (seconds since 1970-01-01 UTC) into a Windows `FILETIME`.
pub fn unix_secs_to_filetime(epoch_secs: i64, fat_round: bool) -> FileTimestamp {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;

    let mut ticks_100ns = if epoch_secs >= 0 {
        (epoch_secs as u64)
            .saturating_add(EPOCH_DIFF_SECS)
            .saturating_mul(10_000_000)
    } else {
        EPOCH_DIFF_SECS
            .saturating_sub(epoch_secs.unsigned_abs())
            .saturating_mul(10_000_000)
    };
    if fat_round {
        ticks_100ns -= ticks_100ns % 20_000_000;
    }
    FileTimestamp {
        low: (ticks_100ns & 0xFFFF_FFFF) as u32,
        high: (ticks_100ns >> 32) as u32,
    }
}

#[inline]
fn filetime_to_u64(ft: FileTimestamp) -> u64 {
    ((ft.high as u64) << 32) | (ft.low as u64)
}

/// Convert a file's modification time into Windows 64-bit `FILETIME` (`100ns` ticks since 1601-01-01).
///
/// When `source_date_epoch` is `Some(epoch)`, clamps host `mtime` to `<= epoch` for reproducible builds.
/// When `fat_round` is `true` (used by `File`, matching `script.cpp:5420`), rounds down to the
/// nearest 2-second FAT boundary (`ticks -= ticks % 20_000_000`). `GetFileTimeLocal` uses `false`.
pub(super) fn file_timestamp_from_path(
    path: &Path,
    fat_round: bool,
    source_date_epoch: Option<i64>,
) -> Option<FileTimestamp> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    let ft = system_time_to_filetime(mtime, fat_round);
    if let Some(epoch) = source_date_epoch {
        let cap = unix_secs_to_filetime(epoch, fat_round);
        if filetime_to_u64(ft) > filetime_to_u64(cap) {
            return Some(cap);
        }
    }
    Some(ft)
}

/// Read host Win32 file attributes (for `File /a` on files and directories).
pub(super) fn host_file_attributes(path: &Path) -> Option<FileAttributes> {
    let meta = fs::metadata(path).ok()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let attrs = meta.file_attributes();
        if attrs != u32::MAX {
            Some(FileAttributes(attrs))
        } else {
            None
        }
    }
    #[cfg(not(windows))]
    {
        let mut mask = if meta.is_dir() {
            0x0000_0010 // FILE_ATTRIBUTE_DIRECTORY
        } else {
            FileAttributes::ARCHIVE.raw()
        };
        if meta.permissions().readonly() {
            mask |= FileAttributes::READONLY.raw();
        }
        Some(FileAttributes(mask))
    }
}

impl NsiCompiler {
    pub(super) fn try_parse_any_var(&self, raw: &str) -> Option<VarRef> {
        let stripped = raw.strip_prefix('$')?;
        if stripped.is_empty() {
            return None;
        }
        if let Some(b) = BuiltinVar::from_name(stripped) {
            return Some(VarRef::Builtin(b));
        }
        if self.ir.variables.user_var_index(stripped).is_some() {
            return Some(VarRef::User(stripped.to_string()));
        }
        None
    }

    pub(super) fn try_parse_writable_var(&self, raw: &str) -> Option<VarRef> {
        let var = self.try_parse_any_var(raw)?;
        if let VarRef::Builtin(b) = var {
            if !b.is_writable() {
                return None;
            }
        }
        Some(var)
    }

    pub(super) fn parse_writable_var(
        &self,
        line: &LineParser,
        idx: usize,
        span: &SourceSpan,
        cmd: &str,
    ) -> Result<VarRef> {
        let raw = line.get_str(idx);
        self.try_parse_writable_var(raw).ok_or_else(|| {
            NsiError::invalid_arg(
                span.clone(),
                cmd,
                format!("expected writable variable, got '{raw}'"),
            )
        })
    }

    pub(super) fn parse_any_var(
        &self,
        line: &LineParser,
        idx: usize,
        span: &SourceSpan,
        cmd: &str,
    ) -> Result<VarRef> {
        let raw = line.get_str(idx);
        self.try_parse_any_var(raw).ok_or_else(|| {
            NsiError::invalid_arg(span.clone(), cmd, format!("expected variable, got '{raw}'"))
        })
    }

    pub(super) fn parse_jump_target(
        &self,
        line: &LineParser,
        idx: usize,
        span: &SourceSpan,
        cmd: &str,
    ) -> Result<JumpTarget> {
        let s = line.get_str(idx);
        if s.is_empty() || s == "0" {
            return Ok(JumpTarget::Next);
        }
        if let Some(var) = self.try_parse_writable_var(s) {
            return Ok(JumpTarget::Var(var));
        }
        if let Some(rest) = s.strip_prefix('+').or_else(|| s.strip_prefix('-')) {
            let delta = parse_int(s).unwrap_or(0);
            if rest.is_empty() || delta == 0 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    format!("relative jump target '{s}' must be followed by a non-zero integer"),
                ));
            }
            return Ok(JumpTarget::Relative(delta));
        }
        if s.starts_with(['$', '!']) || s.as_bytes()[0].is_ascii_digit() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                cmd,
                format!("invalid jump target '{s}' (cannot begin with 0-9, $, or !)"),
            ));
        }
        Ok(JumpTarget::Label(s.to_string()))
    }
}
