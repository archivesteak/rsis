//! Built-in native RSIS plugin resolver replacing external NSIS `.dll` plugin scanning.
//!
//! Recognizes built-in native plugins (`nsDialogs`, `StartMenu`, `LangDLL`, `UserInfo`,
//! `System::Int64Op`, `System::Alloc`, `System::StrAlloc`, `System::Free`, `System::Store`,
//! and safe allowlisted `System::Call` patterns used by stock NSIS headers) with zero
//! `.dll` files on disk and zero `unsafe` code.

use std::path::PathBuf;

use crate::ir::{BuiltinPluginCall, TargetArch};
use rsis_core::vm::{NsDialogOp, StartMenuOp, SystemIntrinsicOp, UserInfoOp};

/// Target ABI slice for `.nsi` script directives (`x86-unicode`, `amd64-unicode`, `arm64-unicode`;
/// `x86-ansi` is parsed solely so `Target x86-ansi` can emit a deprecation warning and upgrade to Unicode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PluginTarget {
    pub arch: TargetArch,
    pub unicode: bool,
}

impl PluginTarget {
    /// Legacy 32-bit x86 ANSI target specifier (upgraded to Unicode by the compiler with a warning).
    pub const X86_ANSI: Self = Self::new(TargetArch::X86, false);
    /// 32-bit x86 Unicode target (`x86-unicode`).
    pub const X86_UNICODE: Self = Self::new(TargetArch::X86, true);
    /// 64-bit AMD64 Unicode target (`amd64-unicode`).
    pub const AMD64_UNICODE: Self = Self::new(TargetArch::X64, true);
    /// 64-bit ARM64 Unicode target (`arm64-unicode`).
    pub const ARM64_UNICODE: Self = Self::new(TargetArch::Arm64, true);
    /// Convenience alias for [`Self::ARM64_UNICODE`] (`arm64-unicode`).
    #[allow(non_upper_case_globals)]
    pub const Arm64Unicode: Self = Self::ARM64_UNICODE;

    /// Construct a `PluginTarget`.
    pub const fn new(arch: TargetArch, unicode: bool) -> Self {
        Self { arch, unicode }
    }

    /// Canonical Unicode target directory name (`"x86-unicode"`, `"amd64-unicode"`, `"arm64-unicode"`).
    pub const fn dir_name(self) -> &'static str {
        self.arch.nsis_target_name(true)
    }

    /// Returns `true` if 64-bit target architecture.
    pub const fn is_64bit(self) -> bool {
        self.arch.is_64bit()
    }

    /// Parse an NSIS target specifier (with or without leading `/`, e.g. `/x86-unicode`, `x86-ansi`,
    /// `amd64-unicode`, `arm64-unicode`).
    pub fn parse_nsis(raw: &str) -> Option<Self> {
        let s = raw.trim().strip_prefix('/').unwrap_or(raw.trim());
        if s.eq_ignore_ascii_case("x86-ansi") {
            Some(Self::X86_ANSI)
        } else if s.eq_ignore_ascii_case("x86-unicode") {
            Some(Self::X86_UNICODE)
        } else if s.eq_ignore_ascii_case("amd64-unicode") || s.eq_ignore_ascii_case("x64-unicode") {
            Some(Self::AMD64_UNICODE)
        } else if s.eq_ignore_ascii_case("arm64-unicode")
            || s.eq_ignore_ascii_case("aarch64-unicode")
        {
            Some(Self::ARM64_UNICODE)
        } else {
            None
        }
    }
}

/// Resolved metadata for a built-in native RSIS plugin command (`Plugin::Func`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginCommandInfo {
    /// Canonical built-in plugin name (e.g., `"nsDialogs"`, `"System"`).
    pub plugin_name: String,
    /// Canonical function name (e.g., `"Create"`, `"Call"`, `"Int64Op"`).
    pub func_name: String,
    /// Strongly-typed built-in plugin call lowered into `IrInstruction::BuiltinPluginCall`.
    pub call: BuiltinPluginCall,
}

impl PluginCommandInfo {
    /// Canonical `Plugin::Func` command string.
    pub fn canonical_command(&self) -> String {
        format!("{}::{}", self.plugin_name, self.func_name)
    }
}

/// Per-compilation built-in plugin registry (zero external DLL scanning).
#[derive(Debug, Default)]
pub struct PluginRegistry {
    /// Recorded `!addplugindir` / `FrontendOptions::plugin_dirs` paths (retained for option compatibility;
    /// external `.dll` plugins are not loaded by RSIS).
    extra_dirs: Vec<(Option<PluginTarget>, PathBuf)>,
}

impl PluginRegistry {
    /// Create a new `PluginRegistry`.
    pub fn new(_nsis_dir: Option<PathBuf>) -> Self {
        Self {
            extra_dirs: Vec::new(),
        }
    }

    /// Record an extra plugin directory from `!addplugindir` or `FrontendOptions::plugin_dirs`.
    /// RSIS resolves built-in native plugins directly without scanning `.dll` files on disk.
    pub fn add_plugin_dir(&mut self, target_filter: Option<PluginTarget>, dir: PathBuf) {
        self.extra_dirs.push((target_filter, dir));
    }

    /// Returns recorded `!addplugindir` / option directories matching `target`.
    pub fn plugin_dirs_for(&self, target: PluginTarget) -> Vec<PathBuf> {
        self.extra_dirs
            .iter()
            .filter(|(filter, _)| filter.is_none_or(|f| f == target))
            .map(|(_, dir)| dir.clone())
            .collect()
    }

    /// Returns `true` if `token` has NSIS `Plugin::Func` syntax (non-empty prefix and suffix around `::`).
    pub fn is_plugin_call_syntax(token: &str) -> bool {
        if let Some((dll, func)) = token.split_once("::") {
            !dll.is_empty() && !func.is_empty()
        } else {
            false
        }
    }

    /// Returns `true` if `name` (with or without `.dll` suffix or `::Func` suffix) refers to one of
    /// RSIS's built-in native plugins (`nsDialogs`, `StartMenu`, `LangDLL`, `UserInfo`, `System`).
    ///
    /// Rejects explicit directory paths (containing `/` or `\`) so external paths cannot alias
    /// built-in native plugins.
    pub fn is_builtin_plugin_name(name: &str) -> bool {
        let raw_stem = dll_stem_from_command(name);
        if has_path_separator(raw_stem) {
            return false;
        }
        let stem = strip_dll_ext(raw_stem);
        stem.eq_ignore_ascii_case("nsDialogs")
            || stem.eq_ignore_ascii_case("StartMenu")
            || stem.eq_ignore_ascii_case("LangDLL")
            || stem.eq_ignore_ascii_case("UserInfo")
            || stem.eq_ignore_ascii_case("System")
    }

    /// Resolve a `Plugin::Func` invocation and its script arguments into a built-in native
    /// [`PluginCommandInfo`], or return an actionable error message for unsupported external `.dll`
    /// plugins or unrecognized/unsafe `System::Call` patterns.
    pub fn resolve_builtin_call(
        &self,
        command: &str,
        args: &[&str],
    ) -> std::result::Result<PluginCommandInfo, String> {
        resolve_builtin_plugin_call(command, args)
    }
}

/// Resolve a `Plugin::Func` invocation and its arguments into a built-in native [`PluginCommandInfo`].
pub fn resolve_builtin_plugin_call(
    command: &str,
    args: &[&str],
) -> std::result::Result<PluginCommandInfo, String> {
    let Some((raw_plugin, raw_func)) = command.split_once("::") else {
        return Err(format!("invalid plugin command syntax '{command}'"));
    };

    if raw_plugin.eq_ignore_ascii_case("nsDialogs") {
        let Some(op) = NsDialogOp::from_func_name(raw_func) else {
            return Err(format!(
                "unsupported built-in nsDialogs function '{raw_plugin}::{raw_func}'"
            ));
        };
        return Ok(PluginCommandInfo {
            plugin_name: "nsDialogs".to_string(),
            func_name: raw_func.to_string(),
            call: BuiltinPluginCall::NsDialogs(op),
        });
    }

    if raw_plugin.eq_ignore_ascii_case("StartMenu") {
        let Some(op) = StartMenuOp::from_func_name(raw_func) else {
            return Err(format!(
                "unsupported built-in StartMenu function '{raw_plugin}::{raw_func}'"
            ));
        };
        return Ok(PluginCommandInfo {
            plugin_name: "StartMenu".to_string(),
            func_name: raw_func.to_string(),
            call: BuiltinPluginCall::StartMenu(op),
        });
    }

    if raw_plugin.eq_ignore_ascii_case("LangDLL") {
        if raw_func.eq_ignore_ascii_case("LangDialog") {
            return Ok(PluginCommandInfo {
                plugin_name: "LangDLL".to_string(),
                func_name: "LangDialog".to_string(),
                call: BuiltinPluginCall::LangDllDialog,
            });
        }
        return Err(format!(
            "unsupported built-in LangDLL function '{raw_plugin}::{raw_func}'"
        ));
    }

    if raw_plugin.eq_ignore_ascii_case("UserInfo") {
        let Some(op) = UserInfoOp::from_func_name(raw_func) else {
            return Err(format!(
                "unsupported built-in UserInfo function '{raw_plugin}::{raw_func}'"
            ));
        };
        return Ok(PluginCommandInfo {
            plugin_name: "UserInfo".to_string(),
            func_name: raw_func.to_string(),
            call: BuiltinPluginCall::UserInfo(op),
        });
    }

    if raw_plugin.eq_ignore_ascii_case("System") {
        let op = if raw_func.eq_ignore_ascii_case("Int64Op") {
            SystemIntrinsicOp::Int64Op
        } else if raw_func.eq_ignore_ascii_case("Alloc") {
            SystemIntrinsicOp::Alloc
        } else if raw_func.eq_ignore_ascii_case("StrAlloc") {
            SystemIntrinsicOp::StrAlloc
        } else if raw_func.eq_ignore_ascii_case("Free") {
            SystemIntrinsicOp::Free
        } else if raw_func.eq_ignore_ascii_case("Store") {
            SystemIntrinsicOp::Store
        } else if raw_func.eq_ignore_ascii_case("Call") {
            let spec = args.first().copied().ok_or_else(|| {
                "System::Call requires a call specification argument".to_string()
            })?;
            let op = resolve_system_call_spec(spec)?;
            if args.len() > 1 {
                let expected_stack_args = count_system_call_stack_params(spec);
                if expected_stack_args == 0 {
                    return Err(format!(
                        "unexpected trailing argument(s) on System::Call '{spec}'"
                    ));
                }
            }
            op
        } else {
            return Err(format!(
                "unsupported built-in System function '{raw_plugin}::{raw_func}'; RSIS supports Int64Op, Alloc, StrAlloc, Free, Store, and allowlisted System::Call intrinsics"
            ));
        };
        return Ok(PluginCommandInfo {
            plugin_name: "System".to_string(),
            func_name: raw_func.to_string(),
            call: BuiltinPluginCall::System(op),
        });
    }

    Err(format!(
        "external NSIS plugin DLL '{raw_plugin}' is not supported in RSIS (cannot call '{command}'); RSIS provides built-in native nsDialogs, StartMenu, LangDLL, UserInfo, and safe System intrinsics"
    ))
}

/// Parse a `System::Call` specification string and map it to a safe [`SystemIntrinsicOp`].
///
/// Rejects arbitrary raw-pointer memory dereferences (except `x64.nsh`'s `*0x7FFE002E` native
/// machine architecture query) and unrecognized Win32/third-party DLL calls.
pub fn resolve_system_call_spec(spec: &str) -> std::result::Result<SystemIntrinsicOp, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty System::Call specification".to_string());
    }

    let Some(open_paren) = trimmed.find('(') else {
        return Err(format!(
            "unsupported System::Call pattern '{trimmed}': expected '<DLL::Func>(...)' or managed struct pattern"
        ));
    };
    let callee = trimmed[..open_paren].trim();
    let Some(close_rel) = find_matching_paren(&trimmed[open_paren + 1..]) else {
        return Err(format!(
            "malformed System::Call specification '{trimmed}': missing closing ')'"
        ));
    };
    let after_close = &trimmed[open_paren + 1 + close_rel + 1..];
    if contains_unquoted_char(after_close, '?') {
        return Err(format!(
            "unsupported '?' call modifier in System::Call specification '{trimmed}'"
        ));
    }

    // Managed struct allocation / access or explicit KUSER_SHARED_DATA arch read.
    if let Some(target) = callee.strip_prefix('*') {
        let target = target.trim();
        if target.is_empty() {
            return Ok(SystemIntrinsicOp::StructAlloc);
        }
        if target.eq_ignore_ascii_case("0x7FFE002E") {
            return Ok(SystemIntrinsicOp::ReadNativeMachineArch);
        }
        if is_managed_struct_handle_target(target) {
            return Ok(SystemIntrinsicOp::StructAccess);
        }
        return Err(format!(
            "unsupported raw pointer System::Call pattern '{callee}'; RSIS only allows managed struct handles (*$var / *rN / *s) and *0x7FFE002E"
        ));
    }

    let Some((raw_dll, raw_func)) = callee.split_once("::") else {
        return Err(format!(
            "unsupported System::Call pattern '{callee}'; expected '<DLL>::<Func>(...)'"
        ));
    };

    let raw_dll = raw_dll.trim();
    if has_path_separator(raw_dll) {
        return Err(format!(
            "unsupported System::Call DLL path '{raw_dll}'; explicit directory paths are not allowed"
        ));
    }
    let dll = strip_dll_ext(raw_dll).to_ascii_lowercase();
    let func = raw_func.trim().to_ascii_lowercase();

    let op = match (dll.as_str(), func.as_str()) {
        // kernel32
        ("kernel32", "getcurrentprocess") => SystemIntrinsicOp::Kernel32GetCurrentProcess,
        ("kernel32", "iswow64process") => SystemIntrinsicOp::Kernel32IsWow64Process,
        ("kernel32", "iswow64process2") => SystemIntrinsicOp::Kernel32IsWow64Process2,
        ("kernel32", "wow64enablewow64fsredirection") => {
            SystemIntrinsicOp::Kernel32Wow64EnableWow64FsRedirection
        }
        ("kernel32", "getversionex" | "getversionexa" | "getversionexw") => {
            SystemIntrinsicOp::Kernel32GetVersionEx
        }
        ("kernel32", "getdiskfreespaceex" | "getdiskfreespaceexa" | "getdiskfreespaceexw") => {
            SystemIntrinsicOp::Kernel32GetDiskFreeSpaceEx
        }
        (
            "kernel32",
            "getlogicaldrivestrings" | "getlogicaldrivestringsa" | "getlogicaldrivestringsw",
        ) => SystemIntrinsicOp::Kernel32GetLogicalDriveStrings,
        ("kernel32", "getdrivetype" | "getdrivetypea" | "getdrivetypew") => {
            SystemIntrinsicOp::Kernel32GetDriveType
        }
        ("kernel32", "getfileattributes" | "getfileattributesa" | "getfileattributesw") => {
            SystemIntrinsicOp::Kernel32GetFileAttributes
        }
        ("kernel32", "getmodulefilename" | "getmodulefilenamea" | "getmodulefilenamew") => {
            SystemIntrinsicOp::Kernel32GetModuleFileName
        }
        ("kernel32", "getlongpathname" | "getlongpathnamea" | "getlongpathnamew") => {
            SystemIntrinsicOp::Kernel32GetLongPathName
        }
        ("kernel32", "getlocaltime") => SystemIntrinsicOp::Kernel32GetLocalTime,
        ("kernel32", "getsystemtime") => SystemIntrinsicOp::Kernel32GetSystemTime,
        ("kernel32", "filetimetolocalfiletime") => {
            SystemIntrinsicOp::Kernel32FileTimeToLocalFileTime
        }
        ("kernel32", "filetimetosystemtime") => SystemIntrinsicOp::Kernel32FileTimeToSystemTime,
        ("kernel32", "getdateformat" | "getdateformata" | "getdateformatw") => {
            SystemIntrinsicOp::Kernel32GetDateFormat
        }
        (
            "kernel32",
            "lstrcmp" | "lstrcmpa" | "lstrcmpw" | "lstrcmpi" | "lstrcmpia" | "lstrcmpiw",
        ) => SystemIntrinsicOp::Kernel32Lstrcmp,
        ("kernel32", "lstrlen" | "lstrlena" | "lstrlenw") => SystemIntrinsicOp::Kernel32Lstrlen,
        ("kernel32", "lstrcpyn" | "lstrcpyna" | "lstrcpynw") => SystemIntrinsicOp::Kernel32Lstrcpyn,
        (
            "kernel32",
            "outputdebugstring" | "outputdebugstringa" | "outputdebugstringw",
        ) => SystemIntrinsicOp::Kernel32OutputDebugString,
        ("kernel32", "findfirstfile" | "findfirstfilea" | "findfirstfilew") => {
            SystemIntrinsicOp::Kernel32FindFirstFile
        }
        ("kernel32", "findclose") => SystemIntrinsicOp::Kernel32FindClose,

        // user32
        ("user32", "getsystemmetrics") => SystemIntrinsicOp::User32GetSystemMetrics,
        (
            "user32",
            "getwindowlong"
            | "getwindowlonga"
            | "getwindowlongw"
            | "getwindowlongptr"
            | "getwindowlongptra"
            | "getwindowlongptrw",
        ) => SystemIntrinsicOp::User32GetWindowLong,
        (
            "user32",
            "setwindowlong"
            | "setwindowlonga"
            | "setwindowlongw"
            | "setwindowlongptr"
            | "setwindowlongptra"
            | "setwindowlongptrw",
        ) => SystemIntrinsicOp::User32SetWindowLong,
        ("user32", "setfocus") => SystemIntrinsicOp::User32SetFocus,
        ("user32", "getwindowtext" | "getwindowtexta" | "getwindowtextw") => {
            SystemIntrinsicOp::User32GetWindowText
        }
        ("user32", "sendmessage" | "sendmessagea" | "sendmessagew") => {
            SystemIntrinsicOp::User32SendMessage
        }
        ("user32", "getwindowrect") => SystemIntrinsicOp::User32GetWindowRect,
        ("user32", "getclientrect") => SystemIntrinsicOp::User32GetClientRect,
        ("user32", "mapwindowpoints") => SystemIntrinsicOp::User32MapWindowPoints,
        ("user32", "setwindowpos") => SystemIntrinsicOp::User32SetWindowPos,
        ("user32", "loadimage" | "loadimagea" | "loadimagew") => SystemIntrinsicOp::User32LoadImage,
        ("user32", "destroyicon") => SystemIntrinsicOp::User32DestroyIcon,
        (
            "user32",
            "systemparametersinfo" | "systemparametersinfoa" | "systemparametersinfow",
        ) => SystemIntrinsicOp::User32SystemParametersInfo,
        (
            "user32",
            "charnext"
            | "charnexta"
            | "charnextw"
            | "charupper"
            | "charuppera"
            | "charupperw"
            | "charlower"
            | "charlowera"
            | "charlowerw"
            | "ischaralpha"
            | "ischaralphaa"
            | "ischaralphaw"
            | "ischarupper"
            | "ischaruppera"
            | "ischarupperw"
            | "ischarlower"
            | "ischarlowera"
            | "ischarlowerw",
        ) => SystemIntrinsicOp::User32CharTransform,

        // gdi32 / uxtheme / comctl32 / shell32 / advapi32 / ole32 / sfc / rstrtmgr
        ("gdi32", "deleteobject") => SystemIntrinsicOp::Gdi32DeleteObject,
        ("uxtheme", "setwindowtheme") => SystemIntrinsicOp::UxThemeSetWindowTheme,
        ("comctl32", "initcommoncontrolsex") => SystemIntrinsicOp::Comctl32InitCommonControlsEx,
        ("shell32", "shchangenotify") => SystemIntrinsicOp::Shell32SHChangeNotify,
        ("shell32", "initnetworkaddresscontrol") => {
            SystemIntrinsicOp::Shell32InitNetworkAddressControl
        }
        ("advapi32", "getusername" | "getusernamea" | "getusernamew") => {
            SystemIntrinsicOp::Advapi32GetUserName
        }
        ("ole32", "cocreateguid") => SystemIntrinsicOp::Ole32CoCreateGuid,
        ("ole32", "cofreeunusedlibraries") => SystemIntrinsicOp::Ole32CoFreeUnusedLibraries,
        ("sfc", "sfcisfileprotected") => SystemIntrinsicOp::SfcIsFileProtected,
        (
            "rstrtmgr",
            "rmstartsession"
            | "rmregisterresources"
            | "rmgetlist"
            | "rmshutdown"
            | "rmrestart"
            | "rmendsession",
        ) => SystemIntrinsicOp::RestartManagerOp,

        _ => {
            return Err(format!(
                "unsupported System::Call target '{callee}'; RSIS only allows built-in safe Win32 intrinsics and does not load arbitrary DLLs"
            ));
        }
    };

    Ok(op)
}

/// Returns `true` if `target` (after `*` in `System::Call '*<target>(...)'`) refers to a managed
/// variable/register/stack handle (`$var`, `$my.buf`, `r0..r9`, `R0..R9`, `s`) rather than a raw address.
fn is_managed_struct_handle_target(target: &str) -> bool {
    if let Some(var_name) = target.strip_prefix('$') {
        return !var_name.is_empty()
            && !var_name.starts_with('.')
            && !var_name.ends_with('.')
            && var_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.');
    }
    if target.eq_ignore_ascii_case("s") {
        return true;
    }
    let bytes = target.as_bytes();
    bytes.len() == 2 && (bytes[0] == b'r' || bytes[0] == b'R') && bytes[1].is_ascii_digit()
}

fn has_path_separator(s: &str) -> bool {
    s.contains('/') || s.contains('\\')
}

fn find_matching_paren(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => in_quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return Some(idx);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

fn contains_unquoted_char(s: &str, needle: char) -> bool {
    let mut in_quote: Option<char> = None;
    for ch in s.chars() {
        if let Some(q) = in_quote {
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => in_quote = Some(ch),
            c if c == needle => return true,
            _ => {}
        }
    }
    false
}

/// Split a `System::Call` parameter list on unquoted `,` separators.
fn split_unquoted_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quote: Option<u8> = None;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => in_quote = Some(b),
            b',' => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

/// Count unquoted stack-input (`s` / `S`) parameter specs inside a `System::Call` parameter list
/// (e.g., `ts, ts`, `t s`, `i(s)`).
fn count_system_call_stack_params(spec: &str) -> usize {
    let mut count = 0usize;
    let mut rest = spec;
    while let Some(open) = rest.find('(') {
        let after_open = &rest[open + 1..];
        let Some(close) = find_matching_paren(after_open) else {
            break;
        };
        let inner = &after_open[..close];
        for part in split_unquoted_commas(inner) {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Strip quotes check and leading type qualifiers (`*`, `t`, `w`, `m`, `i`, `l`, `p`, `g`, etc.)
            let mut source_tok = String::new();
            let mut in_quote: Option<u8> = None;
            for b in trimmed.bytes() {
                if let Some(q) = in_quote {
                    if b == q {
                        in_quote = None;
                    }
                    continue;
                }
                if matches!(b, b'"' | b'\'' | b'`') {
                    in_quote = Some(b);
                    continue;
                }
                source_tok.push(b as char);
            }
            // Parameter source part before optional `.dest` output spec.
            let src = source_tok.split('.').next().unwrap_or("").trim();
            let last_tok = src.split_whitespace().last().unwrap_or("");
            if last_tok.eq_ignore_ascii_case("s")
                || (last_tok.len() >= 2
                    && matches!(last_tok.as_bytes()[last_tok.len() - 1], b's' | b'S')
                    && last_tok[..last_tok.len() - 1]
                        .bytes()
                        .all(|b| matches!(b, b'*' | b't' | b'T' | b'w' | b'W' | b'm' | b'M' | b'i' | b'I' | b'l' | b'L' | b'p' | b'P' | b'g' | b'G')))
            {
                count += 1;
            }
        }
        rest = &after_open[close + 1..];
    }
    count
}

fn dll_stem_from_command(command: &str) -> &str {
    command.split_once("::").map_or(command, |(dll, _)| dll)
}

fn strip_dll_ext(filename: &str) -> &str {
    if let Some(ext_pos) = filename.len().checked_sub(4) {
        if filename
            .get(ext_pos..)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".dll"))
        {
            return &filename[..ext_pos];
        }
    }
    filename
}
