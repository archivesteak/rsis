//! Thin `.nsi` flag compatibility translator (`feature = "makensis-compat"`).
//!
//! Translates slash/dash `.nsi` script flags (`/D`, `/O`, `/V`, `/WX`, `/X`, `/I`, `/NOCONFIG`,
//! `/NOCD`, `/PPO`, `/SAFEPPO`, `/VERSION`, stdin `-`, and `.nsi` file paths) onto RSIS's unified
//! `NsiFrontend` -> `lower_nsi_ir` -> `RSISPAK` v1 pipeline without legacy branding or help text.

use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use clap::CommandFactory;

use crate::cli::args::Cli;
use crate::cli::build_cmd::{
    compile_with_warning_gate, format_nsi_warnings, parse_defines, resolve_hook_cwd,
};
use crate::cli::error::{format_cli_error, CliError, Result};
use crate::cli::paths::{clean_path, resolve_nsis_dir, resolve_output_path, resolve_stub_dir};
use crate::compiler::{lower_nsi_ir, CompileOptions, NsiCompileResultHooksExt};
use crate::ir::FrontendOptions;
use crate::nsi::compiler::resolve_source_date_epoch;
use crate::nsi::NsiFrontend;

fn is_modern_subcommand(arg: &str) -> bool {
    arg == "help"
        || Cli::command()
            .get_subcommands()
            .any(|sc| sc.get_name() == arg || sc.get_all_aliases().any(|a| a == arg))
}

fn has_nsi_extension(arg: &str) -> bool {
    Path::new(arg)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("nsi") || e.eq_ignore_ascii_case("nsh"))
}

fn is_posix_abs_script_path_impl(arg: &str, is_unix: bool, exists_on_disk: bool) -> bool {
    is_unix
        && arg.starts_with('/')
        && (exists_on_disk || has_nsi_extension(arg))
}

fn is_posix_abs_script_path(arg: &str) -> bool {
    let is_unix = cfg!(not(windows));
    is_posix_abs_script_path_impl(arg, is_unix, is_unix && Path::new(arg).is_file())
}

fn decode_bytes_with_charset(raw: &[u8], charset: Option<&str>) -> Result<String> {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Ok(String::from_utf8_lossy(&raw[3..]).into_owned());
    }
    if raw.starts_with(&[0xFF, 0xFE]) {
        let (cow, _) = encoding_rs::UTF_16LE.decode_without_bom_handling(&raw[2..]);
        return Ok(cow.into_owned());
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        let (cow, _) = encoding_rs::UTF_16BE.decode_without_bom_handling(&raw[2..]);
        return Ok(cow.into_owned());
    }

    if let Some(cs) = charset {
        let norm = cs.trim().to_ascii_uppercase();
        let norm_clean = norm.replace(['-', '_'], "");
        match norm_clean.as_str() {
            "UTF8" | "CP65001" => {
                return std::str::from_utf8(raw)
                    .map(str::to_owned)
                    .map_err(|err| CliError::Usage(format!("input is not valid UTF-8 (/INPUTCHARSET {cs}): {err}")));
            }
            "UTF16LE" | "CP1200" => {
                let (cow, _) = encoding_rs::UTF_16LE.decode_without_bom_handling(raw);
                return Ok(cow.into_owned());
            }
            "UTF16BE" | "CP1201" => {
                let (cow, _) = encoding_rs::UTF_16BE.decode_without_bom_handling(raw);
                return Ok(cow.into_owned());
            }
            "ACP" | "OEM" | "WINDOWS1252" | "WIN1252" | "CP1252" | "LATIN1" | "ISO88591" => {
                let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(raw);
                return Ok(cow.into_owned());
            }
            other => {
                let cp_str = other.strip_prefix("CP").unwrap_or(other);
                if let Some(enc) = encoding_rs::Encoding::for_label(cs.trim().as_bytes())
                    .or_else(|| match cp_str {
                        "1250" => Some(encoding_rs::WINDOWS_1250),
                        "1251" => Some(encoding_rs::WINDOWS_1251),
                        "1253" => Some(encoding_rs::WINDOWS_1253),
                        "1254" => Some(encoding_rs::WINDOWS_1254),
                        "1255" => Some(encoding_rs::WINDOWS_1255),
                        "1256" => Some(encoding_rs::WINDOWS_1256),
                        "1257" => Some(encoding_rs::WINDOWS_1257),
                        "1258" => Some(encoding_rs::WINDOWS_1258),
                        "932" => Some(encoding_rs::SHIFT_JIS),
                        "936" => Some(encoding_rs::GBK),
                        "949" => Some(encoding_rs::EUC_KR),
                        "950" => Some(encoding_rs::BIG5),
                        _ => None,
                    })
                {
                    let (cow, _, _) = enc.decode(raw);
                    return Ok(cow.into_owned());
                }
                return Err(CliError::Usage(format!(
                    "unsupported /INPUTCHARSET '{cs}'"
                )));
            }
        }
    }

    match std::str::from_utf8(raw) {
        Ok(s) => Ok(s.to_string()),
        Err(_) => {
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(raw);
            Ok(cow.into_owned())
        }
    }
}

fn read_script_with_charset(path: &Path, charset: Option<&str>) -> Result<String> {
    let raw = fs::read(path)
        .map_err(|err| CliError::io(format!("reading '{}'", path.display()), err))?;
    decode_bytes_with_charset(&raw, charset)
}

/// Parsed `.nsi` compatibility invocation produced by [`parse_compat_nsi_args`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompatNsiArgs {
    pub defines: Vec<String>,
    pub include_dirs: Vec<PathBuf>,
    pub extra_commands: Vec<String>,
    pub log_file: Option<PathBuf>,
    pub input_charset: Option<String>,
    pub output_charset: Option<String>,
    pub verbosity: u8,
    pub warnings_as_errors: bool,
    pub no_config: bool,
    pub no_cd: bool,
    pub ppo: bool,
    pub safe_ppo: bool,
    pub print_version: bool,
    pub print_help: bool,
    pub scripts: Vec<String>,
}

/// Returns `true` when `raw_args` should be routed through the thin `.nsi` flag translator
/// rather than the modern `clap` subcommand parser.
pub fn is_compat_nsi_invocation(raw_args: &[String]) -> bool {
    let Some(first) = raw_args.first() else {
        return false;
    };
    if is_modern_subcommand(first)
        || matches!(first.as_str(), "-h" | "--help" | "--version" | "-q" | "--quiet" | "-v" | "--verbose")
        || (first == "-V" && raw_args.len() == 1)
    {
        return false;
    }
    if first == "-" || first.starts_with('/') {
        return true;
    }
    if has_nsi_extension(first) {
        return true;
    }
    // POSIX-style legacy switches (`-D...`, `-O...`, `-V...`, `-WX`, `-X...`, `-NOCONFIG`, `-NOCD`,
    // `-PPO`, `-SAFEPPO`, `-VERSION`, `-PAUSE`, `-WAIT`, `-P0..5`, `-INPUTCHARSET`, `-OUTPUTCHARSET`).
    if let Some(rest) = first.strip_prefix('-') {
        let up = rest.to_ascii_uppercase();
        let is_priority_flag =
            up.len() == 2 && up.starts_with('P') && up.as_bytes()[1].is_ascii_digit();
        if up.starts_with('D')
            || up.starts_with('O')
            || up.starts_with('V')
            || up.starts_with('X')
            || up.starts_with('I')
            || is_priority_flag
            || matches!(
                up.as_str(),
                "WX" | "NOCONFIG"
                    | "NOCD"
                    | "PPO"
                    | "SAFEPPO"
                    | "VERSION"
                    | "PAUSE"
                    | "WAIT"
                    | "P"
                    | "INPUTCHARSET"
                    | "OUTPUTCHARSET"
            )
        {
            return true;
        }
    }
    false
}

/// Parse legacy slash/dash `.nsi` CLI flags into [`CompatNsiArgs`].
pub fn parse_compat_nsi_args(raw_args: &[String]) -> Result<CompatNsiArgs> {
    let mut parsed = CompatNsiArgs {
        verbosity: 3,
        ..CompatNsiArgs::default()
    };

    let mut i = 0usize;
    let mut end_of_opts = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !end_of_opts && arg == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if !end_of_opts
            && arg != "-"
            && !is_posix_abs_script_path(arg)
            && (arg.starts_with('/') || arg.starts_with('-'))
        {
            let body = &arg[1..];
            let up = body.to_ascii_uppercase();
            let is_priority_flag =
                up.len() == 2 && up.starts_with('P') && up.as_bytes()[1].is_ascii_digit();
            if up == "VERSION" {
                parsed.print_version = true;
            } else if matches!(up.as_str(), "?" | "H" | "HELP") {
                parsed.print_help = true;
            } else if up == "WX" {
                parsed.warnings_as_errors = true;
            } else if up == "NOCONFIG" {
                parsed.no_config = true;
            } else if up == "NOCD" {
                parsed.no_cd = true;
            } else if up == "PPO" {
                parsed.ppo = true;
            } else if up == "SAFEPPO" {
                parsed.safe_ppo = true;
            } else if up == "PAUSE" || up == "WAIT" || up == "P" || is_priority_flag {
                // Accepted no-ops for build script compatibility.
            } else if up == "INPUTCHARSET" || up == "OUTPUTCHARSET" {
                let flag = if up == "INPUTCHARSET" {
                    "/INPUTCHARSET"
                } else {
                    "/OUTPUTCHARSET"
                };
                let charset = take_flag_value("", raw_args, &mut i, flag)?;
                if up == "INPUTCHARSET" {
                    parsed.input_charset = Some(charset);
                } else {
                    parsed.output_charset = Some(charset);
                }
            } else if let Some(val) = strip_flag_prefix(body, 'D') {
                let def = take_flag_value(val, raw_args, &mut i, "/D")?;
                parsed.defines.push(def);
            } else if let Some(val) = strip_flag_prefix(body, 'I') {
                let dir = take_flag_value(val, raw_args, &mut i, "/I")?;
                parsed.include_dirs.push(PathBuf::from(dir));
            } else if let Some(val) = strip_flag_prefix(body, 'O') {
                let path = take_flag_value(val, raw_args, &mut i, "/O")?;
                parsed.log_file = Some(PathBuf::from(path));
            } else if let Some(val) = strip_flag_prefix(body, 'X') {
                let cmd = take_flag_value(val, raw_args, &mut i, "/X")?;
                parsed.extra_commands.push(cmd);
            } else if let Some(val) = strip_flag_prefix(body, 'V') {
                let vstr = take_flag_value(val, raw_args, &mut i, "/V")?;
                let level = vstr.trim().parse::<u8>().map_err(|_| {
                    CliError::Usage(format!("invalid verbosity level '{vstr}' for /V (expected 0..4)"))
                })?;
                if level > 4 {
                    return Err(CliError::Usage(format!(
                        "invalid verbosity level '{vstr}' for /V (expected 0..4)"
                    )));
                }
                parsed.verbosity = level;
            } else if cfg!(not(windows)) && arg.starts_with('/') && arg[1..].contains('/') {
                parsed.scripts.push(arg.clone());
            } else {
                return Err(CliError::Usage(format!(
                    "unrecognized .nsi compatibility switch '{arg}'"
                )));
            }
        } else {
            parsed.scripts.push(arg.clone());
        }
        i += 1;
    }

    Ok(parsed)
}

fn strip_flag_prefix(body: &str, ch: char) -> Option<&str> {
    let mut chars = body.chars();
    let first = chars.next()?;
    if first.eq_ignore_ascii_case(&ch) {
        Some(chars.as_str())
    } else {
        None
    }
}

fn take_flag_value(
    inline: &str,
    raw_args: &[String],
    idx: &mut usize,
    flag_name: &str,
) -> Result<String> {
    if !inline.is_empty() {
        return Ok(inline.to_string());
    }
    if *idx + 1 < raw_args.len() {
        *idx += 1;
        return Ok(raw_args[*idx].clone());
    }
    Err(CliError::Usage(format!(
        "missing argument value for {flag_name}"
    )))
}

/// Execute a translated `.nsi` compatibility invocation and return process exit code (`0` or `1`).
pub fn run_compat_nsi(raw_args: &[String]) -> i32 {
    let parsed = match parse_compat_nsi_args(raw_args) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {}", format_cli_error(&err));
            return 1;
        }
    };
    let mut log_writer: Option<File> = match &parsed.log_file {
        Some(path) => match File::create(path) {
            Ok(f) => Some(f),
            Err(err) => {
                let cli_err = CliError::io(format!("creating log file '{}'", path.display()), err);
                eprintln!("error: {}", format_cli_error(&cli_err));
                return 1;
            }
        },
        None => None,
    };

    match run_compat_nsi_inner(parsed, log_writer.as_mut()) {
        Ok(()) => 0,
        Err(err) => {
            let formatted = format_cli_error(&err);
            if let Some(ref mut f) = log_writer {
                let _ = writeln!(f, "error: {formatted}");
            }
            eprintln!("error: {formatted}");
            1
        }
    }
}

fn run_compat_nsi_inner(parsed: CompatNsiArgs, mut log_writer: Option<&mut File>) -> Result<()> {
    if parsed.print_help {
        let help_text = format!(
            "rsis {} (.nsi compatibility flag mode)\n\
             Usage: rsis [/D<SYM>[=<VAL>]] [/I<DIR>] [/O<LOG>] [/V<0..4>] [/WX] [/X<CMD>] [/NOCONFIG] [/NOCD] [/PPO|/SAFEPPO] <script.nsi | ->\n\
             For the modern CLI (`build`, `init`, `inspect`, `diff`, `sdk`, `update`), run: rsis --help",
            env!("CARGO_PKG_VERSION")
        );
        if let Some(ref mut f) = log_writer {
            let _ = writeln!(f, "{help_text}");
        } else {
            println!("{help_text}");
        }
        return Ok(());
    }
    if parsed.print_version {
        if let Some(ref mut f) = log_writer {
            let _ = writeln!(f, "rsis {}", env!("CARGO_PKG_VERSION"));
        } else {
            println!("rsis {}", env!("CARGO_PKG_VERSION"));
        }
        return Ok(());
    }
    if parsed.scripts.is_empty() {
        return Err(CliError::Usage(
            "no .nsi script specified (pass <script.nsi> or '-' for stdin)".to_string(),
        ));
    }
    if let Some(ref out_cs) = parsed.output_charset {
        if !out_cs.eq_ignore_ascii_case("UTF8") && !out_cs.eq_ignore_ascii_case("UTF-8") {
            let msg = format!(
                "warning: /OUTPUTCHARSET '{out_cs}' is ignored; RSIS always emits UTF-8 output"
            );
            if parsed.verbosity >= 2 {
                if let Some(ref mut f) = log_writer {
                    let _ = writeln!(f, "{msg}");
                } else {
                    eprintln!("{msg}");
                }
            }
        }
    }

    fn write_log_line(
        log_writer: Option<&mut fs::File>,
        verbosity: u8,
        min_verbosity: u8,
        msg: &str,
    ) {
        if verbosity < min_verbosity {
            return;
        }
        if let Some(f) = log_writer {
            let _ = writeln!(f, "{msg}");
        } else {
            println!("{msg}");
        }
    }

    let (define_map, define_nsis_dir) = parse_defines(&parsed.defines);
    let nsis_dir = resolve_nsis_dir(None, define_nsis_dir.as_deref());
    let stub_dir = resolve_stub_dir(None, nsis_dir.as_deref());

    let mut frontend_opts = FrontendOptions {
        defines: define_map,
        include_dirs: parsed.include_dirs,
        validate: false,
        preamble_commands: parsed.extra_commands,
        ..FrontendOptions::default()
    };
    if parsed.no_cd {
        frontend_opts.base_dir = env::current_dir().ok();
    }
    let epoch = resolve_source_date_epoch(None, &frontend_opts);
    let mut frontend = match &nsis_dir {
        Some(dir) => NsiFrontend::with_nsis_dir(dir),
        None => NsiFrontend::new(),
    };
    frontend = frontend.no_config(parsed.no_config).source_date_epoch(epoch);

    for script_arg in &parsed.scripts {
        let is_stdin = script_arg == "-";
        let script_path = (!is_stdin).then(|| PathBuf::from(script_arg));
        if let Some(ref p) = script_path {
            if !p.is_file() {
                return Err(CliError::InputNotFound(p.clone()));
            }
        }

        // Only decode into an in-memory string for stdin or explicit `/INPUTCHARSET` overrides;
        // regular `.nsi` files compile via `compile_file_detailed` / `preprocess_file` so `/X`
        // `preamble_commands` preserve exact 1-based user script line numbers.
        let explicit_source = if is_stdin {
            let mut raw_bytes = Vec::new();
            io::stdin()
                .read_to_end(&mut raw_bytes)
                .map_err(|err| CliError::io("reading .nsi script from stdin", err))?;
            Some(decode_bytes_with_charset(
                &raw_bytes,
                parsed.input_charset.as_deref(),
            )?)
        } else if parsed.input_charset.is_some() {
            let p = script_path.as_ref().expect("checked");
            Some(read_script_with_charset(p, parsed.input_charset.as_deref())?)
        } else {
            None
        };

        if parsed.ppo || parsed.safe_ppo {
            let out_text = match (&explicit_source, &script_path) {
                (Some(src), Some(p)) => {
                    let mut opts = frontend_opts.clone();
                    if !parsed.no_cd && opts.base_dir.is_none() {
                        opts.base_dir = p
                            .parent()
                            .filter(|d| !d.as_os_str().is_empty())
                            .map(Path::to_path_buf);
                    }
                    frontend.preprocess_str(src, &p.display().to_string(), &opts, parsed.safe_ppo)?
                }
                (Some(src), None) => {
                    frontend.preprocess_str(src, "<stdin>", &frontend_opts, parsed.safe_ppo)?
                }
                (None, Some(p)) => frontend.preprocess_file(p, &frontend_opts, parsed.safe_ppo)?,
                (None, None) => unreachable!(),
            };
            if let Some(ref mut f) = log_writer {
                f.write_all(out_text.as_bytes()).map_err(|err| {
                    CliError::io("writing /PPO output to /O log file", err)
                })?;
            } else {
                print!("{out_text}");
            }
            continue;
        }

        let mut compile_opts = CompileOptions::new();
        let res = match (&explicit_source, &script_path) {
            (Some(src), Some(p)) => {
                let mut opts = frontend_opts.clone();
                if !parsed.no_cd && opts.base_dir.is_none() {
                    opts.base_dir = p.parent().filter(|d| !d.as_os_str().is_empty()).map(Path::to_path_buf);
                }
                frontend.compile_str_detailed(src, &p.display().to_string(), &opts)?
            }
            (Some(src), None) => frontend.compile_str_detailed(src, "<stdin>", &frontend_opts)?,
            (None, Some(p)) => frontend.compile_file_detailed(p, &frontend_opts)?,
            (None, None) => unreachable!(),
        };
        res.apply_hooks_to(&mut compile_opts);

        for echo in &res.echo_messages {
            write_log_line(log_writer.as_deref_mut(), parsed.verbosity, 3, echo);
        }
        let formatted_warns = format_nsi_warnings(&res.warnings);
        for w in &formatted_warns {
            write_log_line(log_writer.as_deref_mut(), parsed.verbosity, 2, w);
        }
        if parsed.warnings_as_errors && !formatted_warns.is_empty() {
            return Err(CliError::warnings_as_errors_with_details(
                formatted_warns,
                "/WX",
            ));
        }

        let ir = res.ir;
        ir.validate()?;
        let unit = lower_nsi_ir(&ir)?;

        let out_path = resolve_output_path(
            None,
            &unit.config.out_file,
            script_path.as_deref(),
            None,
            parsed.no_cd,
            nsis_dir.as_deref(),
        );
        compile_opts = compile_opts.with_out_path(out_path);
        if parsed.no_cd {
            if let Ok(cwd) = env::current_dir() {
                compile_opts = compile_opts.with_base_dir(clean_path(&cwd));
            }
        } else if let Some(parent) = script_path
            .as_deref()
            .and_then(|p| p.parent())
            .filter(|p| !p.as_os_str().is_empty())
        {
            compile_opts = compile_opts.with_base_dir(parent);
        }
        if let Some(ref sd) = stub_dir {
            compile_opts = compile_opts.with_stub_dir(sd);
        }
        if let Some(ref nd) = nsis_dir {
            compile_opts = compile_opts.with_nsis_dir(nd);
        }
        if let Some(cwd) = resolve_hook_cwd(script_path.as_deref(), None, parsed.no_cd, nsis_dir.as_deref()) {
            compile_opts = compile_opts.with_hook_cwd(cwd);
        }

        let report = compile_with_warning_gate(
            unit,
            &compile_opts,
            parsed.warnings_as_errors,
            "/WX",
            |msg| write_log_line(log_writer.as_deref_mut(), parsed.verbosity, 2, msg),
        )?;
        write_log_line(
            log_writer.as_deref_mut(),
            parsed.verbosity,
            1,
            &format!(
                "Output: {} ({} bytes)",
                report.out_path.display(),
                report.total_size
            ),
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_compat_nsi_vs_modern_subcommands() {
        let modern = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(!is_compat_nsi_invocation(&modern(&["build", "app.toml"])));
        assert!(!is_compat_nsi_invocation(&modern(&["cpack", "pkg.json"])));
        assert!(!is_compat_nsi_invocation(&modern(&["init", "--template", "ts"])));
        assert!(!is_compat_nsi_invocation(&modern(&["sdk", "doctor"])));
        assert!(!is_compat_nsi_invocation(&modern(&["update", "verify"])));
        assert!(!is_compat_nsi_invocation(&modern(&["--help"])));

        assert!(is_compat_nsi_invocation(&modern(&["/DFOO=1", "setup.nsi"])));
        assert!(is_compat_nsi_invocation(&modern(&["/VERSION"])));
        assert!(is_compat_nsi_invocation(&modern(&["setup.nsi"])));
        assert!(is_compat_nsi_invocation(&modern(&["-"])));
        assert!(is_compat_nsi_invocation(&modern(&["-WX", "setup.nsi"])));
        assert!(is_posix_abs_script_path_impl("/tmp/script.nsi", true, false));
        assert!(is_posix_abs_script_path_impl("/opt/any", true, true));
        assert!(!is_posix_abs_script_path_impl("/DFOO=a/b", true, false));
        assert!(!is_posix_abs_script_path_impl("/tmp/script.nsi", false, false));
    }

    #[test]
    fn rejects_missing_charset_value_and_unknown_p_switch() {
        let missing_in = vec!["/INPUTCHARSET".to_string()];
        assert!(parse_compat_nsi_args(&missing_in).is_err());
        let missing_out = vec!["/OUTPUTCHARSET".to_string()];
        assert!(parse_compat_nsi_args(&missing_out).is_err());
        let bad_p = vec!["/PUNKNOWN".to_string()];
        assert!(parse_compat_nsi_args(&bad_p).is_err());
        let valid_p = vec!["/P3".to_string(), "script.nsi".to_string()];
        assert!(parse_compat_nsi_args(&valid_p).is_ok());
        let valid_cs = vec![
            "/INPUTCHARSET".to_string(),
            "UTF8".to_string(),
            "script.nsi".to_string(),
        ];
        assert!(parse_compat_nsi_args(&valid_cs).is_ok());
    }

    #[test]
    fn parses_legacy_nsi_switches_cleanly() {
        let raw: Vec<String> = [
            "/DFOO=bar",
            "/Obuild.log",
            "/V2",
            "/WX",
            "/XOutFile demo.exe",
            "/NOCONFIG",
            "/NOCD",
            "/Iinc_dir",
            "script.nsi",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let parsed = parse_compat_nsi_args(&raw).expect("parse compat args");
        assert_eq!(parsed.defines, vec!["FOO=bar"]);
        assert_eq!(parsed.log_file, Some(PathBuf::from("build.log")));
        assert_eq!(parsed.verbosity, 2);
        assert!(parsed.warnings_as_errors);
        assert_eq!(parsed.extra_commands, vec!["OutFile demo.exe"]);
        assert!(parsed.no_config);
        assert!(parsed.no_cd);
        assert_eq!(parsed.include_dirs, vec![PathBuf::from("inc_dir")]);
        assert_eq!(parsed.scripts, vec!["script.nsi"]);
    }
}

