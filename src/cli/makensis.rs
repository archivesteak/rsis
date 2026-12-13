//! `makensis`-compatible CLI mode (`rsis /VERSION`, `/HDRINFO`, `/CMDHELP`, `/D`, `/X`, etc.).
//!
//! Faithfully mirrors `ref/nsis/Source/makenssi.cpp` option parsing order, switch syntax,
//! verbosity levels, log redirection (`/O`), charset switches, stdin (`-`), `/NOCD`, `/NOCONFIG`,
//! `/PAUSE`, and multiple script compilation.

use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::compiler::{CompileOptions, CompileReport};
use crate::format::{
    COMMON_HEADER_SIZE, ENTRY_SIZE, FIRST_HEADER_SIZE, PAGE_SIZE, SECTION_SIZE_UNICODE,
};
use crate::ir::{FrontendOptions, TargetArch};
use crate::nsi::lexer::decode_bytes;
use crate::nsi::{CharsetSpec, CompileResult, NsiFrontend, PreprocState, SourceSpan};

use crate::cli::build_cmd::{compile_with_warning_gate, resolve_hook_cwd};
use crate::cli::cmdhelp;
use crate::cli::error::{format_cli_error, format_nsi_warning, CliError, Result};
use crate::cli::paths::{canonicalize_clean, resolve_nsis_dir, resolve_output_path, resolve_stub_dir};

/// Canonical NSIS compatibility version string matching `makensis /VERSION`.
pub const MAKENSIS_VERSION: &str = "v3.12";

/// Known modern `clap` subcommands and top-level flags that should NOT trigger `makensis` mode.
const MODERN_TOKENS: &[&str] = &[
    "build",
    "dump-ir",
    "inspect",
    "diff",
    "build-stubs",
    "help",
    "-h",
    "--help",
    "-V",
    "--version",
];

/// Decide whether `args` (argv without program name) should be handled in `makensis`-compatible mode.
pub fn is_makensis_invocation(args: &[String]) -> bool {
    let Some(first) = args.first() else {
        return false;
    };
    if MODERN_TOKENS.contains(&first.as_str()) {
        return false;
    }
    if first == "-" || first == "--" {
        return true;
    }
    if cfg!(windows) && first.starts_with('/') {
        return true;
    }
    if let Some(sw) = first.strip_prefix('-') {
        return is_known_dash_switch(sw);
    }

    let lower = first.to_ascii_lowercase();
    if lower.ends_with(".nsi") || lower.ends_with(".nsh") {
        return true;
    }

    // Existing file or `<arg>.nsi` (makensis auto-appends `.nsi`).
    let p = Path::new(first);
    if p.is_file() {
        return true;
    }
    let with_nsi = PathBuf::from(format!("{first}.nsi"));
    with_nsi.is_file()
}

/// Check if `-<sw>` matches a valid `makensis` switch (without hijacking clap `-h`/`-V`/`--*`).
fn is_known_dash_switch(sw: &str) -> bool {
    if sw.is_empty() || sw.starts_with('-') {
        return false;
    }
    if sw.eq_ignore_ascii_case("VERSION")
        || sw.eq_ignore_ascii_case("HDRINFO")
        || sw.eq_ignore_ascii_case("CMDHELP")
        || sw.eq_ignore_ascii_case("LICENSE")
        || sw.eq_ignore_ascii_case("HELP")
        || sw.eq_ignore_ascii_case("NOCD")
        || sw.eq_ignore_ascii_case("NOCONFIG")
        || sw.eq_ignore_ascii_case("PAUSE")
        || sw.eq_ignore_ascii_case("LAUNCH")
        || sw.eq_ignore_ascii_case("WX")
        || sw.eq_ignore_ascii_case("INPUTCHARSET")
        || sw.eq_ignore_ascii_case("ICS")
        || sw.eq_ignore_ascii_case("OUTPUTCHARSET")
        || sw.eq_ignore_ascii_case("OCS")
        || sw.eq_ignore_ascii_case("PPO")
        || sw.eq_ignore_ascii_case("SAFEPPO")
        || sw.eq_ignore_ascii_case("RAW")
        || sw.eq_ignore_ascii_case("NOTIFYHWND")
    {
        return true;
    }
    let bytes = sw.as_bytes();
    if bytes.len() == 2
        && (bytes[0].eq_ignore_ascii_case(&b'v') && (b'0'..=b'4').contains(&bytes[1])
            || bytes[0].eq_ignore_ascii_case(&b'p') && (b'0'..=b'5').contains(&bytes[1]))
    {
        return true;
    }
    bytes.len() >= 2
        && (bytes[0].eq_ignore_ascii_case(&b'd')
            || bytes[0].eq_ignore_ascii_case(&b'x')
            || bytes[0].eq_ignore_ascii_case(&b'o'))
}

fn is_opt(arg: &str) -> bool {
    if arg.len() <= 1 {
        return false;
    }
    arg.starts_with('-') || (cfg!(windows) && arg.starts_with('/'))
}

/// Output sink supporting `/O<logfile>`, `/V0..4`, and `/OUTPUTCHARSET`.
struct MakensisSink {
    log_file: Option<File>,
    verbosity: u8,
    charset: CharsetSpec,
    include_bom: bool,
    wrote_stdout_bom: bool,
    wrote_stderr_bom: bool,
}

impl MakensisSink {
    fn new(log_path: Option<&str>, verbosity: u8, charset: CharsetSpec, include_bom: bool) -> Self {
        let mut log_file = None;
        let mut open_err = false;
        if let Some(path) = log_path {
            match File::create(path) {
                Ok(f) => log_file = Some(f),
                Err(_) => open_err = true,
            }
        }
        let mut sink = Self {
            log_file,
            verbosity,
            charset,
            include_bom,
            wrote_stdout_bom: false,
            wrote_stderr_bom: false,
        };
        if open_err {
            sink.warn("Error opening output log for writing! Using stdout.\n");
        }
        sink
    }

    fn write_encoded(&mut self, to_stderr: bool, text: &str) {
        if let Some(ref mut f) = self.log_file {
            let bom_now = !self.wrote_stdout_bom && self.include_bom;
            self.wrote_stdout_bom = true;
            let bytes = self.charset.encode_text(text, bom_now);
            let _ = f.write_all(&bytes);
            let _ = f.flush();
        } else if to_stderr {
            let bom_now = !self.wrote_stderr_bom && self.include_bom;
            self.wrote_stderr_bom = true;
            let bytes = self.charset.encode_text(text, bom_now);
            let mut err = io::stderr().lock();
            let _ = err.write_all(&bytes);
            let _ = err.flush();
        } else {
            let bom_now = !self.wrote_stdout_bom && self.include_bom;
            self.wrote_stdout_bom = true;
            let bytes = self.charset.encode_text(text, bom_now);
            let mut out = io::stdout().lock();
            let _ = out.write_all(&bytes);
            let _ = out.flush();
        }
    }

    fn raw_out(&mut self, text: &str) {
        self.write_encoded(false, text);
    }

    fn error(&mut self, text: &str) {
        if self.verbosity >= 1 {
            self.write_encoded(true, text);
        }
    }

    fn warn(&mut self, text: &str) {
        if self.verbosity >= 2 {
            self.write_encoded(false, text);
        }
    }

    fn info(&mut self, text: &str) {
        if self.verbosity >= 3 {
            self.write_encoded(false, text);
        }
    }

    fn script(&mut self, text: &str) {
        if self.verbosity >= 4 {
            self.write_encoded(false, text);
        }
    }
}

/// Ordered script/define/inline-command actions parsed from the `makensis` command line.
#[derive(Debug, Clone)]
enum MakensisAction {
    Define {
        name: String,
        value: String,
    },
    InlineCmd {
        cmd: String,
    },
    ScriptFile {
        path: PathBuf,
        charset: CharsetSpec,
        do_cd: bool,
    },
    StdinScript {
        content: String,
    },
}

/// Preprocess-only mode selected by `/PPO` or `/SAFEPPO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PpoMode {
    Full,
    Safe,
}

/// Entry point for `makensis`-compatible mode. Returns process exit code (`0` = success, `1` = error).
pub fn run_makensis(args: &[String]) -> i32 {
    // Pass 1: early scan for `/VERSION`, `/O<file>`, `/V0..4`, `/WX`, `/OUTPUTCHARSET`, `/RAW`,
    // `/PPO`, `/SAFEPPO`, `/NOTIFYHWND`, `/PAUSE` (scanning across script args until `--`).
    let mut version_only = false;
    let mut log_path: Option<String> = None;
    let mut output_charset = CharsetSpec::Utf8;
    let mut output_bom = false;
    let mut no_logo = false;
    let mut warn_as_error = false;
    let mut ppo_mode: Option<PpoMode> = None;
    let mut initial_parse_fail = false;
    let mut initial_verbosity: u8 = 4;
    let mut do_pause = false;

    let mut i = 0usize;
    while i < args.len() && !initial_parse_fail {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "-" || !is_opt(arg) {
            i += 1;
            continue;
        }
        let sw = &arg[1..];
        if sw.eq_ignore_ascii_case("INPUTCHARSET") || sw.eq_ignore_ascii_case("ICS") {
            i += 1;
        } else if sw.eq_ignore_ascii_case("CMDHELP") {
            if i + 1 < args.len()
                && !is_opt(&args[i + 1])
                && args[i + 1] != "--"
                && args[i + 1] != "-"
            {
                i += 1;
            }
        } else if sw.eq_ignore_ascii_case("VERSION") {
            version_only = true;
        } else if sw.eq_ignore_ascii_case("PAUSE") {
            do_pause = true;
        } else if sw.eq_ignore_ascii_case("NOTIFYHWND") {
            i += 1;
            if i >= args.len() || args[i].is_empty() {
                initial_parse_fail = true;
                break;
            }
        } else if sw.eq_ignore_ascii_case("OUTPUTCHARSET") || sw.eq_ignore_ascii_case("OCS") {
            i += 1;
            if i >= args.len() || args[i].is_empty() {
                initial_parse_fail = true;
                break;
            }
            match parse_output_charset(&args[i]) {
                Some((cs, bom)) => {
                    output_charset = cs;
                    output_bom = bom;
                }
                None => {
                    initial_parse_fail = true;
                    break;
                }
            }
        } else if sw.eq_ignore_ascii_case("RAW") {
            output_charset = CharsetSpec::Utf16Le;
            output_bom = false;
        } else if sw.eq_ignore_ascii_case("PPO") {
            ppo_mode = Some(PpoMode::Full);
        } else if sw.eq_ignore_ascii_case("SAFEPPO") {
            ppo_mode = Some(PpoMode::Safe);
        } else if sw.len() == 2
            && sw.as_bytes()[0].eq_ignore_ascii_case(&b'v')
            && (b'0'..=b'4').contains(&sw.as_bytes()[1])
        {
            let v = sw.as_bytes()[1] - b'0';
            no_logo = v <= 2;
            initial_verbosity = v;
        } else if sw.eq_ignore_ascii_case("WX") {
            warn_as_error = true;
        } else if sw.len() >= 2 && sw.as_bytes()[0].eq_ignore_ascii_case(&b'o') {
            log_path = Some(sw[1..].to_string());
        }
        i += 1;
    }

    let effective_verbosity = if ppo_mode.is_some() {
        initial_verbosity.min(1)
    } else {
        initial_verbosity
    };
    let mut sink = MakensisSink::new(
        log_path.as_deref(),
        effective_verbosity,
        output_charset,
        output_bom,
    );

    let code = if version_only {
        sink.raw_out(MAKENSIS_VERSION);
        0
    } else {
        run_makensis_with_sink(
            args,
            no_logo,
            warn_as_error,
            ppo_mode,
            initial_parse_fail,
            &mut do_pause,
            &mut sink,
        )
    };

    if do_pause {
        if sink.verbosity >= 1 {
            sink.raw_out("MakeNSIS done - hit enter to close...");
        }
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
    }

    code
}

fn run_makensis_with_sink(
    args: &[String],
    no_logo: bool,
    warn_as_error: bool,
    ppo_mode: Option<PpoMode>,
    initial_parse_fail: bool,
    do_pause_out: &mut bool,
    sink: &mut MakensisSink,
) -> i32 {
    if !no_logo && ppo_mode.is_none() {
        sink.info(&format!(
            "MakeNSIS {MAKENSIS_VERSION} (rsis) - Copyright 1999-2026 Contributors\n\
             See the file COPYING for license details.\n\
             Credits can be found in the Users Manual.\n\n"
        ));
    }

    // Pass 2: process options and scripts in exact command-line order
    let mut do_cd = true;
    let mut no_config = false;
    let mut do_launch = false;
    let mut in_files = false;
    let mut no_usage = false;
    let mut performed = false;
    let mut files_processed: usize = 0;
    let mut cmds_processed: usize = 0;
    let mut input_charset = CharsetSpec::Auto;
    let mut actions: Vec<MakensisAction> = Vec::new();
    let mut live_defines: Vec<(String, String)> = Vec::new();
    let mut define_nsis_dir: Option<PathBuf> = None;

    let mut argpos = if initial_parse_fail { args.len() } else { 0 };
    while argpos < args.len() {
        let arg = &args[argpos];
        if arg == "--" && !in_files {
            in_files = true;
        } else if is_opt(arg) && arg != "-" && !in_files {
            let sw = &arg[1..];
            if sw.eq_ignore_ascii_case("PPO")
                || sw.eq_ignore_ascii_case("SAFEPPO")
                || sw.eq_ignore_ascii_case("WX")
                || sw.eq_ignore_ascii_case("RAW")
            {
                // Already handled in pass 1
            } else if sw.eq_ignore_ascii_case("NOCD") {
                do_cd = false;
            } else if sw.eq_ignore_ascii_case("NOCONFIG") {
                no_config = true;
            } else if sw.eq_ignore_ascii_case("PAUSE") {
                *do_pause_out = true;
            } else if sw.eq_ignore_ascii_case("LAUNCH") {
                do_launch = true;
            } else if sw.eq_ignore_ascii_case("HELP") {
                sink.raw_out(MAKENSIS_USAGE);
                no_usage = true;
                performed = true;
            } else if sw.eq_ignore_ascii_case("LICENSE") {
                sink.info(MAKENSIS_LICENSE);
                no_usage = true;
                performed = true;
            } else if sw.eq_ignore_ascii_case("CMDHELP") {
                let target = if argpos + 1 < args.len()
                    && !is_opt(&args[argpos + 1])
                    && args[argpos + 1] != "--"
                    && args[argpos + 1] != "-"
                {
                    argpos += 1;
                    Some(args[argpos].as_str())
                } else {
                    None
                };
                match cmdhelp::format_cmd_help(target) {
                    Ok(text) => {
                        sink.info(&text);
                        no_usage = true;
                        performed = true;
                    }
                    Err(err_line) => {
                        sink.error(&err_line);
                        return 1;
                    }
                }
            } else if sw.eq_ignore_ascii_case("HDRINFO") {
                let nsis_dir = resolve_nsis_dir(None, define_nsis_dir.as_deref());
                let info = format_hdrinfo(nsis_dir, &live_defines);
                sink.info(&info);
                no_usage = true;
                performed = true;
            } else if sw.eq_ignore_ascii_case("INPUTCHARSET") || sw.eq_ignore_ascii_case("ICS") {
                argpos += 1;
                if argpos >= args.len() || args[argpos].is_empty() {
                    sink.error("Error: Missing required parameter!\n");
                    break;
                }
                let raw_cs = &args[argpos];
                match CharsetSpec::parse(raw_cs) {
                    Some(cs) => input_charset = cs,
                    None => {
                        if !raw_cs.eq_ignore_ascii_case("AUTO") {
                            sink.warn(&format!(
                                "warning: /INPUTCHARSET: Ignoring invalid charset {raw_cs}\n"
                            ));
                        }
                        input_charset = CharsetSpec::Auto;
                    }
                }
            } else if sw.len() == 2
                && sw.as_bytes()[0].eq_ignore_ascii_case(&b'v')
                && (b'0'..=b'4').contains(&sw.as_bytes()[1])
            {
                let v = sw.as_bytes()[1] - b'0';
                sink.verbosity = if ppo_mode.is_some() { v.min(1) } else { v };
            } else if sw.len() == 2
                && sw.as_bytes()[0].eq_ignore_ascii_case(&b'p')
                && (b'0'..=b'5').contains(&sw.as_bytes()[1])
            {
                let p = sw.as_bytes()[1] - b'0';
                if p == 5 {
                    sink.warn("warning: makensis is running in REALTIME priority mode!\n");
                }
            } else if sw.eq_ignore_ascii_case("NOTIFYHWND")
                || sw.eq_ignore_ascii_case("OUTPUTCHARSET")
                || sw.eq_ignore_ascii_case("OCS")
            {
                argpos += 1;
            } else if sw.len() >= 2 && sw.as_bytes()[0].eq_ignore_ascii_case(&b'd') {
                let raw_def = &sw[1..];
                sink.info(&format!("Command line defined: \"{raw_def}\"\n"));
                let (name, value) = match raw_def.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (raw_def.to_string(), String::new()),
                };
                if name.eq_ignore_ascii_case("NSISDIR") && !value.is_empty() {
                    define_nsis_dir = Some(PathBuf::from(&value));
                }
                live_defines.push((name.clone(), value.clone()));
                actions.push(MakensisAction::Define { name, value });
            } else if sw.len() >= 2 && sw.as_bytes()[0].eq_ignore_ascii_case(&b'x') {
                let cmd = sw[1..].to_string();
                actions.push(MakensisAction::InlineCmd { cmd });
                cmds_processed += 1;
            } else if sw.len() >= 2 && sw.as_bytes()[0].eq_ignore_ascii_case(&b'o') {
                // Already handled in pass 1
            } else {
                // Unknown option — stop parsing so usage is printed and exit 1 (matches makenssi.cpp)
                break;
            }
        } else {
            files_processed += 1;
            if arg == "-" && !in_files {
                *do_pause_out = false;
                let mut stdin_bytes = Vec::new();
                if let Err(err) = io::stdin().read_to_end(&mut stdin_bytes) {
                    sink.error(&format!("Error reading script from stdin: {err}\n"));
                    return 1;
                }
                let span = SourceSpan::new("<stdin>", 0);
                let decoded = match decode_bytes(&stdin_bytes, input_charset, &span) {
                    Ok(s) => s,
                    Err(err) => {
                        sink.error(&format!("{err}\n"));
                        return 1;
                    }
                };
                sink.info(&format!(
                    "Processing script file: \"<stdin>\" ({})\n",
                    charset_display_name(input_charset)
                ));
                actions.push(MakensisAction::StdinScript { content: decoded });
            } else {
                let resolved_path = resolve_script_file(arg);
                let Some(script_path) = resolved_path else {
                    sink.error(&format!("Can't open script \"{arg}\"\n"));
                    return 1;
                };
                let abs_path = canonicalize_clean(&script_path);
                if do_cd {
                    if let Some(dir) = abs_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                        sink.script(&format!("Changing directory to: \"{}\"\n\n", dir.display()));
                    }
                }
                sink.info(&format!(
                    "Processing script file: \"{}\" ({})\n",
                    abs_path.display(),
                    charset_display_name(input_charset)
                ));
                actions.push(MakensisAction::ScriptFile {
                    path: abs_path,
                    charset: input_charset,
                    do_cd,
                });
            }
        }
        argpos += 1;
    }

    let parsed_all = argpos >= args.len() && !initial_parse_fail;
    let processed_any = files_processed > 0 || cmds_processed > 0;
    if !parsed_all || !processed_any {
        if !no_usage {
            sink.error(MAKENSIS_USAGE);
        }
        return if performed && parsed_all { 0 } else { 1 };
    }

    match execute_makensis_build(
        &actions,
        define_nsis_dir.as_deref(),
        no_config,
        ppo_mode,
        warn_as_error,
        files_processed,
        cmds_processed,
        sink,
    ) {
        Ok(Some(report)) => {
            if do_launch {
                if let Err(err) = Command::new(&report.out_path).spawn() {
                    sink.error(&format!(
                        "Error launching \"{}\": {err}\n",
                        report.out_path.display()
                    ));
                    return 1;
                }
            }
            0
        }
        Ok(None) => 0,
        Err(err) => {
            sink.error(&format!("Error: {}\n", format_cli_error(&err)));
            sink.error("Error - aborting creation process\n");
            1
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_makensis_build(
    actions: &[MakensisAction],
    define_nsis_dir: Option<&Path>,
    no_config: bool,
    ppo_mode: Option<PpoMode>,
    warn_as_error: bool,
    files_processed: usize,
    cmds_processed: usize,
    sink: &mut MakensisSink,
) -> Result<Option<CompileReport>> {
    let nsis_dir = resolve_nsis_dir(None, define_nsis_dir);
    let stub_dir = resolve_stub_dir(None, nsis_dir.as_deref());

    let mut frontend = match &nsis_dir {
        Some(dir) => NsiFrontend::with_nsis_dir(dir),
        None => NsiFrontend::new(),
    };
    frontend = frontend.no_config(no_config);

    // Real `/PPO` and `/SAFEPPO`: emit preprocessed script lines directly to output sink.
    if let Some(mode) = ppo_mode {
        let preprocessed = preprocess_actions(&frontend, actions, mode == PpoMode::Safe)?;
        sink.raw_out(&preprocessed);
        return Ok(None);
    }

    // Track last script that had `do_cd = true` for output path resolution.
    let mut last_cd_script: Option<&Path> = None;
    let mut any_script_had_no_cd = false;
    for act in actions {
        if let MakensisAction::ScriptFile { path, do_cd, .. } = act {
            if *do_cd {
                last_cd_script = Some(path.as_path());
            } else {
                any_script_had_no_cd = true;
            }
        }
    }

    let compile_res = compile_actions(&frontend, actions)?;

    for echo in &compile_res.echo_messages {
        sink.info(&format!("{echo}\n"));
    }

    let warning_count = compile_res.warnings.len();
    for w in &compile_res.warnings {
        sink.warn(&format!("{}\n", format_nsi_warning(w)));
    }

    if warn_as_error && warning_count > 0 {
        return Err(CliError::warnings_as_errors(warning_count, "/WX"));
    }

    let mut compile_opts = CompileOptions::new();
    compile_res.apply_hooks_to(&mut compile_opts);

    let ir = compile_res.ir;
    let target_suffix = ir.config.target_arch.nsis_target_name(ir.config.unicode);

    let mut summary = String::from("\nProcessed ");
    if files_processed > 0 {
        summary.push_str(&format!(
            "{files_processed} file{}, ",
            if files_processed == 1 { "" } else { "s" }
        ));
    }
    if cmds_processed > 0 {
        summary.push_str(&format!(
            "{cmds_processed} command line command{}, ",
            if cmds_processed == 1 { "" } else { "s" }
        ));
    }
    summary.push_str(&format!("writing output ({target_suffix}):\n"));
    sink.info(&summary);

    let effective_no_cd = last_cd_script.is_none() && (any_script_had_no_cd || files_processed == 0);
    let out_path = resolve_output_path(
        None,
        &ir.config.out_file,
        last_cd_script,
        effective_no_cd,
        nsis_dir.as_deref(),
    );

    compile_opts = compile_opts.with_out_path(out_path);
    if let Some(ref sd) = stub_dir {
        compile_opts = compile_opts.with_stub_dir(sd);
    }
    if let Some(ref nd) = nsis_dir {
        compile_opts = compile_opts.with_nsis_dir(nd);
    }
    if let Some(hook_cwd) = resolve_hook_cwd(last_cd_script, effective_no_cd, nsis_dir.as_deref()) {
        compile_opts = compile_opts.with_hook_cwd(hook_cwd);
    }

    let report = compile_with_warning_gate(&ir, &compile_opts, warn_as_error, "/WX", |msg| {
        sink.warn(&format!("{msg}\n"));
    })?;

    sink.info(&format!(
        "\nOutput: \"{}\"\n",
        report.out_path.display()
    ));
    sink.info(&format!(
        "Install: {} page{}, {} section{}, {} instruction{} ({} bytes), {} byte string table, {} language table{}.\n",
        report.install.page_count,
        if report.install.page_count == 1 { "" } else { "s" },
        report.install.section_count,
        if report.install.section_count == 1 { "" } else { "s" },
        report.install.entry_count,
        if report.install.entry_count == 1 { "" } else { "s" },
        report.install.entry_count * ENTRY_SIZE,
        report.install.string_table_bytes,
        report.install.lang_table_count,
        if report.install.lang_table_count == 1 { "" } else { "s" },
    ));
    if let Some(ref uninst) = report.uninstall {
        sink.info(&format!(
            "Uninstall: {} page{}, {} section{}, {} instruction{} ({} bytes), {} byte string table, {} language table{}.\n",
            uninst.page_count,
            if uninst.page_count == 1 { "" } else { "s" },
            uninst.section_count,
            if uninst.section_count == 1 { "" } else { "s" },
            uninst.entry_count,
            if uninst.entry_count == 1 { "" } else { "s" },
            uninst.entry_count * ENTRY_SIZE,
            uninst.string_table_bytes,
            uninst.lang_table_count,
            if uninst.lang_table_count == 1 { "" } else { "s" },
        ));
    }
    if let Some(crc) = report.crc32 {
        sink.info(&format!("CRC32: 0x{crc:08X}\n"));
    }
    sink.info(&format!("Total size: {} bytes\n", report.total_size));

    Ok(Some(report))
}

enum ActionsExecutionPlan<'a> {
    SingleFile {
        path: &'a Path,
        opts: FrontendOptions,
    },
    InMemory {
        content: String,
        virtual_name: &'static str,
        opts: FrontendOptions,
    },
}

fn prepare_actions_plan(actions: &[MakensisAction]) -> ActionsExecutionPlan<'_> {
    // Collect leading defines into FrontendOptions directly (zero escaping needed).
    let mut frontend_opts = FrontendOptions::default();
    let mut first_non_define = 0usize;
    while first_non_define < actions.len() {
        match &actions[first_non_define] {
            MakensisAction::Define { name, value } => {
                frontend_opts.defines.insert(name.clone(), value.clone());
                first_non_define += 1;
            }
            _ => break,
        }
    }

    let tail = &actions[first_non_define..];

    // Fast path: single script file (Auto charset) or single stdin script.
    if tail.len() == 1 {
        if let MakensisAction::ScriptFile {
            path,
            charset: CharsetSpec::Auto,
            do_cd,
        } = &tail[0]
        {
            if !do_cd {
                frontend_opts.base_dir = env::current_dir().ok();
            }
            return ActionsExecutionPlan::SingleFile {
                path: path.as_path(),
                opts: frontend_opts,
            };
        }
        if let MakensisAction::StdinScript { content } = &tail[0] {
            frontend_opts.base_dir = env::current_dir().ok();
            return ActionsExecutionPlan::InMemory {
                content: content.clone(),
                virtual_name: "<stdin>",
                opts: frontend_opts,
            };
        }
    }

    // General path: synthesize an ordered in-memory driver script preserving exact CLI order.
    // Note: `NsiCompiler::load_nsisconf()` already loads `NSISCONFDIR` / `${NSISDIR}` / per-user
    // `nsisconf.nsh` once when `no_config == false`, so we never emit a duplicate `!include`.
    frontend_opts.base_dir = env::current_dir().ok();
    let mut driver = String::new();

    for act in tail {
        match act {
            MakensisAction::Define { name, value } => {
                if value.is_empty() {
                    driver.push_str(&format!(
                        "!define /redef {}\n",
                        quote_nsis_driver_token(name)
                    ));
                } else {
                    driver.push_str(&format!(
                        "!define /redef {} {}\n",
                        quote_nsis_driver_token(name),
                        quote_nsis_driver_token(value)
                    ));
                }
            }
            MakensisAction::InlineCmd { cmd } => {
                driver.push_str(cmd);
                driver.push('\n');
            }
            MakensisAction::ScriptFile {
                path,
                charset,
                do_cd,
            } => {
                if *do_cd {
                    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                        driver.push_str(&format!(
                            "!cd {}\n",
                            quote_nsis_driver_token(&dir.to_string_lossy())
                        ));
                    }
                }
                if *charset == CharsetSpec::Auto {
                    driver.push_str(&format!(
                        "!include {}\n",
                        quote_nsis_driver_token(&path.to_string_lossy())
                    ));
                } else {
                    driver.push_str(&format!(
                        "!include /CHARSET={} {}\n",
                        charset_include_arg(*charset),
                        quote_nsis_driver_token(&path.to_string_lossy())
                    ));
                }
            }
            MakensisAction::StdinScript { content } => {
                driver.push_str(content);
                if !content.ends_with('\n') {
                    driver.push('\n');
                }
            }
        }
    }

    ActionsExecutionPlan::InMemory {
        content: driver,
        virtual_name: "<command line>",
        opts: frontend_opts,
    }
}

fn compile_actions(frontend: &NsiFrontend, actions: &[MakensisAction]) -> Result<CompileResult> {
    match prepare_actions_plan(actions) {
        ActionsExecutionPlan::SingleFile { path, opts } => {
            Ok(frontend.compile_file_detailed(path, &opts)?)
        }
        ActionsExecutionPlan::InMemory {
            content,
            virtual_name,
            opts,
        } => Ok(frontend.compile_str_detailed(&content, virtual_name, &opts)?),
    }
}

fn preprocess_actions(
    frontend: &NsiFrontend,
    actions: &[MakensisAction],
    safe_mode: bool,
) -> Result<String> {
    match prepare_actions_plan(actions) {
        ActionsExecutionPlan::SingleFile { path, opts } => {
            Ok(frontend.preprocess_file(path, &opts, safe_mode)?)
        }
        ActionsExecutionPlan::InMemory {
            content,
            virtual_name,
            opts,
        } => Ok(frontend.preprocess_str(&content, virtual_name, &opts, safe_mode)?),
    }
}

fn resolve_script_file(raw: &str) -> Option<PathBuf> {
    let direct = PathBuf::from(raw);
    if direct.is_file() {
        return Some(direct);
    }
    let with_ext = PathBuf::from(format!("{raw}.nsi"));
    if with_ext.is_file() {
        return Some(with_ext);
    }
    None
}

/// Quotes and escapes an arbitrary string literal for use in a synthesized NSIS driver line
/// (`!define /redef`, `!cd`, `!include`): escapes `$` as `${$}` to prevent premature define/env/escape
/// expansion and converts raw `\r`/`\n` to `$\r`/`$\n` to keep the line unbroken.
fn quote_nsis_driver_token(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '$' => escaped.push_str("${$}"),
            '\r' => escaped.push_str("$\\r"),
            '\n' => escaped.push_str("$\\n"),
            other => escaped.push(other),
        }
    }
    if !escaped.contains('"') {
        format!("\"{escaped}\"")
    } else if !escaped.contains('\'') {
        format!("'{escaped}'")
    } else if !escaped.contains('`') {
        format!("`{escaped}`")
    } else {
        let dbl = escaped.replace('"', "$\\\"");
        format!("\"{dbl}\"")
    }
}

fn parse_output_charset(raw: &str) -> Option<(CharsetSpec, bool)> {
    let cs = CharsetSpec::parse(raw)?;
    let bom = matches!(
        cs,
        CharsetSpec::Utf8Sig | CharsetSpec::Utf16LeBom | CharsetSpec::Utf16BeBom
    );
    Some((cs, bom))
}

fn charset_include_arg(cs: CharsetSpec) -> String {
    match cs {
        CharsetSpec::Auto => "AUTO".to_string(),
        CharsetSpec::Acp => "ACP".to_string(),
        CharsetSpec::Oem => "OEM".to_string(),
        CharsetSpec::Utf8 => "UTF8".to_string(),
        CharsetSpec::Utf8Sig => "UTF8SIG".to_string(),
        CharsetSpec::Utf16Le => "UTF16LE".to_string(),
        CharsetSpec::Utf16LeBom => "UTF16LEBOM".to_string(),
        CharsetSpec::Utf16Be => "UTF16BE".to_string(),
        CharsetSpec::Utf16BeBom => "UTF16BEBOM".to_string(),
        CharsetSpec::CodePage(cp) => format!("CP{cp}"),
    }
}

fn charset_display_name(cs: CharsetSpec) -> String {
    match cs {
        CharsetSpec::Auto => "UTF8".to_string(),
        other => charset_include_arg(other),
    }
}

/// Format `/HDRINFO` output matching `print_stub_info` in `ref/nsis/Source/makenssi.cpp`.
pub fn format_hdrinfo(nsis_dir: Option<PathBuf>, extra_defines: &[(String, String)]) -> String {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut pp = PreprocState::new(cwd, nsis_dir, TargetArch::X86, true);
    for (k, v) in extra_defines {
        pp.defines.set(k.clone(), v.clone());
    }

    let mut symbols: Vec<(String, String)> = pp
        .defines
        .iter()
        .filter(|(k, _)| !matches!(*k, "__DATE__" | "__TIME__"))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    symbols.sort_by_key(|a| a.0.to_ascii_lowercase());

    let mut out = String::new();
    out.push_str(&format!(
        "Size of first header is {FIRST_HEADER_SIZE} bytes.\n"
    ));
    out.push_str(&format!(
        "Size of main header is {COMMON_HEADER_SIZE} bytes.\n"
    ));
    out.push_str(&format!(
        "Size of each section is {SECTION_SIZE_UNICODE} bytes.\n"
    ));
    out.push_str(&format!("Size of each page is {PAGE_SIZE} bytes.\n"));
    out.push_str(&format!(
        "Size of each instruction is {ENTRY_SIZE} bytes.\n"
    ));
    out.push_str("\nDefined symbols: ");
    if symbols.is_empty() {
        out.push_str("none");
    } else {
        for (idx, (k, v)) in symbols.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(k);
            if !v.is_empty() {
                out.push('=');
                out.push_str(v);
            }
        }
    }
    out.push('\n');
    out
}

const MAKENSIS_USAGE: &str = "\
Usage:
  rsis [ option | script.nsi | - ] [...]
  rsis <build | dump-ir | inspect | diff | build-stubs> [args...]

Options (makensis-compatible mode):
  /CMDHELP [item] prints out help for 'item', or lists all commands
  /HDRINFO prints information about what options makensis was compiled with
  /LICENSE prints the makensis software license
  /VERSION prints the makensis version and exits
  /Px sets the compiler process priority (0=idle .. 5=realtime)
  /Vx verbosity where x is 4=all,3=no script,2=no info,1=no warnings,0=none
  /WX treat warnings as errors
  /Ofile specifies a text file to log compiler output (default is stdout)
  /LAUNCH executes the generated installer
  /PAUSE pauses after execution
  /NOCONFIG disables inclusion of nsisconf.nsh
  /NOCD disables the current directory change to that of the .nsi file
  /INPUTCHARSET <ACP|OEM|CP#|UTF8|UTF16<LE|BE>>
  /OUTPUTCHARSET <ACP|OEM|CP#|UTF8[SIG]|UTF16<LE|BE>[BOM]>
  /[SAFE]PPO preprocess only
  /Ddefine[=value] defines the symbol \"define\" for the script [to value]
  /Xscriptcmd executes scriptcmd in script (i.e. \"/XOutFile inst.exe\")
    parameters are processed by order (/Ddef ins.nsi != ins.nsi /Ddef)

For script file name, you can use - to read from the standard input
You can also use - as an option character: -PAUSE as well as /PAUSE
You can use a double-dash to end options processing: rsis -- -ins.nsi
";

const MAKENSIS_LICENSE: &str = "\
Copyright (C) 1999-2026 Nullsoft and Contributors (NSIS compatibility)

This software is provided 'as-is', without any express or implied warranty.
In no event will the authors be held liable for any damages arising from the
use of this software.

Permission is granted to anyone to use this software for any purpose, including
commercial applications, and to alter it and redistribute it freely, subject to
the zlib/libpng license restrictions.
";

