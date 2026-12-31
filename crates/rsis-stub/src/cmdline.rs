//! Command-line parsing for `/S`, `/NCRC`, `/D=<path>` (must be last, stripped from `$CMDLINE`),
//! and uninstaller `_?=<dir>` parameter extraction.

use rsis_core::pak::FLAG_NO_INTEGRITY;

/// Parsed startup command-line switches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCmdLine {
    /// Stored into `$CMDLINE` (with ` /D=...` stripped if present).
    pub state_command_line: String,
    /// Arguments after argv[0] (forwarded to the copied uninstaller `Un.exe`).
    pub real_cmds: String,
    /// True if `/S` switch was present.
    pub silent: bool,
    /// Command-line integrity flags (`FLAG_NO_INTEGRITY` if `/NCRC` was present).
    pub cl_flags: u32,
    /// Install directory specified via `/D=<path>`, if present.
    pub install_dir: Option<String>,
}

/// Parses a Windows command line string for `/S`, `/NCRC`, and trailing `/D=<path>`.
pub fn parse_command_line(raw_cmdline: &str) -> ParsedCmdLine {
    // All switch tokens and delimiters (` `, `"`, `/`, `S`, `NCRC`, `D=`) are single-byte ASCII,
    // which in UTF-8 can never match continuation bytes, so scanning bytes is UTF-8 boundary-safe.
    let b = raw_cmdline.as_bytes();
    let len = b.len();
    let mut i = 0usize;

    // Skip argv[0] (either quoted or space-delimited)
    let mut seek = b' ';
    if i < len && b[i] == b'"' {
        seek = b'"';
        i += 1;
    }
    while i < len && b[i] != seek {
        i += 1;
    }
    if i < len {
        i += 1;
    }

    let real_cmds_start_byte = i;
    let mut silent = false;
    let mut cl_flags = 0u32;
    let mut install_dir: Option<String> = None;
    let mut truncate_byte: Option<usize> = None;

    let is_ws = |idx: usize| -> bool { b[idx] == b' ' || b[idx] == b'\t' };
    let end_of_arg = |idx: usize, delim: u8| -> bool {
        if delim == b'"' {
            idx < len && b[idx] == b'"' && (idx + 1 >= len || is_ws(idx + 1))
        } else {
            idx >= len || is_ws(idx)
        }
    };

    while i < len {
        while i < len && is_ws(i) {
            i += 1;
        }
        if i >= len {
            break;
        }

        seek = b' ';
        let mut seek_ws = true;
        if b[i] == b'"' {
            i += 1;
            seek = b'"';
            seek_ws = false;
            if i >= len {
                break;
            }
        }

        if b[i] == b'/' {
            let slash_idx = i;
            i += 1;

            if i < len && b[i] == b'S' && end_of_arg(i + 1, seek) {
                silent = true;
            }
            if i + 4 <= len && &b[i..i + 4] == b"NCRC" && end_of_arg(i + 4, seek) {
                cl_flags |= FLAG_NO_INTEGRITY;
            }
            // " /D=" or "\t/D=" (/D= must always be last)
            if slash_idx >= 1
                && is_ws(slash_idx - 1)
                && i + 2 <= len
                && &b[i..i + 2] == b"D="
            {
                truncate_byte = Some(slash_idx - 1);
                install_dir = Some(raw_cmdline[i + 2..].trim_end().to_string());
                break;
            }
        }

        while i < len && b[i] != seek && !(seek_ws && b[i] == b'\t') {
            i += 1;
        }
        if i < len && b[i] == b'"' {
            i += 1;
        }
    }

    let final_cmdline = match truncate_byte {
        Some(pos) => raw_cmdline[..pos].to_string(),
        None => raw_cmdline.to_string(),
    };

    let real_cmds = if real_cmds_start_byte <= final_cmdline.len() {
        final_cmdline[real_cmds_start_byte..].to_string()
    } else {
        String::new()
    };

    ParsedCmdLine {
        state_command_line: final_cmdline,
        real_cmds,
        silent,
        cl_flags,
        install_dir,
    }
}

/// Searches backwards in `cmdline` for `" _?="` or `"\t_?="`.
/// If found, returns `Some((prefix_before_ws, dir_after_eq))`.
pub fn extract_uninstaller_orig_dir(cmdline: &str) -> Option<(&str, &str)> {
    let pos = cmdline
        .as_bytes()
        .windows(4)
        .rposition(|w| w == b" _?=" || w == b"\t_?=")?;
    let prefix = &cmdline[..pos];
    let dir = cmdline[pos + 4..].trim_end();
    Some((prefix, dir))
}
