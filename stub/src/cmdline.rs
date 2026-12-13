//! Exact port of NSIS command-line parsing from `ref/nsis/Source/exehead/Main.c`.
//!
//! Handles `/S`, `/NCRC`, `/D=<path>` (must be last, stripped from `$CMDLINE`),
//! and uninstaller `_?=<dir>` parameter extraction.

use rsis::format::FH_FLAGS_NO_CRC;

/// Parsed startup command-line switches matching `Main.c` lines 231-288.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCmdLine {
    /// Stored into `$CMDLINE` (with ` /D=...` stripped if present, matching `Main.c` line 277).
    pub state_command_line: String,
    /// Arguments after argv[0] (used when forwarding args to the copied uninstaller `Au_.exe`).
    pub real_cmds: String,
    /// True if `/S` switch was present.
    pub silent: bool,
    /// Command-line flags (`FH_FLAGS_NO_CRC` if `/NCRC` was present).
    pub cl_flags: u32,
    /// Install directory specified via `/D=<path>`, if present.
    pub install_dir: Option<String>,
}

/// Parses a Windows command line string identically to `Main.c` lines 237-288.
pub fn parse_command_line(raw_cmdline: &str) -> ParsedCmdLine {
    let chars: Vec<(usize, char)> = raw_cmdline.char_indices().collect();
    let len = chars.len();
    let mut i = 0usize;

    // Skip argv[0] (either quoted or space-delimited)
    let mut seek = ' ';
    if i < len && chars[i].1 == '"' {
        seek = '"';
        i += 1;
    }
    while i < len && chars[i].1 != seek {
        i += 1;
    }
    if i < len {
        // Advance past closing quote or delimiter space (CharNext)
        i += 1;
    }

    let real_cmds_start_byte = if i < len {
        chars[i].0
    } else {
        raw_cmdline.len()
    };

    let mut silent = false;
    let mut cl_flags = 0u32;
    let mut install_dir: Option<String> = None;
    let mut truncate_byte: Option<usize> = None;

    let end_of_arg = |idx: usize| -> bool { idx >= len || chars[idx].1 == ' ' };

    while i < len {
        // Skip spaces
        while i < len && chars[i].1 == ' ' {
            i += 1;
        }
        if i >= len {
            break;
        }

        seek = ' ';
        if chars[i].1 == '"' {
            i += 1;
            seek = '"';
            if i >= len {
                break;
            }
        }

        if chars[i].1 == '/' {
            let slash_idx = i;
            i += 1;

            // Check /S
            if i < len && chars[i].1 == 'S' && end_of_arg(i + 1) {
                silent = true;
            }

            // Check /NCRC
            if i + 4 <= len
                && chars[i].1 == 'N'
                && chars[i + 1].1 == 'C'
                && chars[i + 2].1 == 'R'
                && chars[i + 3].1 == 'C'
                && end_of_arg(i + 4)
            {
                cl_flags |= FH_FLAGS_NO_CRC;
            }

            // Check " /D=" matching `CMP4CHAR(cmdline - 2, " /D=")`
            // Note: `slash_idx` is `/`, so `slash_idx - 1` must be `' '`,
            // `slash_idx + 1` == `'D'`, `slash_idx + 2` == `'='`.
            if slash_idx >= 1
                && chars[slash_idx - 1].1 == ' '
                && i + 2 <= len
                && chars[i].1 == 'D'
                && chars[i + 1].1 == '='
            {
                truncate_byte = Some(chars[slash_idx - 1].0);
                let val_start = if i + 2 < len {
                    chars[i + 2].0
                } else {
                    raw_cmdline.len()
                };
                install_dir = Some(raw_cmdline[val_start..].to_string());
                break; // /D= must always be last
            }
        }

        // Skip over current parameter
        while i < len && chars[i].1 != seek {
            i += 1;
        }
        if i < len && chars[i].1 == '"' {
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

/// Searches backwards in `cmdline` for `" _?="` (exact port of `Main.c` lines 331-343).
/// If found, returns `Some((prefix_before_space, dir_after_eq))`.
pub fn extract_uninstaller_orig_dir(cmdline: &str) -> Option<(&str, &str)> {
    let pos = cmdline
        .as_bytes()
        .windows(4)
        .rposition(|w| w == b" _?=")?;
    let prefix = &cmdline[..pos];
    let dir = &cmdline[pos + 4..];
    Some((prefix, dir))
}
